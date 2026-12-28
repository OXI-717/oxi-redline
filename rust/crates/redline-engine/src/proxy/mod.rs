//! Scope-gated egress proxy with three profiles:
//!
//! * `dast-passthrough` — CONNECT passthrough with DNS resolution inside the
//!   proxy, IP pinning, connection/byte/lifetime limits and a trace header on
//!   plain HTTP requests.
//! * `dast-mitm` — ephemeral per-run CA with Name Constraints, upstream
//!   certificate verification, strict Host/:authority/SNI equality, HTTP/2
//!   ALPN, global per-request RPS and the mandatory trace header.
//! * `load` — 1:1 CONNECT passthrough with TCP_NODELAY, no interception, no
//!   buffering and no shared DAST token bucket.

pub mod ca;
pub mod control;
pub mod mitm;

#[cfg(test)]
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use redline_core::contracts::patterns::Pattern;
use redline_core::contracts::{NetworkProfile, TargetManifest};
use redline_core::net::parse_ip;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use crate::proxy::ca::EphemeralCa;
use crate::proxy::control::ControlState;
use crate::scope_gate::{
    NetworkVerifier, TargetGate, now_instant, parse_authority, parse_host_header,
};

/// Exit code of a proxy stopped by the kill-switch or the watchdog.
pub const EXIT_ABORTED: u8 = 4;
const MAX_HEAD_BYTES: usize = 32 * 1024;
const MAX_HEAD_TIME: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_LIFETIME_DAST: Duration = Duration::from_secs(300);
const TUNNEL_LIFETIME_LOAD: Duration = Duration::from_secs(600);
const TUNNEL_BYTES_DAST: u64 = 64 * 1024 * 1024;
const TUNNEL_BYTES_LOAD: u64 = 512 * 1024 * 1024;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration of one proxy run.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub manifest: TargetManifest,
    pub listen: SocketAddr,
    pub run_id: String,
    pub control_socket: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.listen.ip().is_loopback() {
            return Err("listen must be loopback".to_owned());
        }
        if !Pattern::RunId.is_match(&self.run_id) {
            return Err("run_id is not a valid run identifier".to_owned());
        }
        Ok(())
    }
}

/// Resolves host names. Production uses the system resolver; tests pin their
/// own answers so a swapped A record can be simulated.
pub trait HostResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>>;
}

pub struct SystemResolver;

impl HostResolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(ip) = parse_ip(host) {
                return Ok(vec![ip]);
            }
            let mut addresses = Vec::new();
            for address in tokio::net::lookup_host((host, port))
                .await
                .map_err(|error| error.to_string())?
            {
                if !addresses.contains(&address.ip()) {
                    addresses.push(address.ip());
                }
            }
            Ok(addresses)
        })
    }
}

/// Options that are only changed by tests.
pub struct ServerOptions {
    pub resolver: Arc<dyn HostResolver>,
    #[cfg(test)]
    pub allow_loopback: bool,
    #[cfg(test)]
    pub upstream_roots: Vec<CertificateDer<'static>>,
    #[cfg(test)]
    pub skip_ownership_verification: bool,
    #[cfg(test)]
    pub skip_periodic_recheck: bool,
}

impl ServerOptions {
    pub fn production() -> Self {
        Self {
            resolver: Arc::new(SystemResolver),
            #[cfg(test)]
            allow_loopback: false,
            #[cfg(test)]
            upstream_roots: Vec::new(),
            #[cfg(test)]
            skip_ownership_verification: false,
            #[cfg(test)]
            skip_periodic_recheck: false,
        }
    }
}

/// Shared state of one running proxy.
pub(crate) struct ProxyState {
    pub(crate) profile: NetworkProfile,
    pub(crate) gate: TargetGate,
    pub(crate) run_id: String,
    pub(crate) resolver: Arc<dyn HostResolver>,
    pub(crate) connections: Arc<Semaphore>,
    pub(crate) connection_limiter: Option<Arc<DefaultDirectRateLimiter>>,
    pub(crate) request_limiter: Option<Arc<DefaultDirectRateLimiter>>,
    pub(crate) ca: Option<Arc<EphemeralCa>>,
    pub(crate) upstream_config: Option<Arc<ClientConfig>>,
}

impl ProxyState {
    fn is_load(&self) -> bool {
        self.profile == NetworkProfile::Load
    }

    fn trace_header(&self) -> Option<String> {
        (!self.is_load()).then(|| self.run_id.clone())
    }

    fn tunnel_lifetime(&self) -> Duration {
        if self.is_load() {
            TUNNEL_LIFETIME_LOAD
        } else {
            TUNNEL_LIFETIME_DAST
        }
    }

    fn tunnel_bytes(&self) -> u64 {
        if self.is_load() {
            TUNNEL_BYTES_LOAD
        } else {
            TUNNEL_BYTES_DAST
        }
    }

    fn check_connection_rate(&self) -> Result<(), ProxyError> {
        if let Some(limiter) = &self.connection_limiter
            && limiter.check().is_err()
        {
            return Err(ProxyError::before(429, "connection rate limit exceeded"));
        }
        Ok(())
    }

    fn check_request_rate(&self) -> Result<(), ProxyError> {
        if let Some(limiter) = &self.request_limiter
            && limiter.check().is_err()
        {
            return Err(ProxyError::before(429, "request rate limit exceeded"));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct ProxyError {
    pub(crate) status: u16,
    pub(crate) reason: String,
}

impl ProxyError {
    pub(crate) fn before(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ReadyMessage {
    pub schema_version: &'static str,
    pub component: &'static str,
    pub version: &'static str,
    pub command: &'static str,
    pub state: &'static str,
    pub target_id: String,
    pub profile: NetworkProfile,
    pub listen: SocketAddr,
    pub run_id: String,
    pub control_socket: Option<String>,
    pub ca_file: Option<String>,
    pub ca_cert_pem: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OutcomeMessage {
    pub schema_version: &'static str,
    pub component: &'static str,
    pub version: &'static str,
    pub command: &'static str,
    pub state: &'static str,
    pub target_id: String,
    pub profile: NetworkProfile,
    pub run_id: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct ProxyOutcome {
    pub aborted: bool,
    pub reason: String,
}

/// A running proxy and its control handles.
pub struct RunningProxy {
    pub listen: SocketAddr,
    pub control_socket: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
    pub ca_cert_pem: Option<String>,
    pub ca_cert_der: Option<CertificateDer<'static>>,
    pub ready: ReadyMessage,
    pub target_id: String,
    pub profile: NetworkProfile,
    pub run_id: String,
    state: Arc<ControlState>,
    task: tokio::task::JoinHandle<ProxyOutcome>,
}

impl RunningProxy {
    /// Sends the kill-switch through the same path as the control socket.
    pub fn kill(&self, reason: &str) {
        self.state.kill(reason);
    }

    pub fn stop(&self, reason: &str) {
        self.state.stop(reason);
    }

    pub fn is_aborted(&self) -> bool {
        self.state.is_aborted()
    }

    pub async fn wait(self) -> ProxyOutcome {
        self.task.await.unwrap_or(ProxyOutcome {
            aborted: true,
            reason: "proxy task failed".to_owned(),
        })
    }

    /// Waits for the proxy outcome or for SIGINT/SIGTERM, which stops it
    /// gracefully.
    pub async fn wait_with_signals(self) -> ProxyOutcome {
        let Self {
            state, mut task, ..
        } = self;
        tokio::select! {
            result = &mut task => result.unwrap_or(ProxyOutcome {
                aborted: true,
                reason: "proxy task failed".to_owned(),
            }),
            _ = shutdown_signal() => {
                state.stop("signal");
                task.await.unwrap_or(ProxyOutcome {
                    aborted: true,
                    reason: "proxy task failed".to_owned(),
                })
            }
        }
    }
}

/// Starts the proxy. The returned handle is ready to accept connections.
pub async fn start_proxy(
    config: ProxyConfig,
    options: ServerOptions,
) -> Result<RunningProxy, String> {
    config.validate()?;
    let manifest = config.manifest.clone();
    let profile = manifest.network_profile;
    #[allow(unused_mut)]
    let mut gate = TargetGate::new(manifest.clone()).map_err(|error| error.to_string())?;
    #[cfg(test)]
    if options.allow_loopback {
        gate.allow_loopback_for_tests();
    }

    #[cfg(test)]
    let skip_verification = options.skip_ownership_verification;
    #[cfg(not(test))]
    let skip_verification = false;
    if !skip_verification {
        let mut verifier = NetworkVerifier::new();
        gate.verify_ownership(&mut verifier, now_instant())
            .map_err(|error| error.to_string())?;
    }

    let connection_quota = Quota::per_second(
        std::num::NonZeroU32::new(manifest.global_rps_cap)
            .ok_or_else(|| "global_rps_cap must be positive".to_owned())?,
    );
    let (connection_limiter, request_limiter) = match profile {
        NetworkProfile::Load => (None, None),
        NetworkProfile::DastPassthrough => (
            Some(Arc::new(RateLimiter::direct(connection_quota))),
            Some(Arc::new(RateLimiter::direct(connection_quota))),
        ),
        NetworkProfile::DastMitm => (
            Some(Arc::new(RateLimiter::direct(connection_quota))),
            Some(Arc::new(RateLimiter::direct(connection_quota))),
        ),
    };

    let mut ca_cert_pem = None;
    let mut ca_cert_der = None;
    let ca = if profile == NetworkProfile::DastMitm {
        let ca = EphemeralCa::new(&manifest.allowed_hosts).map_err(|error| error.to_string())?;
        let pem = ca.pem().to_owned();
        ca_cert_der = Some(ca.der().clone());
        if let Some(path) = &config.ca_file {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
            std::fs::write(path, pem.as_bytes()).map_err(|error| error.to_string())?;
        }
        ca_cert_pem = Some(pem);
        Some(Arc::new(ca))
    } else {
        None
    };

    let upstream_config = if profile == NetworkProfile::DastMitm {
        #[allow(unused_mut)]
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[cfg(test)]
        for cert in &options.upstream_roots {
            roots
                .add(cert.clone())
                .map_err(|error| format!("test root: {error}"))?;
        }
        let mut client = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Some(Arc::new(client))
    } else {
        None
    };

    let state = Arc::new(ProxyState {
        profile,
        gate,
        run_id: config.run_id.clone(),
        resolver: options.resolver,
        connections: Arc::new(Semaphore::new(manifest.max_concurrency as usize)),
        connection_limiter,
        request_limiter,
        ca,
        upstream_config,
    });

    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| format!("cannot listen: {error}"))?;
    let listen = listener.local_addr().map_err(|error| error.to_string())?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let control = ControlState::new(shutdown_tx);

    let control_task = if let Some(path) = &config.control_socket {
        let listener = control::bind_control(path)?;
        Some(tokio::spawn(control::serve_control(
            listener,
            Arc::clone(&control),
            shutdown_rx.clone(),
        )))
    } else {
        None
    };

    #[cfg(test)]
    let skip_recheck = options.skip_periodic_recheck;
    #[cfg(not(test))]
    let skip_recheck = false;
    let recheck_task = if !skip_recheck && !manifest.ownership_proof.checks.is_empty() {
        let manifest = manifest.clone();
        let control = Arc::clone(&control);
        let mut shutdown = shutdown_rx.clone();
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(
                crate::scope_gate::OWNERSHIP_RECHECK_SECONDS,
            ));
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = interval.tick() => {
                        let manifest = manifest.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            let mut verifier = NetworkVerifier::new();
                            let gate = TargetGate::new(manifest)?;
                            gate.verify_ownership(&mut verifier, now_instant())
                        })
                        .await;
                        match result {
                            Ok(Ok(())) => {}
                            _ => {
                                control.kill("ownership re-check failed");
                                break;
                            }
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    let accept_state = Arc::clone(&state);
    let accept_control = Arc::clone(&control);
    let accept_shutdown = shutdown_rx.clone();
    let task = tokio::spawn(async move {
        let outcome = accept_loop(
            listener,
            accept_state,
            Arc::clone(&accept_control),
            accept_shutdown,
        )
        .await;
        if let Some(task) = control_task {
            task.abort();
        }
        if let Some(task) = recheck_task {
            task.abort();
        }
        outcome
    });

    let ready = ReadyMessage {
        schema_version: redline_core::SCHEMA_VERSION,
        component: "redline-engine",
        version: env!("CARGO_PKG_VERSION"),
        command: "proxy",
        state: "ready",
        target_id: manifest.target_id.clone(),
        profile,
        listen,
        run_id: config.run_id.clone(),
        control_socket: config
            .control_socket
            .as_ref()
            .map(|path| path.display().to_string()),
        ca_file: config
            .ca_file
            .as_ref()
            .map(|path| path.display().to_string()),
        ca_cert_pem,
    };

    Ok(RunningProxy {
        listen,
        control_socket: config.control_socket,
        ca_file: config.ca_file,
        ca_cert_pem: ready.ca_cert_pem.clone(),
        ca_cert_der,
        ready,
        target_id: manifest.target_id,
        profile,
        run_id: config.run_id,
        state: control,
        task,
    })
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<ProxyState>,
    control: Arc<ControlState>,
    mut shutdown: watch::Receiver<bool>,
) -> ProxyOutcome {
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let state = Arc::clone(&state);
                        let shutdown = shutdown.clone();
                        tasks.spawn(async move {
                            let _ = handle_connection(stream, state, shutdown).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    ProxyOutcome {
        aborted: control.is_aborted(),
        reason: control.reason(),
    }
}

#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Vec<(String, String)>,
}

impl Head {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn header_count(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .count()
    }

    pub(crate) fn headers_of(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

async fn read_head(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(Head, Vec<u8>), ProxyError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if buffer.len() >= MAX_HEAD_BYTES {
            return Err(ProxyError::before(431, "request head is too large"));
        }
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| ProxyError::before(408, "request head timed out"))?
            .map_err(|error| ProxyError::before(400, format!("read failed: {error}")))?;
        if read == 0 {
            return Err(ProxyError::before(
                400,
                "connection closed before the request head",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let leftover = buffer[header_end..].to_vec();
    let text = std::str::from_utf8(&buffer[..header_end])
        .map_err(|_| ProxyError::before(400, "request head is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| ProxyError::before(400, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| ProxyError::before(400, "missing method"))?;
    let target = parts
        .next()
        .ok_or_else(|| ProxyError::before(400, "missing target"))?;
    let version = parts
        .next()
        .ok_or_else(|| ProxyError::before(400, "missing version"))?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err(ProxyError::before(400, "invalid request line"));
    }
    if !is_token(method) || method.is_empty() || method.len() > 32 {
        return Err(ProxyError::before(400, "invalid method"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err(ProxyError::before(400, "folded headers are not accepted"));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| ProxyError::before(400, "invalid header line"))?;
        if name.is_empty() || !is_token(name) {
            return Err(ProxyError::before(400, "invalid header name"));
        }
        let value = value.trim();
        if value
            .bytes()
            .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
        {
            return Err(ProxyError::before(400, "invalid header value"));
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    Ok((
        Head {
            method: method.to_owned(),
            target: target.to_owned(),
            headers,
        },
        leftover,
    ))
}

pub(crate) fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

async fn handle_connection(
    stream: TcpStream,
    state: Arc<ProxyState>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let permit = match Arc::clone(&state.connections).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            let mut stream = stream;
            send_error(&mut stream, 503, "concurrency limit exceeded").await;
            return Ok(());
        }
    };
    let mut stream = stream;
    let (head, leftover) = match read_head(&mut stream, MAX_HEAD_TIME).await {
        Ok(parsed) => parsed,
        Err(error) => {
            send_error(&mut stream, error.status, &error.reason).await;
            return Ok(());
        }
    };
    if head.method == "CONNECT" {
        handle_connect(stream, head, leftover, state, shutdown, permit).await
    } else {
        handle_plain(stream, head, leftover, state, shutdown, permit).await
    }
}

async fn handle_connect(
    mut stream: TcpStream,
    head: Head,
    leftover: Vec<u8>,
    state: Arc<ProxyState>,
    shutdown: watch::Receiver<bool>,
    permit: OwnedSemaphorePermit,
) -> Result<(), String> {
    if !leftover.is_empty() {
        send_error(&mut stream, 400, "data before the CONNECT answer").await;
        return Ok(());
    }
    let (host, port) = match parse_authority(&head.target) {
        Ok(authority) => authority,
        Err(error) => {
            send_error(&mut stream, 400, &error.to_string()).await;
            return Ok(());
        }
    };
    if let Err(error) = state.gate.check_host_port(&host, port) {
        send_error(&mut stream, 403, &error.to_string()).await;
        return Ok(());
    }
    if let Err(error) = state.check_connection_rate() {
        send_error(&mut stream, error.status, &error.reason).await;
        return Ok(());
    }
    let addresses = match state.resolver.resolve(&host, port).await {
        Ok(addresses) => addresses,
        Err(error) => {
            send_error(&mut stream, 403, &format!("dns: {error}")).await;
            return Ok(());
        }
    };
    if let Err(error) = state.gate.check_resolved(&addresses) {
        send_error(&mut stream, 403, &error.to_string()).await;
        return Ok(());
    }

    if state.profile == NetworkProfile::DastMitm {
        let mut answer = String::from("HTTP/1.1 200 Connection Established\r\n");
        if let Some(run_id) = state.trace_header() {
            answer.push_str(&format!("X-Oxi-Redline-Run: {run_id}\r\n"));
        }
        answer.push_str("\r\n");
        if stream.write_all(answer.as_bytes()).await.is_err() {
            return Ok(());
        }
        let _ = stream.flush().await;
        let _ = permit;
        let _ = mitm::serve_tunnel(stream, host, port, addresses, state, shutdown).await;
        return Ok(());
    }

    let upstream = match connect_pinned(&addresses, port, CONNECT_TIMEOUT).await {
        Ok(upstream) => upstream,
        Err(error) => {
            send_error(
                &mut stream,
                502,
                &format!("upstream connect failed: {error}"),
            )
            .await;
            return Ok(());
        }
    };
    let _ = upstream.set_nodelay(true);
    let mut answer = String::from("HTTP/1.1 200 Connection Established\r\n");
    if let Some(run_id) = state.trace_header() {
        answer.push_str(&format!("X-Oxi-Redline-Run: {run_id}\r\n"));
    }
    answer.push_str("\r\n");
    if stream.write_all(answer.as_bytes()).await.is_err() {
        return Ok(());
    }
    let _ = stream.flush().await;
    let _ = permit;
    let limit = state.tunnel_bytes();
    let lifetime = state.tunnel_lifetime();
    let _ = relay(stream, upstream, limit, lifetime, shutdown).await;
    Ok(())
}

async fn handle_plain(
    mut stream: TcpStream,
    head: Head,
    leftover: Vec<u8>,
    state: Arc<ProxyState>,
    shutdown: watch::Receiver<bool>,
    permit: OwnedSemaphorePermit,
) -> Result<(), String> {
    let (host, port, path) = match proxy_target(&head) {
        Ok(parsed) => parsed,
        Err(error) => {
            send_error(&mut stream, 400, &error.reason).await;
            return Ok(());
        }
    };
    if let Err(error) = state.gate.check_request(&host, port, &head.method, &path) {
        send_error(&mut stream, 403, &error.to_string()).await;
        return Ok(());
    }
    if let Err(error) = state.check_request_rate() {
        send_error(&mut stream, error.status, &error.reason).await;
        return Ok(());
    }
    if let Err(reason) = validate_request_headers(&head, false) {
        send_error(&mut stream, 400, &reason).await;
        return Ok(());
    }
    let addresses = match state.resolver.resolve(&host, port).await {
        Ok(addresses) => addresses,
        Err(error) => {
            send_error(&mut stream, 403, &format!("dns: {error}")).await;
            return Ok(());
        }
    };
    if let Err(error) = state.gate.check_resolved(&addresses) {
        send_error(&mut stream, 403, &error.to_string()).await;
        return Ok(());
    }
    let mut upstream = match connect_pinned(&addresses, port, CONNECT_TIMEOUT).await {
        Ok(upstream) => upstream,
        Err(error) => {
            send_error(
                &mut stream,
                502,
                &format!("upstream connect failed: {error}"),
            )
            .await;
            return Ok(());
        }
    };
    let _ = upstream.set_nodelay(true);
    let mut out = format!("{} {} HTTP/1.1\r\n", head.method, path);
    let authority = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    out.push_str(&format!("Host: {authority}\r\n"));
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "upgrade"
                | "x-oxi-redline-run"
        ) {
            continue;
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(run_id) = state.trace_header() {
        out.push_str(&format!("X-Oxi-Redline-Run: {run_id}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    if upstream.write_all(out.as_bytes()).await.is_err() {
        send_error(&mut stream, 502, "cannot write to upstream").await;
        return Ok(());
    }
    if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
        send_error(&mut stream, 502, "cannot write body to upstream").await;
        return Ok(());
    }
    let _ = permit;
    let limit = state.tunnel_bytes();
    let lifetime = state.tunnel_lifetime();
    let _ = relay(stream, upstream, limit, lifetime, shutdown).await;
    Ok(())
}

fn proxy_target(head: &Head) -> Result<(String, u16, String), ProxyError> {
    if let Some(rest) = head.target.strip_prefix("http://") {
        if rest.contains('@') {
            return Err(ProxyError::before(400, "userinfo in the request target"));
        }
        let (authority, path) = match rest.find(['/', '?', '#']) {
            Some(position) if rest.as_bytes()[position] == b'/' => {
                (&rest[..position], rest[position..].to_owned())
            }
            Some(_) => {
                return Err(ProxyError::before(400, "the request target has no path"));
            }
            None => (rest, "/".to_owned()),
        };
        let (host, port) = parse_host_header(authority)
            .map_err(|error| ProxyError::before(400, error.to_string()))?;
        let port = port.unwrap_or(80);
        if let Some(value) = head.header("host") {
            let (header_host, header_port) = parse_host_header(value)
                .map_err(|error| ProxyError::before(400, error.to_string()))?;
            if header_host != host || header_port.unwrap_or(80) != port {
                return Err(ProxyError::before(
                    400,
                    "Host does not match the request target",
                ));
            }
        }
        Ok((host, port, path))
    } else if head.target.starts_with('/') {
        if head.header_count("host") != 1 {
            return Err(ProxyError::before(
                400,
                "exactly one Host header is required",
            ));
        }
        let value = head.header("host").unwrap_or_default();
        let (host, port) =
            parse_host_header(value).map_err(|error| ProxyError::before(400, error.to_string()))?;
        Ok((host, port.unwrap_or(80), head.target.clone()))
    } else {
        Err(ProxyError::before(
            400,
            "the proxy accepts http:// targets or CONNECT",
        ))
    }
}

/// Checks hop-by-hop, smuggling and upgrade rules of a request.
pub(crate) fn validate_request_headers(head: &Head, h2: bool) -> Result<(), String> {
    if head.method == "CONNECT" {
        return Err("CONNECT inside a request stream is refused".to_owned());
    }
    if head.header("upgrade").is_some() {
        return Err("upgrade is not allowed".to_owned());
    }
    if let Some(connection) = head.header("connection")
        && connection
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    {
        return Err("connection: upgrade is not allowed".to_owned());
    }
    if h2 && head.header("connection").is_some() {
        return Err("connection header is not allowed in HTTP/2".to_owned());
    }
    if let Some(te) = head.header("te")
        && !te.trim().eq_ignore_ascii_case("trailers")
    {
        return Err("unsupported TE header".to_owned());
    }
    let transfer = head.headers_of("transfer-encoding");
    let lengths = head.headers_of("content-length");
    if h2 {
        if !transfer.is_empty() {
            return Err("transfer-encoding is not allowed in HTTP/2".to_owned());
        }
        if lengths.len() > 1 {
            return Err("multiple content-length headers".to_owned());
        }
    }
    if !transfer.is_empty() {
        if transfer.len() > 1 {
            return Err("multiple transfer-encoding headers".to_owned());
        }
        let values: Vec<String> = transfer[0]
            .split(',')
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .collect();
        if values != ["chunked"] {
            return Err("unsupported transfer-encoding".to_owned());
        }
        if !lengths.is_empty() {
            return Err("transfer-encoding together with content-length".to_owned());
        }
    }
    if !lengths.is_empty() {
        let mut expected: Option<&str> = None;
        for value in &lengths {
            for token in value.split(',') {
                let token = token.trim();
                if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err("invalid content-length".to_owned());
                }
                match expected {
                    None => expected = Some(token),
                    Some(previous) if previous != token => {
                        return Err("conflicting content-length headers".to_owned());
                    }
                    Some(_) => {}
                }
            }
        }
    }
    if !h2 && head.header_count("host") != 1 {
        return Err("exactly one Host header is required".to_owned());
    }
    if head.header_count("host") > 1 {
        return Err("multiple Host headers".to_owned());
    }
    Ok(())
}

pub(crate) fn filter_request_headers(head: &Head, run_id: Option<&str>) -> Vec<(String, String)> {
    let mut output = Vec::new();
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "host"
                | "x-oxi-redline-run"
        ) {
            continue;
        }
        output.push((name.clone(), value.clone()));
    }
    if let Some(run_id) = run_id {
        output.push(("X-Oxi-Redline-Run".to_owned(), run_id.to_owned()));
    }
    output
}

pub(crate) async fn connect_pinned(
    addresses: &[IpAddr],
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut last = "no addresses".to_owned();
    for address in addresses {
        let socket = match address {
            IpAddr::V4(_) => TcpSocket::new_v4(),
            IpAddr::V6(_) => TcpSocket::new_v6(),
        }
        .map_err(|error| error.to_string())?;
        let _ = socket.set_nodelay(true);
        match tokio::time::timeout(timeout, socket.connect(SocketAddr::new(*address, port))).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(error)) => last = error.to_string(),
            Err(_) => last = "connect timed out".to_owned(),
        }
    }
    Err(last)
}

pub(crate) async fn send_error(stream: &mut TcpStream, status: u16, reason: &str) {
    let text = reason.replace(['\r', '\n'], " ");
    let body = format!("{status} {text}\n");
    let phrase = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let response = format!(
        "HTTP/1.1 {status} {phrase}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

pub(crate) async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    if shutdown.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(unix)]
async fn shutdown_signal() {
    let mut terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(signal) = terminate.as_mut() {
                signal.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Relays bytes in both directions with a hard byte cap, a lifetime deadline
/// and the kill-switch. Dropping this future closes both sockets.
pub(crate) async fn relay<C, U>(
    client: C,
    upstream: U,
    byte_limit: u64,
    lifetime: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let counter = Arc::new(AtomicU64::new(0));
    let deadline = tokio::time::Instant::now() + lifetime;
    let forward = pipe(
        &mut client_read,
        &mut upstream_write,
        Arc::clone(&counter),
        byte_limit,
    );
    let backward = pipe(
        &mut upstream_read,
        &mut client_write,
        Arc::clone(&counter),
        byte_limit,
    );
    let exchange = async { tokio::try_join!(forward, backward).map(|_| ()) };
    tokio::select! {
        result = exchange => result,
        _ = tokio::time::sleep_until(deadline) => Err("tunnel lifetime exceeded".to_owned()),
        _ = wait_shutdown(&mut shutdown) => Err("kill-switch".to_owned()),
    }
}

async fn pipe<R, W>(
    reader: &mut R,
    writer: &mut W,
    counter: Arc<AtomicU64>,
    limit: u64,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        let total = counter.fetch_add(read as u64, Ordering::Relaxed) + read as u64;
        if total > limit {
            return Err("tunnel byte limit exceeded".to_owned());
        }
        writer
            .write_all(&buffer[..read])
            .await
            .map_err(|error| error.to_string())?;
    }
}

/// Resolver that returns fixed answers. Used by the local integration tests.
#[cfg(test)]
pub(crate) struct StaticResolver {
    answers: HashMap<String, Vec<IpAddr>>,
}

#[cfg(test)]
impl StaticResolver {
    pub(crate) fn new(answers: HashMap<String, Vec<IpAddr>>) -> Self {
        Self { answers }
    }
}

#[cfg(test)]
impl HostResolver for StaticResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        let host = host.to_ascii_lowercase();
        let known = self.answers.get(&host).cloned();
        Box::pin(async move {
            if let Some(addresses) = known {
                return Ok(addresses);
            }
            if let Ok(ip) = parse_ip(&host) {
                return Ok(vec![ip]);
            }
            let mut addresses = Vec::new();
            for address in tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|error| error.to_string())?
            {
                if !addresses.contains(&address.ip()) {
                    addresses.push(address.ip());
                }
            }
            Ok(addresses)
        })
    }
}

#[cfg(test)]
mod tests;
