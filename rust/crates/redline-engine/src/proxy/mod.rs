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
mod health;
pub mod mitm;
pub mod unix;

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use redline_core::contracts::patterns::Pattern;
use redline_core::contracts::{NetworkProfile, TargetManifest};
use redline_core::net::parse_ip;
use redline_core::time::parse_utc;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use crate::proxy::ca::EphemeralCa;
use crate::proxy::control::ControlState;
use crate::scope_gate::{
    NetworkVerifier, OwnershipVerifier, PinnedVerifier, TargetGate, VerifiedOwnership, now_instant,
    parse_authority, parse_host_header,
};

/// Exit code of a proxy stopped by the kill-switch or the watchdog.
pub const EXIT_ABORTED: u8 = 4;
const MAX_HEAD_BYTES: usize = 32 * 1024;
const MAX_HEAD_TIME: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_LIFETIME_DAST: Duration = Duration::from_secs(300);
const TUNNEL_BYTES_DAST: u64 = 64 * 1024 * 1024;
/// An intercepted tunnel without a request in flight and without a byte for
/// this long is closed, so it cannot keep one of the connection slots.
const TUNNEL_IDLE: Duration = Duration::from_secs(30);
/// Most HTTP/2 streams one intercepted tunnel may run at once.
const MAX_TUNNEL_STREAMS: u32 = 128;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound of one plain-HTTP request body.
const MAX_PLAIN_BODY_BYTES: u64 = 64 * 1024 * 1024;
const UPSTREAM_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long unread client bytes are drained before the socket is closed.
const LINGER_TIME: Duration = Duration::from_secs(1);
const LINGER_BYTES: usize = 256 * 1024;

/// Configuration of one proxy run.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub manifest: TargetManifest,
    pub listen: SocketAddr,
    pub run_id: String,
    pub control_socket: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
    /// Loopback address of the `GET /health` listener.
    pub health_listen: Option<SocketAddr>,
    /// Unix socket that accepts proxy connections next to `listen`.
    pub unix_socket: Option<PathBuf>,
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.listen.ip().is_loopback() {
            return Err("listen must be loopback".to_owned());
        }
        if self
            .health_listen
            .is_some_and(|address| !address.ip().is_loopback())
        {
            return Err("health-listen must be loopback".to_owned());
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
    #[cfg(any(test, feature = "lab-loopback"))]
    pub allow_loopback: bool,
    #[cfg(test)]
    pub upstream_roots: Vec<CertificateDer<'static>>,
    #[cfg(test)]
    pub skip_ownership_verification: bool,
    #[cfg(test)]
    pub skip_periodic_recheck: bool,
    #[cfg(test)]
    pub tunnel_idle: Option<Duration>,
    #[cfg(test)]
    pub tunnel_bytes: Option<u64>,
    /// Replaces the network verifier, so a test can prove ownership of a
    /// name that does not exist.
    #[cfg(test)]
    pub verifier: Option<Box<dyn OwnershipVerifier + Send>>,
}

impl ServerOptions {
    pub fn production() -> Self {
        Self {
            resolver: Arc::new(SystemResolver),
            #[cfg(any(test, feature = "lab-loopback"))]
            allow_loopback: false,
            #[cfg(test)]
            upstream_roots: Vec::new(),
            #[cfg(test)]
            skip_ownership_verification: false,
            #[cfg(test)]
            skip_periodic_recheck: false,
            #[cfg(test)]
            tunnel_idle: None,
            #[cfg(test)]
            tunnel_bytes: None,
            #[cfg(test)]
            verifier: None,
        }
    }
}

/// Resolver that answers from the addresses the ownership proof was verified
/// at (B3): a proven host is never resolved again, so a swapped A record cannot
/// move the connection to another server.
pub struct PinnedResolver {
    pinned: BTreeMap<String, Vec<IpAddr>>,
    /// Absent on an external contour: what was not proven is not resolved.
    fallback: Option<Arc<dyn HostResolver>>,
}

impl PinnedResolver {
    pub fn new(pins: VerifiedOwnership, fallback: Option<Arc<dyn HostResolver>>) -> Self {
        Self {
            pinned: pins.into_map(),
            fallback,
        }
    }

    /// The resolver of one run: strict on an external contour.
    pub fn for_gate(
        gate: &TargetGate,
        pins: VerifiedOwnership,
        resolver: Arc<dyn HostResolver>,
    ) -> Self {
        Self::new(pins, (!gate.is_external()).then_some(resolver))
    }
}

impl HostResolver for PinnedResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(addresses) = self.pinned.get(&host.to_ascii_lowercase()) {
                return Ok(addresses.clone());
            }
            match &self.fallback {
                Some(fallback) => fallback.resolve(host, port).await,
                None => Err(format!("no verified address for {host}")),
            }
        })
    }
}

/// Shared state of one running proxy.
pub(crate) struct ProxyState {
    pub(crate) profile: NetworkProfile,
    pub(crate) gate: TargetGate,
    pub(crate) run_id: String,
    pub(crate) resolver: Arc<dyn HostResolver>,
    pub(crate) connections: Arc<Semaphore>,
    /// Intercepted requests that hold a connection to the target.
    pub(crate) upstream: Arc<Semaphore>,
    pub(crate) tunnel_idle: Duration,
    /// Replaces the byte cap of the profile, so a test can meet it.
    pub(crate) tunnel_byte_cap: Option<u64>,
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

    fn window_left(&self) -> Duration {
        let end = parse_utc(&self.gate.manifest().window_utc.end).map_or(0, |end| end.seconds);
        Duration::from_secs(u64::try_from(end - now_instant().seconds).unwrap_or(0))
    }

    pub(crate) fn tunnel_lifetime(&self) -> Duration {
        tunnel_limits(self.profile, self.window_left()).0
    }

    pub(crate) fn tunnel_bytes(&self) -> u64 {
        self.tunnel_byte_cap
            .unwrap_or_else(|| tunnel_limits(self.profile, self.window_left()).1)
    }

    pub(crate) fn tunnel_streams(&self) -> u32 {
        self.gate.manifest().max_concurrency.min(MAX_TUNNEL_STREAMS)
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

/// Lifetime and byte cap of one tunnel. A load run holds its connections for the
/// whole soak and moves as much as it is asked to, so only the rest of the run
/// window bounds it; the request cap of the manifest is enforced by `load`.
fn tunnel_limits(profile: NetworkProfile, window_left: Duration) -> (Duration, u64) {
    if profile == NetworkProfile::Load {
        (window_left, u64::MAX)
    } else {
        (TUNNEL_LIFETIME_DAST, TUNNEL_BYTES_DAST)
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_listen: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<String>,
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
    pub health_listen: Option<SocketAddr>,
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
    signals: ShutdownSignals,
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
            state,
            mut task,
            signals,
            ..
        } = self;
        tokio::select! {
            result = &mut task => result.unwrap_or(ProxyOutcome {
                aborted: true,
                reason: "proxy task failed".to_owned(),
            }),
            _ = signals.received() => {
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
    #[allow(unused_mut)] mut options: ServerOptions,
) -> Result<RunningProxy, String> {
    config.validate()?;
    let manifest = config.manifest.clone();
    let profile = manifest.network_profile;
    #[allow(unused_mut)]
    let mut gate = TargetGate::new(manifest.clone()).map_err(|error| error.to_string())?;
    #[cfg(any(test, feature = "lab-loopback"))]
    if options.allow_loopback {
        gate.allow_loopback_for_tests();
    }

    // B4: a run outside its window never starts, not even with a valid proof.
    // Hosts are authorized one by one, before every connection.
    let now = now_instant();
    gate.authorize(&[], now, now)
        .map_err(|error| error.to_string())?;
    // B4: when the running proxy must stop on its own.
    let stop_deadline = gate.stop_deadline();

    #[cfg(test)]
    let (tunnel_idle, tunnel_byte_cap) = (
        options.tunnel_idle.unwrap_or(TUNNEL_IDLE),
        options.tunnel_bytes,
    );
    #[cfg(not(test))]
    let (tunnel_idle, tunnel_byte_cap) = (TUNNEL_IDLE, None);

    #[cfg(test)]
    let skip_verification = options.skip_ownership_verification;
    #[cfg(not(test))]
    let skip_verification = false;
    let mut pins = VerifiedOwnership::default();
    if !skip_verification {
        let mut network = NetworkVerifier::new();
        #[cfg(test)]
        let verifier: &mut dyn OwnershipVerifier = match options.verifier.as_mut() {
            Some(injected) => injected.as_mut(),
            None => &mut network,
        };
        #[cfg(not(test))]
        let verifier: &mut dyn OwnershipVerifier = &mut network;
        pins = gate
            .verify_ownership_pinned(verifier, now_instant())
            .map_err(|error| error.to_string())?;
    }
    // Installed here so that a signal is held from before `ready` is reported,
    // and after the ownership check so that an interrupt still ends a slow one.
    let signals = ShutdownSignals::install()?;
    // B3: verified addresses are the only ones the proxy will dial.
    let resolver: Arc<dyn HostResolver> = Arc::new(PinnedResolver::for_gate(
        &gate,
        pins.clone(),
        options.resolver,
    ));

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
        let window_end = parse_utc(&manifest.window_utc.end)
            .and_then(|end| u64::try_from(end.seconds).ok())
            .ok_or_else(|| "invalid window_utc.end".to_owned())?;
        let ca = EphemeralCa::new(&manifest.allowed_hosts, window_end)
            .map_err(|error| error.to_string())?;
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
        resolver,
        connections: Arc::new(Semaphore::new(manifest.max_concurrency as usize)),
        upstream: Arc::new(Semaphore::new(manifest.max_concurrency as usize)),
        tunnel_idle,
        tunnel_byte_cap,
        connection_limiter,
        request_limiter,
        ca,
        upstream_config,
    });

    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| format!("cannot listen: {error}"))?;
    let listen = listener.local_addr().map_err(|error| error.to_string())?;
    // Every listener is bound before anything runs: a refusal leaves no task.
    let health_listener = match config.health_listen {
        Some(address) => Some(
            TcpListener::bind(address)
                .await
                .map_err(|error| format!("cannot listen for health checks: {error}"))?,
        ),
        None => None,
    };
    let health_listen = health_listener
        .as_ref()
        .map(TcpListener::local_addr)
        .transpose()
        .map_err(|error| error.to_string())?;
    let unix_listener = config.unix_socket.as_deref().map(unix::bind).transpose()?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let control = ControlState::new(shutdown_tx);

    // B4: the end of the window and the expiry of the earliest proof stop the
    // proxy at once, without waiting for the next re-check. Short steps against
    // the wall clock: a suspended or stepped clock cannot stretch the window.
    let window_task = stop_deadline.map(|(deadline, reason)| {
        let control = Arc::clone(&control);
        tokio::spawn(async move {
            while now_instant().seconds < deadline {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            control.kill(reason);
        })
    });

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
                        let pins = pins.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            let mut network = NetworkVerifier::new();
                            let mut verifier = PinnedVerifier {
                                inner: &mut network,
                                pins: &pins,
                            };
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

    let health_task = health_listener
        .map(|listener| tokio::spawn(health::serve(listener, profile, shutdown_rx.clone())));
    let bridge_limit = usize::try_from(manifest.max_concurrency).unwrap_or(usize::MAX);
    let unix_task = unix_listener
        .map(|socket| tokio::spawn(socket.forward(listen, bridge_limit, shutdown_rx.clone())));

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
        // Both watch the same switch; waiting closes their sockets for good.
        for task in [health_task, unix_task].into_iter().flatten() {
            let _ = task.await;
        }
        if let Some(task) = control_task {
            task.abort();
        }
        if let Some(task) = recheck_task {
            task.abort();
        }
        if let Some(task) = window_task {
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
        health_listen,
        unix_socket: config
            .unix_socket
            .as_ref()
            .map(|path| path.display().to_string()),
    };

    Ok(RunningProxy {
        listen,
        health_listen,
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
        signals,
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

/// Returns the parsed head, every byte read so far and the length of the head.
async fn read_head(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(Head, Vec<u8>, usize), ProxyError> {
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
        buffer,
        header_end,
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
    let (head, raw, header_end) = match read_head(&mut stream, MAX_HEAD_TIME).await {
        Ok(parsed) => parsed,
        Err(error) => {
            send_error(&mut stream, error.status, &error.reason).await;
            return Ok(());
        }
    };
    // B4: the timer stops the proxy; nothing new starts in the meantime.
    if let Err(error) = state.gate.check_window(now_instant()) {
        send_error(&mut stream, 403, &error.to_string()).await;
        return Ok(());
    }
    if head.method == "CONNECT" {
        let leftover = raw[header_end..].to_vec();
        handle_connect(stream, head, leftover, state, shutdown, permit).await
    } else {
        handle_plain(stream, head, raw, state, shutdown, permit).await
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

type PlainBody = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

/// The one request of a plain-HTTP client connection, after every check.
struct PlainRequest {
    method: Method,
    path: String,
    headers: HeaderMap,
    addresses: Vec<IpAddr>,
    port: u16,
    response_limit: u64,
    shutdown: watch::Receiver<bool>,
}

/// Forwards exactly one request per client connection (B5). hyper frames the
/// body and the response; keep-alive is off, so bytes a client sends after the
/// first request are never parsed or forwarded and every forwarded request has
/// passed the gate.
async fn handle_plain(
    mut stream: TcpStream,
    head: Head,
    raw: Vec<u8>,
    state: Arc<ProxyState>,
    mut shutdown: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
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
    let authority = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let headers = match plain_headers(&head, &authority, state.trace_header().as_deref()) {
        Ok(headers) => headers,
        Err(error) => {
            send_error(&mut stream, error.status, &error.reason).await;
            return Ok(());
        }
    };
    let Ok(method) = Method::from_bytes(head.method.as_bytes()) else {
        send_error(&mut stream, 400, "invalid method").await;
        return Ok(());
    };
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

    let request = Arc::new(PlainRequest {
        method,
        path,
        headers,
        addresses,
        port,
        response_limit: state.tunnel_bytes(),
        shutdown: shutdown.clone(),
    });
    let service = service_fn(move |incoming: Request<Incoming>| {
        let request = Arc::clone(&request);
        async move { Ok::<_, Infallible>(forward_plain(incoming, &request).await) }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .half_close(true)
        .serve_connection(TokioIo::new(Rewind::new(raw, stream)), service);
    tokio::select! {
        parts = connection.without_shutdown() => {
            if let Ok(parts) = parts {
                lingering_close(parts.io.into_inner().inner).await;
            }
        }
        _ = wait_shutdown(&mut shutdown) => {}
        _ = tokio::time::sleep(state.tunnel_lifetime()) => {}
    }
    Ok(())
}

/// Headers of the upstream request, built from the head that was validated.
fn plain_headers(
    head: &Head,
    authority: &str,
    run_id: Option<&str>,
) -> Result<HeaderMap, ProxyError> {
    let invalid = |_| ProxyError::before(400, "invalid header value");
    let mut headers = HeaderMap::new();
    for (name, value) in filter_request_headers(head, run_id) {
        if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("expect") {
            continue;
        }
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| ProxyError::before(400, "invalid header name"))?;
        headers.append(
            name,
            HeaderValue::from_bytes(value.as_bytes()).map_err(invalid)?,
        );
    }
    headers.insert(
        hyper::header::HOST,
        HeaderValue::from_str(authority).map_err(invalid)?,
    );
    // One framing header goes upstream, whatever the client repeated.
    if let Some(value) = head.header("content-length") {
        let length = value
            .split(',')
            .next()
            .unwrap_or_default()
            .trim()
            .parse::<u64>()
            .map_err(|_| ProxyError::before(400, "invalid content-length"))?;
        if length > MAX_PLAIN_BODY_BYTES {
            return Err(ProxyError::before(413, "request body is too large"));
        }
        headers.insert(hyper::header::CONTENT_LENGTH, HeaderValue::from(length));
    } else if head.header("transfer-encoding").is_some() {
        headers.insert(
            hyper::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    headers.insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
    Ok(headers)
}

fn plain_error(status: u16, reason: &str) -> Response<PlainBody> {
    let body = Full::new(Bytes::from(format!(
        "{status} {}\n",
        reason.replace(['\r', '\n'], " ")
    )))
    .map_err(|never| match never {})
    .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

async fn forward_plain(incoming: Request<Incoming>, request: &PlainRequest) -> Response<PlainBody> {
    send_plain(incoming, request)
        .await
        .unwrap_or_else(|error| plain_error(error.status, &error.reason))
}

async fn send_plain(
    incoming: Request<Incoming>,
    request: &PlainRequest,
) -> Result<Response<PlainBody>, ProxyError> {
    let limit = usize::try_from(MAX_PLAIN_BODY_BYTES).unwrap_or(usize::MAX);
    let body: PlainBody = Limited::new(incoming.into_body(), limit).boxed();
    let mut upstream_request = Request::new(body);
    *upstream_request.method_mut() = request.method.clone();
    *upstream_request.uri_mut() = request
        .path
        .parse()
        .map_err(|_| ProxyError::before(400, "invalid request target"))?;
    *upstream_request.headers_mut() = request.headers.clone();

    let tcp = connect_pinned(&request.addresses, request.port, CONNECT_TIMEOUT)
        .await
        .map_err(|error| ProxyError::before(502, format!("upstream connect failed: {error}")))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|error| ProxyError::before(502, error.to_string()))?;
    let mut shutdown = request.shutdown.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = connection => {}
            _ = wait_shutdown(&mut shutdown) => {}
        }
    });
    let response = tokio::time::timeout(
        UPSTREAM_RESPONSE_TIMEOUT,
        sender.send_request(upstream_request),
    )
    .await
    .map_err(|_| ProxyError::before(502, "upstream request timed out"))?
    .map_err(|error| ProxyError::before(502, format!("upstream request failed: {error}")))?;

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Err(ProxyError::before(502, "upstream tried to upgrade"));
    }
    if response.body().size_hint().lower() > request.response_limit {
        return Err(ProxyError::before(502, "upstream response is too large"));
    }
    let (mut parts, body) = response.into_parts();
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        parts.headers.remove(name);
    }
    let limit = usize::try_from(request.response_limit).unwrap_or(usize::MAX);
    Ok(Response::from_parts(
        parts,
        Limited::new(body, limit).boxed(),
    ))
}

/// Closes a connection that may still hold unread bytes: an immediate close
/// would reset it and lose the response on the way.
async fn lingering_close(mut stream: TcpStream) {
    let _ = stream.shutdown().await;
    let _ = tokio::time::timeout(LINGER_TIME, async {
        let mut sink = [0u8; 4096];
        let mut drained = 0usize;
        while drained < LINGER_BYTES {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(read) => drained += read,
            }
        }
    })
    .await;
}

/// A stream that first hands out the bytes already read from it.
struct Rewind {
    prefix: Bytes,
    inner: TcpStream,
}

impl Rewind {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix: Bytes::from(prefix),
            inner,
        }
    }
}

impl AsyncRead for Rewind {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buffer.remaining());
            let head = self.prefix.split_to(take);
            buffer.put_slice(&head);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for Rewind {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, data)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

fn proxy_target(head: &Head) -> Result<(String, u16, String), ProxyError> {
    if let Some(rest) = head.target.strip_prefix("http://") {
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if rest[..authority_end].contains('@') {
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
        413 => "Content Too Large",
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

/// The handlers of the signals that stop a proxy. They are installed when the
/// value is made, not on the first wait, so a signal in between is kept.
struct ShutdownSignals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    #[cfg(unix)]
    fn install() -> Result<Self, String> {
        use tokio::signal::unix::{SignalKind, signal};
        let install = |kind| signal(kind).map_err(|error| format!("signal handler: {error}"));
        Ok(Self {
            terminate: install(SignalKind::terminate())?,
            interrupt: install(SignalKind::interrupt())?,
        })
    }

    #[cfg(not(unix))]
    fn install() -> Result<Self, String> {
        Ok(Self {})
    }

    #[cfg(unix)]
    async fn received(mut self) {
        tokio::select! {
            _ = self.terminate.recv() => {}
            _ = self.interrupt.recv() => {}
        }
    }

    #[cfg(not(unix))]
    async fn received(self) {
        let _ = tokio::signal::ctrl_c().await;
    }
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
