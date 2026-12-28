//! `dast-mitm` profile: local TLS termination with an ephemeral CA, strict
//! request validation and a verified upstream connection.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody as CombinatorsBoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use redline_core::net::parse_ip;
use rustls::ServerConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::proxy::{
    CONNECT_TIMEOUT, Head, MAX_PLAIN_BODY_BYTES, ProxyState, TLS_HANDSHAKE_TIMEOUT, connect_pinned,
    filter_request_headers, validate_request_headers, wait_shutdown,
};
use crate::scope_gate::{now_instant, parse_host_header};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type BoxBody = CombinatorsBoxBody<Bytes, BoxError>;

struct Tunnel {
    state: Arc<ProxyState>,
    host: String,
    port: u16,
    addresses: Vec<std::net::IpAddr>,
    shutdown: Mutex<watch::Receiver<bool>>,
    activity: Arc<Activity>,
}

/// What keeps a tunnel alive: bytes on the wire and requests in flight.
struct Activity {
    last: Mutex<Instant>,
    requests: AtomicUsize,
}

impl Activity {
    fn touch(&self) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// Resolves once nothing has been in flight or on the wire for `limit`.
    async fn idle_for(&self, limit: Duration) {
        loop {
            let last = *self.last.lock().unwrap_or_else(PoisonError::into_inner);
            let quiet = Instant::now().duration_since(last);
            if quiet >= limit && self.requests.load(Ordering::SeqCst) == 0 {
                return;
            }
            let wait = limit.saturating_sub(quiet);
            tokio::time::sleep(if wait.is_zero() { limit } else { wait }).await;
        }
    }
}

/// One request in flight, until its response body is gone.
struct InFlight(Arc<Activity>);

impl InFlight {
    fn new(activity: &Arc<Activity>) -> Self {
        activity.requests.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(activity))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.touch();
        self.0.requests.fetch_sub(1, Ordering::SeqCst);
    }
}

struct TrackedBody {
    inner: BoxBody,
    _request: InFlight,
}

impl Body for TrackedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.inner).poll_frame(context)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The client socket of a tunnel: counts the bytes of both directions against
/// the cap, as the passthrough relay does, and notes the activity.
struct Metered {
    inner: TcpStream,
    moved: u64,
    limit: u64,
    activity: Arc<Activity>,
}

impl Metered {
    fn count(&mut self, bytes: usize) -> std::io::Result<()> {
        if bytes > 0 {
            self.activity.touch();
        }
        self.moved = self.moved.saturating_add(bytes as u64);
        if self.moved > self.limit {
            return Err(std::io::Error::other("tunnel byte limit exceeded"));
        }
        Ok(())
    }
}

impl AsyncRead for Metered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            let read = buffer.filled().len() - before;
            self.count(read)?;
        }
        result
    }
}

impl AsyncWrite for Metered {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(context, data);
        if let Poll::Ready(Ok(written)) = result {
            self.count(written)?;
        }
        result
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

impl Tunnel {
    fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown
            .lock()
            .map(|receiver| receiver.clone())
            .unwrap_or_else(|poisoned| poisoned.into_inner().clone())
    }
}

fn plain_response(status: StatusCode, text: &str, run_id: &str) -> Response<BoxBody> {
    let body = Full::new(Bytes::from(format!("{}\n", text.trim_end())))
        .map_err(|never| -> BoxError { match never {} })
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.version_mut() = Version::HTTP_11;
    set_run_header(response.headers_mut(), run_id);
    response
}

fn set_run_header(headers: &mut HeaderMap, run_id: &str) {
    headers.remove("x-oxi-redline-run");
    if let Ok(value) = HeaderValue::from_str(run_id) {
        headers.insert(HeaderName::from_static("x-oxi-redline-run"), value);
    }
}

/// Serves the intercepted TLS connection until it ends or the kill-switch fires.
pub(crate) async fn serve_tunnel(
    stream: TcpStream,
    host: String,
    port: u16,
    addresses: Vec<std::net::IpAddr>,
    state: Arc<ProxyState>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let ca = state
        .ca
        .as_ref()
        .ok_or_else(|| "dast-mitm without an ephemeral CA".to_owned())?;
    let activity = Arc::new(Activity {
        last: Mutex::new(Instant::now()),
        requests: AtomicUsize::new(0),
    });
    let lifetime = state.tunnel_lifetime();
    let idle = state.tunnel_idle;
    let streams = state.tunnel_streams();
    let stream = Metered {
        inner: stream,
        moved: 0,
        limit: state.tunnel_bytes(),
        activity: Arc::clone(&activity),
    };
    let acceptor =
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    let start = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor)
        .await
        .map_err(|_| "TLS ClientHello timed out".to_owned())?
        .map_err(|error| format!("TLS ClientHello failed: {error}"))?;
    let sni = start.client_hello().server_name().map(str::to_owned);
    match sni {
        Some(name) if name.eq_ignore_ascii_case(&host) => {}
        Some(name) => return Err(format!("SNI {name} does not match CONNECT host {host}")),
        // Clients send no SNI for an address literal.
        None if parse_ip(&host).is_ok() => {}
        None => return Err("TLS ClientHello has no SNI".to_owned()),
    }
    let leaf = ca.leaf_for(&host).map_err(|error| error.to_string())?;
    let mut config = ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_no_client_auth()
        .with_single_cert(leaf.chain, leaf.key)
        .map_err(|error| error.to_string())?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, start.into_stream(Arc::new(config)))
        .await
        .map_err(|_| "TLS handshake timed out".to_owned())?
        .map_err(|error| format!("TLS handshake failed: {error}"))?;

    let tunnel = Arc::new(Tunnel {
        state,
        host,
        port,
        addresses,
        shutdown: Mutex::new(shutdown.clone()),
        activity: Arc::clone(&activity),
    });
    let service = service_fn(move |request: Request<Incoming>| {
        let tunnel = Arc::clone(&tunnel);
        async move { Ok::<_, Infallible>(handle_request(request, tunnel).await) }
    });
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder.http2().max_concurrent_streams(streams);
    let connection = builder.serve_connection(TokioIo::new(tls), service);
    tokio::pin!(connection);
    let mut shutdown = shutdown;
    tokio::select! {
        result = &mut connection => {
            result.map_err(|error| error.to_string())?;
        }
        _ = wait_shutdown(&mut shutdown) => {}
        _ = tokio::time::sleep(lifetime) => {}
        _ = activity.idle_for(idle) => {}
    }
    Ok(())
}

async fn handle_request(request: Request<Incoming>, tunnel: Arc<Tunnel>) -> Response<BoxBody> {
    let run_id = tunnel.state.run_id.clone();
    let is_h2 = request.version() == Version::HTTP_2;
    let in_flight = InFlight::new(&tunnel.activity);
    match forward_request(request, &tunnel, is_h2).await {
        Ok(response) => response.map(|inner| {
            TrackedBody {
                inner,
                _request: in_flight,
            }
            .boxed()
        }),
        Err(error) => plain_response(
            StatusCode::from_u16(error.status).unwrap_or(StatusCode::BAD_REQUEST),
            &error.reason,
            &run_id,
        ),
    }
}

struct RequestError {
    status: u16,
    reason: String,
}

impl RequestError {
    fn new(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
        }
    }
}

fn authority_matches(value: &str, host: &str, port: u16) -> Result<bool, String> {
    if value.contains('@') {
        return Err("userinfo in an authority is refused".to_owned());
    }
    let (authority_host, authority_port) =
        parse_host_header(value).map_err(|error| error.to_string())?;
    Ok(authority_host == host && authority_port.unwrap_or(443) == port)
}

fn check_request_authority(
    request: &Request<Incoming>,
    tunnel: &Tunnel,
    is_h2: bool,
    path: &str,
) -> Result<(), RequestError> {
    let mut headers = Vec::new();
    for (name, value) in request.headers() {
        let value = value
            .to_str()
            .map_err(|_| RequestError::new(400, "non-ASCII header value"))?;
        headers.push((name.as_str().to_owned(), value.to_owned()));
    }
    let head = Head {
        method: request.method().as_str().to_owned(),
        target: path.to_owned(),
        headers,
    };
    validate_request_headers(&head, is_h2).map_err(|reason| RequestError::new(400, reason))?;

    let authority = request
        .uri()
        .authority()
        .map(|value| value.as_str().to_owned());
    let host_header = head.header("host").map(str::to_owned);
    if is_h2 {
        let authority =
            authority.ok_or_else(|| RequestError::new(400, "HTTP/2 request without :authority"))?;
        if !authority_matches(&authority, &tunnel.host, tunnel.port)
            .map_err(|reason| RequestError::new(400, reason))?
        {
            return Err(RequestError::new(
                403,
                "Host/:authority does not match the CONNECT host",
            ));
        }
        if let Some(host_header) = host_header
            && !authority_matches(&host_header, &tunnel.host, tunnel.port)
                .map_err(|reason| RequestError::new(400, reason))?
        {
            return Err(RequestError::new(403, "Host does not match :authority"));
        }
    } else {
        let host_header =
            host_header.ok_or_else(|| RequestError::new(400, "missing Host header"))?;
        if !authority_matches(&host_header, &tunnel.host, tunnel.port)
            .map_err(|reason| RequestError::new(400, reason))?
        {
            return Err(RequestError::new(
                403,
                "Host does not match the CONNECT host",
            ));
        }
        if let Some(authority) = authority {
            if !authority_matches(&authority, &tunnel.host, tunnel.port)
                .map_err(|reason| RequestError::new(400, reason))?
            {
                return Err(RequestError::new(
                    403,
                    "request authority does not match Host",
                ));
            }
            if !authority_matches(&host_header, &tunnel.host, tunnel.port).unwrap_or(false) {
                return Err(RequestError::new(403, "Host does not match :authority"));
            }
        }
    }
    Ok(())
}

async fn forward_request(
    request: Request<Incoming>,
    tunnel: &Arc<Tunnel>,
    is_h2: bool,
) -> Result<Response<BoxBody>, RequestError> {
    let state = &tunnel.state;
    let path = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    if !path.starts_with('/') {
        return Err(RequestError::new(400, "request target must start with /"));
    }
    let method = request.method().clone();
    if method == Method::CONNECT {
        return Err(RequestError::new(403, "CONNECT inside a tunnel is refused"));
    }
    if let Err(error) = state.gate.check_window(now_instant()) {
        return Err(RequestError::new(403, error.to_string()));
    }
    check_request_authority(&request, tunnel, is_h2, &path)?;
    if let Err(error) = state.gate.check_method(method.as_str()) {
        return Err(RequestError::new(403, error.to_string()));
    }
    if let Err(error) = state.gate.check_path(&path) {
        return Err(RequestError::new(403, error.to_string()));
    }
    if let Err(error) = state.check_request_rate() {
        return Err(RequestError::new(error.status, error.reason));
    }

    let (parts, body) = request.into_parts();
    let mut headers = HeaderMap::new();
    for (name, value) in parts.headers.iter() {
        if name.as_str().starts_with(':') {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    let head = Head {
        method: method.as_str().to_owned(),
        target: path.clone(),
        headers: headers
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_owned(), value.to_owned()))
            })
            .collect(),
    };
    let mut filtered = HeaderMap::new();
    for (name, value) in filter_request_headers(&head, Some(&state.run_id)) {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| RequestError::new(400, "invalid header name"))?;
        let value = HeaderValue::from_str(&value)
            .map_err(|_| RequestError::new(400, "invalid header value"))?;
        filtered.append(name, value);
    }
    let authority = if tunnel.port == 443 {
        tunnel.host.clone()
    } else {
        format!("{}:{}", tunnel.host, tunnel.port)
    };
    filtered.insert(
        hyper::header::HOST,
        HeaderValue::from_str(&authority)
            .map_err(|_| RequestError::new(400, "invalid authority"))?,
    );

    let uri = Uri::builder()
        .scheme("https")
        .authority(authority.as_str())
        .path_and_query(path.as_str())
        .build()
        .map_err(|error| RequestError::new(400, error.to_string()))?;
    let limit = usize::try_from(MAX_PLAIN_BODY_BYTES).unwrap_or(usize::MAX);
    let upstream_body = Limited::new(body, limit).boxed();
    let upstream_request = Request::builder()
        .method(method.clone())
        .uri(uri)
        .version(Version::HTTP_11)
        .body(upstream_body)
        .map_err(|error| RequestError::new(400, error.to_string()))?;
    let mut upstream_request = upstream_request;
    *upstream_request.headers_mut() = filtered;

    // `max_concurrency` of the manifest holds towards the target, whatever the
    // number of tunnels and streams. The connection keeps the slot until it is
    // closed, which covers the request and both bodies.
    let slot = tokio::time::timeout(CONNECT_TIMEOUT, Arc::clone(&state.upstream).acquire_owned())
        .await
        .map_err(|_| RequestError::new(503, "upstream concurrency limit exceeded"))?
        .map_err(|error| RequestError::new(503, error.to_string()))?;

    let tcp = connect_pinned(&tunnel.addresses, tunnel.port, CONNECT_TIMEOUT)
        .await
        .map_err(|error| RequestError::new(502, format!("upstream connect failed: {error}")))?;
    let _ = tcp.set_nodelay(true);
    let config = state
        .upstream_config
        .as_ref()
        .ok_or_else(|| RequestError::new(502, "upstream TLS is not configured"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
    let server_name = ServerName::try_from(tunnel.host.clone())
        .map_err(|error| RequestError::new(502, format!("invalid server name: {error}")))?;
    let tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| RequestError::new(502, "upstream TLS handshake timed out"))?
        .map_err(|error| {
            RequestError::new(502, format!("upstream TLS verification failed: {error}"))
        })?;
    let upstream_h2 = tls
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|protocol| protocol == b"h2");

    enum Sender {
        H1(hyper::client::conn::http1::SendRequest<BoxBody>),
        H2(hyper::client::conn::http2::SendRequest<BoxBody>),
    }

    impl Sender {
        async fn send(
            &mut self,
            request: Request<BoxBody>,
        ) -> Result<Response<Incoming>, hyper::Error> {
            match self {
                Self::H1(sender) => sender.send_request(request).await,
                Self::H2(sender) => sender.send_request(request).await,
            }
        }
    }

    type BoxConnection = Pin<Box<dyn Future<Output = Result<(), hyper::Error>> + Send>>;
    let (mut sender, connection): (Sender, BoxConnection) = if upstream_h2 {
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .map_err(|error| RequestError::new(502, error.to_string()))?;
        (Sender::H2(sender), Box::pin(connection) as BoxConnection)
    } else {
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|error| RequestError::new(502, error.to_string()))?;
        (Sender::H1(sender), Box::pin(connection) as BoxConnection)
    };
    let mut driver_shutdown = tunnel.shutdown_receiver();
    tokio::spawn(async move {
        let _slot = slot;
        tokio::select! {
            _ = connection => {}
            _ = wait_shutdown(&mut driver_shutdown) => {}
        }
    });

    // HTTP/2 carries the scheme and authority in pseudo-headers. An HTTP/1.1
    // origin server expects the origin form; many answer 404 to the absolute one.
    if !upstream_h2 {
        *upstream_request.uri_mut() = path
            .parse()
            .map_err(|_| RequestError::new(400, "invalid request target"))?;
    }
    let response = tokio::time::timeout(Duration::from_secs(60), sender.send(upstream_request))
        .await
        .map_err(|_| RequestError::new(502, "upstream request timed out"))?
        .map_err(|error| RequestError::new(502, format!("upstream request failed: {error}")))?;

    let status = response.status();
    let version = if is_h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    let mut response_headers = HeaderMap::new();
    for (name, value) in response.headers() {
        if matches!(
            name.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "x-oxi-redline-run"
        ) {
            continue;
        }
        response_headers.append(name.clone(), value.clone());
    }
    set_run_header(&mut response_headers, &state.run_id);
    let response_body = response
        .into_body()
        .map_err(|error| -> BoxError { Box::new(error) })
        .boxed();
    let mut output = Response::new(response_body);
    *output.status_mut() = status;
    *output.version_mut() = version;
    *output.headers_mut() = response_headers;
    Ok(output)
}
