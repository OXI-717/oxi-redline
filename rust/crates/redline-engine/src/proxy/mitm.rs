//! `dast-mitm` profile: local TLS termination with an ephemeral CA, strict
//! request validation and a verified upstream connection.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody as CombinatorsBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ServerConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::proxy::{
    CONNECT_TIMEOUT, Head, ProxyState, TLS_HANDSHAKE_TIMEOUT, connect_pinned,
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
    shutdown: std::sync::Mutex<watch::Receiver<bool>>,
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
        shutdown: std::sync::Mutex::new(shutdown.clone()),
    });
    let service = service_fn(move |request: Request<Incoming>| {
        let tunnel = Arc::clone(&tunnel);
        async move { Ok::<_, Infallible>(handle_request(request, tunnel).await) }
    });
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    let connection = builder.serve_connection(TokioIo::new(tls), service);
    tokio::pin!(connection);
    let mut shutdown = shutdown;
    tokio::select! {
        result = &mut connection => {
            result.map_err(|error| error.to_string())?;
        }
        _ = wait_shutdown(&mut shutdown) => {}
    }
    Ok(())
}

async fn handle_request(request: Request<Incoming>, tunnel: Arc<Tunnel>) -> Response<BoxBody> {
    let run_id = tunnel.state.run_id.clone();
    let is_h2 = request.version() == Version::HTTP_2;
    match forward_request(request, &tunnel, is_h2).await {
        Ok(response) => response,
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
    let upstream_body = body
        .map_err(|error| -> BoxError { Box::new(error) })
        .boxed();
    let upstream_request = Request::builder()
        .method(method.clone())
        .uri(uri)
        .version(Version::HTTP_11)
        .body(upstream_body)
        .map_err(|error| RequestError::new(400, error.to_string()))?;
    let mut upstream_request = upstream_request;
    *upstream_request.headers_mut() = filtered;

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
