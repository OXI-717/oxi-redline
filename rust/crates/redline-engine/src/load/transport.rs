use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use redline_core::{
    Contract, SecretString,
    contracts::{ContractError, HttpMethod},
};
use reqwest::{
    Client, Proxy, Version,
    header::{AUTHORIZATION, HeaderValue},
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};

use super::{
    Check,
    config::Plan,
    metrics::Failure::{self, Proxy as ProxyError, Target, Timeout},
    vu::Budget,
};

const RUN: &str = "x-oxi-redline-run";
const LIMIT: usize = 256 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub struct Document(pub serde_json::Value);
impl Contract for Document {
    fn validate(&self) -> Result<(), ContractError> {
        Ok(())
    }
}

impl Document {
    pub async fn response(mut response: reqwest::Response, limit: usize) -> Result<Self, Failure> {
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(classify)? {
            if bytes.len() + chunk.len() > limit {
                return Err(Target);
            }
            bytes.extend_from_slice(&chunk);
        }
        let text = SecretString::new(String::from_utf8(bytes).map_err(|_| Target)?);
        Self::from_json(text.expose_secret()).map_err(|_| Target)
    }

    pub fn extract(&mut self, pointer: &str) -> Result<SecretString, Failure> {
        let value = self.0.pointer_mut(pointer).ok_or(Target)?.take();
        let text = match value {
            serde_json::Value::String(s) => s,
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => b.to_string(),
            _ => return Err(Target),
        };
        if text.is_empty() || text.len() > 8192 {
            return Err(Target);
        }
        Ok(text.into())
    }
}

fn classify(error: reqwest::Error) -> Failure {
    // A CONNECT timeout is also a timeout according to reqwest. Never
    // re-enter the scenario loop on a dead tunnel.
    if error.is_connect() {
        let mut source = std::error::Error::source(&error);
        while let Some(e) = source {
            if e.is::<rustls::Error>()
                || e.downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::get_ref)
                    .is_some_and(|inner| inner.is::<rustls::Error>())
            {
                return Target;
            }
            source = e.source();
        }
        return ProxyError;
    }
    if error.is_timeout() { Timeout } else { Target }
}

#[expect(deprecated, reason = "use the same ring backend as reqwest 0.12")]
pub(super) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub struct Tls {
    http: ClientConfig,
    ws: Arc<ClientConfig>,
}
impl Tls {
    pub fn public() -> Self {
        Self::new(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    }
    /// The public roots and, in the lab rig, the roots of its targets.
    pub fn with_extra_roots(extra: &[CertificateDer<'static>]) -> Result<Self, &'static str> {
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for root in extra {
            roots.add(root.clone()).map_err(|_| "invalid trust root")?;
        }
        Ok(Self::new(roots))
    }
    pub fn new(roots: RootCertStore) -> Self {
        let mut http = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("ring supports default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        http.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut ws = http.clone();
        ws.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            http,
            ws: Arc::new(ws),
        }
    }

    pub fn client(&self, plan: &Plan, proxy: SocketAddr) -> Check<Client> {
        let mut route = Proxy::https(format!("http://{proxy}")).map_err(|_| "invalid proxy")?;
        if let Some(value) = &plan.proxy_authorization {
            route = route
                .custom_http_auth(sensitive(value).map_err(|_| "invalid proxy authorization")?);
        }
        // reqwest consumes the config by value. Clones share verifier, trust
        // roots, session cache and crypto provider, never the connection pool.
        self.builder(plan)
            .proxy(route)
            .build()
            .map_err(|_| "cannot build VU client")
    }

    pub(super) fn builder(&self, plan: &Plan) -> reqwest::ClientBuilder {
        Client::builder()
            .no_proxy()
            .https_only(true)
            .tcp_nodelay(true)
            .use_preconfigured_tls(self.http.clone())
            .pool_max_idle_per_host(1)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(plan.timeout() / 2)
            .timeout(plan.timeout())
    }
}

fn sensitive(value: &SecretString) -> Result<HeaderValue, Failure> {
    let mut header = HeaderValue::from_str(value.expose_secret()).map_err(|_| Target)?;
    header.set_sensitive(true);
    Ok(header)
}

pub struct Call<'a> {
    /// The proxy this call goes through, and the request cap of the run.
    pub proxy: SocketAddr,
    pub budget: &'a Budget,
    /// Runs when the attempt is over and its cause still has to be asked: the
    /// budget wait and the second CONNECT are not part of the measured request.
    pub attempt_over: &'a (dyn Fn() + Sync),
    pub method: HttpMethod,
    pub path: &'a str,
    pub authorization: Option<&'a SecretString>,
    pub body: Option<SecretString>,
    pub extract: Option<&'a str>,
}

pub async fn request(
    client: &Client,
    plan: &Plan,
    call: Call<'_>,
) -> Result<(bool, Option<SecretString>), Failure> {
    let method = call.method.as_str().parse().map_err(|_| Target)?;
    let mut request = client
        .request(method, format!("https://{}{}", plan.authority(), call.path))
        .header(RUN, &plan.run_id);
    if let Some(auth) = call.authorization {
        request = request.header(AUTHORIZATION, sensitive(auth)?);
    }
    if let Some(body) = call.body {
        request = request.body(body.expose_secret().to_owned());
    }
    let mut response = match request.send().await {
        Ok(response) => response,
        // A refused tunnel reaches reqwest without the status of the proxy.
        Err(error) => {
            let refused = error.is_connect() && !error.is_timeout();
            return Err(match classify(error) {
                ProxyError if refused => {
                    (call.attempt_over)();
                    call.budget.acquire().await;
                    refusal(plan, call.proxy).await
                }
                failure => failure,
            });
        }
    };
    let status = response.status();
    if status.is_server_error() || matches!(status.as_u16(), 408 | 429) {
        return Err(Failure::TransientTarget);
    }
    if !status.is_success() {
        return Err(Target);
    }
    let h2 = response.version() == Version::HTTP_2;
    let value = if let Some(pointer) = call.extract {
        Some(
            Document::response(response, LIMIT)
                .await?
                .extract(pointer)?,
        )
    } else {
        while response.chunk().await.map_err(classify)?.is_some() {}
        None
    };
    Ok((h2, value))
}

/// exp schedules a refresh only. The server remains the sole auth authority.
pub fn refresh_at(token: &SecretString, lead_ms: u64) -> Result<Instant, Failure> {
    let mut parts = token.expose_secret().split('.');
    if parts.next().is_none_or(str::is_empty) {
        return Err(Target);
    }
    let payload = parts.next().ok_or(Target)?;
    if parts.next().is_none_or(str::is_empty) || parts.next().is_some() {
        return Err(Target);
    }
    let bytes = URL_SAFE_NO_PAD.decode(payload).map_err(|_| Target)?;
    let data = SecretString::new(String::from_utf8(bytes).map_err(|_| Target)?);
    let doc = Document::from_json(data.expose_secret()).map_err(|_| Target)?;
    let exp = doc.0.get("exp").and_then(|v| v.as_u64()).ok_or(Target)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Target)?;
    let remaining = Duration::from_secs(exp)
        .checked_sub(now + Duration::from_millis(lead_ms))
        .ok_or(Target)?;
    if remaining.is_zero() {
        return Err(Target);
    }
    Instant::now().checked_add(remaining).ok_or(Target)
}

async fn tunnel(plan: &Plan, proxy: SocketAddr) -> Result<TcpStream, Failure> {
    let mut stream = TcpStream::connect(proxy).await.map_err(|_| ProxyError)?;
    stream.set_nodelay(true).map_err(|_| ProxyError)?;
    let authority = plan.authority();
    let line = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|_| ProxyError)?;
    if let Some(value) = &plan.proxy_authorization {
        let header = sensitive(value)?;
        stream
            .write_all(b"Proxy-Authorization: ")
            .await
            .map_err(|_| ProxyError)?;
        stream
            .write_all(header.as_bytes())
            .await
            .map_err(|_| ProxyError)?;
        stream.write_all(b"\r\n").await.map_err(|_| ProxyError)?;
    }
    stream.write_all(b"\r\n").await.map_err(|_| ProxyError)?;
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        if response.len() >= 8192 {
            return Err(ProxyError);
        }
        response.push(stream.read_u8().await.map_err(|_| ProxyError)?);
    }
    if !response.starts_with(b"HTTP/1.1 200 ") && !response.starts_with(b"HTTP/1.0 200 ") {
        // 502 and 504: the proxy works, the target does not answer it. That is
        // the degradation a load run has to measure.
        let unreachable = matches!(response.get(8..13), Some(b" 502 " | b" 504 "));
        return Err(if unreachable {
            Failure::TransientTarget
        } else {
            ProxyError
        });
    }
    Ok(stream)
}

/// Asks the route why no tunnel came up, with one more CONNECT.
async fn refusal(plan: &Plan, proxy: SocketAddr) -> Failure {
    match timeout(plan.timeout(), tunnel(plan, proxy)).await {
        // The proxy answers with a tunnel, so the target side failed.
        Ok(Ok(_)) => Failure::TransientTarget,
        Ok(Err(failure)) => failure,
        Err(_) => ProxyError,
    }
}

pub async fn websocket(
    plan: &Plan,
    proxy: SocketAddr,
    tls: &Tls,
    path: &str,
    authorization: Option<&SecretString>,
    mut record: impl FnMut(Option<u64>),
) -> Result<(), Failure> {
    let spec = plan.websocket.as_ref().ok_or(Target)?;
    let stream = timeout(plan.timeout(), tunnel(plan, proxy))
        .await
        .map_err(|_| ProxyError)??;
    let handshake = async {
        let name = ServerName::try_from(plan.host.clone()).map_err(|_| Target)?;
        let socket = TlsConnector::from(tls.ws.clone())
            .connect(name, stream)
            .await
            .map_err(|_| Target)?;
        let mut request = format!("wss://{}{path}", plan.authority())
            .into_client_request()
            .map_err(|_| Target)?;
        request.headers_mut().insert(
            RUN,
            HeaderValue::from_str(&plan.run_id).map_err(|_| Target)?,
        );
        if let Some(auth) = authorization {
            request
                .headers_mut()
                .insert(AUTHORIZATION, sensitive(auth)?);
        }
        let config = WebSocketConfig::default()
            .read_buffer_size(8192)
            .write_buffer_size(8192)
            .max_message_size(Some(LIMIT))
            .max_frame_size(Some(LIMIT));
        client_async_with_config(request, socket, Some(config))
            .await
            .map_err(|_| Target)
    };
    let (mut ws, response) = timeout(plan.timeout(), handshake)
        .await
        .map_err(|_| Timeout)??;
    let mut anchor = response
        .headers()
        .get("date")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| httpdate::parse_http_date(v).ok())
        .and_then(|date| date.duration_since(UNIX_EPOCH).ok())
        .map(|stamp| (Instant::now(), stamp.as_millis() as u64));
    while let Some(frame) = ws.next().await {
        match frame.map_err(|_| Target)? {
            Message::Ping(_) => ws.flush().await.map_err(|_| Target)?,
            Message::Close(_) => break,
            Message::Text(text) => {
                let received = Instant::now();
                let Ok(doc) = Document::from_json(&text) else {
                    record(None);
                    continue;
                };
                if let Some(now) = spec
                    .control_pointer
                    .as_ref()
                    .and_then(|p| doc.0.pointer(p))
                    .and_then(|v| v.as_u64())
                {
                    anchor = Some((received, now));
                    if doc.0.pointer(&spec.timestamp_pointer).is_none() {
                        continue;
                    }
                }
                let age = anchor
                    .zip(
                        doc.0
                            .pointer(&spec.timestamp_pointer)
                            .and_then(|v| v.as_u64()),
                    )
                    .map(|((base, stamp), event)| {
                        stamp
                            .saturating_add(received.duration_since(base).as_millis() as u64)
                            .saturating_sub(event)
                            .saturating_mul(1000)
                    });
                record(age);
            }
            _ => {}
        }
    }
    Ok(())
}
