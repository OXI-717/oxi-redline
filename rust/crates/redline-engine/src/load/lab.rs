//! In-process test rig. The tunnel has exactly one fixed loopback destination.
use bytes::Bytes;
use futures_util::SinkExt;
use redline_core::{
    Contract, SecretString,
    contracts::{Message, OnMetric, TargetManifest},
};
use rustls::{RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use std::{
    io::{self, Write},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::sleep,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use super::{
    Input,
    config::Plan,
    drive,
    metrics::Output,
    transport::{Tls, provider},
};

pub fn marker() -> String {
    ["synthetic", "-marker-", "only"].concat()
}

#[derive(Default)]
pub struct State {
    pub tunnels: AtomicUsize,
    pub active: AtomicUsize,
    pub h2: AtomicUsize,
    pub http: AtomicUsize,
    pub ws: AtomicUsize,
    pub tagged: AtomicUsize,
    pub refreshed: AtomicUsize,
    pub fail_refresh_nth: AtomicUsize,
    pub hang_refresh_nth: AtomicUsize,
    pub fractional_exp: AtomicBool,
    pub bearer: AtomicUsize,
    pub extracted: AtomicUsize,
    pub hangs: AtomicUsize,
    pub hang_every: AtomicUsize,
    pub delay_every: AtomicUsize,
    pub silent: AtomicBool,
    pub refuse_ws: AtomicBool,
    pub close_ws: AtomicBool,
    pub drift: AtomicUsize,
    pub down: AtomicBool,
    pub misses: AtomicUsize,
    pub polls: AtomicUsize,
    pub proxy_polls: AtomicUsize,
}

async fn header(socket: &mut TcpStream) -> io::Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < 8192 && !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(socket.read_u8().await?);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

async fn listen() -> (TcpListener, SocketAddr) {
    let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

pub async fn health(state: Arc<State>, proxy: bool) -> SocketAddr {
    let (listener, addr) = listen().await;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let state = state.clone();
            tokio::spawn(async move {
                let Ok(line) = header(&mut socket).await else {
                    return;
                };
                let (code, body) = if proxy && line.starts_with("GET /health ") {
                    state.proxy_polls.fetch_add(1, Relaxed);
                    if state.down.load(Relaxed) {
                        (503, "")
                    } else {
                        (204, "")
                    }
                } else if !proxy && line.starts_with("GET /metrics ") {
                    let count = state.polls.fetch_add(1, Relaxed);
                    if count < state.misses.load(Relaxed) {
                        (503, "")
                    } else {
                        (200, r#"{"value":1}"#)
                    }
                } else {
                    (400, "")
                };
                let response = format!(
                    "HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

pub async fn proxy(state: Arc<State>, target: SocketAddr) -> SocketAddr {
    let (listener, addr) = listen().await;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let state = state.clone();
            tokio::spawn(async move {
                let Ok(line) = header(&mut socket).await else {
                    return;
                };
                if !line.starts_with(&format!("CONNECT lab-web:{} HTTP/1.1", target.port()))
                    || !line
                        .to_lowercase()
                        .contains(&format!("proxy-authorization: basic {}\r\n", marker()))
                {
                    let _ = socket.write_all(b"HTTP/1.1 407 Refused\r\n\r\n").await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                socket.set_nodelay(true).unwrap();
                upstream.set_nodelay(true).unwrap();
                state.tunnels.fetch_add(1, Relaxed);
                state.active.fetch_add(1, Relaxed);
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                state.active.fetch_sub(1, Relaxed);
            });
        }
    });
    addr
}

async fn serve(socket: TcpStream, acceptor: TlsAcceptor, state: Arc<State>) {
    let Ok(stream) = acceptor.accept(socket).await else {
        return;
    };
    if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
        state.h2.fetch_add(1, Relaxed);
        let Ok(mut conn) = h2::server::handshake(stream).await else {
            return;
        };
        while let Some(Ok((request, mut response))) = conn.accept().await {
            let n = state.http.fetch_add(1, Relaxed) + 1;
            if request
                .headers()
                .get("x-oxi-redline-run")
                .is_some_and(|v| v == "run_0000test")
                && !request.headers().contains_key("proxy-authorization")
            {
                state.tagged.fetch_add(1, Relaxed);
            }
            if request
                .uri()
                .query()
                .is_some_and(|q| q.contains(&format!("value={}", marker())))
            {
                state.extracted.fetch_add(1, Relaxed);
            }
            let refresh = request.uri().path() == "/refresh"
                && request
                    .headers()
                    .get("authorization")
                    .is_some_and(|v| v == marker().as_str());
            let mut hang_refresh = false;
            if refresh {
                let attempt = state.refreshed.fetch_add(1, Relaxed) + 1;
                if attempt == state.fail_refresh_nth.load(Relaxed) {
                    let unavailable = http::Response::builder().status(503).body(()).unwrap();
                    let _ = response.send_response(unavailable, true);
                    continue;
                }
                hang_refresh = attempt == state.hang_refresh_nth.load(Relaxed);
            }
            if request
                .headers()
                .get("authorization")
                .is_some_and(|v| v.as_bytes().starts_with(b"Bearer "))
            {
                state.bearer.fetch_add(1, Relaxed);
            }
            let fractional_exp = state.fractional_exp.load(Relaxed);
            let hang = state.hang_every.load(Relaxed);
            let delay = state.delay_every.load(Relaxed);
            let hangs = hang_refresh || (hang != 0 && n.is_multiple_of(hang));
            if hangs {
                state.hangs.fetch_add(1, Relaxed);
            }
            tokio::spawn(async move {
                if hangs {
                    sleep(Duration::from_secs(30)).await;
                }
                if delay != 0 && n.is_multiple_of(delay) {
                    sleep(Duration::from_millis(500)).await;
                }
                let body = if refresh {
                    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
                    let exp = UNIX_EPOCH.elapsed().unwrap().as_secs() + 2;
                    let fraction = if fractional_exp { ".5" } else { "" };
                    let encoded = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}{fraction}}}"#));
                    let value = ["a", &encoded, "b"].join(".");
                    format!(r#"{{"jwt":"{value}"}}"#)
                } else {
                    format!(r#"{{"id":"{}"}}"#, marker())
                };
                if let Ok(mut send) = response.send_response(http::Response::new(()), false) {
                    let _ = send.send_data(Bytes::from(body), true);
                }
            });
        }
    } else {
        if state.refuse_ws.load(Relaxed) {
            return;
        }
        let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
            return;
        };
        state.ws.fetch_add(1, Relaxed);
        if state.silent.load(Relaxed) {
            use futures_util::StreamExt;
            while ws.next().await.is_some() {}
            return;
        }
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis()
            + state.drift.load(Relaxed) as u128;
        let base = Instant::now();
        if ws
            .send(format!(r#"{{"clock":{epoch}}}"#).into())
            .await
            .is_err()
        {
            return;
        }
        loop {
            let at = epoch + base.elapsed().as_millis() - 25;
            if ws.send(format!(r#"{{"sent":{at}}}"#).into()).await.is_err() {
                break;
            }
            if state.close_ws.load(Relaxed) {
                let _ = ws.close(None).await;
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    }
}

// Timing and process resource measurements need an isolated rig.
static RIG: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub struct Lab {
    _guard: tokio::sync::MutexGuard<'static, ()>,
    pub state: Arc<State>,
    pub target: SocketAddr,
    pub proxy: SocketAddr,
    #[cfg(target_os = "linux")]
    pub ca: String,
    pub roots: RootCertStore,
    pub certificate: rustls::pki_types::CertificateDer<'static>,
    pub yaml: String,
}

impl Lab {
    pub async fn new() -> Self {
        let guard = RIG.lock().await;
        let state = Arc::new(State::default());
        let keys = rcgen::generate_simple_self_signed(vec!["lab-web".to_owned()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(keys.cert.der().clone()).unwrap();
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![keys.cert.der().clone()],
                PrivatePkcs8KeyDer::from(keys.signing_key.serialize_der()).into(),
            )
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let (listener, target) = listen().await;
        let shared = state.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                socket.set_nodelay(true).unwrap();
                tokio::spawn(serve(socket, acceptor.clone(), shared.clone()));
            }
        });
        let proxy = proxy(state.clone(), target).await;
        let proxy_health = health(state.clone(), true).await;
        let target_metrics = health(state.clone(), false).await;
        let yaml = format!(
            r#"run_id: run_0000test
host: lab-web
port: {}
request_timeout_ms: 1000
duration_ms: 500
window_ms: 100
proxy_authorization: Basic {}
model: {{type: closed, expected_interval_ms: 10}}
websocket: {{path: /stream, timestamp_pointer: /sent, control_pointer: /clock}}
watchdog:
  proxy_health: {proxy_health}
  target_metrics: {target_metrics}
  interval_ms: 100
  timeout_ms: 90
  max_misses: 3
  max_value: 10
scenarios:
  - weight: 1
    steps:
      - method: GET
        path: "/item?user={{{{vu_id}}}}&index={{{{iteration}}}}"
        extract: {{pointer: /id, name: item}}
      - method: GET
        path: "/next?value={{{{item}}}}"
"#,
            target.port(),
            marker()
        );
        Self {
            _guard: guard,
            state,
            target,
            proxy,
            #[cfg(target_os = "linux")]
            ca: keys.cert.pem(),
            roots,
            certificate: keys.cert.der().clone(),
            yaml,
        }
    }

    pub fn input(&self, users: u32) -> Input {
        let mut manifest = TargetManifest::from_json(include_str!(
            "../../../../../schemas/v1/fixtures/target-manifest.valid.local-lab-load.json"
        ))
        .unwrap();
        manifest.allowed_ports = vec![self.target.port()];
        manifest.max_concurrency = users * 2;
        let plan = Plan::parse(&SecretString::new(self.yaml.clone())).unwrap();
        plan.validate(&manifest, users, self.proxy).unwrap();
        Input {
            plan,
            manifest,
            users,
            proxy: self.proxy,
            tls: Tls::new(self.roots.clone()),
        }
    }
}

#[derive(Default, Clone)]
pub struct Capture(pub Arc<Mutex<Vec<u8>>>, pub Duration);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        std::thread::sleep(self.1);
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn decode(bytes: &[u8]) -> Vec<OnMetric> {
    let lines = std::str::from_utf8(bytes).unwrap();
    assert!(!lines.contains(&marker()));
    lines
        .lines()
        .enumerate()
        .filter_map(|(i, line)| match Message::from_json(line).unwrap() {
            Message::OnMetric(sample) => {
                assert_eq!(sample.seq, i as u64 + 1);
                Some(sample)
            }
            Message::Commit(commit) => {
                assert_eq!(commit.seq, i as u64 + 1);
                None
            }
            _ => panic!("unexpected frame"),
        })
        .collect()
}

pub async fn exercise(input: Input) -> (bool, Vec<OnMetric>) {
    let capture = Capture::default();
    let failed = CancellationToken::new();
    let out = Output::spawn(input.plan.run_id.clone(), capture.clone(), failed.clone()).unwrap();
    let ok = drive(input, &out, failed, None).await;
    assert!(out.finish(ok));
    let samples = decode(&capture.0.lock().unwrap());
    (ok, samples)
}
