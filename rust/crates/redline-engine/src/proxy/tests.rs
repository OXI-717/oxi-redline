//! Local integration tests of the proxy profiles, scope checks and kill-switch.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::control::send_kill;
use super::{HostResolver, ProxyConfig, ServerOptions, StaticResolver, start_proxy};
use redline_core::contracts::{Contract, TargetManifest};

fn temp_dir(label: &str) -> PathBuf {
    let base = if std::path::Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let path = base.join(format!(
        "rl-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn manifest(profile: &str, host: &str, port: u16, rps: u32, methods: &[&str]) -> TargetManifest {
    manifest_ports(profile, host, &[port], rps, methods)
}

fn manifest_ports(
    profile: &str,
    host: &str,
    ports: &[u16],
    rps: u32,
    methods: &[&str],
) -> TargetManifest {
    let methods = methods
        .iter()
        .map(|method| format!("\"{method}\""))
        .collect::<Vec<_>>()
        .join(",");
    let ports = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let text = format!(
        r#"{{
          "schema_version": "1.0.0",
          "target_id": "proxy-lab",
          "contour": "local-lab",
          "allowed_hosts": ["{host}"],
          "allowed_ip_cidrs": ["10.20.0.0/24"],
          "allowed_ports": [{ports}],
          "allowed_methods": [{methods}],
          "excluded_paths": ["/admin/delete"],
          "max_level": "L2",
          "network_profile": "{profile}",
          "global_rps_cap": {rps},
          "max_concurrency": 10,
          "privacy_class": "deterministic-only",
          "ownership_proof": {{
            "authorization_ref": "auth-2026-0001",
            "authorization_sha256": "d9030b2117c074c4de28a6d19a6b51ebe166a736522e9927b6fef8331fd3000c",
            "approved_at": "2026-01-15T09:00:00Z",
            "checks": []
          }},
          "window_utc": {{ "start": "2026-01-15T10:00:00Z", "end": "2026-01-15T12:00:00Z" }},
          "emergency_contact": {{ "role": "on-call", "channel": "email", "address": "oncall@example.com" }}
        }}"#
    );
    TargetManifest::from_json(&text).unwrap()
}

fn options(
    host: &str,
    addresses: Vec<IpAddr>,
    allow_loopback: bool,
    roots: Vec<CertificateDer<'static>>,
) -> ServerOptions {
    let mut answers = HashMap::new();
    answers.insert(host.to_owned(), addresses);
    ServerOptions {
        resolver: Arc::new(StaticResolver::new(answers)),
        allow_loopback,
        upstream_roots: roots,
        skip_ownership_verification: true,
        skip_periodic_recheck: true,
    }
}

fn config(manifest: TargetManifest, run_id: &str, control: Option<PathBuf>) -> ProxyConfig {
    ProxyConfig {
        manifest,
        listen: "127.0.0.1:0".parse().unwrap(),
        run_id: run_id.to_owned(),
        control_socket: control,
        ca_file: None,
    }
}

async fn echo_stand() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 {
                        break;
                    }
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

async fn hold_stand() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            held.push(stream);
        }
    });
    address
}

async fn plain_http_stand() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|request: Request<Incoming>| async move {
                    let host = request
                        .headers()
                        .get("host")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let run = request
                        .headers()
                        .get("x-oxi-redline-run")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let body = format!("path={} host={} run={}", request.uri().path(), host, run);
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    address
}

struct TlsStand {
    address: SocketAddr,
    root: CertificateDer<'static>,
}

fn issue_leaf(
    host: &str,
    root_params: &CertificateParams,
    root_key: &KeyPair,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let issuer = Issuer::new(root_params.clone(), root_key);
    let leaf_params = CertificateParams::new(vec![host.to_owned()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    (
        leaf.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
}

fn new_root() -> (CertificateParams, KeyPair, CertificateDer<'static>) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (params, key, cert.der().clone())
}

async fn tls_http_stand(host: &str) -> TlsStand {
    let (root_params, root_key, root) = new_root();
    let (leaf_der, leaf_key) = issue_leaf(host, &root_params, &root_key);
    let mut server_config = ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der, root.clone()], leaf_key)
        .unwrap();
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(|request: Request<Incoming>| async move {
                    let host = request
                        .headers()
                        .get("host")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let run = request
                        .headers()
                        .get("x-oxi-redline-run")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let body = format!("path={} host={} run={}", request.uri().path(), host, run);
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                let _ = builder.serve_connection(TokioIo::new(tls), service).await;
            });
        }
    });
    TlsStand { address, root }
}

async fn connect_proxy_tls(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    ca: CertificateDer<'static>,
    alpn: &[u8],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let mut tcp = TcpStream::connect(proxy)
        .await
        .map_err(|error| error.to_string())?;
    tcp.write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let read = tcp
            .read(&mut chunk)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("proxy closed before CONNECT answer".to_owned());
        }
        head.extend_from_slice(&chunk[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    if !text.starts_with("HTTP/1.1 200") {
        return Err(format!("CONNECT refused: {text}"));
    }
    let mut roots = RootCertStore::empty();
    roots.add(ca).map_err(|error| error.to_string())?;
    let mut config = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(host.to_owned()).map_err(|error| error.to_string())?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|error| error.to_string())
}

async fn read_response(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> String {
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                raw.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&raw);
                if let Some(position) = text.find("\r\n\r\n") {
                    let head = &text[..position];
                    let length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if raw.len() >= position + 4 + length {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn dast_passthrough_tunnels_and_marks_plain_http() {
    let echo = echo_stand().await;
    let http = plain_http_stand().await;
    let manifest = manifest_ports(
        "dast-passthrough",
        "lab-web",
        &[echo.port(), http.port()],
        100,
        &["GET"],
    );
    let proxy = start_proxy(
        config(manifest, "run_00000001", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT lab-web:{} HTTP/1.1\r\nHost: lab-web:{}\r\n\r\n",
                echo.port(),
                echo.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = vec![0u8; 1024];
    let read = client.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..read]).to_string();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("X-Oxi-Redline-Run: run_00000001"));
    client.write_all(b"hello").await.unwrap();
    let mut answer = [0u8; 5];
    client.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"hello");

    // Plain HTTP goes through the same gate and carries the trace header.
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    let request = format!(
        "GET http://lab-web:{}/hello HTTP/1.1\r\nHost: lab-web:{}\r\n\r\n",
        http.port(),
        http.port()
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut buffer = [0u8; 1024];
    while let Ok(read) = client.read(&mut buffer).await {
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&buffer[..read]);
    }
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("200 OK"), "{text}");
    assert!(text.contains("path=/hello"), "{text}");
    assert!(text.contains("run=run_00000001"), "{text}");
    proxy.stop("test");
    let outcome = proxy.wait().await;
    assert!(!outcome.aborted);
}

#[tokio::test]
async fn load_profile_is_passthrough_without_trace_header() {
    let echo = echo_stand().await;
    let manifest = manifest("load", "lab-web", echo.port(), 100, &["GET"]);
    let proxy = start_proxy(
        config(manifest, "run_00000002", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT lab-web:{} HTTP/1.1\r\nHost: lab-web:{}\r\n\r\n",
                echo.port(),
                echo.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = vec![0u8; 1024];
    let read = client.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..read]).to_string();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(!head.contains("X-Oxi-Redline-Run"), "{head}");
    client.write_all(b"load").await.unwrap();
    let mut answer = [0u8; 4];
    client.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"load");
    proxy.stop("test");
    let _ = proxy.wait().await;
}

#[tokio::test]
async fn a_swapped_a_record_is_blocked() {
    let http = plain_http_stand().await;
    let manifest = manifest("dast-passthrough", "lab-web", http.port(), 100, &["GET"]);
    // A forbidden loopback answer is refused.
    let proxy = start_proxy(
        config(manifest.clone(), "run_00000003", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            false,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    client
        .write_all(format!("CONNECT lab-web:{} HTTP/1.1\r\n\r\n", http.port()).as_bytes())
        .await
        .unwrap();
    let mut head = vec![0u8; 512];
    let read = client.read(&mut head).await.unwrap();
    let reply = String::from_utf8_lossy(&head[..read]).to_string();
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    proxy.stop("test");
    let _ = proxy.wait().await;

    // A private address outside the manifest CIDR is refused, too.
    let proxy = start_proxy(
        config(manifest.clone(), "run_00000004", None),
        options(
            "lab-web",
            vec![IpAddr::from([192, 168, 1, 10])],
            false,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    client
        .write_all(format!("CONNECT lab-web:{} HTTP/1.1\r\n\r\n", http.port()).as_bytes())
        .await
        .unwrap();
    let read = client.read(&mut head).await.unwrap();
    let reply = String::from_utf8_lossy(&head[..read]).to_string();
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    proxy.stop("test");
    let _ = proxy.wait().await;

    // A mixed answer with one allowed and one forbidden address blocks all.
    let proxy = start_proxy(
        config(manifest, "run_00000005", None),
        options(
            "lab-web",
            vec![IpAddr::from([10, 20, 0, 5]), IpAddr::from([127, 0, 0, 1])],
            false,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    client
        .write_all(format!("CONNECT lab-web:{} HTTP/1.1\r\n\r\n", http.port()).as_bytes())
        .await
        .unwrap();
    let read = client.read(&mut head).await.unwrap();
    let reply = String::from_utf8_lossy(&head[..read]).to_string();
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    proxy.stop("test");
    let _ = proxy.wait().await;
}

#[tokio::test]
async fn dast_mitm_intercepts_http1_and_h2_with_strict_checks() {
    let stand = tls_http_stand("lab-web").await;
    let manifest = manifest("dast-mitm", "lab-web", stand.address.port(), 100, &["GET"]);
    let proxy = start_proxy(
        config(manifest, "run_00000006", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            vec![stand.root.clone()],
        ),
    )
    .await
    .unwrap();
    let ca = proxy.ca_cert_der.clone().unwrap();

    // HTTP/1.1 request with matching Host.
    let mut stream = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca.clone(),
        b"http/1.1",
    )
    .await
    .unwrap();
    stream
        .write_all(
            format!(
                "GET /index HTTP/1.1\r\nHost: lab-web:{}\r\nConnection: close\r\n\r\n",
                stand.address.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.contains("200 OK"), "{response}");
    assert!(response.contains("run=run_00000006"), "{response}");
    assert!(
        response.contains(&format!("host=lab-web:{}", stand.address.port())),
        "{response}"
    );

    // Host != SNI is refused.
    let mut stream = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca.clone(),
        b"http/1.1",
    )
    .await
    .unwrap();
    stream
        .write_all(
            format!(
                "GET /index HTTP/1.1\r\nHost: other.example.com:{}\r\nConnection: close\r\n\r\n",
                stand.address.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.contains("403"), "{response}");

    // SNI != CONNECT host is refused at the TLS handshake.
    let mut raw = TcpStream::connect(proxy.listen).await.unwrap();
    raw.write_all(format!("CONNECT lab-web:{} HTTP/1.1\r\n\r\n", stand.address.port()).as_bytes())
        .await
        .unwrap();
    let mut head = [0u8; 256];
    let read = raw.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..read]).starts_with("HTTP/1.1 200"));
    // Connect a TLS client with a different SNI on the same tunnel is not
    // directly possible; a new CONNECT with a mismatched ClientHello SNI is
    // tested through connect_proxy_tls on the proxy socket.
    drop(raw);
    let mut roots = RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut raw = TcpStream::connect(proxy.listen).await.unwrap();
    raw.write_all(format!("CONNECT lab-web:{} HTTP/1.1\r\n\r\n", stand.address.port()).as_bytes())
        .await
        .unwrap();
    let _ = raw.read(&mut head).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from("other.example.com".to_owned()).unwrap();
    let result = connector.connect(name, raw).await;
    assert!(result.is_err(), "mismatched SNI must fail");

    // Excluded path, disallowed method, Upgrade and TE+CL are refused.
    let mut stream = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca.clone(),
        b"http/1.1",
    )
    .await
    .unwrap();
    stream
        .write_all(
            format!(
                "GET /admin/delete HTTP/1.1\r\nHost: lab-web:{}\r\nConnection: close\r\n\r\n",
                stand.address.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.contains("403"), "{response}");

    let mut stream = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca.clone(),
        b"http/1.1",
    )
    .await
    .unwrap();
    stream
        .write_all(
            format!(
                "DELETE /index HTTP/1.1\r\nHost: lab-web:{}\r\nConnection: close\r\n\r\n",
                stand.address.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.contains("403"), "{response}");

    let mut stream = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca.clone(),
        b"http/1.1",
    )
    .await
    .unwrap();
    stream
        .write_all(
            format!(
                "GET /index HTTP/1.1\r\nHost: lab-web:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                stand.address.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.contains("400"), "{response}");

    let mut stream = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca.clone(),
        b"http/1.1",
    )
    .await
    .unwrap();
    stream
        .write_all(
            format!(
                "POST /index HTTP/1.1\r\nHost: lab-web:{}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: close\r\n\r\n0\r\n\r\n",
                stand.address.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.contains("403"), "{response}");

    // HTTP/2 with a matching :authority works and carries the header.
    let tls = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca.clone(),
        b"h2",
    )
    .await
    .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method("GET")
        .uri(format!("https://lab-web:{}/h2path", stand.address.port()))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("x-oxi-redline-run")
            .and_then(|value| value.to_str().ok()),
        Some("run_00000006")
    );
    let body = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("path=/h2path"), "{body}");
    assert!(body.contains("run=run_00000006"), "{body}");

    // HTTP/2 :authority that differs from the CONNECT host is refused.
    let tls = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca.clone(),
        b"h2",
    )
    .await
    .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method("GET")
        .uri("https://evil.example.com/index")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    proxy.stop("test");
    let _ = proxy.wait().await;
}

#[tokio::test]
async fn dast_mitm_verifies_the_upstream_certificate() {
    let stand = tls_http_stand("lab-web").await;
    let manifest = manifest("dast-mitm", "lab-web", stand.address.port(), 100, &["GET"]);
    // Without the stand's root the upstream verification fails.
    let proxy = start_proxy(
        config(manifest, "run_00000007", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    let ca = proxy.ca_cert_der.clone().unwrap();
    let mut stream = connect_proxy_tls(
        proxy.listen,
        "lab-web",
        stand.address.port(),
        ca,
        b"http/1.1",
    )
    .await
    .unwrap();
    stream
        .write_all(
            format!(
                "GET /index HTTP/1.1\r\nHost: lab-web:{}\r\nConnection: close\r\n\r\n",
                stand.address.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.contains("502"), "{response}");
    proxy.stop("test");
    let _ = proxy.wait().await;
}

#[tokio::test]
async fn dast_mitm_enforces_the_global_rps_cap() {
    let stand = tls_http_stand("lab-web").await;
    let manifest = manifest("dast-mitm", "lab-web", stand.address.port(), 1, &["GET"]);
    let proxy = start_proxy(
        config(manifest, "run_00000008", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            vec![stand.root.clone()],
        ),
    )
    .await
    .unwrap();
    let ca = proxy.ca_cert_der.clone().unwrap();
    let tls = connect_proxy_tls(proxy.listen, "lab-web", stand.address.port(), ca, b"h2")
        .await
        .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut statuses = Vec::new();
    for _ in 0..3 {
        let request = Request::builder()
            .method("GET")
            .uri(format!("https://lab-web:{}/index", stand.address.port()))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        statuses.push(response.status());
        let _ = http_body_util::BodyExt::collect(response.into_body()).await;
    }
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "{statuses:?}"
    );
    proxy.stop("test");
    let _ = proxy.wait().await;
}

#[tokio::test]
async fn kill_switch_closes_hanging_tunnels_within_a_second() {
    let hold = hold_stand().await;
    let directory = temp_dir("kill");
    let socket = directory.join("control.sock");
    let manifest = manifest("dast-passthrough", "lab-web", hold.port(), 100, &["GET"]);
    let proxy = start_proxy(
        config(manifest, "run_00000009", Some(socket.clone())),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut client = TcpStream::connect(proxy.listen).await.unwrap();
        client
            .write_all(format!("CONNECT lab-web:{} HTTP/1.1\r\n\r\n", hold.port()).as_bytes())
            .await
            .unwrap();
        let mut head = [0u8; 256];
        let read = client.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..read]).starts_with("HTTP/1.1 200"));
        clients.push(client);
    }
    // The tunnel is idle and would stay open for its whole lifetime.
    let path = socket.clone();
    let start = Instant::now();
    let kill_task =
        tokio::task::spawn_blocking(move || send_kill(&path, Duration::from_millis(500)).unwrap());
    let reply = kill_task.await.unwrap();
    assert!(reply.ok);
    assert_eq!(reply.state, "aborted");
    for mut client in clients {
        let mut buffer = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buffer))
            .await
            .expect("tunnel socket must close within one second");
        assert!(matches!(read, Ok(0) | Err(_)), "tunnel should close");
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "kill-switch took {elapsed:?}"
    );
    let outcome = proxy.wait().await;
    assert!(outcome.aborted);
    assert_eq!(outcome.reason, "kill-switch");
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test]
async fn excluded_methods_and_ports_are_refused_before_connect() {
    let http = plain_http_stand().await;
    let manifest = manifest("dast-passthrough", "lab-web", http.port(), 100, &["GET"]);
    let proxy = start_proxy(
        config(manifest, "run_00000010", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    client
        .write_all(b"CONNECT lab-web:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut head = [0u8; 512];
    let read = client.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..read]).starts_with("HTTP/1.1 403"));
    proxy.stop("test");
    let _ = proxy.wait().await;
}

// Ensures the trait import is used on all targets.
#[allow(dead_code)]
fn _resolver_object(resolver: Arc<dyn HostResolver>) -> Arc<dyn HostResolver> {
    resolver
}

#[test]
fn smuggling_and_upgrade_headers_are_refused() {
    let head = |headers: Vec<(&str, &str)>| super::Head {
        method: "GET".to_owned(),
        target: "/".to_owned(),
        headers: headers
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
    };
    assert!(super::validate_request_headers(&head(vec![("Host", "lab-web")]), false).is_ok());
    for (headers, h2) in [
        (vec![("Host", "lab-web"), ("Upgrade", "websocket")], false),
        (
            vec![("Host", "lab-web"), ("Connection", "keep-alive, Upgrade")],
            false,
        ),
        (
            vec![
                ("Host", "lab-web"),
                ("Transfer-Encoding", "chunked"),
                ("Content-Length", "4"),
            ],
            false,
        ),
        (
            vec![
                ("Host", "lab-web"),
                ("Content-Length", "4"),
                ("Content-Length", "5"),
            ],
            false,
        ),
        (vec![("Host", "lab-web"), ("Content-Length", "4, 5")], false),
        (
            vec![("Host", "lab-web"), ("Transfer-Encoding", "gzip")],
            false,
        ),
        (vec![("Host", "lab-web"), ("Connection", "close")], true),
        (
            vec![("Host", "lab-web"), ("Transfer-Encoding", "chunked")],
            true,
        ),
        (vec![("Host", "lab-web"), ("TE", "gzip")], false),
        (vec![("Host", "a"), ("Host", "b")], false),
        (vec![], false),
    ] {
        assert!(
            super::validate_request_headers(&head(headers.clone()), h2).is_err(),
            "{headers:?} h2={h2}"
        );
    }
}
