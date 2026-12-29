//! Local integration tests of the proxy profiles, scope checks and kill-switch.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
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
use crate::scope_gate::{HttpsReply, OwnershipVerifier};
use crate::test_support::utc;
use redline_core::contracts::{Contract, NetworkProfile, TargetManifest};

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
          "window_utc": {{ "start": "{start}", "end": "{end}" }},
          "emergency_contact": {{ "role": "on-call", "channel": "email", "address": "oncall@example.com" }}
        }}"#,
        start = utc(-60),
        end = utc(3_600),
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
        tunnel_idle: None,
        tunnel_bytes: None,
        verifier: None,
    }
}

fn config(manifest: TargetManifest, run_id: &str, control: Option<PathBuf>) -> ProxyConfig {
    ProxyConfig {
        manifest,
        listen: "127.0.0.1:0".parse().unwrap(),
        run_id: run_id.to_owned(),
        control_socket: control,
        ca_file: None,
        health_listen: None,
        unix_socket: None,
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
    tls_http_stand_alpn(host, &[b"h2", b"http/1.1"]).await
}

async fn tls_http_stand_alpn(host: &str, alpn: &[&[u8]]) -> TlsStand {
    let (root_params, root_key, root) = new_root();
    let (leaf_der, leaf_key) = issue_leaf(host, &root_params, &root_key);
    let mut server_config = ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der, root.clone()], leaf_key)
        .unwrap();
    server_config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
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
                    let body = format!(
                        "path={} host={} run={} target={};",
                        request.uri().path(),
                        host,
                        run,
                        request.uri()
                    );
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

/// An upstream that records every byte and answers each request head with
/// `reply`.
async fn recording_stand(reply: &'static [u8]) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    recording_stand_at("127.0.0.1:0", reply).await
}

async fn recording_stand_at(
    address: &str,
    reply: &'static [u8],
) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind(address).await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buffer = [0u8; 4096];
                let mut answered = false;
                while let Ok(read) = stream.read(&mut buffer).await {
                    if read == 0 {
                        break;
                    }
                    sink.lock().unwrap().extend_from_slice(&buffer[..read]);
                    received.extend_from_slice(&buffer[..read]);
                    let chunked = String::from_utf8_lossy(&received)
                        .to_ascii_lowercase()
                        .contains("transfer-encoding: chunked");
                    let complete = if chunked {
                        received.ends_with(b"0\r\n\r\n")
                    } else {
                        received.windows(4).any(|window| window == b"\r\n\r\n")
                    };
                    if complete && !answered {
                        answered = true;
                        let _ = stream.write_all(reply).await;
                        // Ends a response that has no declared length.
                        let _ = stream.shutdown().await;
                    }
                }
            });
        }
    });
    (address, seen)
}

fn text(bytes: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8_lossy(&bytes.lock().unwrap()).into_owned()
}

async fn read_all(stream: &mut TcpStream) -> String {
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("the proxy must close the connection")
        .unwrap();
    String::from_utf8_lossy(&raw).into_owned()
}

async fn lab_proxy(port: u16, methods: &[&str]) -> super::RunningProxy {
    start_proxy(
        config(
            manifest("dast-passthrough", "lab-web", port, 100, methods),
            "run_00000020",
            None,
        ),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            Vec::new(),
        ),
    )
    .await
    .unwrap()
}

/// Sends raw bytes and returns the whole answer.
async fn exchange(proxy: SocketAddr, request: &str) -> String {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    read_all(&mut client).await
}

const OK_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// B5: a second request on the same connection never reaches the upstream.
#[tokio::test]
async fn a_second_request_on_the_connection_is_never_forwarded() {
    let (upstream, seen) = recording_stand(OK_REPLY).await;
    let port = upstream.port();
    let proxy = lab_proxy(port, &["GET", "POST"]).await;
    let first = format!("GET http://lab-web:{port}/ok HTTP/1.1\r\nHost: lab-web:{port}\r\n\r\n");
    let second = "DELETE /admin/delete HTTP/1.1\r\nHost: other.example.org\r\n\r\n";

    // Pipelined in the same packet.
    let answer = exchange(proxy.listen, &format!("{first}{second}")).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("ok"), "{answer}");
    assert_eq!(answer.matches("HTTP/1.1").count(), 1, "{answer}");

    // Sent after the first answer.
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    client.write_all(first.as_bytes()).await.unwrap();
    let mut head = [0u8; 512];
    assert!(client.read(&mut head).await.unwrap() > 0);
    let _ = client.write_all(second.as_bytes()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Behind a request body.
    let posted = format!(
        "POST http://lab-web:{port}/in HTTP/1.1\r\nHost: lab-web:{port}\r\nContent-Length: 3\r\n\r\nabc{second}"
    );
    let answer = exchange(proxy.listen, &posted).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    let upstream = text(&seen);
    assert!(upstream.contains("GET /ok HTTP/1.1"), "{upstream}");
    assert!(upstream.contains("abc"), "{upstream}");
    assert!(!upstream.contains("DELETE"), "{upstream}");
    assert!(!upstream.contains("other.example.org"), "{upstream}");
    proxy.stop("test");
    let _ = proxy.wait().await;
}

#[tokio::test]
async fn chunked_bodies_and_unsized_responses_arrive_whole() {
    let (upstream, seen) = recording_stand(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
    )
    .await;
    let port = upstream.port();
    let proxy = lab_proxy(port, &["GET", "POST"]).await;
    let request = format!(
        "POST http://lab-web:{port}/in HTTP/1.1\r\nHost: lab-web:{port}\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    );
    let answer = exchange(proxy.listen, &request).await;
    assert!(answer.contains("hello"), "{answer}");
    assert!(answer.contains(" world"), "{answer}");
    assert!(answer.ends_with("0\r\n\r\n"), "{answer}");
    assert!(
        text(&seen).contains("3\r\nabc\r\n0\r\n\r\n"),
        "{}",
        text(&seen)
    );
    proxy.stop("test");
    let _ = proxy.wait().await;

    let (upstream, _) = recording_stand(b"HTTP/1.0 200 OK\r\n\r\nuntil the close").await;
    let port = upstream.port();
    let proxy = lab_proxy(port, &["GET"]).await;
    let request = format!("GET http://lab-web:{port}/ HTTP/1.1\r\nHost: lab-web:{port}\r\n\r\n");
    let answer = exchange(proxy.listen, &request).await;
    assert!(answer.contains("until the close"), "{answer}");
    proxy.stop("test");
    let _ = proxy.wait().await;
}

/// B6 through the proxy: a respelled excluded path never leaves it.
#[tokio::test]
async fn respelled_excluded_paths_are_stopped_at_the_proxy() {
    let (upstream, seen) = recording_stand(OK_REPLY).await;
    let port = upstream.port();
    let proxy = lab_proxy(port, &["GET"]).await;
    for path in [
        "/admin/%64elete",
        "/admin%2Fdelete",
        "//admin/delete",
        "/x/../admin/delete",
        "/admin/delete#x",
        "/admin/delete;x",
        "/Admin/Delete?x=1",
    ] {
        let request =
            format!("GET http://lab-web:{port}{path} HTTP/1.1\r\nHost: lab-web:{port}\r\n\r\n");
        let answer = exchange(proxy.listen, &request).await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{path}: {answer}");
    }
    assert_eq!(text(&seen), "");
    proxy.stop("test");
    let _ = proxy.wait().await;
}

/// B5 on an intercepted keep-alive connection: each request meets the gate.
#[tokio::test]
async fn every_request_of_an_intercepted_connection_meets_the_gate() {
    let stand = tls_http_stand("lab-web").await;
    let port = stand.address.port();
    let proxy = start_proxy(
        config(
            manifest("dast-mitm", "lab-web", port, 100, &["GET"]),
            "run_00000021",
            None,
        ),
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
    let mut stream = connect_proxy_tls(proxy.listen, "lab-web", port, ca, b"http/1.1")
        .await
        .unwrap();
    for (line, host, expected) in [
        ("GET /index", "lab-web", "200 OK"),
        ("GET /admin/delete", "lab-web", "403"),
        ("DELETE /index", "lab-web", "403"),
        ("GET /index", "other.example.org", "403"),
        ("GET /index", "lab-web", "200 OK"),
    ] {
        stream
            .write_all(format!("{line} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let response = read_response(&mut stream).await;
        assert!(response.contains(expected), "{line} {host}: {response}");
    }
    proxy.stop("test");
    let _ = proxy.wait().await;
}

/// B4: no start outside the window.
#[tokio::test]
async fn the_proxy_does_not_start_outside_the_window() {
    for (start, end, reason) in [(60, 3_600, "not started"), (-3_600, -1, "ended")] {
        let mut manifest = manifest("dast-passthrough", "lab-web", 8080, 100, &["GET"]);
        manifest.window_utc.start = utc(start);
        manifest.window_utc.end = utc(end);
        let error = start_proxy(
            config(manifest, "run_00000022", None),
            options("lab-web", Vec::new(), true, Vec::new()),
        )
        .await
        .err()
        .expect("must not start");
        assert!(error.contains(reason), "{error}");
    }
}

/// Opens a tunnel to a silent upstream and waits until the proxy cuts it.
async fn tunnel_until_cut(proxy: super::RunningProxy, host: &str, port: u16, reason: &str) {
    let mut client = TcpStream::connect(proxy.listen).await.unwrap();
    client
        .write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = [0u8; 256];
    let read = client.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..read]).starts_with("HTTP/1.1 200"));
    let read = tokio::time::timeout(Duration::from_secs(6), client.read(&mut head))
        .await
        .expect("the tunnel must be cut");
    assert!(matches!(read, Ok(0) | Err(_)));
    let outcome = proxy.wait().await;
    assert!(outcome.aborted);
    assert_eq!(outcome.reason, reason);
}

/// B4: the end of the window cuts open tunnels.
#[tokio::test]
async fn the_end_of_the_window_cuts_open_tunnels() {
    let hold = hold_stand().await;
    let mut manifest = manifest("dast-passthrough", "lab-web", hold.port(), 100, &["GET"]);
    manifest.window_utc.end = utc(3);
    let proxy = start_proxy(
        config(manifest, "run_00000023", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    tunnel_until_cut(proxy, "lab-web", hold.port(), "run window ended").await;
}

/// Serves the verification file for every name from one address.
struct FileVerifier {
    address: IpAddr,
}

const NONCE: &str = "nonce-proxy-0123456789";

impl OwnershipVerifier for FileVerifier {
    fn resolve(&mut self, _host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(vec![self.address])
    }

    fn lookup_txt(&mut self, _name: &str) -> Result<Vec<String>, String> {
        Ok(vec![format!("oxi-redline-verify={NONCE}")])
    }

    fn fetch_https(
        &mut self,
        _host: &str,
        _ip: IpAddr,
        _port: u16,
        _path: &str,
    ) -> Result<HttpsReply, String> {
        Ok(HttpsReply {
            status: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: format!("oxi-redline-verify={NONCE}").into_bytes(),
        })
    }
}

fn external_manifest(port: u16, method: &str, proof_ends_in: i64) -> TargetManifest {
    let mut manifest = manifest("dast-passthrough", "shop.example.com", port, 100, &["GET"]);
    let text = format!(
        r#"[{{"method":"{method}","subject":"shop.example.com","nonce_sha256":"{}",
        "installation_key_id":"install-demo","verified_at":"{}","expires_at":"{}"}}]"#,
        redline_core::sha256_hex(NONCE.as_bytes()),
        utc(-60),
        utc(proof_ends_in),
    );
    manifest.contour = redline_core::contracts::Contour::ExternalOwned;
    manifest.max_level = redline_core::contracts::Level::L1;
    manifest.allowed_ip_cidrs = Vec::new();
    manifest.allowed_ports = vec![443, port];
    manifest.ownership_proof.checks = serde_json::from_str(&text).unwrap();
    manifest
}

/// Ownership is proven at `proof_address`; DNS then answers `dns_address`.
fn proven(proof_address: [u8; 4], dns_address: [u8; 4]) -> ServerOptions {
    let mut options = options(
        "shop.example.com",
        vec![IpAddr::from(dns_address)],
        true,
        Vec::new(),
    );
    options.skip_ownership_verification = false;
    options.verifier = Some(Box::new(FileVerifier {
        address: IpAddr::from(proof_address),
    }));
    options
}

/// B3: after the proof a changed A record moves nothing.
#[tokio::test]
async fn connections_go_to_the_proven_address_only() {
    for method in ["well-known-pinned-ip", "dns-txt"] {
        let (proven_stand, at_proven) = recording_stand(OK_REPLY).await;
        let port = proven_stand.port();
        let (_, at_swapped) = recording_stand_at(&format!("127.0.0.2:{port}"), OK_REPLY).await;
        let proxy = start_proxy(
            config(external_manifest(port, method, 3_600), "run_00000024", None),
            proven([127, 0, 0, 1], [127, 0, 0, 2]),
        )
        .await
        .unwrap();
        let request = format!(
            "GET http://shop.example.com:{port}/ HTTP/1.1\r\nHost: shop.example.com:{port}\r\n\r\n"
        );
        let answer = exchange(proxy.listen, &request).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{method}: {answer}");
        assert!(text(&at_proven).contains("GET / HTTP/1.1"), "{method}");
        assert_eq!(text(&at_swapped), "", "{method}");
        proxy.stop("test");
        let _ = proxy.wait().await;
    }
}

/// B4: an ownership proof that runs out cuts the run.
#[tokio::test]
async fn an_expiring_proof_cuts_open_tunnels() {
    let hold = hold_stand().await;
    let proxy = start_proxy(
        config(
            external_manifest(hold.port(), "well-known-pinned-ip", 3),
            "run_00000025",
            None,
        ),
        proven([127, 0, 0, 1], [127, 0, 0, 1]),
    )
    .await
    .unwrap();
    tunnel_until_cut(
        proxy,
        "shop.example.com",
        hold.port(),
        "ownership proof expired",
    )
    .await;
}

/// N1: an HTTP/1.1 origin receives the origin form, not the absolute one.
#[tokio::test]
async fn an_http1_origin_receives_the_origin_form() {
    let stand = tls_http_stand_alpn("lab-web", &[b"http/1.1"]).await;
    let port = stand.address.port();
    let proxy = start_proxy(
        config(
            manifest("dast-mitm", "lab-web", port, 100, &["GET"]),
            "run_00000026",
            None,
        ),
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
    for alpn in [b"http/1.1".as_slice(), b"h2"] {
        let stream = connect_proxy_tls(proxy.listen, "lab-web", port, ca.clone(), alpn)
            .await
            .unwrap();
        let body = if alpn == b"h2" {
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let request = Request::builder()
                .uri(format!("https://lab-web:{port}/p?q=1"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            let body = http_body_util::BodyExt::collect(response.into_body())
                .await
                .unwrap()
                .to_bytes();
            String::from_utf8_lossy(&body).into_owned()
        } else {
            let mut stream = stream;
            stream
                .write_all(
                    format!("GET /p?q=1 HTTP/1.1\r\nHost: lab-web:{port}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            read_response(&mut stream).await
        };
        assert!(body.contains("target=/p?q=1;"), "{body}");
    }
    proxy.stop("test");
    let _ = proxy.wait().await;
}

#[tokio::test]
async fn a_kill_sent_by_a_client_that_hangs_up_at_once_stops_the_proxy() {
    let directory = temp_dir("early-close");
    let socket = directory.join("control.sock");
    let manifest = manifest("dast-passthrough", "lab-web", 8080, 100, &["GET"]);
    let proxy = start_proxy(
        config(manifest, "run_00000040", Some(socket.clone())),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            Vec::new(),
        ),
    )
    .await
    .unwrap();
    {
        use std::io::Write as _;
        let mut client = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        client.write_all(b"{\"cmd\":\"kill\"}\n").unwrap();
    }
    let outcome = tokio::time::timeout(Duration::from_secs(2), proxy.wait())
        .await
        .expect("the kill-switch was lost");
    assert!(outcome.aborted);
    assert_eq!(outcome.reason, "kill-switch");
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test]
async fn an_internal_contour_without_an_ownership_check_does_not_start() {
    let mut internal = manifest("dast-passthrough", "lab-web", 8080, 100, &["GET"]);
    internal.contour = redline_core::contracts::Contour::InternalContour;
    let mut options = options(
        "lab-web",
        vec![IpAddr::from([127, 0, 0, 1])],
        true,
        Vec::new(),
    );
    options.skip_ownership_verification = false;
    let error = start_proxy(config(internal, "run_00000041", None), options)
        .await
        .err()
        .expect("load refuses this manifest, so the proxy does too");
    assert!(error.contains("ownership"), "{error}");
}

#[tokio::test]
async fn an_at_sign_in_the_query_is_not_userinfo() {
    let (stand, seen) = recording_stand(OK_REPLY).await;
    let port = stand.port();
    let proxy = lab_proxy(port, &["GET"]).await;
    let answer = exchange(
        proxy.listen,
        &format!(
            "GET http://lab-web:{port}/search?email=a@example.com HTTP/1.1\r\nHost: lab-web:{port}\r\n\r\n"
        ),
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(text(&seen).contains("GET /search?email=a@example.com HTTP/1.1"));
    let answer = exchange(
        proxy.listen,
        &format!("GET http://user@lab-web:{port}/ HTTP/1.1\r\nHost: lab-web:{port}\r\n\r\n"),
    )
    .await;
    assert!(answer.contains("userinfo"), "{answer}");
    proxy.stop("test");
    let _ = proxy.wait().await;
}

/// A TLS upstream that answers late and remembers how many connections it
/// held at the same time.
async fn slow_tls_stand(alpn: &[u8]) -> (TlsStand, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (root_params, root_key, root) = new_root();
    let (leaf_der, leaf_key) = issue_leaf("lab-web", &root_params, &root_key);
    let mut server_config = ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der, root.clone()], leaf_key)
        .unwrap();
    server_config.alpn_protocols = vec![alpn.to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let peak = Arc::new(AtomicUsize::new(0));
    let busy = Arc::new(AtomicUsize::new(0));
    let highest = Arc::clone(&peak);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let busy = Arc::clone(&busy);
            let highest = Arc::clone(&highest);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |_: Request<Incoming>| {
                    let busy = Arc::clone(&busy);
                    let highest = Arc::clone(&highest);
                    async move {
                        highest
                            .fetch_max(busy.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        busy.fetch_sub(1, Ordering::SeqCst);
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            "slow",
                        ))))
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (TlsStand { address, root }, peak)
}

#[tokio::test]
async fn dast_mitm_holds_max_concurrency_towards_the_target() {
    holds_two_requests_towards(b"http/1.1").await;
    holds_two_requests_towards(b"h2").await;
}

/// Eight requests finish one after another, so every slot is given back.
async fn holds_two_requests_towards(upstream: &[u8]) {
    let (stand, peak) = slow_tls_stand(upstream).await;
    let port = stand.address.port();
    let mut limited = manifest("dast-mitm", "lab-web", port, 1000, &["GET"]);
    limited.max_concurrency = 2;
    let proxy = start_proxy(
        config(limited, "run_00000042", None),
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
    let tls = connect_proxy_tls(proxy.listen, "lab-web", port, ca, b"h2")
        .await
        .unwrap();
    let (mut sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut responses = Vec::new();
    for index in 0..8 {
        sender = sender.ready().await.unwrap();
        let request = http::Request::builder()
            .uri(format!("https://lab-web:{port}/index"))
            .body(())
            .unwrap();
        let (mut response, _) = sender.send_request(request, true).unwrap();
        if index == 0 {
            let first = (&mut response).await.unwrap();
            assert_eq!(first.status(), 200);
            // The server announced how many streams one tunnel may run at once.
            assert_eq!(sender.current_max_send_streams(), 2);
        } else {
            responses.push(response);
        }
    }
    for response in responses {
        let response = tokio::time::timeout(Duration::from_secs(10), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        while let Some(chunk) = body.data().await {
            let _ = chunk.unwrap();
        }
    }
    assert!(
        peak.load(std::sync::atomic::Ordering::SeqCst) <= 2,
        "upstream connections: {peak:?}"
    );
    proxy.stop("test");
    let _ = proxy.wait().await;
}

/// Several tunnels share the one upstream limit of the run.
#[tokio::test]
async fn dast_mitm_shares_the_upstream_limit_between_tunnels() {
    let (stand, peak) = slow_tls_stand(b"http/1.1").await;
    let port = stand.address.port();
    let mut limited = manifest("dast-mitm", "lab-web", port, 1000, &["GET"]);
    limited.max_concurrency = 2;
    let proxy = start_proxy(
        config(limited, "run_00000043", None),
        options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            vec![stand.root.clone()],
        ),
    )
    .await
    .unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..2 {
        let listen = proxy.listen;
        let ca = proxy.ca_cert_der.clone().unwrap();
        tasks.spawn(async move {
            let tls = connect_proxy_tls(listen, "lab-web", port, ca, b"h2")
                .await
                .unwrap();
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let warm_up = Request::builder()
                .uri(format!("https://lab-web:{port}/index"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            let response = sender.send_request(warm_up).await.unwrap();
            let _ = http_body_util::BodyExt::collect(response.into_body()).await;
            let mut requests = tokio::task::JoinSet::new();
            for _ in 0..2 {
                let request = Request::builder()
                    .uri(format!("https://lab-web:{port}/index"))
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                let mut sender = sender.clone();
                let response = sender.send_request(request);
                requests.spawn(async move {
                    let response = response.await.unwrap();
                    let status = response.status();
                    let _ = http_body_util::BodyExt::collect(response.into_body()).await;
                    status
                });
            }
            while let Some(status) = requests.join_next().await {
                assert_eq!(status.unwrap(), StatusCode::OK);
            }
        });
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(task) = tasks.join_next().await {
            task.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(
        peak.load(std::sync::atomic::Ordering::SeqCst) <= 2,
        "upstream connections: {peak:?}"
    );
    proxy.stop("test");
    let _ = proxy.wait().await;
}

async fn closes_within(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    limit: Duration,
) -> bool {
    tokio::time::timeout(limit, async {
        let mut buffer = [0u8; 4096];
        while matches!(stream.read(&mut buffer).await, Ok(read) if read > 0) {}
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn an_idle_or_oversized_intercepted_tunnel_is_closed() {
    let stand = tls_http_stand("lab-web").await;
    let port = stand.address.port();
    for (idle, bytes) in [
        (Some(Duration::from_millis(300)), None),
        (None, Some(6_000u64)),
    ] {
        let mut options = options(
            "lab-web",
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            vec![stand.root.clone()],
        );
        options.tunnel_idle = idle;
        options.tunnel_bytes = bytes;
        let proxy = start_proxy(
            config(
                manifest("dast-mitm", "lab-web", port, 1000, &["GET"]),
                "run_00000044",
                None,
            ),
            options,
        )
        .await
        .unwrap();
        let ca = proxy.ca_cert_der.clone().unwrap();
        let mut stream = connect_proxy_tls(proxy.listen, "lab-web", port, ca, b"http/1.1")
            .await
            .unwrap();
        if bytes.is_some() {
            let filler = "a".repeat(8_000);
            let request = format!(
                "GET /index HTTP/1.1\r\nHost: lab-web:{port}\r\nX-Filler: {filler}\r\n\r\n"
            );
            let _ = stream.write_all(request.as_bytes()).await;
        }
        assert!(
            closes_within(&mut stream, Duration::from_secs(3)).await,
            "idle {idle:?} bytes {bytes:?}"
        );
        proxy.stop("test");
        let _ = proxy.wait().await;
    }
}

/// Clients send no SNI for an address, so the tunnel cannot require one there.
#[tokio::test]
async fn dast_mitm_serves_a_target_named_by_an_ipv4_address() {
    let host = "10.20.0.5";
    let stand = tls_http_stand(host).await;
    let port = stand.address.port();
    let proxy = start_proxy(
        config(
            manifest("dast-mitm", host, port, 1000, &["GET"]),
            "run_00000045",
            None,
        ),
        options(
            host,
            vec![IpAddr::from([127, 0, 0, 1])],
            true,
            vec![stand.root.clone()],
        ),
    )
    .await
    .unwrap();
    let ca = proxy.ca_cert_der.clone().unwrap();
    let mut stream = connect_proxy_tls(proxy.listen, host, port, ca, b"http/1.1")
        .await
        .unwrap();
    stream
        .write_all(
            format!("GET /index HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    proxy.stop("test");
    let _ = proxy.wait().await;
}

#[test]
fn a_load_tunnel_lasts_for_the_rest_of_the_window_without_a_byte_cap() {
    let window = Duration::from_secs(7_200);
    let (lifetime, bytes) = super::tunnel_limits(NetworkProfile::Load, window);
    assert_eq!(lifetime, window, "a 30 minute soak has to fit");
    assert_eq!(bytes, u64::MAX);
    let (lifetime, bytes) = super::tunnel_limits(NetworkProfile::DastPassthrough, window);
    assert_eq!(lifetime, Duration::from_secs(300));
    assert_eq!(bytes, 64 * 1024 * 1024);
}

#[cfg(unix)]
#[tokio::test]
async fn a_proxy_keeps_an_interrupt_that_arrives_before_it_is_awaited() {
    const CHILD: &str = "REDLINE_TEST_EARLY_PROXY_INTERRUPT";
    if std::env::var_os(CHILD).is_some() {
        let manifest = manifest_ports("dast-passthrough", "lab-web", &[8443], 100, &["GET"]);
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
        // The proxy command reports `ready` here, before it starts waiting.
        let pid = std::process::id().to_string();
        let kill = std::process::Command::new("kill")
            .args(["-INT", &pid])
            .status();
        assert!(kill.unwrap().success());
        let outcome = tokio::time::timeout(Duration::from_secs(5), proxy.wait_with_signals())
            .await
            .unwrap();
        assert_eq!(outcome.reason, "signal");
        return;
    }
    // In its own process: an unhandled signal would end the whole test run.
    let module = module_path!().split_once("::").unwrap().1;
    let name = format!("{module}::a_proxy_keeps_an_interrupt_that_arrives_before_it_is_awaited");
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", &name])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{}: {stdout}", child.status);
    assert!(stdout.contains("1 passed"), "{stdout}");
}
