//! Direct TLS audit of one target host and port without any MITM.
//!
//! The probe opens at most [`CONNECTION_LIMIT`] connections: one handshake with
//! certificate verification disabled to capture the real chain and negotiated
//! parameters, one verifying handshake for the chain verdict, and one forced
//! handshake for each TLS version.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use redline_core::contracts::TargetManifest;
use redline_core::sanitize::sanitize_before_hash;
use redline_core::sha256_hex;
use redline_core::time::format_utc;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use serde::Serialize;
use x509_parser::parse_x509_certificate;

use crate::proxy::{HostResolver, SystemResolver, connect_pinned};
use crate::scope_gate::{GateError, TargetGate, parse_authority};

/// Hard upper bound of TCP connections one probe may open.
pub const CONNECTION_LIMIT: u32 = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Serialize)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
    pub days_remaining: i64,
    pub sha256: String,
    pub subject_alt_names: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProtocolAttempt {
    pub version: String,
    pub supported: bool,
    pub cipher_suite: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TlsProbeReport {
    pub schema_version: &'static str,
    pub component: &'static str,
    pub version: &'static str,
    pub command: &'static str,
    pub state: &'static str,
    pub target_id: String,
    pub host: String,
    pub port: u16,
    pub resolved_ip: String,
    pub reachable: bool,
    pub tls_supported: bool,
    pub error: Option<String>,
    pub certificate: Option<CertificateInfo>,
    pub chain: Vec<CertificateInfo>,
    pub chain_valid: bool,
    pub verification_error: Option<String>,
    pub protocols: Vec<ProtocolAttempt>,
    pub connections_used: u32,
    pub connection_limit: u32,
}

pub struct ProbeOptions {
    pub resolver: Arc<dyn HostResolver>,
    pub roots: RootCertStore,
    #[cfg(test)]
    pub allow_loopback: bool,
}

impl ProbeOptions {
    pub fn production() -> Self {
        Self {
            resolver: Arc::new(SystemResolver),
            roots: RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
            #[cfg(test)]
            allow_loopback: false,
        }
    }
}

#[derive(Debug)]
struct AcceptAnyVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn inspect_config() -> Result<ClientConfig, String> {
    let verifier = Arc::new(AcceptAnyVerifier {
        provider: crate::tls::provider(),
    });
    let builder = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|error| error.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    Ok(builder.with_no_client_auth())
}

fn verifying_config(
    roots: RootCertStore,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<ClientConfig, String> {
    ClientConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(versions)
        .map_err(|error| error.to_string())
        .map(|builder| builder.with_root_certificates(roots).with_no_client_auth())
}

struct HandshakeOutput {
    protocol: Option<String>,
    cipher_suite: Option<String>,
    certificates: Vec<CertificateDer<'static>>,
}

async fn handshake(
    ip: IpAddr,
    host: &str,
    port: u16,
    config: ClientConfig,
) -> Result<HandshakeOutput, String> {
    let tcp = connect_pinned(&[ip], port, CONNECT_TIMEOUT).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.to_owned()).map_err(|error| error.to_string())?;
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_owned())?
        .map_err(|error| sanitize_before_hash(&error.to_string()))?;
    let (_, connection) = stream.get_ref();
    let protocol = connection
        .protocol_version()
        .map(|version| format!("{version:?}").replace('_', "."));
    let cipher_suite = connection
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()));
    let certificates = connection
        .peer_certificates()
        .map(<[CertificateDer<'static>]>::to_vec)
        .unwrap_or_default();
    Ok(HandshakeOutput {
        protocol,
        cipher_suite,
        certificates,
    })
}

fn parse_certificate(der: &CertificateDer<'_>, now_seconds: i64) -> Option<CertificateInfo> {
    let (_, parsed) = parse_x509_certificate(der.as_ref()).ok()?;
    let not_before = parsed.validity().not_before.timestamp();
    let not_after = parsed.validity().not_after.timestamp();
    let san = parsed
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .map(|name| format!("{name:?}"))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Some(CertificateInfo {
        subject: parsed.subject().to_string(),
        issuer: parsed.issuer().to_string(),
        serial: parsed.raw_serial_as_string(),
        not_before: format_utc(not_before),
        not_after: format_utc(not_after),
        expired: now_seconds > not_after,
        days_remaining: (not_after - now_seconds) / 86_400,
        sha256: sha256_hex(der.as_ref()),
        subject_alt_names: san,
    })
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Audits one host:port. The caller has already validated the manifest scope.
pub async fn probe_tls(
    gate: &TargetGate,
    host: &str,
    port: u16,
    options: ProbeOptions,
) -> Result<TlsProbeReport, GateError> {
    let host = host.to_ascii_lowercase();
    gate.check_host_port(&host, port)?;
    let mut connections_used = 0u32;
    let mut report = TlsProbeReport {
        schema_version: redline_core::SCHEMA_VERSION,
        component: "redline-engine",
        version: env!("CARGO_PKG_VERSION"),
        command: "tls-probe",
        state: "completed",
        target_id: gate.manifest().target_id.clone(),
        host: host.clone(),
        port,
        resolved_ip: String::new(),
        reachable: false,
        tls_supported: false,
        error: None,
        certificate: None,
        chain: Vec::new(),
        chain_valid: false,
        verification_error: None,
        protocols: Vec::new(),
        connections_used: 0,
        connection_limit: CONNECTION_LIMIT,
    };
    let addresses = match options.resolver.resolve(&host, port).await {
        Ok(addresses) => addresses,
        Err(error) => {
            report.error = Some(format!("dns: {}", sanitize_before_hash(&error)));
            return Ok(report);
        }
    };
    gate.check_resolved(&addresses)?;
    let ip = addresses[0];
    report.resolved_ip = ip.to_string();

    // One connection: capture the real chain with verification disabled.
    connections_used += 1;
    let inspect = match handshake(
        ip,
        &host,
        port,
        inspect_config().map_err(GateError::Network)?,
    )
    .await
    {
        Ok(output) => output,
        Err(error) => {
            report.error = Some(error);
            report.connections_used = connections_used;
            return Ok(report);
        }
    };
    report.reachable = true;
    report.tls_supported = true;
    let now = now_seconds();
    report.chain = inspect
        .certificates
        .iter()
        .filter_map(|cert| parse_certificate(cert, now))
        .collect();
    report.certificate = report.chain.first().cloned();

    // One connection: verify the chain against the trust store.
    connections_used += 1;
    match handshake(
        ip,
        &host,
        port,
        verifying_config(
            options.roots.clone(),
            &[&rustls::version::TLS13, &rustls::version::TLS12],
        )
        .map_err(GateError::Network)?,
    )
    .await
    {
        Ok(_) => report.chain_valid = true,
        Err(error) => report.verification_error = Some(error),
    }

    // Two more connections: which protocol versions does the server accept?
    for (name, versions) in [
        ("TLSv1.3", &[&rustls::version::TLS13][..]),
        ("TLSv1.2", &[&rustls::version::TLS12][..]),
    ] {
        let mut attempt = ProtocolAttempt {
            version: name.to_owned(),
            supported: false,
            cipher_suite: None,
            error: None,
        };
        if connections_used >= CONNECTION_LIMIT {
            attempt.error = Some("connection limit reached".to_owned());
            report.protocols.push(attempt);
            continue;
        }
        connections_used += 1;
        match handshake(
            ip,
            &host,
            port,
            verifying_config(options.roots.clone(), versions).map_err(GateError::Network)?,
        )
        .await
        {
            Ok(output) => {
                attempt.supported = true;
                attempt.cipher_suite = output.cipher_suite;
            }
            Err(error) => {
                // A rejected chain still proves the protocol version answered.
                attempt.error = Some(error.clone());
                if inspect.protocol.as_deref() == Some(name) {
                    attempt.supported = true;
                    attempt.cipher_suite = inspect.cipher_suite.clone();
                    attempt.error = None;
                }
            }
        }
        report.protocols.push(attempt);
    }
    report.connections_used = connections_used;
    Ok(report)
}

/// Parses `host:port` for callers that already hold a textual authority.
pub fn parse_target(authority: &str) -> Result<(String, u16), GateError> {
    parse_authority(authority)
}

/// CLI entry: validates manifest, host and port, verifies ownership and probes.
pub async fn run_cli(
    manifest: TargetManifest,
    host: &str,
    port: u16,
) -> Result<TlsProbeReport, String> {
    if host.starts_with("*.") || !manifest.allowed_hosts.contains(&host.to_owned()) {
        return Err("host is not listed in the manifest".to_owned());
    }
    if !manifest.allowed_ports.contains(&port) {
        return Err("port is not listed in the manifest".to_owned());
    }
    let gate = TargetGate::new(manifest).map_err(|error| error.to_string())?;
    let mut verifier = crate::scope_gate::NetworkVerifier::new();
    gate.verify_ownership(&mut verifier, crate::scope_gate::now_instant())
        .map_err(|error| error.to_string())?;
    probe_tls(&gate, host, port, ProbeOptions::production())
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::StaticResolver;
    use crate::scope_gate::TargetGate;
    use rcgen::{CertificateParams, KeyPair};
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn local_manifest(port: u16, allowed_host: &str) -> TargetManifest {
        let text = format!(
            r#"{{
              "schema_version": "1.0.0",
              "target_id": "tls-lab",
              "contour": "local-lab",
              "allowed_hosts": ["{allowed_host}"],
              "allowed_ip_cidrs": ["10.20.0.0/24"],
              "allowed_ports": [{port}],
              "allowed_methods": ["GET"],
              "excluded_paths": [],
              "max_level": "L2",
              "network_profile": "dast-passthrough",
              "global_rps_cap": 10,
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
        redline_core::Contract::from_json(&text).unwrap()
    }

    async fn spawn_tls_stand(host: &str, expired: bool) -> (SocketAddr, CertificateDer<'static>) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let mut leaf_params = CertificateParams::new(vec![host.to_owned()]).unwrap();
        if expired {
            leaf_params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            leaf_params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        } else {
            leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            leaf_params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        }
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = leaf.der().clone();
        let mut server_config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_der.clone(), ca_cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
                ),
            )
            .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        use tokio::io::AsyncReadExt;
                        let mut buffer = [0u8; 1024];
                        let _ = tls.read(&mut buffer).await;
                    }
                });
            }
        });
        (address, ca_cert.der().clone())
    }

    fn options(address: SocketAddr, host: &str, root: CertificateDer<'static>) -> ProbeOptions {
        let mut answers = HashMap::new();
        answers.insert(host.to_owned(), vec![address.ip()]);
        let mut roots = RootCertStore::empty();
        roots.add(root).unwrap();
        ProbeOptions {
            resolver: Arc::new(StaticResolver::new(answers)),
            roots,
            allow_loopback: true,
        }
    }

    async fn gate_for(port: u16, host: &str) -> TargetGate {
        let mut gate = TargetGate::new(local_manifest(port, host)).unwrap();
        gate.allow_loopback_for_tests();
        gate
    }

    #[tokio::test]
    async fn probes_a_valid_certificate_and_both_protocols() {
        let (address, root) = spawn_tls_stand("lab-web", false).await;
        let gate = gate_for(address.port(), "lab-web").await;
        let report = probe_tls(
            &gate,
            "lab-web",
            address.port(),
            options(address, "lab-web", root),
        )
        .await
        .unwrap();
        assert!(report.reachable);
        assert!(report.tls_supported);
        assert!(report.chain_valid, "{:?}", report.verification_error);
        let certificate = report.certificate.expect("leaf certificate");
        assert!(!certificate.expired);
        assert!(certificate.days_remaining > 0);
        assert!(
            certificate
                .subject_alt_names
                .iter()
                .any(|name| name.contains("lab-web"))
        );
        assert!(
            report
                .protocols
                .iter()
                .any(|attempt| attempt.version == "TLSv1.3" && attempt.supported)
        );
        assert!(
            report
                .protocols
                .iter()
                .any(|attempt| attempt.version == "TLSv1.2" && attempt.supported)
        );
        assert!(report.connections_used <= CONNECTION_LIMIT);
    }

    #[tokio::test]
    async fn reports_an_expired_certificate_and_bad_chain() {
        let (address, root) = spawn_tls_stand("lab-web", true).await;
        let gate = gate_for(address.port(), "lab-web").await;
        let report = probe_tls(
            &gate,
            "lab-web",
            address.port(),
            options(address, "lab-web", root),
        )
        .await
        .unwrap();
        assert!(report.reachable);
        let certificate = report.certificate.expect("leaf certificate");
        assert!(certificate.expired);
        assert!(certificate.days_remaining < 0);
        assert!(!report.chain_valid);
        assert!(report.verification_error.is_some());
        assert!(
            report
                .protocols
                .iter()
                .any(|attempt| attempt.version == "TLSv1.3" && attempt.supported)
        );
    }

    #[tokio::test]
    async fn probe_is_refused_outside_the_manifest_scope() {
        let (address, root) = spawn_tls_stand("lab-web", false).await;
        let gate = gate_for(address.port(), "lab-web").await;
        // A resolver answer outside the CIDR is refused outright.
        let mut outside = options(address, "lab-web", root);
        let mut answers = HashMap::new();
        answers.insert("lab-web".to_owned(), vec![IpAddr::from([192, 168, 1, 1])]);
        outside.resolver = Arc::new(StaticResolver::new(answers));
        let error = probe_tls(&gate, "lab-web", address.port(), outside)
            .await
            .unwrap_err();
        assert!(matches!(error, GateError::Scope(_)), "{error}");
    }

    #[test]
    fn connection_limit_is_small_and_fixed() {
        assert_eq!(CONNECTION_LIMIT, 4);
    }
}
