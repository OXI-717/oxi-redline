//! The actions that send traffic, against the lab rig on loopback. The released
//! binary refuses loopback, so these run the session code in-process.

use std::io::{BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use redline_core::Contract;
use redline_core::contracts::{
    CommitOutcome, CoverageStatus, Message, OnCoverage, OnEvidence, OnFinding,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::{Lab, Options};
use crate::load::lab;
use crate::proxy::StaticResolver;
use crate::test_support::utc;

const RUN: &str = "run_0000serve";
const SPAN: &str = "00f067aa0ba902b7";

#[derive(Default, Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn manifest(port: u16) -> Value {
    let mut manifest: Value = serde_json::from_str(include_str!(
        "../../../../../schemas/v1/fixtures/target-manifest.valid.local-lab-load.json"
    ))
    .unwrap();
    manifest["allowed_ports"] = json!([port]);
    manifest["window_utc"] = json!({"start": utc(-60), "end": utc(600)});
    manifest["ownership_proof"]["approved_at"] = utc(-120).into();
    manifest
}

/// One session with loopback allowed for `lab-web`.
async fn session(
    roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    port: u16,
    parameters: Value,
) -> (u8, Vec<Message>) {
    let hello = json!({
        "schema_version": "1.0.0", "type": "hello", "run_id": RUN, "span_id": SPAN,
        "source": "host", "seq": 0, "host": {"name": "test-host", "version": "0.1.0"},
        "supported_schema_versions": ["1.0.0"], "required_capabilities": ["handshake"],
        "max_line_bytes": 1_048_576
    });
    let run_start = json!({
        "schema_version": "1.0.0", "type": "run_start", "run_id": RUN, "span_id": SPAN,
        "source": "host", "seq": 1, "target_manifest": manifest(port), "level": "L2",
        "resume_token": null, "resume_from_seq": 1, "deadline_utc": utc(60),
        "parameters": parameters
    });
    let loopback: IpAddr = [127, 0, 0, 1].into();
    let resolver = StaticResolver::new([("lab-web".to_owned(), vec![loopback])].into());
    let options = Options {
        hard_stop: false,
        lab: Some(Lab {
            resolver: Arc::new(resolver),
            roots,
        }),
    };
    let capture = Capture::default();
    let sink = capture.clone();
    let (reader, mut writer) = std::io::pipe().unwrap();
    writeln!(writer, "{hello}\n{run_start}").unwrap();
    let code = tokio::task::spawn_blocking(move || {
        super::run(BufReader::new(reader), Box::new(sink), options)
    })
    .await
    .unwrap();
    drop(writer);
    let bytes = capture.0.lock().unwrap().clone();
    let frames = String::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|line| Message::from_json(line).unwrap())
        .collect();
    (code, frames)
}

struct Records<'a> {
    evidence: Vec<&'a OnEvidence>,
    findings: Vec<&'a OnFinding>,
    coverage: Vec<&'a OnCoverage>,
}

/// Sorts the frames and checks their numbering and the counts of the commit.
fn committed(frames: &[Message], outcome: CommitOutcome) -> Records<'_> {
    for (index, frame) in frames.iter().enumerate().skip(1) {
        let seq = serde_json::to_value(frame).unwrap()["seq"].as_u64();
        assert_eq!(seq, Some(1 + index as u64), "{frames:?}");
    }
    let mut records = Records {
        evidence: Vec::new(),
        findings: Vec::new(),
        coverage: Vec::new(),
    };
    for frame in frames {
        match frame {
            Message::OnEvidence(evidence) => records.evidence.push(evidence),
            Message::OnFinding(finding) => records.findings.push(finding),
            Message::OnCoverage(coverage) => records.coverage.push(coverage),
            _ => {}
        }
    }
    let Some(Message::Commit(commit)) = frames.last() else {
        panic!("no commit: {frames:?}");
    };
    assert_eq!(commit.outcome, outcome, "{frames:?}");
    assert_eq!(commit.counts.evidence, records.evidence.len() as u64);
    assert_eq!(commit.counts.findings, records.findings.len() as u64);
    assert_eq!(commit.counts.coverage, records.coverage.len() as u64);
    records
}

fn status_of(records: &Records<'_>, check: &str) -> CoverageStatus {
    records
        .coverage
        .iter()
        .find(|frame| frame.coverage.coverage_ref.ends_with(check))
        .unwrap_or_else(|| panic!("no coverage of {check}"))
        .coverage
        .status
}

/// A TLS server for `lab-web` with a certificate of its own.
async fn tls_server(expired: bool) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
    let mut params = rcgen::CertificateParams::new(vec!["lab-web".to_owned()]).unwrap();
    if expired {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    }
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap().der().clone();
    let config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    drop(stream);
                }
            });
        }
    });
    (address, certificate)
}

fn tls_parameters(port: u16) -> Value {
    json!({"action": "tls_probe", "host": "lab-web", "port": port})
}

#[tokio::test]
async fn a_tls_probe_reports_evidence_and_coverage() {
    let (server, root) = tls_server(false).await;
    let (code, frames) = session(vec![root], server.port(), tls_parameters(server.port())).await;
    assert_eq!(code, 0, "{frames:?}");
    assert!(matches!(frames[1], Message::OnProgress(_)), "{frames:?}");
    let records = committed(&frames, CommitOutcome::Completed);
    assert_eq!(records.evidence.len(), 1);
    assert!(records.findings.is_empty(), "{frames:?}");
    for check in [
        "#tls-handshake",
        "#certificate-chain",
        "#certificate-expiry",
        "#protocol-versions",
    ] {
        assert_eq!(status_of(&records, check), CoverageStatus::Pass, "{check}");
    }
    assert_eq!(
        status_of(&records, "#legacy-protocols"),
        CoverageStatus::NotSupported
    );
    let report: Value = serde_json::from_str(&records.evidence[0].evidence.verbatim_slice).unwrap();
    assert_eq!(report["chain_valid"], true);
    assert_eq!(report["host"], "lab-web");
}

#[tokio::test]
async fn an_expired_and_untrusted_certificate_is_a_finding() {
    let (server, _) = tls_server(true).await;
    let (code, frames) = session(Vec::new(), server.port(), tls_parameters(server.port())).await;
    assert_eq!(code, 0, "{frames:?}");
    let records = committed(&frames, CommitOutcome::Completed);
    let classes: Vec<&str> = records
        .findings
        .iter()
        .map(|frame| frame.finding.attack_class.as_str())
        .collect();
    assert!(classes.contains(&"tls/chain-invalid"), "{classes:?}");
    assert!(classes.contains(&"tls/certificate-expired"), "{classes:?}");
    assert_eq!(
        status_of(&records, "#certificate-chain"),
        CoverageStatus::Fail
    );
    assert_eq!(
        status_of(&records, "#certificate-expiry"),
        CoverageStatus::Fail
    );
}

#[tokio::test]
async fn a_closed_port_has_no_data_and_never_passes() {
    // Bound and dropped: nothing listens there.
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (code, frames) = session(Vec::new(), port, tls_parameters(port)).await;
    assert_eq!(code, 0, "{frames:?}");
    let records = committed(&frames, CommitOutcome::Completed);
    assert!(records.findings.is_empty());
    assert!(
        records
            .coverage
            .iter()
            .all(|frame| frame.coverage.status != CoverageStatus::Pass)
    );
}

/// The scenario of a load job, without what `serve` fills in itself.
fn load_scenario(rig: &lab::Lab, websocket: bool) -> String {
    rig.yaml
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            !["run_id:", "proxy_health:", "proxy_authorization:"]
                .iter()
                .any(|key| line.starts_with(key))
                && (websocket || !line.starts_with("websocket:"))
        })
        .map(|line| format!("{line}\n"))
        .collect()
}

/// A load job through the own proxy against the lab target.
async fn load_job(rig: &lab::Lab, websocket: bool) -> (u8, Vec<Message>) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scenario.yaml");
    std::fs::write(&path, load_scenario(rig, websocket)).unwrap();
    let parameters = json!({"action": "load", "scenario_path": path, "virtual_users": 1});
    session(vec![rig.certificate.clone()], rig.target.port(), parameters).await
}

fn summary_of(records: &Records<'_>) -> Value {
    serde_json::from_str(&records.evidence[0].evidence.verbatim_slice).unwrap()
}

#[tokio::test]
async fn a_load_run_goes_through_a_proxy_of_its_own() {
    let rig = lab::Lab::new().await;
    let (code, frames) = load_job(&rig, false).await;
    assert_eq!(code, 0, "{frames:?}");
    let records = committed(&frames, CommitOutcome::Completed);
    let metrics = frames
        .iter()
        .filter(|frame| matches!(frame, Message::OnMetric(_)))
        .count();
    assert!(metrics > 0, "{frames:?}");
    assert_eq!(records.evidence.len(), 1);
    assert_eq!(records.coverage.len(), 1);
    assert_eq!(status_of(&records, "#load"), CoverageStatus::Pass);
    let summary = summary_of(&records);
    assert_eq!(summary["own_proxy"], true);
    assert!(summary["totals"]["requests"].as_u64().unwrap() > 0);
    assert_eq!(summary["totals"]["target_errors"], 0);
    // Neither the path of the scenario nor its contents are recorded.
    let output = serde_json::to_string(&frames).unwrap();
    assert!(!output.contains("scenario.yaml") && !output.contains(&lab::marker()));
}

#[tokio::test]
async fn a_load_job_uses_the_target_ca_file_parameter() {
    let rig = lab::Lab::new().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("scenario.yaml");
    std::fs::write(&path, load_scenario(&rig, false)).unwrap();
    let ca = directory.path().join("ca.pem");
    std::fs::write(&ca, &rig.ca).unwrap();
    let parameters = json!({
        "action": "load",
        "scenario_path": path,
        "virtual_users": 1,
        "target_ca_file": ca,
    });
    let (code, frames) = session(Vec::new(), rig.target.port(), parameters).await;
    assert_eq!(code, 0, "{frames:?}");
    let records = committed(&frames, CommitOutcome::Completed);
    assert_eq!(status_of(&records, "#load"), CoverageStatus::Pass);
    assert_eq!(summary_of(&records)["totals"]["target_errors"], 0);
}

#[tokio::test]
async fn a_working_websocket_passes_on_its_own() {
    let rig = lab::Lab::new().await;
    let (code, frames) = load_job(&rig, true).await;
    assert_eq!(code, 0, "{frames:?}");
    let records = committed(&frames, CommitOutcome::Completed);
    assert_eq!(status_of(&records, "#load"), CoverageStatus::Pass);
    assert_eq!(status_of(&records, "#load-websocket"), CoverageStatus::Pass);
    let summary = summary_of(&records);
    assert!(summary["totals"]["ws_messages"].as_u64().unwrap() > 0);
    assert_eq!(summary["totals"]["ws_errors"], 0);
}

#[tokio::test]
async fn a_refused_websocket_fails_the_load_although_http_succeeds() {
    let rig = lab::Lab::new().await;
    rig.state
        .refuse_ws
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let (code, frames) = load_job(&rig, true).await;
    assert_eq!(code, 0, "{frames:?}");
    let records = committed(&frames, CommitOutcome::Completed);
    assert_eq!(status_of(&records, "#load"), CoverageStatus::Fail);
    assert_eq!(status_of(&records, "#load-websocket"), CoverageStatus::Fail);
    let summary = summary_of(&records);
    assert_eq!(summary["totals"]["target_errors"], 0);
    assert!(summary["totals"]["ws_errors"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn a_websocket_that_never_delivers_has_no_data() {
    let rig = lab::Lab::new().await;
    rig.state
        .silent
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let (code, frames) = load_job(&rig, true).await;
    assert_eq!(code, 0, "{frames:?}");
    let records = committed(&frames, CommitOutcome::Completed);
    assert_eq!(status_of(&records, "#load"), CoverageStatus::NoData);
    assert_eq!(
        status_of(&records, "#load-websocket"),
        CoverageStatus::NoData
    );
    assert_eq!(summary_of(&records)["totals"]["ws_messages"], 0);
}
