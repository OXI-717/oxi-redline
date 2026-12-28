//! Runs the real binary.

#![allow(clippy::unwrap_used)] // Helpers of tests may panic, too.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use redline_core::Contract;
use redline_core::contracts::Message;
use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../schemas/v1/fixtures")
        .join(name)
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_redline-engine"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn json(output: &Output) -> Value {
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(text.matches('\n').count(), 1, "exactly one line: {text}");
    serde_json::from_str(text).unwrap()
}

fn answer(input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_redline-engine"))
        .args(["hello", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn standalone_hello_prints_a_valid_welcome() {
    let output = run(&["hello"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let Message::Welcome(welcome) = Message::from_json(text.trim_end()).unwrap() else {
        panic!("expected welcome, got {text}");
    };
    assert_eq!(welcome.provider.name, "redline-engine");
    assert_eq!(
        welcome.capability_bitmap,
        1 | (1 << 4) | (1 << 5),
        "hello and both load transports"
    );
}

#[test]
fn stdio_hello_correlates_and_refuses() {
    let text = std::fs::read_to_string(fixture("provider-protocol.valid.hello.json")).unwrap();
    let mut hello: Value = serde_json::from_str(&text).unwrap();
    let output = answer(&format!("{hello}\n"));
    assert!(output.status.success());
    let welcome = json(&output);
    assert_eq!(welcome["type"], "welcome");
    assert_eq!(welcome["run_id"], hello["run_id"]);
    assert_eq!(welcome["span_id"], hello["span_id"]);

    hello["required_capabilities"] = serde_json::json!(["proxy-load"]);
    let output = answer(&format!("{hello}\n"));
    assert!(!output.status.success());
    assert_eq!(json(&output)["code"], "missing-capability");

    for (seq, accepted) in [("0.0", true), ("0e0", true), ("1", false), ("0.5", false)] {
        let line = text
            .replace('\n', "")
            .replace("\"seq\": 0", &format!("\"seq\":{seq}"));
        assert!(line.contains(&format!("\"seq\":{seq},")));
        let output = answer(&format!("{line}\n"));
        assert_eq!(output.status.success(), accepted, "seq {seq}");
    }

    let output = answer("{\"type\":\"hello\"}\n");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn valid_calls_report_contract_only() {
    let lab = fixture("target-manifest.valid.local-lab-load.json");
    let lab = lab.to_str().unwrap();
    for args in [
        vec!["proxy", "--manifest", lab, "--profile", "load"],
        vec![
            "tls-probe",
            "--manifest",
            lab,
            "--host",
            "lab-web",
            "--port",
            "8443",
        ],
        vec!["watchdog", "--manifest", lab],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(3), "{args:?}");
        let status = json(&output);
        assert_eq!(status["state"], "contract-only");
        assert_eq!(status["coverage_status"], "not_supported");
        assert_eq!(status["command"], args[0]);
        assert_eq!(status["arguments"]["target_id"], "lab-mini");
    }
}

#[test]
fn out_of_scope_calls_are_rejected() {
    let lab = fixture("target-manifest.valid.local-lab-load.json");
    let lab = lab.to_str().unwrap();
    // Documentation addresses are not global unicast, so this one never runs.
    let external = fixture("target-manifest.valid.external-l1.json");
    let external = external.to_str().unwrap();
    let broken = fixture("target-manifest.invalid.unknown-field.json");
    let broken = broken.to_str().unwrap();
    for (args, reason) in [
        (
            vec![
                "proxy",
                "--manifest",
                external,
                "--profile",
                "dast-passthrough",
            ],
            "scope",
        ),
        (
            vec!["proxy", "--manifest", broken, "--profile", "load"],
            "unknown field",
        ),
        (
            vec!["proxy", "--manifest", "missing.json", "--profile", "load"],
            "cannot open",
        ),
        (
            vec!["proxy", "--manifest", lab, "--profile", "dast-mitm"],
            "profile differs",
        ),
        (
            vec![
                "proxy",
                "--manifest",
                lab,
                "--profile",
                "load",
                "--listen",
                "0.0.0.0:80",
            ],
            "loopback",
        ),
        (
            vec![
                "tls-probe",
                "--manifest",
                lab,
                "--host",
                "other",
                "--port",
                "8443",
            ],
            "host",
        ),
        (
            vec![
                "tls-probe",
                "--manifest",
                lab,
                "--host",
                "lab-web",
                "--port",
                "443",
            ],
            "port",
        ),
        (
            vec![
                "load",
                "--manifest",
                lab,
                "--scenario",
                lab,
                "--proxy",
                "127.0.0.1:1",
                "--virtual-users",
                "1001",
            ],
            "max_concurrency",
        ),
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let status = json(&output);
        assert_eq!(status["state"], "rejected");
        let text = status["reason"].as_str().unwrap();
        assert!(text.contains(reason), "{args:?}: {text}");
    }
    assert_eq!(
        run(&["watchdog", "--manifest", lab, "--stop-within-ms", "5000"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(run(&["unknown"]).status.code(), Some(2));
}

#[test]
fn load_refuses_a_manifest_as_a_scenario_and_never_echoes_bad_yaml() {
    let lab = fixture("target-manifest.valid.local-lab-load.json");
    let dir = tempfile::tempdir().unwrap();
    let marker = ["synthetic", "-marker-", "only"].concat();
    let malformed = dir.path().join("invalid.yaml");
    std::fs::write(&malformed, format!("{marker}: [")).unwrap();
    for scenario in [&lab, &malformed] {
        let output = run(&[
            "load",
            "--manifest",
            lab.to_str().unwrap(),
            "--scenario",
            scenario.to_str().unwrap(),
            "--proxy",
            "127.0.0.1:18080",
            "--virtual-users",
            "1",
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(json(&output)["state"], "rejected");
        for stream in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(&marker));
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn load_commits_an_abort_on_termination_signals() {
    use redline_core::{
        contracts::{CommitOutcome, OwnershipCheck, OwnershipMethod, TargetManifest},
        time::format_utc,
    };
    use std::time::{Duration, UNIX_EPOCH};
    use tokio::{net::TcpListener, time::timeout};

    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("manifest.json");
    let scenario = dir.path().join("scenario.yaml");
    let text =
        std::fs::read_to_string(fixture("target-manifest.valid.local-lab-load.json")).unwrap();
    let mut m = TargetManifest::from_json(&text).unwrap();
    let now = UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
    m.window_utc.start = format_utc(now - 10);
    m.window_utc.end = format_utc(now + 300);
    m.ownership_proof.approved_at = format_utc(now - 60);
    m.ownership_proof.checks.push(OwnershipCheck {
        method: OwnershipMethod::LabAttestation,
        subject: "lab-web".into(),
        nonce_sha256: "0".repeat(64),
        installation_key_id: "install-demo".into(),
        verified_at: format_utc(now - 30),
        expires_at: format_utc(now + 300),
    });
    std::fs::write(&manifest, serde_json::to_string(&m).unwrap()).unwrap();
    for signal in ["-TERM", "-INT"] {
        let proxy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let metrics = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = proxy.local_addr().unwrap();
        std::fs::write(
            &scenario,
            format!(
                r#"run_id: run_local001
host: lab-web
port: 8443
request_timeout_ms: 1000
duration_ms: 5000
window_ms: 500
model: {{type: closed, expected_interval_ms: 100}}
watchdog:
  proxy_health: {address}
  target_metrics: {}
  interval_ms: 500
  timeout_ms: 500
  max_misses: 3
  max_value: 10
scenarios:
  - weight: 1
    steps:
      - method: GET
        path: /item
"#,
                metrics.local_addr().unwrap()
            ),
        )
        .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_redline-engine"))
            .args(["load", "--manifest"])
            .arg(&manifest)
            .arg("--scenario")
            .arg(&scenario)
            .args(["--proxy", &address.to_string(), "--virtual-users", "1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Wait for the first health check instead of guessing process startup time.
        let (_connection, _) = timeout(Duration::from_secs(5), proxy.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(
            Command::new("kill")
                .args([signal, &child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let Message::Commit(commit) = Message::from_json(stdout.lines().last().unwrap()).unwrap()
        else {
            panic!("missing terminal commit")
        };
        assert_eq!(commit.outcome, CommitOutcome::Aborted);
    }
}
