//! Runs the real binary.

#![allow(clippy::unwrap_used)] // Helpers of tests may panic, too.

use std::io::{BufRead, Write};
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

/// The lab fixture with a run window around now, in a file of its own.
fn lab_manifest(label: &str, start: i64, end: i64) -> PathBuf {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let text =
        std::fs::read_to_string(fixture("target-manifest.valid.local-lab-load.json")).unwrap();
    let mut manifest: Value = serde_json::from_str(&text).unwrap();
    manifest["window_utc"]["start"] = redline_core::time::format_utc(now + start).into();
    manifest["window_utc"]["end"] = redline_core::time::format_utc(now + end).into();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lab-{label}-{}.json", std::process::id()));
    std::fs::write(&path, manifest.to_string()).unwrap();
    path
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
    assert!(
        welcome
            .capabilities
            .iter()
            .all(|entry| entry.state == redline_core::contracts::CapabilityState::Available),
        "every command of the engine is implemented"
    );
    assert_eq!(welcome.capability_bitmap, 255);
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

    // The work of the agent: the engine never offers it.
    hello["required_capabilities"] = serde_json::json!(["outpost-check"]);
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
fn proxy_starts_answers_control_and_stops_on_kill_switch() {
    let lab = lab_manifest("proxy", -60, 3_600);
    let lab = lab.to_str().unwrap();
    let base = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let socket = base.join(format!(
        "rl-cli-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut child = Command::new(env!("CARGO_BIN_EXE_redline-engine"))
        .args([
            "proxy",
            "--manifest",
            lab,
            "--profile",
            "load",
            "--listen",
            "127.0.0.1:0",
            "--control-socket",
            socket.to_str().unwrap(),
            "--run-id",
            "run_00000011",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    let ready: Value = serde_json::from_str(ready_line.trim()).unwrap();
    assert_eq!(ready["state"], "ready");
    assert_eq!(ready["profile"], "load");
    assert_eq!(ready["target_id"], "lab-mini");
    assert_eq!(ready["run_id"], "run_00000011");
    let listen = ready["listen"].as_str().unwrap();
    assert!(listen.starts_with("127.0.0.1:"), "{listen}");

    let kill = run(&[
        "watchdog",
        "--manifest",
        lab,
        "--control-socket",
        socket.to_str().unwrap(),
        "--send-kill",
    ]);
    assert_eq!(kill.status.code(), Some(0));
    let kill_status = json(&kill);
    assert_eq!(kill_status["state"], "kill-sent");
    assert_eq!(kill_status["command"], "watchdog");

    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(4));
    let mut outcome_line = String::new();
    reader.read_line(&mut outcome_line).unwrap();
    let outcome: Value = serde_json::from_str(outcome_line.trim()).unwrap();
    assert_eq!(outcome["state"], "aborted");
    assert_eq!(outcome["reason"], "kill-switch");
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn tls_probe_reports_a_completed_audit() {
    let lab = lab_manifest("probe", -60, 3_600);
    let lab = lab.to_str().unwrap();
    let output = run(&[
        "tls-probe",
        "--manifest",
        lab,
        "--host",
        "lab-web",
        "--port",
        "8443",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let report = json(&output);
    assert_eq!(report["command"], "tls-probe");
    assert_eq!(report["state"], "completed");
    assert_eq!(report["target_id"], "lab-mini");
    assert_eq!(report["host"], "lab-web");
    assert_eq!(report["port"], 8443);
    assert!(report["connection_limit"].as_u64().unwrap() <= 4);
}

#[test]
fn watchdog_without_a_control_socket_is_rejected() {
    let lab = fixture("target-manifest.valid.local-lab-load.json");
    let lab = lab.to_str().unwrap();
    let output = run(&["watchdog", "--manifest", lab]);
    assert_eq!(output.status.code(), Some(2));
    let status = json(&output);
    assert_eq!(status["state"], "rejected");
    assert!(
        status["reason"]
            .as_str()
            .unwrap()
            .contains("control-socket")
    );
}

#[test]
fn out_of_scope_calls_are_rejected() {
    let lab = lab_manifest("scope", -60, 3_600);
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

/// B4: every command that reaches a target refuses an expired window.
#[test]
fn an_expired_window_is_refused_by_every_command() {
    let lab = lab_manifest("expired", -7_200, -3_600);
    let lab = lab.to_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let scenario = dir.path().join("scenario.yaml");
    std::fs::write(
        &scenario,
        r#"run_id: run_local001
host: lab-web
port: 8443
request_timeout_ms: 1000
duration_ms: 1000
window_ms: 500
model: {type: closed, expected_interval_ms: 100}
watchdog:
  proxy_health: 127.0.0.1:1
  target_metrics: 127.0.0.1:2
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
    )
    .unwrap();
    let scenario = scenario.to_str().unwrap();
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
        vec![
            "load",
            "--manifest",
            lab,
            "--scenario",
            scenario,
            "--proxy",
            "127.0.0.1:1",
            "--virtual-users",
            "1",
        ],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let status = json(&output);
        assert!(
            status["reason"].as_str().unwrap().contains("window"),
            "{status}"
        );
    }
}

/// B8: a signal to the watchdog takes the whole supervised tree with it.
#[test]
fn a_terminated_watchdog_leaves_no_process_behind() {
    let lab = fixture("target-manifest.valid.local-lab-load.json");
    let pid_file = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("grandchild-{}.pid", std::process::id()));
    let _ = std::fs::remove_file(&pid_file);
    let script = format!("sleep 60 & echo $! > {}; wait", pid_file.display());
    let watchdog = Command::new(env!("CARGO_BIN_EXE_redline-engine"))
        .args(["watchdog", "--manifest", lab.to_str().unwrap()])
        .args(["--control-socket", "/tmp/rl-cli-no-such.sock"])
        .args(["--supervise-program", "/bin/sh"])
        .args(["--supervise-arg", "-c", "--supervise-arg", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let grandchild: u32 = loop {
        if let Ok(pid) = std::fs::read_to_string(&pid_file)
            .unwrap_or_default()
            .trim()
            .parse()
        {
            break pid;
        }
        assert!(std::time::Instant::now() < deadline, "no grandchild");
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let sent = Command::new("kill")
        .args(["-TERM", &watchdog.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let output = watchdog.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(4));
    let status = json(&output);
    assert!(
        status["reason"].as_str().unwrap().contains("terminate"),
        "{status}"
    );
    assert_eq!(status["processes_stopped"], true);
    let state = std::fs::read_to_string(format!("/proc/{grandchild}/stat")).unwrap_or_default();
    assert!(
        state.is_empty()
            || state
                .rsplit_once(')')
                .unwrap()
                .1
                .trim_start()
                .starts_with('Z'),
        "grandchild survived: {state}"
    );
    let _ = std::fs::remove_file(&pid_file);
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
