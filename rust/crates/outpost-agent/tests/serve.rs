//! `serve --stdio` of the real binary.

#![allow(clippy::unwrap_used)] // Helpers of tests may panic, too.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use redline_core::Contract;
use redline_core::contracts::{CommitOutcome, CoverageStatus, Message};
use redline_core::time::format_utc;
use serde_json::{Value, json};

const RUN: &str = "run_0000serve";
const SPAN: &str = "00f067aa0ba902b7";

fn utc(offset: i64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    format_utc(i64::try_from(now.as_secs()).unwrap() + offset)
}

fn manifest() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../schemas/v1/fixtures/target-manifest.valid.external-l1.json");
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    manifest["window_utc"]["start"] = utc(-60).into();
    manifest["window_utc"]["end"] = utc(600).into();
    manifest
}

fn hello() -> Value {
    json!({
        "schema_version": "1.0.0", "type": "hello", "run_id": RUN, "span_id": SPAN,
        "source": "host", "seq": 0, "host": {"name": "test-host", "version": "0.1.0"},
        "supported_schema_versions": ["1.0.0"],
        "required_capabilities": ["handshake", "outpost-check"],
        "max_line_bytes": 1_048_576
    })
}

fn run_start(parameters: Value) -> Value {
    json!({
        "schema_version": "1.0.0", "type": "run_start", "run_id": RUN, "span_id": SPAN,
        "source": "host", "seq": 1, "target_manifest": manifest(), "level": "L1",
        "resume_token": null, "resume_from_seq": 3, "deadline_utc": utc(60),
        "parameters": parameters
    })
}

fn temp(name: &str, text: &str) -> PathBuf {
    let path =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("serve-{}-{name}", std::process::id()));
    std::fs::write(&path, text).unwrap();
    path
}

struct Provider {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Provider {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_outpost-agent"))
            .args(["serve", "--stdio"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    fn next(&mut self) -> Option<(String, Message)> {
        let mut line = String::new();
        if self.stdout.read_line(&mut line).unwrap() == 0 {
            return None;
        }
        let message = Message::from_json(line.trim_end())
            .unwrap_or_else(|error| panic!("invalid frame: {error}: {line}"));
        Some((line, message))
    }

    fn finish(&mut self) -> (String, Vec<Message>) {
        let mut text = String::new();
        let mut frames = Vec::new();
        while let Some((line, frame)) = self.next() {
            text.push_str(&line);
            let last = matches!(frame, Message::Commit(_))
                || matches!(&frame, Message::Error(error) if error.fatal);
            frames.push(frame);
            if last {
                break;
            }
        }
        (text, frames)
    }

    fn exit_code(&mut self) -> Option<i32> {
        self.stdin = None;
        self.child.wait().unwrap().code()
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run(parameters: Value) -> (Provider, String, Vec<Message>) {
    let mut provider = Provider::start();
    provider.send(&hello());
    assert!(matches!(provider.next(), Some((_, Message::Welcome(_)))));
    provider.send(&run_start(parameters));
    let (text, frames) = provider.finish();
    (provider, text, frames)
}

/// Returns evidence, findings and coverage after checking seq and counts.
fn committed(frames: &[Message]) -> (u64, u64, Vec<(String, CoverageStatus)>) {
    let mut evidence = 0;
    let mut findings = 0;
    let mut coverage = Vec::new();
    for (index, frame) in frames.iter().enumerate() {
        let seq = serde_json::to_value(frame).unwrap()["seq"]
            .as_u64()
            .unwrap();
        assert_eq!(seq, 4 + index as u64);
        match frame {
            Message::OnEvidence(_) => evidence += 1,
            Message::OnFinding(_) => findings += 1,
            Message::OnCoverage(c) => {
                coverage.push((c.coverage.coverage_ref.clone(), c.coverage.status));
            }
            _ => {}
        }
    }
    let Some(Message::Commit(commit)) = frames.last() else {
        panic!("{frames:?}");
    };
    assert_eq!(commit.outcome, CommitOutcome::Completed);
    assert_eq!(commit.counts.evidence, evidence);
    assert_eq!(commit.counts.findings, findings);
    assert_eq!(commit.counts.coverage, coverage.len() as u64);
    (evidence, findings, coverage)
}

fn status_of(coverage: &[(String, CoverageStatus)], reference: &str) -> CoverageStatus {
    coverage
        .iter()
        .find(|(name, _)| name == reference)
        .unwrap_or_else(|| panic!("no {reference} in {coverage:?}"))
        .1
}

#[test]
fn self_test_never_calls_the_envelope_ready() {
    let (mut provider, _, frames) = run(json!({"module": "self-test"}));
    let (evidence, _, coverage) = committed(&frames);
    assert_eq!(evidence, 1);
    assert_eq!(
        status_of(&coverage, "module:self-test/envelope_gpg"),
        CoverageStatus::NoData
    );
    assert_eq!(
        status_of(&coverage, "module:self-test/isolation"),
        CoverageStatus::Pass
    );
    assert_eq!(provider.exit_code(), Some(0));
}

#[test]
fn docker_user_reads_the_input_file_and_leaks_nothing_of_it() {
    let secret = ["password=", "Serve", "Marker", "4711"].concat();
    let input = temp(
        "docker-user.txt",
        &format!(
            "runtime docker\ncap_net_admin present\n\
             v4 -A DOCKER-USER -m comment --comment {secret} -j RETURN\n\
             v6 -A DOCKER-USER -j DROP\nconntrack max 65536 count 10\n"
        ),
    );
    let (mut provider, text, frames) = run(json!({"module": "docker-user", "input_path": input}));
    let (evidence, findings, coverage) = committed(&frames);
    assert_eq!(evidence, 1);
    assert!(findings >= 1, "{text}");
    assert_eq!(
        status_of(&coverage, "module:docker-user"),
        CoverageStatus::Fail
    );
    for marker in [secret.as_str(), "ServeMarker", "DOCKER-USER"] {
        assert!(!text.contains(marker), "{text}");
    }
    assert_eq!(provider.exit_code(), Some(0));
}

#[test]
fn every_file_module_runs_from_a_local_file() {
    let backups = temp(
        "backups.txt",
        &format!("restic 0 1 1 {} no_data\n", "a".repeat(64)),
    );
    let trivy = temp("trivy.json", r#"{"SchemaVersion":2,"Results":[]}"#);
    let lines = temp("empty-evidence.txt", "");
    for parameters in [
        json!({"module": "backups", "input_path": backups}),
        json!({"module": "vulnerabilities", "report_path": trivy}),
        json!({"module": "baseline", "input_path": lines}),
        json!({"module": "active-directory", "input_path": lines}),
        json!({"module": "osquery", "input_path": lines}),
    ] {
        let (mut provider, text, frames) = run(parameters.clone());
        let (evidence, _, coverage) = committed(&frames);
        assert_eq!(evidence, 1, "{parameters}: {text}");
        assert!(
            coverage
                .iter()
                .any(|(_, status)| *status != CoverageStatus::Pass),
            "{parameters}: {text}"
        );
        assert_eq!(provider.exit_code(), Some(0), "{parameters}");
    }
}

#[test]
fn bad_parameters_fail_closed_without_echoing_them() {
    let marker = "PathMarker4711";
    let big = temp("big.txt", &"ref x\n".repeat(5000));
    for (parameters, code) in [
        (json!({}), "unsupported-module"),
        (json!({"module": "shell"}), "unsupported-module"),
        (
            json!({"module": "docker-user", "tool": "/bin/sh"}),
            "invalid-parameters",
        ),
        (json!({"module": "docker-user"}), "invalid-parameters"),
        (
            json!({"module": "docker-user", "input_path": "relative.txt"}),
            "invalid-parameters",
        ),
        (
            json!({"module": "docker-user", "input_path": format!("/nonexistent/{marker}")}),
            "invalid-input",
        ),
        (
            json!({"module": "docker-user", "input_path": "/dev/zero"}),
            "invalid-input",
        ),
        (
            json!({"module": "docker-user", "input_path": big}),
            "invalid-input",
        ),
    ] {
        let (mut provider, text, frames) = run(parameters.clone());
        match frames.last() {
            Some(Message::Error(error)) => assert_eq!(error.code, code, "{parameters}"),
            other => panic!("{parameters}: {other:?}"),
        }
        assert!(!text.contains(marker), "{text}");
        assert_eq!(provider.exit_code(), Some(1));
    }
}

#[test]
fn a_ping_before_the_run_is_answered() {
    let mut provider = Provider::start();
    provider.send(&hello());
    assert!(matches!(provider.next(), Some((_, Message::Welcome(_)))));
    provider.send(&json!({
        "schema_version": "1.0.0", "type": "ping", "run_id": RUN, "span_id": SPAN,
        "source": "host", "seq": 1
    }));
    let Some((_, Message::Pong(pong))) = provider.next() else {
        panic!("expected pong");
    };
    assert_eq!((pong.seq, pong.ping_seq), (0, 1));
    let mut start = run_start(json!({"module": "self-test"}));
    start["seq"] = 2.into();
    provider.send(&start);
    let (_, frames) = provider.finish();
    committed(&frames);
}

/// A host that reads the welcome and nothing after it cannot hold the agent
/// past the deadline of the job.
#[test]
fn the_deadline_ends_a_job_whose_host_stopped_reading() {
    use std::io::Read;
    use std::time::{Duration, Instant};

    let (mut reader, writer) = std::io::pipe().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_outpost-agent"))
        .args(["serve", "--stdio"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(writer.try_clone().unwrap())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{}", hello()).unwrap();
    // Byte by byte, so that nothing after the welcome is consumed.
    let mut byte = [0];
    while byte != *b"\n" {
        reader.read_exact(&mut byte).unwrap();
    }
    let mut filler = writer;
    // Blocks once the pipe is full and ends when the reader is dropped.
    std::thread::spawn(move || {
        let _ = filler.write_all(&vec![b' '; 4 << 20]);
    });
    std::thread::sleep(Duration::from_millis(300));
    let mut run_start = run_start(json!({"module": "self-test"}));
    run_start["deadline_utc"] = utc(2).into();
    writeln!(stdin, "{run_start}").unwrap();

    let started = Instant::now();
    let mut status = None;
    while status.is_none() && started.elapsed() < Duration::from_millis(4000) {
        status = child.try_wait().unwrap();
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(status.and_then(|status| status.code()), Some(1));
}
