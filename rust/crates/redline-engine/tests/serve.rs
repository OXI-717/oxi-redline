//! `serve --stdio`, `proxy --health-listen` and `proxy --unix-socket` of the
//! real binary. Nothing here sends a packet to a target.

#![allow(clippy::unwrap_used)] // Helpers of tests may panic, too.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use redline_core::Contract;
use redline_core::contracts::{CommitOutcome, CoverageStatus, Message};
use redline_core::time::format_utc;
use serde_json::{Value, json};

const ENGINE: &str = env!("CARGO_BIN_EXE_redline-engine");
const RUN: &str = "run_0000serve";
const SPAN: &str = "00f067aa0ba902b7";

fn utc(offset: i64) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    format_utc(i64::try_from(now.as_secs()).unwrap() + offset)
}

fn manifest() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../schemas/v1/fixtures/target-manifest.valid.local-lab-load.json");
    let mut manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    manifest["window_utc"]["start"] = utc(-60).into();
    manifest["window_utc"]["end"] = utc(600).into();
    manifest["ownership_proof"]["approved_at"] = utc(-120).into();
    manifest
}

fn hello() -> Value {
    json!({
        "schema_version": "1.0.0", "type": "hello", "run_id": RUN, "span_id": SPAN,
        "source": "host", "seq": 0, "host": {"name": "test-host", "version": "0.1.0"},
        "supported_schema_versions": ["1.0.0"], "required_capabilities": ["handshake"],
        "max_line_bytes": 1_048_576
    })
}

fn run_start(manifest: Value, parameters: Value) -> Value {
    json!({
        "schema_version": "1.0.0", "type": "run_start", "run_id": RUN, "span_id": SPAN,
        "source": "host", "seq": 1, "target_manifest": manifest, "level": "L2",
        "resume_token": null, "resume_from_seq": 7, "deadline_utc": utc(60),
        "parameters": parameters
    })
}

fn ping(seq: u64) -> Value {
    json!({
        "schema_version": "1.0.0", "type": "ping", "run_id": RUN, "span_id": SPAN,
        "source": "host", "seq": seq
    })
}

struct Provider {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Provider {
    fn start() -> Self {
        let mut child = Command::new(ENGINE)
            .args(["serve", "--stdio"])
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

    fn next(&mut self) -> Option<Message> {
        let mut line = String::new();
        if self.stdout.read_line(&mut line).unwrap() == 0 {
            return None;
        }
        Some(Message::from_json(line.trim_end()).unwrap_or_else(|error| {
            panic!("invalid frame: {error}: {line}");
        }))
    }

    /// Reads until the commit or a fatal error, or until the stream ends.
    fn finish(&mut self) -> Vec<Message> {
        let mut frames = Vec::new();
        while let Some(frame) = self.next() {
            let last = matches!(frame, Message::Commit(_))
                || matches!(&frame, Message::Error(error) if error.fatal);
            frames.push(frame);
            if last {
                break;
            }
        }
        frames
    }

    fn exit_code(&mut self) -> Option<i32> {
        self.stdin = None;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the provider did not exit");
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn started(manifest: Value, parameters: Value) -> Provider {
    let mut provider = Provider::start();
    provider.send(&hello());
    let Some(Message::Welcome(welcome)) = provider.next() else {
        panic!("expected welcome");
    };
    assert_eq!(welcome.provider.name, "redline-engine");
    assert!(welcome.capabilities.len() >= 8);
    provider.send(&run_start(manifest, parameters));
    provider
}

fn seq_of(frame: &Message) -> u64 {
    serde_json::to_value(frame).unwrap()["seq"]
        .as_u64()
        .unwrap()
}

fn fatal_code(frames: &[Message]) -> &str {
    match frames.last() {
        Some(Message::Error(error)) if error.fatal => &error.code,
        other => panic!("expected a fatal error, got {other:?}"),
    }
}

#[test]
fn ownership_verify_reports_coverage_and_commits_exact_counts() {
    let mut provider = started(manifest(), json!({"action": "ownership_verify"}));
    let frames = provider.finish();
    for (index, frame) in frames.iter().enumerate() {
        assert_eq!(seq_of(frame), 8 + index as u64, "{frames:?}");
    }
    let evidence = frames
        .iter()
        .filter(|f| matches!(f, Message::OnEvidence(_)))
        .count();
    let coverage: Vec<_> = frames
        .iter()
        .filter_map(|f| match f {
            Message::OnCoverage(c) => Some(&c.coverage),
            _ => None,
        })
        .collect();
    assert_eq!(evidence, 1);
    assert!(!coverage.is_empty());
    // A lab needs no ownership check, so nothing was verified: never a pass.
    assert!(coverage.iter().all(|c| c.status == CoverageStatus::NoData));
    let Some(Message::Commit(commit)) = frames.last() else {
        panic!("{frames:?}");
    };
    assert_eq!(commit.outcome, CommitOutcome::Completed);
    assert_eq!(commit.counts.evidence, 1);
    assert_eq!(commit.counts.findings, 0);
    assert_eq!(commit.counts.coverage, coverage.len() as u64);
    assert_eq!(provider.exit_code(), Some(0));
}

#[test]
fn unknown_and_missing_actions_fail_closed() {
    for parameters in [json!({"action": "scan_everything"}), json!({})] {
        let mut provider = started(manifest(), parameters);
        let frames = provider.finish();
        assert_eq!(fatal_code(&frames), "unsupported-action");
        assert_eq!(seq_of(&frames[0]), 8);
        assert_eq!(provider.exit_code(), Some(1));
    }
}

#[test]
fn a_loopback_target_is_refused_by_the_released_binary() {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let port = target.local_addr().unwrap().port();
    let mut lab = manifest();
    // `ip6-localhost` is not caught by the manifest pattern; the gate must.
    lab["allowed_hosts"] = json!(["ip6-localhost"]);
    lab["allowed_ports"] = json!([port]);
    let mut provider = started(
        lab,
        json!({"action": "tls_probe", "host": "ip6-localhost", "port": port}),
    );
    let frames = provider.finish();
    assert!(
        !frames.iter().any(|f| matches!(f, Message::OnEvidence(_))),
        "{frames:?}"
    );
    match frames.last() {
        Some(Message::Error(error)) => assert_eq!(error.code, "scope-refused"),
        // A machine without that name in its hosts file reports no data.
        Some(Message::Commit(_)) => assert!(frames.iter().all(|f| !matches!(
            f,
            Message::OnCoverage(c) if c.coverage.status == CoverageStatus::Pass
        ))),
        other => panic!("{other:?}"),
    }
    assert!(target.accept().is_err(), "a connection reached loopback");
}

#[test]
fn refusals_before_any_traffic() {
    let refuse = |mutate: &dyn Fn(&mut Value), code: &str| {
        let mut provider = Provider::start();
        provider.send(&hello());
        assert!(matches!(provider.next(), Some(Message::Welcome(_))));
        let mut start = run_start(
            manifest(),
            json!({"action": "tls_probe", "host": "lab-web", "port": 8443}),
        );
        mutate(&mut start);
        provider.send(&start);
        let frames = provider.finish();
        assert_eq!(fatal_code(&frames), code);
        assert_eq!(provider.exit_code(), Some(1));
    };
    refuse(&|s| s["deadline_utc"] = utc(-1).into(), "deadline-exceeded");
    refuse(
        &|s| s["parameters"]["host"] = "other.example.com".into(),
        "scope-refused",
    );
    refuse(&|s| s["parameters"]["port"] = 22.into(), "scope-refused");
    refuse(
        &|s| s["parameters"]["shell"] = "x".into(),
        "invalid-parameters",
    );
    refuse(
        &|s| {
            s["target_manifest"]["network_profile"] = "dast-passthrough".into();
            s["level"] = "L0".into();
        },
        "scope-refused",
    );
    refuse(
        &|s| {
            s["target_manifest"]["window_utc"]["start"] = utc(-600).into();
            s["target_manifest"]["window_utc"]["end"] = utc(-500).into();
        },
        "scope-refused",
    );
    refuse(&|s| s["level"] = "L4".into(), "invalid-run-start");
}

#[test]
fn an_incompatible_hello_is_refused() {
    let mut provider = Provider::start();
    let mut message = hello();
    message["required_capabilities"] = json!(["outpost-check"]);
    provider.send(&message);
    let frames = provider.finish();
    assert_eq!(fatal_code(&frames), "missing-capability");
    assert_eq!(provider.exit_code(), Some(1));
}

fn metrics_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            // Never healthy, never fatal: the run waits and sends no traffic.
            let _ = stream
                .write_all(b"HTTP/1.1 503 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        }
    });
    address
}

fn scenario(label: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("scenario-{label}-{}.yaml", std::process::id()));
    let text = format!(
        "host: lab-web\nport: 8443\nrequest_timeout_ms: 500\nduration_ms: 20000\n\
         window_ms: 200\nmodel: {{type: closed, expected_interval_ms: 10}}\n\
         watchdog:\n  target_metrics: {}\n  interval_ms: 100\n  timeout_ms: 90\n  \
         max_misses: 100\n  max_value: 10\n\
         scenarios:\n  - weight: 1\n    steps:\n      - method: GET\n        path: /item\n",
        metrics_server()
    );
    std::fs::write(&path, text).unwrap();
    path
}

fn waiting_load(label: &str, deadline: i64) -> Provider {
    let mut provider = Provider::start();
    provider.send(&hello());
    assert!(matches!(provider.next(), Some(Message::Welcome(_))));
    let mut start = run_start(
        manifest(),
        json!({"action": "load", "scenario_path": scenario(label), "virtual_users": 1}),
    );
    start["deadline_utc"] = utc(deadline).into();
    provider.send(&start);
    provider
}

fn assert_aborted(frames: &[Message]) {
    let Some(Message::Commit(commit)) = frames.last() else {
        panic!("{frames:?}");
    };
    assert_eq!(commit.outcome, CommitOutcome::Aborted);
    assert!(frames.iter().all(|f| !matches!(
        f,
        Message::OnCoverage(c) if c.coverage.status == CoverageStatus::Pass
    )));
}

#[test]
fn sigterm_stops_a_load_run_within_a_second() {
    let mut provider = waiting_load("term", 60);
    let Some(Message::OnProgress(_)) = provider.next() else {
        panic!("expected progress");
    };
    provider.send(&ping(2));
    loop {
        match provider.next() {
            Some(Message::Pong(pong)) => {
                assert_eq!(pong.ping_seq, 2);
                break;
            }
            Some(Message::OnMetric(_)) => {}
            other => panic!("{other:?}"),
        }
    }
    std::thread::sleep(Duration::from_millis(300));
    let at = Instant::now();
    assert!(
        Command::new("kill")
            .args(["-TERM", &provider.child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_aborted(&provider.finish());
    assert_eq!(provider.exit_code(), Some(0));
    assert!(at.elapsed() < Duration::from_secs(1), "{:?}", at.elapsed());
}

#[test]
fn a_deadline_aborts_a_load_run() {
    let at = Instant::now();
    let mut provider = waiting_load("deadline", 2);
    assert_aborted(&provider.finish());
    assert_eq!(provider.exit_code(), Some(0));
    assert!(at.elapsed() < Duration::from_secs(4), "{:?}", at.elapsed());
}

#[test]
fn a_host_that_goes_away_stops_the_run() {
    let mut provider = waiting_load("eof", 60);
    assert!(matches!(provider.next(), Some(Message::OnProgress(_))));
    let at = Instant::now();
    provider.stdin = None;
    assert!(provider.exit_code().is_some());
    assert!(at.elapsed() < Duration::from_millis(1500));
}

// ---- proxy --health-listen and --unix-socket ----

struct Proxy {
    child: Child,
    ready: Value,
    _stdout: BufReader<ChildStdout>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn manifest_file(label: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("serve-{label}-{}.json", std::process::id()));
    std::fs::write(&path, manifest().to_string()).unwrap();
    path
}

fn proxy(label: &str, extra: &[&str]) -> Proxy {
    let mut child = Command::new(ENGINE)
        .args(["proxy", "--profile", "load", "--manifest"])
        .arg(manifest_file(label))
        .args(extra)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let ready = serde_json::from_str(&line).unwrap_or(Value::Null);
    Proxy {
        child,
        ready,
        _stdout: stdout,
    }
}

fn answer(mut stream: impl Read + Write, request: &str) -> String {
    stream.write_all(request.as_bytes()).unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    reply
}

fn terminate(proxy: &mut Proxy) {
    assert!(
        Command::new("kill")
            .args(["-TERM", &proxy.child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert!(proxy.child.wait().unwrap().success());
}

#[test]
fn the_health_listener_answers_and_closes_with_the_proxy() {
    let mut running = proxy("health", &["--health-listen", "127.0.0.1:0"]);
    assert_eq!(running.ready["state"], "ready", "{}", running.ready);
    let address: SocketAddr = running.ready["health_listen"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let get = |request: &str| answer(TcpStream::connect(address).unwrap(), request);
    let healthy = get("GET /health HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(healthy.starts_with("HTTP/1.1 200 "), "{healthy}");
    assert!(
        healthy.ends_with(r#"{"ok":true,"profile":"load"}"#),
        "{healthy}"
    );
    let method = get("POST /health HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
    assert!(method.starts_with("HTTP/1.1 405 "), "{method}");
    let path = get("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(path.starts_with("HTTP/1.1 404 "), "{path}");
    terminate(&mut running);
    assert!(TcpStream::connect(address).is_err());
}

#[test]
fn a_health_listener_off_loopback_is_refused_before_the_start() {
    let running = proxy("health-public", &["--health-listen", "0.0.0.0:0"]);
    assert_eq!(running.ready["state"], "rejected", "{}", running.ready);
}

#[test]
fn the_unix_socket_applies_the_same_gate_and_is_cleaned_up() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let directory = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(directory.path()).unwrap();
    // Whatever the umask, the socket directory is writable by its owner only.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("proxy.sock");
    let mut running = proxy("unix", &["--unix-socket", path.to_str().unwrap()]);
    assert_eq!(running.ready["state"], "ready", "{}", running.ready);
    assert_eq!(running.ready["unix_socket"], path.to_str().unwrap());
    assert_eq!(
        std::fs::symlink_metadata(&path).unwrap().mode() & 0o777,
        0o600
    );
    let reply = answer(
        UnixStream::connect(&path).unwrap(),
        "CONNECT blocked.example.com:443 HTTP/1.1\r\nHost: blocked.example.com:443\r\n\r\n",
    );
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    // A live socket is never taken over.
    let second = proxy("unix-second", &["--unix-socket", path.to_str().unwrap()]);
    assert_eq!(second.ready["state"], "rejected", "{}", second.ready);
    drop(second);
    terminate(&mut running);
    assert!(!path.exists(), "the socket was left behind");

    // A symlink, a plain file and a directory others may write are refused.
    let victim = root.join("victim");
    std::fs::write(&victim, "data").unwrap();
    std::os::unix::fs::symlink(&victim, &path).unwrap();
    let shared = root.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let linked = root.join("linked");
    std::os::unix::fs::symlink(&root, &linked).unwrap();
    for (label, socket) in [
        ("symlink", path.clone()),
        ("file", victim.clone()),
        ("shared", shared.join("proxy.sock")),
        ("linked-parent", linked.join("other.sock")),
        ("relative", PathBuf::from("proxy.sock")),
    ] {
        let refused = proxy(label, &["--unix-socket", socket.to_str().unwrap()]);
        assert_eq!(refused.ready["state"], "rejected", "{label}");
    }
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "data");
}

/// A provider whose stdout pipe is full once `read_lines` frames were read, as
/// with a host that stopped reading.
fn deaf_after(read_lines: usize, first: &Value) -> (std::process::Child, std::io::PipeReader) {
    let (mut reader, writer) = std::io::pipe().unwrap();
    let mut child = Command::new(ENGINE)
        .args(["serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(writer.try_clone().unwrap())
        .spawn()
        .unwrap();
    if read_lines > 0 {
        writeln!(child.stdin.as_mut().unwrap(), "{first}").unwrap();
    }
    // Byte by byte, so that nothing after these lines is consumed.
    for _ in 0..read_lines {
        let mut byte = [0];
        while byte != *b"\n" {
            reader.read_exact(&mut byte).unwrap();
        }
    }
    let mut filler = writer;
    // Blocks once the pipe is full and ends when the reader is dropped.
    std::thread::spawn(move || {
        let _ = filler.write_all(&vec![b' '; 4 << 20]);
    });
    std::thread::sleep(Duration::from_millis(300));
    if read_lines == 0 {
        writeln!(child.stdin.as_mut().unwrap(), "{first}").unwrap();
    }
    (child, reader)
}

/// The job of a host that reads the welcome and nothing after it. Its stdin
/// stays open.
fn deaf(job: &Value) -> (std::process::Child, std::io::PipeReader) {
    let (mut child, reader) = deaf_after(1, &hello());
    writeln!(child.stdin.as_mut().unwrap(), "{job}").unwrap();
    (child, reader)
}

fn job(parameters: Value, deadline: i64) -> Value {
    let mut job = run_start(manifest(), parameters);
    job["deadline_utc"] = utc(deadline).into();
    job
}

fn exits_within(child: &mut std::process::Child, limit: Duration) -> Option<i32> {
    let started = Instant::now();
    while started.elapsed() < limit {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

#[test]
fn a_signal_ends_a_run_whose_host_stopped_reading() {
    // A run in progress, and a refusal that is written after the run.
    for action in ["ownership_verify", "scan_everything"] {
        let (mut child, _reader) = deaf(&job(json!({ "action": action }), 60));
        std::thread::sleep(Duration::from_millis(500));
        assert!(child.try_wait().unwrap().is_none(), "{action}");
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap()),
            nix::sys::signal::Signal::SIGTERM,
        )
        .unwrap();
        let code = exits_within(&mut child, Duration::from_millis(1500));
        assert_eq!(code, Some(1), "{action}");
    }
}

#[test]
fn the_deadline_ends_a_run_whose_host_stopped_reading() {
    for action in ["ownership_verify", "scan_everything"] {
        let (mut child, _reader) = deaf(&job(json!({ "action": action }), 2));
        let code = exits_within(&mut child, Duration::from_millis(4000));
        assert_eq!(code, Some(1), "{action}");
    }
}

/// A refusal that comes before any timer of the run is bounded on its own.
#[test]
fn an_early_refusal_ends_although_the_host_stopped_reading() {
    let action = json!({"action": "ownership_verify"});
    let mut closed_window = job(action.clone(), 60);
    closed_window["target_manifest"]["window_utc"]["end"] = utc(-30).into();
    let mut invalid = job(action.clone(), 60);
    invalid["level"] = "L4".into();
    for (case, job) in [
        ("window", closed_window),
        ("deadline", job(action, -5)),
        ("run-start", invalid),
    ] {
        let (mut child, _reader) = deaf(&job);
        let code = exits_within(&mut child, Duration::from_millis(3000));
        assert_eq!(code, Some(1), "{case}");
    }
    // The refusal of the handshake takes the place of the welcome.
    let mut incompatible = hello();
    incompatible["required_capabilities"] = json!(["outpost-check"]);
    let (mut child, _reader) = deaf_after(0, &incompatible);
    let code = exits_within(&mut child, Duration::from_millis(3000));
    assert_eq!(code, Some(1), "handshake");
}

#[test]
fn a_violation_during_a_stuck_write_ends_the_run() {
    let (mut child, _reader) = deaf(&job(json!({"action": "ownership_verify"}), 60));
    std::thread::sleep(Duration::from_millis(500));
    writeln!(child.stdin.as_mut().unwrap(), "{}", hello()).unwrap();
    let code = exits_within(&mut child, Duration::from_millis(3000));
    assert_eq!(code, Some(1));
}
