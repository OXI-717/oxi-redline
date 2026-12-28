//! Supervisor of `redline-engine proxy` and the kill-switch client.
//!
//! Any proxy exit, hang or missing health answer is a fail-closed abort: the
//! kill-switch is sent at once, the supervised process is stopped within the
//! configured deadline and the watchdog exits non-zero. There are no retries.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use redline_core::contracts::TargetManifest;
use serde::Serialize;

use crate::proxy::control::{ping_control, send_kill};
use crate::scope_gate::TargetGate;

#[derive(Clone, Debug)]
pub struct WatchdogConfig {
    pub manifest: TargetManifest,
    pub control_socket: PathBuf,
    pub supervise_program: Option<PathBuf>,
    pub supervise_args: Vec<String>,
    pub pid: Option<u32>,
    pub stop_within_ms: u32,
    pub max_misses: u32,
    pub health_interval_ms: u32,
    pub send_kill: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct WatchdogOutcome {
    pub schema_version: &'static str,
    pub component: &'static str,
    pub version: &'static str,
    pub command: &'static str,
    pub state: &'static str,
    pub target_id: String,
    pub aborted: bool,
    pub reason: String,
    pub missed_checks: u32,
    pub elapsed_ms: u64,
    pub stop_within_ms: u32,
    pub max_misses: u32,
}

impl WatchdogOutcome {
    fn new(
        config: &WatchdogConfig,
        aborted: bool,
        state: &'static str,
        reason: String,
        missed_checks: u32,
        elapsed: Duration,
    ) -> Self {
        Self {
            schema_version: redline_core::SCHEMA_VERSION,
            component: "redline-engine",
            version: env!("CARGO_PKG_VERSION"),
            command: "watchdog",
            state,
            target_id: config.manifest.target_id.clone(),
            aborted,
            reason,
            missed_checks,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            stop_within_ms: config.stop_within_ms,
            max_misses: config.max_misses,
        }
    }
}

/// Runs the watchdog until the proxy stops or fails. `Err` is a usage error.
pub fn run_watchdog(config: &WatchdogConfig) -> Result<WatchdogOutcome, String> {
    TargetGate::new(config.manifest.clone()).map_err(|error| error.to_string())?;
    if config.stop_within_ms < 100 || config.stop_within_ms > 1_000 {
        return Err("stop_within_ms must be between 100 and 1000".to_owned());
    }
    if config.max_misses == 0 || config.max_misses > 100 {
        return Err("max_misses must be between 1 and 100".to_owned());
    }
    if config.health_interval_ms == 0 || config.health_interval_ms > 1_000 {
        return Err("health_interval_ms must be between 1 and 1000".to_owned());
    }
    if config.send_kill {
        let start = Instant::now();
        send_kill(
            &config.control_socket,
            Duration::from_millis(u64::from(config.stop_within_ms)),
        )
        .map_err(|error| format!("kill-switch failed: {error}"))?;
        return Ok(WatchdogOutcome::new(
            config,
            true,
            "kill-sent",
            "kill-switch sent".to_owned(),
            0,
            start.elapsed(),
        ));
    }
    if config.supervise_program.is_none() && config.pid.is_none() {
        return Err("watchdog needs --supervise-program or --pid".to_owned());
    }
    if config.supervise_program.is_some() && config.pid.is_some() {
        return Err("use either --supervise-program or --pid".to_owned());
    }

    let start = Instant::now();
    let mut child = if let Some(program) = &config.supervise_program {
        Some(
            Command::new(program)
                .args(&config.supervise_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|error| format!("cannot start the supervised program: {error}"))?,
        )
    } else {
        None
    };

    // Wait for the proxy control socket to answer before health checks begin.
    let ready_deadline =
        Instant::now() + Duration::from_millis(u64::from(config.stop_within_ms) * 10);
    loop {
        if let Some(exit) = check_exit(&mut child, config.pid) {
            let reason = format!("proxy exited before ready ({exit})");
            abort(
                config,
                &mut child,
                Duration::from_millis(u64::from(config.stop_within_ms)),
                &reason,
                0,
                start,
            );
            return Ok(WatchdogOutcome::new(
                config,
                true,
                "aborted",
                reason,
                0,
                start.elapsed(),
            ));
        }
        if ping_control(&config.control_socket, Duration::from_millis(200)).is_ok() {
            break;
        }
        if Instant::now() >= ready_deadline {
            let reason = "proxy control socket did not become ready".to_owned();
            abort(
                config,
                &mut child,
                Duration::from_millis(u64::from(config.stop_within_ms)),
                &reason,
                0,
                start,
            );
            return Ok(WatchdogOutcome::new(
                config,
                true,
                "aborted",
                reason,
                0,
                start.elapsed(),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut missed = 0u32;
    let interval = Duration::from_millis(u64::from(config.health_interval_ms));
    let ping_timeout = Duration::from_millis(u64::from(config.health_interval_ms).clamp(50, 500));
    loop {
        std::thread::sleep(interval);
        if let Some(exit) = check_exit(&mut child, config.pid) {
            let reason = format!("proxy exited ({exit})");
            abort(
                config,
                &mut child,
                Duration::from_millis(u64::from(config.stop_within_ms)),
                &reason,
                missed,
                start,
            );
            return Ok(WatchdogOutcome::new(
                config,
                true,
                "aborted",
                reason,
                missed,
                start.elapsed(),
            ));
        }
        match ping_control(&config.control_socket, ping_timeout) {
            Ok(response) if response.state == "running" => {
                missed = 0;
            }
            Ok(response) => {
                let reason = format!("proxy reported state {}", response.state);
                abort(
                    config,
                    &mut child,
                    Duration::from_millis(u64::from(config.stop_within_ms)),
                    &reason,
                    missed + 1,
                    start,
                );
                return Ok(WatchdogOutcome::new(
                    config,
                    true,
                    "aborted",
                    reason,
                    missed + 1,
                    start.elapsed(),
                ));
            }
            Err(_) => {
                missed += 1;
                if missed >= config.max_misses {
                    let reason = "proxy missed the health checks".to_owned();
                    abort(
                        config,
                        &mut child,
                        Duration::from_millis(u64::from(config.stop_within_ms)),
                        &reason,
                        missed,
                        start,
                    );
                    return Ok(WatchdogOutcome::new(
                        config,
                        true,
                        "aborted",
                        reason,
                        missed,
                        start.elapsed(),
                    ));
                }
            }
        }
    }
}

fn check_exit(child: &mut Option<Child>, pid: Option<u32>) -> Option<String> {
    if let Some(child) = child {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.to_string()),
            Ok(None) => return None,
            Err(error) => return Some(error.to_string()),
        }
    }
    if let Some(pid) = pid
        && !std::path::Path::new(&format!("/proc/{pid}")).exists()
    {
        return Some("process is gone".to_owned());
    }
    None
}

fn abort(
    config: &WatchdogConfig,
    child: &mut Option<Child>,
    deadline: Duration,
    _reason: &str,
    _missed: u32,
    _start: Instant,
) {
    let _ = send_kill(&config.control_socket, Duration::from_millis(200));
    let Some(child) = child else {
        return;
    };
    let stop_deadline = Instant::now() + deadline;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(_) => break,
        }
        if Instant::now() >= stop_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use redline_core::Contract;
    use std::sync::Arc;
    use tokio::sync::watch;

    fn manifest() -> TargetManifest {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../schemas/v1/fixtures/target-manifest.valid.local-lab-load.json"),
        )
        .unwrap();
        TargetManifest::from_json(&text).unwrap()
    }

    fn temp_socket() -> PathBuf {
        let base = if std::path::Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        base.join(format!(
            "rl-wd-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn config(control: PathBuf) -> WatchdogConfig {
        WatchdogConfig {
            manifest: manifest(),
            control_socket: control,
            supervise_program: Some(PathBuf::from("sleep")),
            supervise_args: vec!["30".to_owned()],
            pid: None,
            stop_within_ms: 300,
            max_misses: 2,
            health_interval_ms: 50,
            send_kill: false,
        }
    }

    #[test]
    fn a_dead_proxy_aborts_within_the_deadline() {
        let socket = temp_socket();
        let config = config(socket.clone());
        let start = Instant::now();
        let outcome = run_watchdog(&config).unwrap();
        assert!(outcome.aborted);
        assert_eq!(outcome.state, "aborted");
        assert!(
            outcome.reason.contains("control socket"),
            "{}",
            outcome.reason
        );
        // Ready deadline is ten times stop_within_ms; the child must be gone.
        assert!(start.elapsed() < Duration::from_millis(4_000));
        assert!(!socket.exists());
    }

    #[test]
    fn kill_switch_is_sent_to_a_live_control_socket() {
        let socket = temp_socket();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let _guard = runtime.enter();
        let listener = crate::proxy::control::bind_control(&socket).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = crate::proxy::control::ControlState::new(shutdown_tx);
        let server_state = Arc::clone(&state);
        let handle = runtime.spawn(crate::proxy::control::serve_control(
            listener,
            server_state,
            shutdown_rx,
        ));
        drop(_guard);
        let mut config = config(socket.clone());
        config.send_kill = true;
        let outcome = run_watchdog(&config).unwrap();
        assert!(outcome.aborted);
        assert_eq!(outcome.state, "kill-sent");
        assert!(state.is_aborted());
        runtime.block_on(async {
            let _ = handle.await;
        });
        let _ = std::fs::remove_file(&socket);
    }

    #[test]
    fn health_failure_stops_the_supervised_process() {
        let socket = temp_socket();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let _guard = runtime.enter();
        let listener = crate::proxy::control::bind_control(&socket).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = crate::proxy::control::ControlState::new(shutdown_tx);
        let server_state = Arc::clone(&state);
        let handle = runtime.spawn(crate::proxy::control::serve_control(
            listener,
            server_state,
            shutdown_rx,
        ));
        drop(_guard);
        let killer = Arc::clone(&state);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            killer.kill("test");
        });
        let config = config(socket.clone());
        let start = Instant::now();
        let outcome = run_watchdog(&config).unwrap();
        assert!(outcome.aborted);
        assert!(
            outcome.reason.contains("aborted") || outcome.reason.contains("health"),
            "{}",
            outcome.reason
        );
        assert!(start.elapsed() < Duration::from_millis(2_000));
        runtime.block_on(async {
            let _ = handle.await;
        });
        let _ = std::fs::remove_file(&socket);
    }

    #[test]
    fn watchdog_rejects_incomplete_configuration() {
        let mut config = config(temp_socket());
        config.supervise_program = None;
        assert!(run_watchdog(&config).is_err());
        config.send_kill = true;
        assert!(run_watchdog(&config).is_err());
    }
}
