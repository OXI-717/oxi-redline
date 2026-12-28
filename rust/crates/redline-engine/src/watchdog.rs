//! Supervisor of `redline-engine proxy` and the kill-switch client.
//!
//! Any proxy exit, hang or missing health answer is a fail-closed abort: the
//! kill-switch is sent at once, the supervised process tree is stopped within
//! the configured deadline and the watchdog exits non-zero. There are no
//! retries.

mod tree;

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use redline_core::contracts::TargetManifest;
use serde::Serialize;

use crate::proxy::control::{ping_control, send_kill};
use crate::scope_gate::TargetGate;
use tree::ProcessTree;

/// How often the list of descendants is refreshed while the proxy is healthy.
const TREE_REFRESH: Duration = Duration::from_millis(500);
/// Longest single sleep, so a termination signal is seen quickly.
const SLEEP_STEP: Duration = Duration::from_millis(20);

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
    /// Whether every supervised process was seen dead after the abort.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes_stopped: Option<bool>,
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
            processes_stopped: None,
        }
    }
}

/// Runs the watchdog until the proxy stops or fails. `Err` is a usage error.
pub fn run_watchdog(config: &WatchdogConfig) -> Result<WatchdogOutcome, String> {
    run_watchdog_until(config, &AtomicBool::new(false))
}

/// [`run_watchdog`] that also stops the supervised tree once `terminate` is
/// set. The caller sets it when the watchdog itself is asked to exit.
pub fn run_watchdog_until(
    config: &WatchdogConfig,
    terminate: &AtomicBool,
) -> Result<WatchdogOutcome, String> {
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
    if config
        .pid
        .is_some_and(|pid| pid <= 1 || pid == std::process::id())
    {
        return Err("--pid must name another process, never init".to_owned());
    }

    let start = Instant::now();
    let mut child = if let Some(program) = &config.supervise_program {
        Some(
            Command::new(program)
                .args(&config.supervise_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .map_err(|error| format!("cannot start the supervised program: {error}"))?,
        )
    } else {
        None
    };
    let root = child.as_ref().map(Child::id).or(config.pid);
    let mut tree = ProcessTree::new(root.unwrap_or_default());

    let (reason, missed) = watch_proxy(config, terminate, &mut child, &mut tree);

    let _ = send_kill(&config.control_socket, Duration::from_millis(200));
    let stopped = tree.stop(Duration::from_millis(u64::from(config.stop_within_ms)));
    // Reap the direct child. Never block: one that survived SIGKILL stays.
    if let Some(child) = child.as_mut() {
        let _ = child.try_wait();
    }
    let reason = if stopped {
        reason
    } else {
        format!("{reason}; supervised processes could not be confirmed stopped")
    };
    let mut outcome =
        WatchdogOutcome::new(config, true, "aborted", reason, missed, start.elapsed());
    outcome.processes_stopped = Some(stopped);
    Ok(outcome)
}

/// Returns why the run has to be aborted and how many health checks were missed.
fn watch_proxy(
    config: &WatchdogConfig,
    terminate: &AtomicBool,
    child: &mut Option<Child>,
    tree: &mut ProcessTree,
) -> (String, u32) {
    let signalled = || "the watchdog was asked to terminate".to_owned();

    // Wait for the proxy control socket to answer before health checks begin.
    let ready_deadline =
        Instant::now() + Duration::from_millis(u64::from(config.stop_within_ms) * 10);
    let mut refreshed = Instant::now();
    loop {
        if terminate.load(Ordering::SeqCst) {
            return (signalled(), 0);
        }
        if let Some(exit) = check_exit(child, tree) {
            return (format!("proxy exited before ready ({exit})"), 0);
        }
        if ping_control(&config.control_socket, Duration::from_millis(200)).is_ok() {
            break;
        }
        if Instant::now() >= ready_deadline {
            return ("proxy control socket did not become ready".to_owned(), 0);
        }
        if refreshed.elapsed() >= TREE_REFRESH {
            tree.refresh();
            refreshed = Instant::now();
        }
        std::thread::sleep(SLEEP_STEP);
    }

    let mut missed = 0u32;
    let interval = Duration::from_millis(u64::from(config.health_interval_ms));
    let ping_timeout = Duration::from_millis(u64::from(config.health_interval_ms).clamp(50, 500));
    tree.refresh();
    refreshed = Instant::now();
    loop {
        let next_check = Instant::now() + interval;
        while Instant::now() < next_check {
            if terminate.load(Ordering::SeqCst) {
                return (signalled(), missed);
            }
            std::thread::sleep(
                next_check
                    .saturating_duration_since(Instant::now())
                    .min(SLEEP_STEP),
            );
        }
        if refreshed.elapsed() >= TREE_REFRESH {
            tree.refresh();
            refreshed = Instant::now();
        }
        if let Some(exit) = check_exit(child, tree) {
            return (format!("proxy exited ({exit})"), missed);
        }
        match ping_control(&config.control_socket, ping_timeout) {
            Ok(response) if response.state == "running" => missed = 0,
            Ok(response) => {
                return (
                    format!("proxy reported state {}", response.state),
                    missed + 1,
                );
            }
            Err(_) => {
                missed += 1;
                if missed >= config.max_misses {
                    return ("proxy missed the health checks".to_owned(), missed);
                }
            }
        }
    }
}

fn check_exit(child: &mut Option<Child>, tree: &ProcessTree) -> Option<String> {
    if let Some(child) = child {
        return match child.try_wait() {
            Ok(Some(status)) => Some(status.to_string()),
            Ok(None) => None,
            Err(error) => Some(error.to_string()),
        };
    }
    (!tree.root_alive()).then(|| "process is gone".to_owned())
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
        // The reply goes out before the sockets are torn down.
        let deadline = Instant::now() + Duration::from_secs(2);
        while !state.is_aborted() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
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
            // Late enough for the first ping on a loaded machine.
            std::thread::sleep(Duration::from_millis(1_000));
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
        assert!(start.elapsed() < Duration::from_millis(5_000));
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

    fn scratch_file(label: &str) -> PathBuf {
        temp_socket().with_extension(label)
    }

    /// The pid a script wrote, once it is there.
    fn written_pid(path: &std::path::Path) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = std::fs::read_to_string(path)
                && let Ok(pid) = text.trim().parse()
            {
                return pid;
            }
            assert!(Instant::now() < deadline, "no pid in {}", path.display());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn supervise_shell(script: String) -> WatchdogConfig {
        let mut config = config(temp_socket());
        config.supervise_program = Some(PathBuf::from("/bin/sh"));
        config.supervise_args = vec!["-c".to_owned(), script];
        config.stop_within_ms = 500;
        config
    }

    /// B8: the grandchild ignores SIGTERM and outlives its parent unless the
    /// whole tree is killed.
    #[test]
    fn a_grandchild_that_ignores_sigterm_is_killed() {
        let pid_file = scratch_file("pid");
        let outcome = run_watchdog(&supervise_shell(format!(
            "sh -c 'trap \"\" TERM; echo $$ > {}; while :; do sleep 1; done' & wait",
            pid_file.display()
        )))
        .unwrap();
        assert!(outcome.aborted);
        assert_eq!(outcome.processes_stopped, Some(true), "{}", outcome.reason);
        assert!(!tree::is_running(written_pid(&pid_file)));
        let _ = std::fs::remove_file(&pid_file);
    }

    /// B8: a grandchild in a session of its own left the process group.
    #[test]
    fn a_grandchild_outside_the_process_group_is_killed() {
        let pid_file = scratch_file("pid");
        let outcome = run_watchdog(&supervise_shell(format!(
            "setsid sh -c 'echo $$ > {}; exec sleep 30' & wait",
            pid_file.display()
        )))
        .unwrap();
        assert_eq!(outcome.processes_stopped, Some(true), "{}", outcome.reason);
        assert!(!tree::is_running(written_pid(&pid_file)));
        let _ = std::fs::remove_file(&pid_file);
    }

    /// B8: `--pid` used to report an abort and leave the process running.
    #[test]
    fn a_watched_pid_is_stopped_even_without_a_control_socket() {
        let mut watched = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; while :; do sleep 1; done"])
            .spawn()
            .unwrap();
        let mut config = config(temp_socket());
        config.supervise_program = None;
        config.pid = Some(watched.id());
        config.stop_within_ms = 500;
        let outcome = run_watchdog(&config).unwrap();
        assert!(outcome.aborted);
        assert_eq!(outcome.processes_stopped, Some(true), "{}", outcome.reason);
        assert!(
            watched.try_wait().unwrap().is_some(),
            "watched pid is alive"
        );
    }

    #[test]
    fn a_termination_request_stops_the_tree() {
        let pid_file = scratch_file("pid");
        let config = supervise_shell(format!("echo $$ > {}; exec sleep 30", pid_file.display()));
        let terminate = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&terminate);
        let watched = pid_file.clone();
        std::thread::spawn(move || {
            written_pid(&watched);
            flag.store(true, Ordering::SeqCst);
        });
        let outcome = run_watchdog_until(&config, &terminate).unwrap();
        assert!(outcome.reason.contains("terminate"), "{}", outcome.reason);
        assert!(!tree::is_running(written_pid(&pid_file)));
        let _ = std::fs::remove_file(&pid_file);
    }

    #[test]
    fn init_and_the_watchdog_itself_are_never_targets() {
        for pid in [0, 1, std::process::id()] {
            let mut config = config(temp_socket());
            config.supervise_program = None;
            config.pid = Some(pid);
            assert!(run_watchdog(&config).is_err(), "pid {pid}");
        }
    }
}
