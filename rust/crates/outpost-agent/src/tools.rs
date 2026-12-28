//! Runs an external read-only tool by absolute path and argument list.
//!
//! There is no shell, stdin is closed, stderr is discarded and stdout is
//! bounded. When the deadline passes — including when a descendant keeps the
//! pipe open — the run is reported as a timeout.
//!
//! On Unix the tool runs in its own process group and the whole group is
//! killed. On Windows only the direct child is killed: there is no Job Object
//! here, so processes started by the tool may outlive the timeout.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant};

/// Small probes and short tool answers.
pub const MAX_TOOL_OUTPUT: usize = 64 * 1024;
/// Reports of medium-sized auditors (HardeningKitty, Lynis, backup tools).
pub const MAX_TOOL_OUTPUT_MEDIUM: usize = 4 * 1024 * 1024;
/// Full JSON and XML reports of vulnerability and compliance scanners.
pub const MAX_TOOL_OUTPUT_LARGE: usize = 64 * 1024 * 1024;
const POLL: Duration = Duration::from_millis(20);

#[derive(Debug, PartialEq, Eq)]
pub enum ToolError {
    InvalidPath,
    Spawn,
    Timeout,
    OutputTooLarge,
    Read,
    Wait,
}

pub struct ToolRun {
    pub success: bool,
    /// The tool's own exit code when it exited without our help.
    pub code: Option<i32>,
    pub stdout: String,
}

pub fn valid_absolute_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && Path::new(path).is_absolute()
        && !path.contains(['\0', '\n', '\r'])
}

fn kill_group(child: &mut Child) {
    // The child leads its own process group, so a negative pid reaches every
    // descendant that still holds the stdout pipe.
    #[cfg(unix)]
    {
        let pgid = child.id() as i32;
        if pgid > 0 {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(-pgid),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub fn run_readonly(path: &str, args: &[String], timeout: Duration) -> Result<ToolRun, ToolError> {
    run_readonly_limited(path, args, timeout, MAX_TOOL_OUTPUT)
}

/// Runs a tool with an explicit stdout bound. The deadline covers the whole
/// run: the exit of the child and the end of the output.
pub fn run_readonly_limited(
    path: &str,
    args: &[String],
    timeout: Duration,
    max_output: usize,
) -> Result<ToolRun, ToolError> {
    if !valid_absolute_path(path) {
        return Err(ToolError::InvalidPath);
    }
    let mut command = Command::new(path);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|_| ToolError::Spawn)?;
    let Some(mut stdout) = child.stdout.take() else {
        kill_group(&mut child);
        return Err(ToolError::Spawn);
    };
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        // Reading one byte past the bound keeps the size check honest while
        // never buffering more than the bound in memory.
        let result = stdout
            .by_ref()
            .take(max_output as u64 + 1)
            .read_to_end(&mut buffer);
        let _ = sent.send(result.map(|_| buffer));
    });
    let deadline = Instant::now() + timeout;
    let mut status = None;
    let mut output: Option<Vec<u8>> = None;
    let timed_out = loop {
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(exit)) => status = Some(exit),
                Ok(None) => {}
                Err(_) => {
                    kill_group(&mut child);
                    return Err(ToolError::Wait);
                }
            }
        }
        if output.is_none() {
            match received.try_recv() {
                Ok(Ok(buffer)) => output = Some(buffer),
                Ok(Err(_)) => {
                    kill_group(&mut child);
                    return Err(ToolError::Read);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    kill_group(&mut child);
                    return Err(ToolError::Read);
                }
            }
        }
        if status.is_some() && output.is_some() {
            break false;
        }
        if Instant::now() >= deadline {
            break true;
        }
        std::thread::sleep(POLL);
    };
    if timed_out {
        // Kill the whole tool group: the direct child and any descendant that
        // still holds the pipe. The reader thread then ends on the closed
        // pipe on its own.
        kill_group(&mut child);
        return Err(ToolError::Timeout);
    }
    let (Some(status), Some(output)) = (status, output) else {
        return Err(ToolError::Wait);
    };
    if output.len() > max_output {
        return Err(ToolError::OutputTooLarge);
    }
    Ok(ToolRun {
        success: status.success(),
        code: status.code(),
        stdout: String::from_utf8_lossy(&output).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative_and_unsafe_paths() {
        for path in ["", "tool", "./tool", "/tmp/../tool\n", "/tmp/\0tool"] {
            assert!(!valid_absolute_path(path), "{path}");
            assert_eq!(
                run_readonly(path, &[], Duration::from_secs(1)).err(),
                Some(ToolError::InvalidPath)
            );
        }
        assert!(valid_absolute_path("/usr/bin/example"));
    }

    #[test]
    fn missing_binary_is_a_spawn_error() {
        let result = run_readonly("/nonexistent/example-tool", &[], Duration::from_secs(1));
        assert_eq!(result.err(), Some(ToolError::Spawn));
    }

    #[cfg(unix)]
    #[test]
    fn a_descendant_holding_stdout_still_times_out() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("outpost-tools-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("holder.sh");
        let mut file = std::fs::File::create(&path).expect("script");
        writeln!(file, "#!/bin/sh\nsleep 30 &\necho ready").expect("script body");
        drop(file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let started = Instant::now();
        let result = run_readonly(path.to_str().expect("path"), &[], Duration::from_secs(1));
        let elapsed = started.elapsed();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            elapsed < Duration::from_secs(10),
            "the run took {elapsed:?}"
        );
        assert_eq!(result.err(), Some(ToolError::Timeout));
    }

    #[cfg(unix)]
    #[test]
    fn output_beyond_the_requested_bound_is_refused() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("outpost-tools-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("big.sh");
        let mut file = std::fs::File::create(&path).expect("script");
        writeln!(file, "#!/bin/sh\nhead -c 70000 /dev/zero | tr '\\0' x").expect("script body");
        drop(file);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let small = run_readonly(path.to_str().expect("path"), &[], Duration::from_secs(10));
        assert_eq!(small.err(), Some(ToolError::OutputTooLarge));
        let large = run_readonly_limited(
            path.to_str().expect("path"),
            &[],
            Duration::from_secs(10),
            MAX_TOOL_OUTPUT_LARGE,
        )
        .expect("large bound");
        assert!(large.success);
        assert_eq!(large.stdout.len(), 70000);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
