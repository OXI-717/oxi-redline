//! Runs an external read-only tool by absolute path and argument list.
//!
//! There is no shell, stdin is closed, stderr is discarded and stdout is
//! bounded. A tool that does not finish in time is killed.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_TOOL_OUTPUT: usize = 64 * 1024;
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
    pub stdout: String,
}

pub fn valid_absolute_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && Path::new(path).is_absolute()
        && !path.contains(['\0', '\n', '\r'])
}

pub fn run_readonly(path: &str, args: &[String], timeout: Duration) -> Result<ToolRun, ToolError> {
    if !valid_absolute_path(path) {
        return Err(ToolError::InvalidPath);
    }
    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ToolError::Spawn)?;
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ToolError::Spawn);
    };
    let reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let result = stdout
            .by_ref()
            .take((MAX_TOOL_OUTPUT + 1) as u64)
            .read_to_end(&mut buffer);
        result.map(|_| buffer)
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(ToolError::Timeout);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(ToolError::Wait);
            }
        }
    };
    let output = reader.join().map_err(|_| ToolError::Read)?;
    let output = output.map_err(|_| ToolError::Read)?;
    if output.len() > MAX_TOOL_OUTPUT {
        return Err(ToolError::OutputTooLarge);
    }
    let status = status?;
    Ok(ToolRun {
        success: status.success(),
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
}
