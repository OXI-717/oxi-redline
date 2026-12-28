//! Local Unix control socket: health pings and the kill-switch.
//!
//! The socket is created with mode 0600 inside the run directory. `kill`
//! closes every active connection in the same event-loop turn.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

pub const CONTROL_LINE_LIMIT: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "lowercase")]
pub enum ControlRequest {
    Ping,
    Status,
    Kill,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Shared state between the accept loop, the control socket and the watchdog.
pub struct ControlState {
    aborted: AtomicBool,
    reason: Mutex<String>,
    shutdown: watch::Sender<bool>,
}

impl ControlState {
    pub fn new(shutdown: watch::Sender<bool>) -> Arc<Self> {
        Arc::new(Self {
            aborted: AtomicBool::new(false),
            reason: Mutex::new(String::new()),
            shutdown,
        })
    }

    /// Fail-closed kill: closes every socket and reports an aborted outcome.
    pub fn kill(&self, reason: &str) {
        self.aborted.store(true, Ordering::SeqCst);
        if let Ok(mut current) = self.reason.lock()
            && current.is_empty()
        {
            *current = reason.to_owned();
        }
        let _ = self.shutdown.send(true);
    }

    /// Graceful stop that is not an abort (signal or drain).
    pub fn stop(&self, reason: &str) {
        if let Ok(mut current) = self.reason.lock()
            && current.is_empty()
        {
            *current = reason.to_owned();
        }
        let _ = self.shutdown.send(true);
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    pub fn reason(&self) -> String {
        self.reason
            .lock()
            .map(|reason| reason.clone())
            .unwrap_or_default()
    }

    pub fn response(&self) -> ControlResponse {
        ControlResponse {
            ok: true,
            state: if self.is_aborted() {
                "aborted".to_owned()
            } else {
                "running".to_owned()
            },
            reason: {
                let reason = self.reason();
                (!reason.is_empty()).then_some(reason)
            },
        }
    }
}

/// Creates the socket with owner-only permissions. The socket file of a finished
/// run is replaced, so it cannot keep the path busy; one that still accepts
/// connections belongs to a running proxy and is never taken over.
pub fn bind_control(path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    if path.exists() {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
        if !metadata.file_type().is_socket() {
            return Err("the control path exists and is not a socket".to_owned());
        }
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => return Err("another proxy is using the control socket".to_owned()),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(error) => return Err(format!("cannot probe the control socket: {error}")),
        }
        std::fs::remove_file(path).map_err(|error| error.to_string())?;
    }
    let listener = UnixListener::bind(path).map_err(|error| error.to_string())?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
    }
    Ok(listener)
}

/// Serves control requests until the shutdown channel closes.
pub async fn serve_control(
    listener: UnixListener,
    state: Arc<ControlState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let state = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _ = handle_control(stream, state).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn handle_control(stream: UnixStream, state: Arc<ControlState>) -> Result<(), String> {
    let (read, mut write) = stream.into_split();
    let mut reader = AsyncBufReader::new(read);
    loop {
        let mut line = String::new();
        // One byte past the limit is enough to know the line is too long.
        let read = (&mut reader)
            .take(CONTROL_LINE_LIMIT as u64 + 1)
            .read_line(&mut line)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Ok(());
        }
        if line.len() > CONTROL_LINE_LIMIT {
            let response = ControlResponse {
                ok: false,
                state: "running".to_owned(),
                reason: Some("line too long".to_owned()),
            };
            write_line(&mut write, &response).await?;
            return Ok(());
        }
        let request: ControlRequest = match serde_json::from_str(line.trim()) {
            Ok(request) => request,
            Err(_) => {
                let response = ControlResponse {
                    ok: false,
                    state: "running".to_owned(),
                    reason: Some("invalid control request".to_owned()),
                };
                write_line(&mut write, &response).await?;
                continue;
            }
        };
        match request {
            ControlRequest::Ping | ControlRequest::Status => {
                // A lost reply must not drop the commands that follow it.
                let _ = write_line(&mut write, &state.response()).await;
            }
            ControlRequest::Kill => {
                let response = ControlResponse {
                    ok: true,
                    state: "aborted".to_owned(),
                    reason: Some("kill-switch".to_owned()),
                };
                // The reply goes out before the sockets are torn down, and the
                // kill happens whether or not anybody is left to read it.
                let _ = write_line(&mut write, &response).await;
                state.kill("kill-switch");
                return Ok(());
            }
        }
    }
}

async fn write_line(
    write: &mut tokio::net::unix::OwnedWriteHalf,
    response: &ControlResponse,
) -> Result<(), String> {
    let mut line = serde_json::to_vec(response).map_err(|error| error.to_string())?;
    line.push(b'\n');
    write
        .write_all(&line)
        .await
        .map_err(|error| error.to_string())?;
    write.flush().await.map_err(|error| error.to_string())
}

/// Synchronous ping used by the watchdog and by tests.
pub fn ping_control(path: &Path, timeout: Duration) -> Result<ControlResponse, String> {
    request_control(path, &ControlRequest::Ping, timeout)
}

/// Synchronous kill-switch request.
pub fn send_kill(path: &Path, timeout: Duration) -> Result<ControlResponse, String> {
    request_control(path, &ControlRequest::Kill, timeout)
}

fn request_control(
    path: &Path,
    request: &ControlRequest,
    timeout: Duration,
) -> Result<ControlResponse, String> {
    let stream =
        std::os::unix::net::UnixStream::connect(path).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    let mut writer = stream.try_clone().map_err(|error| error.to_string())?;
    let mut line = serde_json::to_string(request).map_err(|error| error.to_string())?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|error| error.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    reader
        .read_line(&mut reply)
        .map_err(|error| error.to_string())?;
    serde_json::from_str(reply.trim()).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ping_status_and_kill_over_the_socket() {
        let base = if std::path::Path::new("/tmp").is_dir() {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let directory = base.join(format!(
            "rl-ctl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("control.sock");
        let listener = bind_control(&path).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = ControlState::new(shutdown_tx);
        let task = tokio::spawn(serve_control(listener, Arc::clone(&state), shutdown_rx));
        let path_clone = path.clone();
        let ping = tokio::task::spawn_blocking(move || {
            ping_control(&path_clone, Duration::from_secs(2)).unwrap()
        })
        .await
        .unwrap();
        assert!(ping.ok);
        assert_eq!(ping.state, "running");

        let path_clone = path.clone();
        let kill = tokio::task::spawn_blocking(move || {
            send_kill(&path_clone, Duration::from_secs(2)).unwrap()
        })
        .await
        .unwrap();
        assert!(kill.ok);
        assert_eq!(kill.state, "aborted");
        assert!(state.is_aborted());
        assert!(state.reason() == "kill-switch");
        task.await.unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    fn socket_dir() -> std::path::PathBuf {
        let base = if std::path::Path::new("/tmp").is_dir() {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let directory = base.join(format!(
            "rl-ctl2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[tokio::test]
    async fn a_kill_survives_a_client_that_leaves_before_the_reply() {
        let directory = socket_dir();
        let path = directory.join("control.sock");
        let listener = bind_control(&path).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = ControlState::new(shutdown_tx);
        let task = tokio::spawn(serve_control(listener, Arc::clone(&state), shutdown_rx));
        // Written and closed before the server task gets to run.
        {
            let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();
            client
                .write_all(b"{\"cmd\":\"ping\"}\n{\"cmd\":\"kill\"}\n")
                .unwrap();
        }
        let stopped = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert!(stopped.is_ok(), "the kill-switch was lost");
        assert!(state.is_aborted());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn an_endless_line_is_cut_off_at_the_limit() {
        let directory = socket_dir();
        let path = directory.join("control.sock");
        let listener = bind_control(&path).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = ControlState::new(shutdown_tx);
        let _task = tokio::spawn(serve_control(listener, Arc::clone(&state), shutdown_rx));
        let path_clone = path.clone();
        let reply = tokio::task::spawn_blocking(move || {
            let mut client = std::os::unix::net::UnixStream::connect(&path_clone).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            // No newline, and the connection stays open.
            client
                .write_all(&vec![b'a'; CONTROL_LINE_LIMIT * 2])
                .unwrap();
            let mut reply = String::new();
            BufReader::new(client).read_line(&mut reply).map(|_| reply)
        })
        .await
        .unwrap();
        assert!(reply.unwrap().contains("line too long"));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn a_live_control_socket_is_never_taken_over() {
        let directory = socket_dir();
        let path = directory.join("control.sock");
        let first = bind_control(&path).unwrap();
        assert!(bind_control(&path).is_err(), "a live proxy lost its socket");
        // A stale socket file of a finished run is still replaced.
        drop(first);
        assert!(path.exists());
        assert!(bind_control(&path).is_ok());
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
