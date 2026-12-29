//! A Unix socket in front of the proxy, so that a sandbox without any network
//! can reach it. Every byte goes on to the proxy's own loopback listener, so
//! the same gate, limits, profile and kill-switch apply.

use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nix::unistd::geteuid;
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use super::wait_shutdown;

/// Connections beyond the cap of the manifest that may wait for their refusal.
const SPARE_CONNECTIONS: usize = 16;

/// A bound socket that removes its own file, and only its own, when dropped.
pub struct ProxySocket {
    listener: UnixListener,
    _file: SocketFile,
}

struct SocketFile {
    path: PathBuf,
    identity: (u64, u64),
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        let ours = std::fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity);
        if ours {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The directory of the socket is reached without any symlink, belongs to this
/// user and nobody else may write it: no other user can swap the path.
fn check_directory(path: &Path) -> Result<(), String> {
    let plain = path.is_absolute()
        && !path
            .components()
            .any(|part| matches!(part, Component::ParentDir));
    let parent = path
        .parent()
        .filter(|_| plain && path.file_name().is_some());
    let Some(parent) = parent else {
        return Err("the unix socket needs an absolute path without `..`".to_owned());
    };
    let canonical = std::fs::canonicalize(parent)
        .map_err(|error| format!("the directory of the unix socket: {error}"))?;
    if canonical != parent {
        return Err("the path of the unix socket goes through a symlink".to_owned());
    }
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|error| format!("the directory of the unix socket: {error}"))?;
    if !metadata.is_dir() || metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err(
            "the directory of the unix socket must be yours and writable by you only".to_owned(),
        );
    }
    Ok(())
}

/// Removes the socket of a finished run. Anything else at the path stays.
fn remove_stale(path: &Path) -> Result<(), String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("the unix socket path: {error}")),
    };
    if !metadata.file_type().is_socket() || metadata.uid() != geteuid().as_raw() {
        return Err("the unix socket path exists and is not a socket of yours".to_owned());
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err("another process is using the unix socket".to_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path).map_err(|error| error.to_string())
        }
        Err(error) => Err(format!("cannot probe the unix socket: {error}")),
    }
}

/// Creates the socket with owner-only permissions.
pub fn bind(path: &Path) -> Result<ProxySocket, String> {
    check_directory(path)?;
    remove_stale(path)?;
    // `bind` never follows an existing path, a symlink included.
    let listener = UnixListener::bind(path).map_err(|error| format!("unix socket: {error}"))?;
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    let file = SocketFile {
        path: path.to_path_buf(),
        identity: (metadata.dev(), metadata.ino()),
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| error.to_string())?;
    Ok(ProxySocket {
        listener,
        _file: file,
    })
}

async fn relay(mut client: UnixStream, proxy: SocketAddr) {
    let Ok(mut upstream) = TcpStream::connect(proxy).await else {
        return;
    };
    let _ = upstream.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

impl ProxySocket {
    /// Serves until the proxy stops, then closes every connection and removes
    /// the socket file.
    pub(super) async fn forward(
        self,
        proxy: SocketAddr,
        max_concurrency: usize,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let limit = max_concurrency
            .saturating_add(SPARE_CONNECTIONS)
            .min(Semaphore::MAX_PERMITS);
        let permits = Arc::new(Semaphore::new(limit));
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown) => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = self.listener.accept() => {
                    let Ok((client, _)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        continue;
                    };
                    tasks.spawn(async move {
                        relay(client, proxy).await;
                        drop(permit);
                    });
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}
