//! Linux startup witness, scoped to one installed executable and state directory.
//! The abstract socket has no filesystem entry. Only a live, initialized
//! supervisor holds its listener. Neither probes nor the old executable qualify.
use std::{
    cell::Cell,
    ffi::OsString,
    fs, io,
    os::unix::{ffi::OsStringExt, fs::MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use super::{HEALTHY_ACK_TIMEOUT, WatchdogPaths};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::AbortHandle,
};

type FileId = (u64, u64);

fn file_id(path: &Path) -> io::Result<FileId> {
    let metadata = fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

fn address(binary: FileId, state: FileId) -> PathBuf {
    let mut name = b"\0relvo-agent-ready-v1".to_vec();
    for part in [binary.0, binary.1, state.0, state.1] {
        name.extend_from_slice(&part.to_be_bytes());
    }
    OsString::from_vec(name).into()
}

pub(crate) struct ServiceReady(AbortHandle);

impl Drop for ServiceReady {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Called once after replay and listener setup, before the control loop.
pub(crate) fn publish(
    state: &Path,
    replayed: bool,
    link: std::sync::Arc<crate::runtime::LinkState>,
) -> io::Result<Option<ServiceReady>> {
    let current = std::env::current_exe()?;
    let mut backup = current.as_os_str().to_os_string();
    backup.push(".bak");
    let backup = PathBuf::from(backup);
    if !backup.try_exists()? {
        return Ok(None);
    }
    let binary = file_id(Path::new("/proc/self/exe"))?;
    if binary == file_id(&backup)? || binary != file_id(&current)? {
        return Ok(None);
    }
    let listener = UnixListener::bind(address(binary, file_id(state)?))?;
    let ready = if replayed { b"W" } else { b"R" };
    let task = tokio::spawn(async move {
        let serve = async {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!(%error, "upgrade readiness listener failed");
                        return;
                    }
                };
                // An offline replay does not establish that the replacement
                // can actually authenticate and reconnect to its panel.
                let status = if link.is_connected() { ready } else { b"N" };
                if let Err(error) = stream.write_all(status).await {
                    tracing::debug!(%error, "upgrade readiness client disconnected");
                }
            }
        };
        // No persistent local service, even if the watchdog disappears.
        tokio::time::timeout(HEALTHY_ACK_TIMEOUT, serve).await.ok();
    });
    Ok(Some(ServiceReady(task.abort_handle())))
}

/// A restart during the stability interval invalidates the preceding samples.
pub(super) struct Witness {
    runtime: tokio::runtime::Runtime,
    last: Cell<Option<(FileId, i32)>>,
}

impl Witness {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            last: Cell::new(None),
        })
    }

    pub(super) fn confirmed(
        &self,
        paths: &WatchdogPaths,
        deadline: Instant,
        required: bool,
    ) -> bool {
        let Some(state_dir) = paths.snapshot_dir() else {
            return false;
        };
        let (Ok(current), Ok(old), Ok(state)) = (
            file_id(&paths.current_path),
            file_id(&paths.backup_path),
            file_id(state_dir),
        ) else {
            return false;
        };
        if current == old {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let sample = self.runtime.block_on(async {
            tokio::time::timeout(remaining.min(Duration::from_millis(150)), async {
                let mut socket = UnixStream::connect(address(current, state)).await?;
                let pid = socket.peer_cred()?.pid();
                let ready = socket.read_u8().await?;
                Ok::<_, io::Error>((pid, ready))
            })
            .await
        });
        let Ok(Ok((Some(pid), readiness))) = sample else {
            return false;
        };
        if readiness != b'W' && (required || readiness != b'R') {
            return false;
        }
        if required && !matches!(super::launch::snapshot(paths), Ok(true)) {
            return false;
        }
        // Never accept a name, stale PID, or PID supplied in the response.
        let peer = PathBuf::from(format!("/proc/{pid}/exe"));
        if pid <= 0
            || file_id(&peer).ok() != Some(current)
            || file_id(&paths.current_path).ok() != Some(current)
            || Instant::now() >= deadline
        {
            return false;
        }
        let sample = (current, pid);
        self.last
            .replace(Some(sample))
            .is_none_or(|previous| previous == sample)
    }
}

#[cfg(test)]
mod tests {
    use super::{WatchdogPaths, Witness, address, file_id};
    use std::{
        fs,
        io::Write,
        os::{
            linux::net::SocketAddrExt,
            unix::{
                ffi::OsStrExt,
                net::{SocketAddr, UnixListener},
            },
        },
        time::{Duration, Instant},
    };

    /// A socket at the expected name is insufficient. Verify peer credentials,
    /// refuse the backup inode, and reject stale or missing participants.
    #[test]
    fn kernel_peer_and_replacement_inode_are_required() {
        let state = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&state).unwrap();
        let current = state.join("agent");
        let paths =
            WatchdogPaths::for_task(&state, "ready", "test", &current, &state.join("agent.toml"));
        let witness = Witness::new().unwrap();
        let deadline = || Instant::now() + Duration::from_secs(1);
        fs::write(&paths.backup_path, b"old").unwrap();
        fs::hard_link(&paths.backup_path, &current).unwrap();
        assert!(!witness.confirmed(&paths, deadline(), false));
        fs::remove_file(&current).unwrap();
        fs::write(&current, b"non-executable candidate").unwrap();
        // Bind once per executable inode. A just-closed Unix socket may
        // still own its abstract address while the kernel releases the last
        // reference. Real supervisors reuse one listener across probes.
        let bind = || {
            let name = address(file_id(&current).unwrap(), file_id(&state).unwrap());
            let addr = SocketAddr::from_abstract_name(&name.as_os_str().as_bytes()[1..]).unwrap();
            UnixListener::bind_addr(&addr).unwrap()
        };
        let sample = |listener: &UnixListener| {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream.write_all(b"R").unwrap();
                });
                witness.confirmed(&paths, deadline(), false)
            })
        };
        assert!(!sample(&bind()), "socket owner was a different executable");
        fs::remove_file(&current).unwrap();
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &current).unwrap();
        let listener = bind();
        assert!(sample(&listener));
        witness
            .last
            .set(Some((file_id(&current).unwrap(), i32::MAX)));
        assert!(
            !sample(&listener),
            "a PID change must reset the stability window"
        );
        assert!(sample(&listener));
        drop(listener);
        assert!(
            !witness.confirmed(&paths, deadline(), false),
            "a previous sample cannot survive socket closure"
        );
        fs::remove_dir_all(state).unwrap();
    }
}
