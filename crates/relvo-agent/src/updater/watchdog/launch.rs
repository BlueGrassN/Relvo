//! The old updater must not rename the staged binary until its watchdog
//! has exec'd. A wrapper PID alone proves nothing about the executable.
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        linux::net::SocketAddrExt,
        unix::{
            fs::MetadataExt,
            net::{SocketAddr, UnixListener, UnixStream},
        },
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Instant,
};

use super::{
    InitSystem, SPAWN_LIVENESS_POLL, SPAWN_LIVENESS_TIMEOUT, WatchdogPaths, read_pidfile,
    recovery::{backup_metadata, same_binary},
    watchdog_argv, watchdog_pidfile,
};

/// The kernel namespace is shared with the service, but the socket name
/// includes the exact task arguments and this particular staged inode.
fn address(paths: &WatchdogPaths, binary: &fs::Metadata) -> io::Result<SocketAddr> {
    let mut hash = Sha256::new();
    hash.update(b"relvo-watchdog-start-v1\0");
    hash.update(binary.dev().to_be_bytes());
    hash.update(binary.ino().to_be_bytes());
    for arg in watchdog_argv(InitSystem::Procd, paths).iter().skip(1) {
        hash.update((arg.len() as u64).to_be_bytes());
        hash.update(arg.as_bytes());
    }
    SocketAddr::from_abstract_name(hash.finalize())
}

fn peer_pid(stream: &UnixStream) -> io::Result<u32> {
    // The production caller is a Tokio supervisor. A standalone caller
    // needs only a reactor context for the safe SO_PEERCRED adapter.
    let runtime = if tokio::runtime::Handle::try_current().is_err() {
        Some(
            tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()?,
        )
    } else {
        None
    };
    let _guard = runtime.as_ref().map(tokio::runtime::Runtime::enter);
    stream.set_nonblocking(true)?;
    let stream = tokio::net::UnixStream::from_std(stream.try_clone()?)?;
    stream
        .peer_cred()?
        .pid()
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid > 1)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

fn direct_child(pid: u32, parent: u32) -> bool {
    let mut status = String::new();
    fs::File::open(format!("/proc/{pid}/status"))
        .and_then(|file| file.take(4096).read_to_string(&mut status))
        .is_ok()
        && status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:")?.trim().parse::<u32>().ok())
            == Some(parent)
}

pub(super) fn process_matches(paths: &WatchdogPaths, binary: &fs::Metadata, pid: u32) -> bool {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    let Ok(running) = fs::metadata(proc_dir.join("exe")) else {
        return false;
    };
    if (running.dev(), running.ino()) != (binary.dev(), binary.ino()) {
        return false;
    }
    let mut raw = Vec::new();
    let Ok(cmdline) = fs::File::open(proc_dir.join("cmdline")) else {
        return false;
    };
    if cmdline.take(65537).read_to_end(&mut raw).is_err() || raw.len() > 65536 {
        return false;
    }
    let expected = watchdog_argv(InitSystem::Procd, paths);
    raw.strip_suffix(&[0]).is_some_and(|args| {
        args.split(|&byte| byte == 0)
            .skip(1)
            .eq(expected.iter().skip(1).map(String::as_bytes))
    })
}

fn approved_pid(init: InitSystem, child: &mut Child, pid: u32, paths: &WatchdogPaths) -> bool {
    match init {
        InitSystem::Procd => pid == child.id(),
        InitSystem::Systemd => pid == child.id() || direct_child(pid, child.id()),
        InitSystem::OpenRc => read_pidfile(&watchdog_pidfile(paths)) == Some(pid),
    }
}

struct Launch {
    listener: UnixListener,
    binary: fs::Metadata,
    deadline: Instant,
    activation: u8,
}

impl Launch {
    fn wait(
        &self,
        init: InitSystem,
        child: &mut Child,
        paths: &WatchdogPaths,
    ) -> Result<u32, &'static str> {
        let mut connected = None;
        while Instant::now() < self.deadline {
            if let Some(status) = child
                .try_wait()
                .map_err(|_| "watchdog wrapper status unavailable")?
                && (init != InitSystem::OpenRc || !status.success())
            {
                return Err("watchdog launcher failed before startup");
            }
            if connected.is_none() {
                match self.listener.accept() {
                    Ok((stream, _)) => {
                        let pid = peer_pid(&stream)
                            .map_err(|_| "watchdog peer credentials unavailable")?;
                        connected = Some((stream, pid));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return Err("watchdog startup socket failed"),
                }
            }
            if let Some((stream, pid)) = connected.as_mut()
                && approved_pid(init, child, *pid, paths)
            {
                if !process_matches(paths, &self.binary, *pid)
                    || !same_binary(&self.binary, &paths.binary_to_spawn)
                {
                    return Err("watchdog executable or task mismatch");
                }
                stream
                    .write_all(&[self.activation])
                    .map_err(|_| "watchdog exited during startup")?;
                return Ok(*pid);
            }
            std::thread::sleep(
                SPAWN_LIVENESS_POLL.min(self.deadline.saturating_duration_since(Instant::now())),
            );
        }
        Err("watchdog staged startup timed out")
    }
}

pub(super) fn spawn(
    init: InitSystem,
    paths: &WatchdogPaths,
    required: bool,
) -> Result<(Child, u32), String> {
    let deadline = Instant::now() + SPAWN_LIVENESS_TIMEOUT;
    let binary =
        fs::symlink_metadata(&paths.binary_to_spawn).map_err(|_| "missing staged executable")?;
    if !binary.is_file() {
        return Err("invalid staged executable".into());
    }
    let wal = snapshot(paths).map_err(|_| "invalid pre-upgrade snapshot")?;
    if required && !wal {
        return Err("required pre-upgrade snapshot is missing".into());
    }
    let addr = address(paths, &binary).map_err(|_| "watchdog startup address invalid")?;
    let listener =
        UnixListener::bind_addr(&addr).map_err(|_| "watchdog startup socket unavailable")?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "watchdog startup socket setup failed")?;
    let launch = Launch {
        listener,
        binary,
        deadline,
        activation: if wal { b'W' } else { b'N' },
    };
    let argv = watchdog_argv(init, paths);
    let (program, trailing) = argv.split_first().ok_or("empty watchdog argv")?;
    let mut child = Command::new(program)
        .args(trailing)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|_| "watchdog spawn failed")?;
    match launch.wait(init, &mut child, paths) {
        Ok(pid) => Ok((child, pid)),
        Err(error) => {
            if let Err(error) = child.kill() {
                tracing::debug!(%error, "failed watchdog launcher already gone");
            }
            if let Err(error) = child.wait() {
                tracing::warn!(%error, "could not reap failed watchdog launcher");
            }
            Err(error.into())
        }
    }
}

pub(super) fn snapshot(paths: &WatchdogPaths) -> io::Result<bool> {
    let state = paths.snapshot_dir().ok_or(io::ErrorKind::InvalidInput)?;
    match fs::symlink_metadata(state.join("snapshot.wal")) {
        Ok(metadata) if metadata.is_file() && metadata.len() > 0 => Ok(true),
        Ok(_) => Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Require the launcher to confirm readiness before waiting for the swap.
pub(super) fn activate(paths: &WatchdogPaths) -> Result<bool, String> {
    let running = fs::metadata("/proc/self/exe").map_err(|_| "watchdog executable unavailable")?;
    let old = backup_metadata(&paths.backup_path).map_err(|error| error.to_string())?;
    if (old.dev(), old.ino()) == (running.dev(), running.ino()) {
        return Err("watchdog is running the backup executable".into());
    }
    let addr = address(paths, &running).map_err(|_| "watchdog startup address invalid")?;
    let mut required = snapshot(paths).unwrap_or(true);
    let mut socket =
        UnixStream::connect_addr(&addr).map_err(|_| "watchdog activation socket failed")?;
    socket
        .set_read_timeout(Some(SPAWN_LIVENESS_TIMEOUT))
        .map_err(|_| "watchdog startup deadline unavailable")?;
    let mut byte = [0; 1];
    socket
        .read_exact(&mut byte)
        .map_err(|_| "watchdog launcher did not authorize commit")?;
    match byte[0] {
        b'W' => required = true,
        b'N' => {}
        _ => return Err("invalid watchdog activation".into()),
    }
    let deadline = Instant::now() + SPAWN_LIVENESS_TIMEOUT;
    while Instant::now() < deadline {
        if same_binary(&running, &paths.current_path) {
            return Ok(required);
        }
        if !same_binary(&old, &paths.backup_path) {
            return Err("upgrade cancelled before binary swap".into());
        }
        std::thread::sleep(SPAWN_LIVENESS_POLL);
    }
    Err("watchdog did not observe staged binary commit".into())
}
