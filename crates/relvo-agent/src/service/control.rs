//! Bounded supervisor commands used for restart and watchdog cancellation.
//! Only the local administrator upgrade reads a bounded `MainPID` response.
//! A client timeout does not cancel an already submitted unit transaction.
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use super::{CommandOutput, ServiceError};

pub(super) const RESTART_TIMEOUT: Duration = Duration::from_secs(4);

pub(crate) fn run_bounded(
    argv: &[String],
    timeout: Duration,
) -> Result<CommandOutput, ServiceError> {
    run_with_output(argv, timeout, Stdio::null())
}

fn run_with_output(
    argv: &[String],
    timeout: Duration,
    stdout: Stdio,
) -> Result<CommandOutput, ServiceError> {
    let deadline = Instant::now() + timeout;
    let (program, trailing) = argv.split_first().ok_or(ServiceError::CommandSpawn)?;
    let mut child = Command::new(program)
        .args(trailing)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ServiceError::CommandSpawn)?;
    let error = loop {
        if Instant::now() >= deadline {
            break ServiceError::Timeout;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(CommandOutput {
                    code: status.code(),
                    stdout: String::new(),
                });
            }
            Ok(None) => std::thread::sleep(
                Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
            ),
            Err(error) => break error.into(),
        }
    };
    if let Err(error) = child.kill() {
        tracing::warn!(%error, "terminating service control process failed");
    }
    if let Err(error) = child.wait() {
        tracing::warn!(%error, "reaping service control process failed");
    }
    Err(error)
}

/// Only a single numeric PID is expected. Avoid unbounded output buffers or
/// waiting after the control process exits for inherited descriptors to close.
#[cfg(target_os = "linux")]
pub(super) fn main_pid(name: &str) -> Result<u32, ServiceError> {
    use std::{
        io::Read,
        os::{fd::OwnedFd, unix::net::UnixStream},
    };
    let (reader, writer) = UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    let argv = [
        "systemctl".into(),
        "show".into(),
        "--property=MainPID".into(),
        "--value".into(),
        format!("{name}.service"),
    ];
    let out = run_with_output(&argv, RESTART_TIMEOUT, Stdio::from(OwnedFd::from(writer)))?;
    if out.code != Some(0) {
        return Err(ServiceError::CommandFailed);
    }
    let mut buf = String::new();
    reader.take(32).read_to_string(&mut buf)?;
    buf.trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or(ServiceError::CommandFailed)
}
