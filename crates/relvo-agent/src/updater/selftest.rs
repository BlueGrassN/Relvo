//! Run the staged binary with
//! `--self-test --config <path>` before any swap. Production
//! execution uses `Command::new(staged).arg("--self-test")
//! .arg("--config").arg(path)` (argv array, no shell) with a hard
//! timeout; stdout/stderr go to `Stdio::null()` (output is unused,
//! so no pipe can deadlock the child). The `--self-test` dispatch
//! lives in `main.rs` and REQUIRES `--config` (no config = exit 1):
//! a bare `--self-test` must never pass vacuously.

use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Default self-test timeout.
pub const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Self-test outcomes (static errors only).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SelfTestError {
    #[error("self-test process could not be spawned")]
    Spawn,
    #[error("self-test failed")]
    Failed,
    #[error("self-test timed out")]
    Timeout,
}

/// Runs `<staged> --self-test --config <config_path>`.
pub trait SelfTestRunner: Send + Sync {
    fn self_test(&self, staged_binary: &Path, config_path: &Path) -> Result<(), SelfTestError>;
}

// A concurrent fork can briefly hold a close-on-exec writer open. This
// can prevent exec (ETXTBSY) or delay EOF on an otherwise complete reply.
// Retry only the interrupted operation, never rerun an executed probe.
pub(super) fn retry_transient<T>(
    deadline: Instant,
    transient: io::ErrorKind,
    mut operation: impl FnMut() -> io::Result<T>,
) -> Option<T> {
    let until = deadline.min(Instant::now() + Duration::from_millis(50));
    while Instant::now() < until {
        match operation() {
            Ok(value) => return Some(value),
            Err(error) if error.kind() == transient => {
                let remaining = until.saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(Duration::from_millis(2)));
            }
            Err(_) => return None,
        }
    }
    None
}

pub(super) fn spawn_probe(command: &mut Command, deadline: Instant) -> Option<Child> {
    retry_transient(deadline, io::ErrorKind::ExecutableFileBusy, || {
        command.spawn()
    })
}

/// Production runner.
#[derive(Clone, Debug)]
pub struct CommandSelfTestRunner {
    pub timeout: Duration,
}

impl Default for CommandSelfTestRunner {
    fn default() -> Self {
        Self {
            timeout: SELF_TEST_TIMEOUT,
        }
    }
}

impl SelfTestRunner for CommandSelfTestRunner {
    fn self_test(&self, staged_binary: &Path, config_path: &Path) -> Result<(), SelfTestError> {
        let deadline = Instant::now() + self.timeout;
        let mut child = spawn_probe(
            Command::new(staged_binary)
                .arg("--self-test")
                .arg("--config")
                .arg(config_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
            deadline,
        )
        .ok_or(SelfTestError::Spawn)?;
        loop {
            if let Some(status) = child.try_wait().map_err(|_| SelfTestError::Failed)? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(SelfTestError::Failed)
                };
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SelfTestError::Timeout);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Instant, retry_transient};

    #[test]
    fn retries_only_transient_spawn_errors_before_the_deadline() {
        use std::io::ErrorKind::{ExecutableFileBusy, PermissionDenied};
        let mut outcomes = [Err(ExecutableFileBusy.into()), Ok(42)].into_iter();
        let before = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            retry_transient(before, ExecutableFileBusy, || outcomes.next().unwrap()),
            Some(42)
        );
        let mut terminal = [Err(PermissionDenied.into()), Ok(42)].into_iter();
        assert_eq!(
            retry_transient(before, ExecutableFileBusy, || terminal.next().unwrap()),
            None
        );
        assert_eq!(terminal.len(), 1);
        assert_eq!(
            retry_transient(Instant::now(), ExecutableFileBusy, || terminal
                .next()
                .unwrap()),
            None
        );
        assert_eq!(terminal.len(), 1);
    }
}
