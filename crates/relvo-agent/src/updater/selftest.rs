//! Run the staged binary with
//! `--self-test --config <path>` before any swap. Production
//! execution uses `Command::new(staged).arg("--self-test")
//! .arg("--config").arg(path)` (argv array, no shell) with a hard
//! timeout; stdout/stderr go to `Stdio::null()` (output is unused,
//! so no pipe can deadlock the child). The `--self-test` dispatch
//! lives in `main.rs` and REQUIRES `--config` (no config = exit 1):
//! a bare `--self-test` must never pass vacuously.

use std::path::Path;
use std::process::{Command, Stdio};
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
        let mut child = Command::new(staged_binary)
            .arg("--self-test")
            .arg("--config")
            .arg(config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| SelfTestError::Spawn)?;
        let deadline = Instant::now() + self.timeout;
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
