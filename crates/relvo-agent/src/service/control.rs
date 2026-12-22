//! Bounded supervisor commands used for restart and watchdog cancellation.
//! Only administrator upgrades read bounded responses from the init service.
//! A client timeout does not cancel an already submitted unit transaction.
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use super::{CommandOutput, CommandRunner, ServiceError};

// The supervisor may spend five seconds draining forwarding tasks. Give the
// service manager a further second for the restart request; leave two seconds
// after 22 + 6 for the restored process to replay and bind its listeners.
pub(super) const RESTART_TIMEOUT: Duration = Duration::from_secs(6);
#[cfg(target_os = "linux")]
const QUERY_TIMEOUT: Duration = Duration::from_secs(4);

/// Share the original six-second restart budget across the entire recovery.
/// Even an unresponsive manager cannot give a retry another full timeout.
pub(super) struct RecoveryRunner {
    deadline: Instant,
}

impl RecoveryRunner {
    pub(super) fn new() -> Self {
        Self {
            deadline: Instant::now() + RESTART_TIMEOUT,
        }
    }
}

impl CommandRunner for RecoveryRunner {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, ServiceError> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ServiceError::Timeout);
        }
        run_bounded(argv, remaining)
    }
}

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

/// Avoid unbounded output buffers and inherited descriptor delays.
#[cfg(target_os = "linux")]
fn read_manager(argv: &[String], limit: u64) -> Result<String, ServiceError> {
    use std::{
        io::Read,
        os::{fd::OwnedFd, unix::net::UnixStream},
    };
    let (reader, writer) = UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    let out = run_with_output(argv, QUERY_TIMEOUT, Stdio::from(OwnedFd::from(writer)))?;
    if out.code != Some(0) {
        return Err(ServiceError::CommandFailed);
    }
    let mut buf = String::new();
    reader.take(limit + 1).read_to_string(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(ServiceError::CommandFailed);
    }
    Ok(buf)
}

#[cfg(target_os = "linux")]
fn parse_pid(value: &str) -> Result<u32, ServiceError> {
    value
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or(ServiceError::CommandFailed)
}

#[cfg(target_os = "linux")]
fn procd_pid(response: &str, name: &str) -> Result<u32, ServiceError> {
    let data: serde_json::Value =
        serde_json::from_str(response).map_err(|_| ServiceError::CommandFailed)?;
    let mut instances = data[name]["instances"]
        .as_object()
        .filter(|instances| instances.len() == 1)
        .ok_or(ServiceError::CommandFailed)?
        .values();
    let instance = instances.next().ok_or(ServiceError::CommandFailed)?;
    instance["pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid > 1 && instance["running"].as_bool() == Some(true))
        .ok_or(ServiceError::CommandFailed)
}

/// Get exactly one live manager-owned process. The caller independently
/// compares its executable inode and full invocation with the signed target.
#[cfg(target_os = "linux")]
pub(super) fn main_pid(name: &str, init: super::InitSystem) -> Result<u32, ServiceError> {
    use super::InitSystem;
    super::validate_spec_name(name)?;
    match init {
        InitSystem::Systemd => parse_pid(&read_manager(
            &[
                "systemctl".into(),
                "show".into(),
                "--property=MainPID".into(),
                "--value".into(),
                format!("{name}.service"),
            ],
            32,
        )?),
        InitSystem::OpenRc => {
            use std::{fs, os::unix::fs::MetadataExt};
            let marker = format!("/run/{name}.pid");
            let metadata = fs::symlink_metadata(&marker)?;
            if !metadata.is_file()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
                || metadata.len() > 32
                || run_bounded(&super::render::status_argv(name, init), QUERY_TIMEOUT)?.code
                    != Some(0)
            {
                return Err(ServiceError::CommandFailed);
            }
            parse_pid(&fs::read_to_string(marker)?)
        }
        InitSystem::Procd => procd_pid(
            &read_manager(
                &[
                    "ubus".into(),
                    "call".into(),
                    "service".into(),
                    "list".into(),
                    serde_json::json!({"name":name}).to_string(),
                ],
                65_536,
            )?,
            name,
        ),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{
        CommandRunner, Instant, QUERY_TIMEOUT, RESTART_TIMEOUT, RecoveryRunner, ServiceError,
        parse_pid, procd_pid,
    };
    use crate::updater::HEALTHY_ACK_TIMEOUT;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn spent_recovery_budget_does_not_start_another_command() {
        let runner = RecoveryRunner {
            deadline: Instant::now(),
        };
        assert_eq!(runner.run(&[]), Err(ServiceError::Timeout));
    }

    #[test]
    fn rollback_timing_reserves_boot_time_within_thirty_seconds() {
        let reserved = Duration::from_secs(30)
            .saturating_sub(HEALTHY_ACK_TIMEOUT)
            .saturating_sub(RESTART_TIMEOUT);
        assert_eq!(HEALTHY_ACK_TIMEOUT, Duration::from_secs(22));
        assert!(RESTART_TIMEOUT > Duration::from_secs(5));
        assert!(reserved >= Duration::from_secs(2));
        assert_eq!(QUERY_TIMEOUT, Duration::from_secs(4));
    }

    #[test]
    fn only_one_active_managed_pid_is_accepted() {
        assert_eq!(parse_pid("321\n").unwrap(), 321);
        for bad in ["-1", "1", "0", "100 101"] {
            assert!(parse_pid(bad).is_err());
        }
        let live = json!({"running":true,"pid":321});
        let response = |instances| json!({"agent":{"instances":instances}}).to_string();
        let one = response(json!({"main":live}));
        assert_eq!(procd_pid(&one, "agent").unwrap(), 321);
        assert!(procd_pid(&one, "other").is_err());
        for instances in [
            json!({"a":live,"b":live}),
            json!({"main":{"running":false,"pid":321}}),
            json!({"main":{"running":true,"pid":1}}),
            json!({}),
        ] {
            assert!(procd_pid(&response(instances), "agent").is_err());
        }
    }
}
