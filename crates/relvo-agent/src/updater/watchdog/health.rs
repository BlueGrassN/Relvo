//! Keep process creation and both health checks inside one restart budget.

use std::{
    io::Read,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use super::{
    ACK_POLL_INTERVAL, HEALTHY_ACK_TIMEOUT, RestartHook, SELF_ACK_STABILITY, VERSION_PROBE_TIMEOUT,
    WatchdogOutcome, WatchdogPaths, parse_version_output, run_watchdog_self_ack,
};
use crate::updater::selftest::SELF_TEST_TIMEOUT;

/// CLI entry point. Only a staged child that actually observed the swap
/// may supervise a replacement. A cancelled launch never invokes init.
pub fn run_watchdog_command(
    paths: &WatchdogPaths,
    restart: &dyn RestartHook,
) -> Result<WatchdogOutcome, String> {
    #[cfg(target_os = "linux")]
    {
        let required = super::launch::activate(paths)?;
        Ok(run_checked(paths, restart, required))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (paths, restart);
        Err("authenticated watchdog startup requires Linux".into())
    }
}

/// Production watchdog. The last probe only gets the remaining time,
/// even when it starts just before the healthy-ack deadline.
pub fn run_binary_watchdog(paths: &WatchdogPaths, restart: &dyn RestartHook) -> WatchdogOutcome {
    #[cfg(target_os = "linux")]
    let required = super::launch::snapshot(paths).unwrap_or(true);
    run_checked(
        paths,
        restart,
        #[cfg(target_os = "linux")]
        required,
    )
}

fn run_checked(
    paths: &WatchdogPaths,
    restart: &dyn RestartHook,
    #[cfg(target_os = "linux")] required: bool,
) -> WatchdogOutcome {
    let deadline = Instant::now() + HEALTHY_ACK_TIMEOUT;
    #[cfg(target_os = "linux")]
    let witness = super::ready::Witness::new().map_err(|error| {
        tracing::error!(%error, "cannot verify upgraded service readiness");
    });
    run_watchdog_self_ack(
        paths,
        deadline.saturating_duration_since(Instant::now()),
        ACK_POLL_INTERVAL,
        SELF_ACK_STABILITY,
        restart,
        &|binary| {
            let version = health_before(binary, &paths.config_path, deadline)?;
            #[cfg(target_os = "linux")]
            if !witness.as_ref().ok()?.confirmed(paths, deadline, required) {
                return None;
            }
            Some(version)
        },
    )
}

fn exited_successfully(child: &mut Child, deadline: Instant) -> bool {
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => return status.success() && Instant::now() < deadline,
            Ok(None) => std::thread::sleep(
                Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
            ),
            Err(error) => {
                tracing::warn!(%error, "checking watchdog probe status failed");
                break;
            }
        }
    }
    if let Err(error) = child.kill() {
        tracing::warn!(%error, "terminating watchdog probe failed");
    }
    if let Err(error) = child.wait() {
        tracing::warn!(%error, "reaping watchdog probe failed");
    }
    false
}

/// Run the version check independently of a watchdog loop.
#[must_use]
pub fn probe_binary_version(binary: &Path) -> Option<String> {
    version_before(binary, Instant::now() + VERSION_PROBE_TIMEOUT)
}

fn version_before(binary: &Path, deadline: Instant) -> Option<String> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let deadline = deadline.min(now + VERSION_PROBE_TIMEOUT);
    // A subprocess may keep stdout open after the immediate child exits.
    // On native Unix, collect only already-buffered data, never block waiting
    // for an inherited descriptor to close.
    #[cfg(unix)]
    let (reader, output) = {
        let (reader, writer) = std::os::unix::net::UnixStream::pair().ok()?;
        reader.set_nonblocking(true).ok()?;
        (reader, Stdio::from(std::os::fd::OwnedFd::from(writer)))
    };
    #[cfg(not(unix))]
    let output = Stdio::piped();
    let mut child = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if !exited_successfully(&mut child, deadline) {
        return None;
    }
    #[cfg(not(unix))]
    let reader = child.stdout.take()?;
    let mut out = String::new();
    reader.take(1025).read_to_string(&mut out).ok()?;
    if out.len() > 1024 || Instant::now() >= deadline {
        return None;
    }
    parse_version_output(&out)
}

/// Run the agent's configured self-test independently of a watchdog loop.
#[must_use]
pub fn probe_binary_self_test(binary: &Path, config_path: &Path) -> bool {
    self_test_before(binary, config_path, Instant::now() + SELF_TEST_TIMEOUT)
}

fn self_test_before(binary: &Path, config_path: &Path, deadline: Instant) -> bool {
    let now = Instant::now();
    if now >= deadline {
        return false;
    }
    let deadline = deadline.min(now + SELF_TEST_TIMEOUT);
    let Ok(mut child) = Command::new(binary)
        .arg("--self-test")
        .arg("--config")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    exited_successfully(&mut child, deadline)
}

/// Run both probes with their normal standalone timeouts.
#[must_use]
pub fn probe_binary_health(binary: &Path, config_path: &Path) -> Option<String> {
    health_before(
        binary,
        config_path,
        Instant::now() + VERSION_PROBE_TIMEOUT + SELF_TEST_TIMEOUT,
    )
}

fn health_before(binary: &Path, config_path: &Path, deadline: Instant) -> Option<String> {
    let version = version_before(binary, deadline)?;
    if !self_test_before(binary, config_path, deadline) {
        return None;
    }
    Some(version)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::health_before;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };

    #[test]
    fn failed_version_exit_and_late_self_test_cannot_ack() {
        let dir = std::env::temp_dir().join(format!("watchdog-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let candidate = dir.join("candidate");
        fs::write(&candidate, b"#!/bin/sh\necho 'relvo-agent 2.0.0'\nexit 1\n").unwrap();
        fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            health_before(
                &candidate,
                &candidate,
                Instant::now() + Duration::from_secs(2)
            )
            .is_none()
        );
        fs::write(&candidate, b"#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'relvo-agent 2.0.0'; else exec sleep 2; fi\n").unwrap();
        let start = Instant::now();
        assert!(
            health_before(&candidate, &candidate, start + Duration::from_millis(200)).is_none()
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        fs::remove_dir_all(dir).unwrap();
    }
}
