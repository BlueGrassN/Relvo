//! Keep process creation and both health checks inside one restart budget.

use std::{
    io::{self, Read},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use super::{
    ACK_POLL_INTERVAL, HEALTHY_ACK_TIMEOUT, RestartHook, SELF_ACK_STABILITY, VERSION_PROBE_TIMEOUT,
    WatchdogOutcome, WatchdogPaths, parse_version_output, run_watchdog_self_ack,
};
use crate::updater::selftest::{SELF_TEST_TIMEOUT, retry_transient, spawn_probe};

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

fn version_output(reader: impl Read, deadline: Instant) -> Option<String> {
    let mut bounded = reader.take(1025);
    let mut out = Vec::new();
    // Keep bytes already drained before WouldBlock. Still require EOF, a
    // successful exit, valid UTF-8 and the original output and time limits.
    retry_transient(deadline, io::ErrorKind::WouldBlock, || {
        bounded.read_to_end(&mut out)
    })?;
    if out.len() > 1024 || Instant::now() >= deadline {
        return None;
    }
    parse_version_output(std::str::from_utf8(&out).ok()?)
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
    // Descendants may retain stdout after the probed process exits.
    // A nonblocking socket lets version_output bound its wait for EOF.
    #[cfg(unix)]
    let (reader, output) = {
        let (reader, writer) = std::os::unix::net::UnixStream::pair().ok()?;
        reader.set_nonblocking(true).ok()?;
        (reader, Stdio::from(std::os::fd::OwnedFd::from(writer)))
    };
    #[cfg(not(unix))]
    let output = Stdio::piped();
    let mut child = spawn_probe(
        Command::new(binary)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(Stdio::null()),
        deadline,
    )?;
    if !exited_successfully(&mut child, deadline) {
        return None;
    }
    #[cfg(not(unix))]
    let reader = child.stdout.take()?;
    version_output(reader, deadline)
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
    let Some(mut child) = spawn_probe(
        Command::new(binary)
            .arg("--self-test")
            .arg("--config")
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
        deadline,
    ) else {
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
    use super::{health_before, version_output};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };

    #[test]
    fn inherited_stdout_requires_complete_bounded_output_and_eof() {
        use std::io::{self, Read, Write};
        // Simulate a transient writer between two drained fragments.
        struct HeldWriter(bool);
        impl Read for HeldWriter {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.0) {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok(0)
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let prefix = b"relvo-agent 1.".as_slice();
        let data = prefix.chain(HeldWriter(true)).chain(b"0.0\n".as_slice());
        assert_eq!(version_output(data, deadline).as_deref(), Some("1.0.0"));
        let mut oversized = b"relvo-agent 1.0.0\n".to_vec();
        oversized.resize(1025, b' ');
        assert_eq!(version_output(oversized.as_slice(), deadline), None);
        assert_eq!(
            version_output(b"relvo-agent 1.0.0\n\xff".as_slice(), deadline),
            None
        );

        let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        writer.write_all(b"relvo-agent 1.0.0\n").unwrap();
        assert_eq!(
            version_output(reader, Instant::now() + Duration::from_millis(10)),
            None
        );
    }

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
