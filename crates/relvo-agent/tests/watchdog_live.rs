#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! E2E-26 native helper. The ignored subprocess entry points only run in
//! scripts/test-watchdog-live.py's private PID and network namespaces.

#[path = "watchdog_live/install.rs"]
mod install;

use relvo_agent::updater::watchdog::{
    HEALTHY_ACK_TIMEOUT, RestartHook, WatchdogOutcome, WatchdogPaths, probe_binary_version,
    run_binary_watchdog, validate_ack,
};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

const TASK: &str = "watchdog-live";
const VERSION: &str = "99.0.0";
const CURRENT: &str = "./relvo-agent";
const CONFIG: &str = "agent.toml";

fn validate_fixture() {
    let root = env::current_dir().unwrap();
    assert_eq!(root.file_name().unwrap(), "ingress");
    assert!(
        root.parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("relvo-watchdog-")
    );
    assert_eq!(
        fs::read_link("/proc/self/ns/net").unwrap(),
        PathBuf::from(env::var_os("RELVO_FIXTURE_NETNS").unwrap())
    );
    for name in [CURRENT, CONFIG, "state/snapshot.wal", "candidate"] {
        let path = Path::new(name);
        assert_eq!(path.canonicalize().unwrap(), root.join(path));
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_file());
    }
}

fn target_version() -> &'static str {
    if env::var_os("RELVO_FIXTURE_NATIVE").is_some() {
        env!("CARGO_PKG_VERSION")
    } else {
        VERSION
    }
}

fn run_agent() -> Command {
    let root = env::current_dir().unwrap();
    let mut command = Command::new(root.join(CURRENT));
    command
        .current_dir(root.join("state"))
        .arg("--config")
        .arg(root.join(CONFIG))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

struct Restore;

impl RestartHook for Restore {
    fn restart(&self) -> Result<(), String> {
        if env::var_os("RELVO_FIXTURE_DISCONNECTED").is_some() {
            // PID 1 owns the candidate. Wait for it to release its listener
            // once the old executable has been restored, as a manager would.
            install::wait_file("candidate.stopped");
        }
        let agent = run_agent().spawn().map_err(|err| err.to_string())?;
        fs::write("restored.pid", agent.id().to_string()).map_err(|err| err.to_string())?;
        // The isolated PID namespace's init process waits on this child.
        Ok(())
    }
}

#[test]
fn native_version_probe() {
    let binary = Path::new(env!("CARGO_BIN_EXE_relvo-agent"));
    assert_eq!(
        probe_binary_version(binary).as_deref(),
        Some(env!("CARGO_PKG_VERSION"))
    );
}

#[test]
#[ignore = "scripts/test-watchdog-live.py launches this process with setsid"]
fn watchdog_child() {
    validate_fixture();
    let paths = WatchdogPaths::for_task(
        Path::new("state"),
        TASK,
        target_version(),
        Path::new(CURRENT),
        Path::new(CONFIG),
    );
    assert!(paths.backup_path.is_file());
    let started = Instant::now();
    fs::write("ready", std::process::id().to_string()).unwrap();
    let result = run_binary_watchdog(&paths, &Restore);
    assert!(!paths.backup_path.exists());
    match result {
        WatchdogOutcome::RecoveryFailed(error) => panic!("watchdog recovery failed: {error}"),
        WatchdogOutcome::Healthy => assert!(validate_ack(&paths)),
        WatchdogOutcome::RolledBack => {
            assert!(!paths.ack_path.exists());
            assert!(Path::new("restored.pid").is_file());
        }
    }
    fs::write(
        "result",
        format!(
            "{result:?} {} {}",
            started.elapsed().as_millis(),
            HEALTHY_ACK_TIMEOUT.as_millis()
        ),
    )
    .unwrap();
}
