//! Service-manager-specific watchdog argv, spawn and cancellation.
#[cfg(target_os = "linux")]
use super::launch;
use super::{InitSystem, WatchdogPaths, WatchdogSpawner};
use std::collections::HashMap;
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
/// Transient systemd unit name (`--unit=` value) for one watchdog.
#[must_use]
pub fn watchdog_unit(task_id: &str) -> String {
    format!("relvo-watchdog-{task_id}")
}

/// Scope unit name (`<unit>.scope`) operators stop explicitly.
#[must_use]
pub fn watchdog_scope_unit(task_id: &str) -> String {
    format!("{}.scope", watchdog_unit(task_id))
}

/// `OpenRC` pidfile path (ack dir / `relvo-watchdog-<task>.pid`).
#[must_use]
pub fn watchdog_pidfile(paths: &WatchdogPaths) -> PathBuf {
    paths.ack_path.parent().map_or_else(
        || PathBuf::from(format!("relvo-watchdog-{}.pid", paths.task_id)),
        |d| d.join(format!("relvo-watchdog-{}.pid", paths.task_id)),
    )
}

/// Parse a pidfile's first whitespace-separated token as a pid.
#[must_use]
pub fn parse_pidfile(text: &str) -> Option<u32> {
    text.split_whitespace().next()?.parse().ok()
}

/// Pure cancel argv for the supervisor-owned forms (NB-2):
/// systemd stops the scope unit; `OpenRC` SIGTERMs the pidfile pid
/// via the `kill` argv (confined to this module; no libc). Procd
/// has no supervisor form — the production spawner kills its
/// stored child handle instead, so this returns `None` there.
#[must_use]
pub fn cancel_argv(init: InitSystem, paths: &WatchdogPaths) -> Option<Vec<String>> {
    match init {
        InitSystem::Systemd => Some(vec![
            "systemctl".to_owned(),
            "stop".to_owned(),
            watchdog_scope_unit(&paths.task_id),
        ]),
        InitSystem::OpenRc => {
            let pid = read_pidfile(&watchdog_pidfile(paths))?;
            Some(vec!["kill".to_owned(), pid.to_string()])
        }
        InitSystem::Procd => None,
    }
}

/// Read + parse a pidfile (missing/unparseable ⇒ `None`).
#[must_use]
pub fn read_pidfile(path: &Path) -> Option<u32> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 64 {
        return None;
    }
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(65)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > 64 {
        return None;
    }
    parse_pidfile(&text).filter(|pid| *pid > 1)
}

/// Pure argv construction for the watchdog spawn (testable golden).
/// `binary_to_spawn` is element 0 for OpenRC/procd direct forms and
/// follows `systemd-run --scope` options on systemd. The tail after
/// `--relvo-watchdog` contains the seven arguments parsed by the agent.
#[must_use]
pub fn watchdog_argv(init: InitSystem, paths: &WatchdogPaths) -> Vec<String> {
    let binary = paths.binary_to_spawn.to_string_lossy().into_owned();
    let swap_unix = paths.swap_time_unix().to_string();
    let mut tail: Vec<String> = vec![
        "--relvo-watchdog".to_owned(),
        paths.task_id.clone(),
        paths.ack_path.to_string_lossy().into_owned(),
        paths.backup_path.to_string_lossy().into_owned(),
        paths.current_path.to_string_lossy().into_owned(),
        paths.target_version.clone(),
        swap_unix,
        paths.config_path.to_string_lossy().into_owned(),
    ];
    // A distinct entry point stops older candidates from silently reverting
    // to the legacy unit name or looking in the admin ledger for the WAL.
    if let Some(state) = &paths.service_state {
        tail.splice(
            0..1,
            [
                "service".to_owned(),
                "watch-upgrade".to_owned(),
                state.to_string_lossy().into_owned(),
            ],
        );
    }
    match init {
        InitSystem::Systemd => {
            let mut argv = vec![
                "systemd-run".to_owned(),
                "--scope".to_owned(),
                format!("--unit={}", watchdog_unit(&paths.task_id)),
                binary,
            ];
            argv.extend(tail);
            argv
        }
        InitSystem::OpenRc => {
            let pidfile = watchdog_pidfile(paths);
            let mut argv = vec![
                "start-stop-daemon".to_owned(),
                "--start".to_owned(),
                "--background".to_owned(),
                "--make-pidfile".to_owned(),
                "--pidfile".to_owned(),
                pidfile.to_string_lossy().into_owned(),
                "--exec".to_owned(),
                binary,
                "--".to_owned(),
            ];
            argv.extend(tail);
            argv
        }
        InitSystem::Procd => {
            // Documented limitation: direct detached spawn (see module doc).
            let mut argv = vec![binary];
            argv.extend(tail);
            argv
        }
    }
}

/// Launch the staged binary and validate an exec-time signal, matching the
/// exact task argv, peer credentials, executable and init-specific PID.
#[derive(Clone, Debug)]
pub struct SelfReexecSpawner {
    pub init: InitSystem,
    snapshot_required: bool,
    #[cfg(target_os = "linux")]
    service_state: Option<PathBuf>,
    children: Arc<Mutex<HashMap<String, Child>>>,
}

impl SelfReexecSpawner {
    #[must_use]
    pub fn new(init: InitSystem) -> Self {
        Self {
            init,
            snapshot_required: false,
            #[cfg(target_os = "linux")]
            service_state: None,
            children: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn requiring_snapshot(mut self, required: bool) -> Self {
        self.snapshot_required = required;
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn for_system_service(state: PathBuf, init: InitSystem) -> Self {
        let mut launcher = Self::new(init).requiring_snapshot(true);
        launcher.service_state = Some(state);
        launcher
    }

    #[cfg(target_os = "linux")]
    fn store_child(&self, task_id: &str, child: Child) {
        if let Ok(mut map) = self.children.lock() {
            map.insert(task_id.to_owned(), child);
        }
    }

    fn take_child(&self, task_id: &str) -> Option<Child> {
        self.children
            .lock()
            .ok()
            .and_then(|mut map| map.remove(task_id))
    }
}

fn run_command_argv(argv: &[String]) -> Result<(), String> {
    let result = crate::service::control::run_bounded(argv, Duration::from_secs(1))
        .map_err(|error| error.to_string())?;
    if result.code == Some(0) {
        Ok(())
    } else {
        Err("watchdog cancellation failed".into())
    }
}

impl WatchdogSpawner for SelfReexecSpawner {
    fn spawn_watchdog(&self, paths: &WatchdogPaths) -> Result<u32, String> {
        #[cfg(target_os = "linux")]
        {
            let mut request = paths.clone();
            request.service_state.clone_from(&self.service_state);
            let (child, pid) = launch::spawn(self.init, &request, self.snapshot_required)?;
            if self.init == InitSystem::Procd {
                self.store_child(&paths.task_id, child);
            }
            Ok(pid)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = paths;
            Err("authenticated watchdog startup requires Linux".into())
        }
    }

    fn cancel_watchdog(&self, paths: &WatchdogPaths) -> Result<(), String> {
        match self.init {
            InitSystem::Procd => {
                if let Some(mut child) = self.take_child(&paths.task_id) {
                    if child
                        .try_wait()
                        .map_err(|_| "cannot inspect watchdog")?
                        .is_none()
                    {
                        child.kill().map_err(|_| "cannot cancel watchdog")?;
                    }
                    child.wait().map_err(|_| "cannot reap watchdog")?;
                }
                Ok(())
            }
            InitSystem::Systemd | InitSystem::OpenRc => {
                let Some(argv) = cancel_argv(self.init, paths) else {
                    return Ok(());
                };
                #[cfg(target_os = "linux")]
                if self.init == InitSystem::OpenRc {
                    let binary = fs::symlink_metadata(&paths.binary_to_spawn)
                        .or_else(|_| fs::symlink_metadata(&paths.current_path))
                        .map_err(|_| "watchdog executable unavailable")?;
                    let pid = argv
                        .last()
                        .and_then(|value| value.parse::<u32>().ok())
                        .ok_or("invalid watchdog PID")?;
                    if !launch::process_matches(paths, &binary, pid) {
                        return Err("refusing cancellation of unrelated process".into());
                    }
                }
                run_command_argv(&argv)?;
                if self.init == InitSystem::OpenRc {
                    let _ = fs::remove_file(watchdog_pidfile(paths));
                }
                Ok(())
            }
        }
    }
}
