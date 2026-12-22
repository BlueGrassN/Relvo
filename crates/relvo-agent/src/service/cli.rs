//! Agent service and updater commands shared by both executable entry points.

#[cfg(target_os = "linux")]
pub(crate) mod upgrade;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::process::ExitCode;

use super::render::{InitSystem, ServiceSpec};
use super::{
    CommandRunner, InitProbe, PathSet, ProcPrivilegeProbe, ProdCommandRunner, ProdInitProbe,
    ServiceManager, ServiceStatus,
};
use crate::updater::RestartHook;
use crate::updater::watchdog::{WatchdogOutcome, run_watchdog_command, watchdog_paths_from_args};

/// A native service operation. Only uninstallation accepts a purge flag.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), derive(Copy))]
pub enum ServiceCmd {
    Install,
    Uninstall {
        purge: bool,
    },
    Status,
    Logs,
    Restart,
    #[cfg(target_os = "linux")]
    Upgrade {
        config: PathBuf,
        task: PathBuf,
        package: PathBuf,
    },
    #[cfg(target_os = "linux")]
    WatchUpgrade(Vec<String>),
    #[cfg(target_os = "linux")]
    AuthorizeUpgrade {
        config: PathBuf,
        task: PathBuf,
    },
}

impl ServiceCmd {
    /// Parse the positional arguments following the service subcommand.
    #[must_use]
    pub fn parse(args: &[String]) -> Option<Self> {
        match args {
            [action] if action == "install" => Some(Self::Install),
            [action] if action == "status" => Some(Self::Status),
            [action] if action == "logs" => Some(Self::Logs),
            [action] if action == "restart" => Some(Self::Restart),
            [action] if action == "uninstall" => Some(Self::Uninstall { purge: false }),
            [action, flag] if action == "uninstall" && flag == "--purge" => {
                Some(Self::Uninstall { purge: true })
            }
            #[cfg(target_os = "linux")]
            [action, a, config, b, task, c, package]
                if action == "upgrade"
                    && a == "--config"
                    && b == "--task"
                    && c == "--package"
                    && [config, task, package]
                        .iter()
                        .all(|p| Path::new(p).is_absolute()) =>
            {
                Some(Self::Upgrade {
                    config: config.into(),
                    task: task.into(),
                    package: package.into(),
                })
            }
            #[cfg(target_os = "linux")]
            [action, a, config, b, task]
                if action == "authorize-upgrade"
                    && a == "--config"
                    && b == "--task"
                    && Path::new(config).is_absolute()
                    && Path::new(task).is_absolute() =>
            {
                Some(Self::AuthorizeUpgrade {
                    config: config.into(),
                    task: task.into(),
                })
            }
            #[cfg(target_os = "linux")]
            [action, tail @ ..] if action == "watch-upgrade" && tail.len() == 8 => {
                Some(Self::WatchUpgrade(tail.to_vec()))
            }
            _ => None,
        }
    }
}

/// Production service manager (FHS paths for the detected init).
fn prod_service_manager<R: CommandRunner>(
    runner: R,
) -> Option<ServiceManager<R, ProcPrivilegeProbe, ProdInitProbe>> {
    let init = ProdInitProbe.detect()?;
    Some(ServiceManager::new(
        runner,
        ProcPrivilegeProbe,
        ProdInitProbe,
        PathSet::for_init(Path::new("/"), init),
    ))
}

/// Only the watchdog may retry a rejected restart after restoring the old file.
struct ServiceRestartHook(ServiceSpec);

impl RestartHook for ServiceRestartHook {
    fn restart(&self) -> Result<(), String> {
        let manager = prod_service_manager(super::control::RecoveryRunner::new())
            .ok_or("init system not detected")?;
        manager.restart_restored(&self.0).map_err(|e| e.to_string())
    }
}

pub fn run_watchdog_mode(tail: &[String]) -> ExitCode {
    watchdog(tail, None)
}

fn watchdog(tail: &[String], state: Option<&Path>) -> ExitCode {
    let mut paths = match watchdog_paths_from_args(tail) {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    paths.service_state = state.map(Path::to_path_buf);
    let spec = ServiceSpec::agent();
    #[cfg(target_os = "linux")]
    let spec = if state.is_some() {
        match upgrade::service_for(&paths.current_path) {
            Ok(target) => target,
            Err(message) => {
                eprintln!("watchdog startup failed: {message}");
                return ExitCode::from(3);
            }
        }
    } else {
        spec
    };
    let outcome = match run_watchdog_command(&paths, &ServiceRestartHook(spec)) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("watchdog startup failed: {error}");
            return ExitCode::from(3);
        }
    };
    match outcome {
        WatchdogOutcome::Healthy => {
            println!("watchdog: healthy");
            ExitCode::SUCCESS
        }
        WatchdogOutcome::RecoveryFailed(error) => {
            eprintln!("watchdog recovery failed: {error}");
            ExitCode::from(3)
        }
        WatchdogOutcome::RolledBack => {
            eprintln!("watchdog: rolled back");
            ExitCode::from(1)
        }
    }
}

fn init_name(init: InitSystem) -> &'static str {
    match init {
        InitSystem::Systemd => "systemd",
        InitSystem::OpenRc => "openrc",
        InitSystem::Procd => "procd",
    }
}

fn status_name(status: ServiceStatus) -> &'static str {
    match status {
        ServiceStatus::Active => "active",
        ServiceStatus::Inactive => "inactive",
        ServiceStatus::Unknown => "unknown",
        ServiceStatus::Failed => "failed",
    }
}

pub fn run_service_mode(cmd: ServiceCmd) -> ExitCode {
    let Some(manager) = prod_service_manager(ProdCommandRunner) else {
        eprintln!("error: init system not detected");
        return ExitCode::from(1);
    };
    let spec = ServiceSpec::agent();
    let result: Result<(), super::ServiceError> = match cmd {
        #[cfg(target_os = "linux")]
        ServiceCmd::Upgrade {
            config,
            task,
            package,
        } => match upgrade::install(&config, &task, &package) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("signed service upgrade failed: {message}");
                return ExitCode::FAILURE;
            }
        },
        #[cfg(target_os = "linux")]
        ServiceCmd::AuthorizeUpgrade { config, task } => {
            return match upgrade::authorized::authorize(&config, &task) {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("authorized service upgrade failed: {message}");
                    ExitCode::FAILURE
                }
            };
        }
        #[cfg(target_os = "linux")]
        ServiceCmd::WatchUpgrade(args) => {
            let Some((state, tail)) = args.split_first() else {
                return ExitCode::from(2);
            };
            return watchdog(tail, Some(Path::new(state)));
        }
        ServiceCmd::Install => {
            if let Ok(source) = std::env::current_exe() {
                manager
                    .install(&spec, &source)
                    .map(|detected| println!("installed ({})", init_name(detected)))
            } else {
                eprintln!("error: cannot locate current executable");
                return ExitCode::from(1);
            }
        }
        ServiceCmd::Uninstall { purge } => manager.uninstall(&spec, purge),
        ServiceCmd::Status => manager
            .status(&spec)
            .map(|s| println!("{}", status_name(s))),
        ServiceCmd::Logs => manager.logs(&spec).map(|out| {
            print!("{out}");
            if !out.ends_with('\n') {
                println!();
            }
        }),
        ServiceCmd::Restart => manager.restart(&spec),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
