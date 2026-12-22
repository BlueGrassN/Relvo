//! Panel commands that run before configuration, tracing, or database access.

use std::error::Error;
use std::path::Path;

use clap::{Subcommand, ValueEnum};

use crate::service;

#[derive(Debug, Subcommand)]
pub enum LocalCommand {
    /// Native service lifecycle (root required for mutating ops).
    Service {
        #[arg(value_enum)]
        action: ServiceAction,
        /// Only valid with `uninstall`.
        #[arg(long)]
        purge: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServiceAction {
    Install,
    Uninstall,
    Status,
    Logs,
    Restart,
}

impl LocalCommand {
    /// The global config option has no effect on these operations.
    pub fn run(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        match self {
            Self::Service { action, purge } => {
                run_service_panel(*action, *purge, &service::PanelServiceSpec::default())
            }
        }
    }
}

/// Apply a lifecycle command to the instance selected by this executable.
pub fn run_service_panel(
    action: ServiceAction,
    purge: bool,
    spec: &service::PanelServiceSpec,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if purge && action != ServiceAction::Uninstall {
        return Err("--purge is only valid with `service uninstall`".into());
    }
    let init = service::detect_init_system().ok_or("init system not detected")?;
    let manager = service::PanelServiceManager::new(
        service::ProdPanelCommandRunner,
        service::ProcPanelPrivilegeProbe,
        service::PanelPathSet::for_init(Path::new("/"), init),
        init,
    );
    match action {
        ServiceAction::Install => {
            let source = std::env::current_exe()
                .map_err(|e| format!("cannot locate current executable: {e}"))?;
            manager.install(spec, &source)?;
            println!("installed ({init:?})");
        }
        ServiceAction::Uninstall => manager.uninstall(spec, purge)?,
        ServiceAction::Status => {
            let name = match manager.status(spec)? {
                service::PanelServiceStatus::Active => "active",
                service::PanelServiceStatus::Inactive => "inactive",
                service::PanelServiceStatus::Unknown => "unknown",
                service::PanelServiceStatus::Failed => "failed",
            };
            println!("{name}");
        }
        ServiceAction::Logs => {
            let out = manager.logs(spec)?;
            print!("{out}");
            if !out.is_empty() && !out.ends_with('\n') {
                println!();
            }
        }
        ServiceAction::Restart => manager.restart(spec)?,
    }
    Ok(())
}
