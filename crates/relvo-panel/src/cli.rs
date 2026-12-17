//! Panel commands that run before configuration, tracing, or database access.

use std::error::Error;
use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};

use crate::{openapi, service};

#[derive(Debug, Subcommand)]
pub enum LocalCommand {
    /// Write the `OpenAPI` document (stdout or `--output` file).
    ExportOpenapi {
        /// Output file (default: stdout).
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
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
            Self::Service { action, purge } => run_service_panel(*action, *purge),
            Self::ExportOpenapi { output } => {
                let json = openapi::export_json()?;
                match output {
                    Some(path) => std::fs::write(path, format!("{json}\n"))
                        .map_err(|err| format!("cannot write {}: {err}", path.display()))?,
                    None => println!("{json}"),
                }
                Ok(())
            }
        }
    }
}

fn run_service_panel(
    action: ServiceAction,
    purge: bool,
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
    let spec = service::PanelServiceSpec::default();
    match action {
        ServiceAction::Install => {
            let source = std::env::current_exe()
                .map_err(|e| format!("cannot locate current executable: {e}"))?;
            manager.install(&spec, &source)?;
            println!("installed ({init:?})");
        }
        ServiceAction::Uninstall => manager.uninstall(&spec, purge)?,
        ServiceAction::Status => {
            let name = match manager.status(&spec)? {
                service::PanelServiceStatus::Active => "active",
                service::PanelServiceStatus::Inactive => "inactive",
                service::PanelServiceStatus::Unknown => "unknown",
                service::PanelServiceStatus::Failed => "failed",
            };
            println!("{name}");
        }
        ServiceAction::Logs => {
            let out = manager.logs(&spec)?;
            print!("{out}");
            if !out.is_empty() && !out.ends_with('\n') {
                println!();
            }
        }
        ServiceAction::Restart => manager.restart(&spec)?,
    }
    Ok(())
}
