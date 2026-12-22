//! Native lifecycle for the standalone binary. The CLI owns only its fixed
//! unit, executable, rules file and dedicated state directory.
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use relvo_agent::service::render::{InitSystem, ServiceSpec, render};
use relvo_agent::service::{
    CommandRunner, InitProbe, PathSet, PrivilegeProbe, ProcPrivilegeProbe, ProdCommandRunner,
    ProdInitProbe, ServiceError, ServiceManager, ServiceStatus,
};
use relvo_cli::memory::MemoryProfile;

use crate::config;

#[derive(Clone, Copy, Subcommand)]
pub enum Action {
    /// Install this executable and enable the standalone service.
    Install,
    /// Stop, disable and remove the standalone service.
    Uninstall {
        /// Also remove the executable, rules.toml and standalone state.
        #[arg(long)]
        purge: bool,
    },
    /// Show the supervisor's current service state.
    Status,
    /// Print recent service logs.
    Logs,
    /// Restart the service through its supervisor.
    Restart,
}

// Resolve the supervisor once so path checks and manager actions always
// refer to the same unit and working directory.
struct SelectedInit(InitSystem);

impl InitProbe for SelectedInit {
    fn detect(&self) -> Option<InitSystem> {
        Some(self.0)
    }
}

// OpenWrt's /var commonly points into volatile /tmp. The CLI must have a
// persistent working directory, even before its first start after reboot.
// The manager and renderer both append the service name to this parent.
fn state_parent(init: InitSystem) -> &'static str {
    match init {
        InitSystem::Procd => "etc/relvo",
        InitSystem::Systemd | InitSystem::OpenRc => "var/lib/relvo",
    }
}

fn service_paths(root: &Path, init: InitSystem) -> PathSet {
    let mut paths = PathSet::for_init(root, init);
    paths.state_dir = root.join(state_parent(init));
    paths
}

fn spec(init: InitSystem) -> ServiceSpec {
    ServiceSpec {
        name: "relvo".into(),
        binary_path: "/usr/local/bin/relvo".into(),
        description: "Relvo standalone forwarding".into(),
        user: "relvo".into(),
        group: "relvo".into(),
        state_dir: format!("/{}", state_parent(init)),
        listen_port: None,
        config_path: Some("/etc/relvo/rules.toml".into()),
    }
}

pub fn run(action: Action) -> Result<()> {
    let init = ProdInitProbe
        .detect()
        .ok_or(ServiceError::InitNotDetected)?;
    let manager = ServiceManager::new(
        ProdCommandRunner,
        ProcPrivilegeProbe,
        SelectedInit(init),
        service_paths(Path::new("/"), init),
    );
    execute(
        &manager,
        action,
        &std::env::current_exe()?,
        io::stdout().lock(),
    )
}

fn execute<R: CommandRunner, P: PrivilegeProbe>(
    manager: &ServiceManager<R, P, SelectedInit>,
    action: Action,
    source: &Path,
    mut output: impl Write,
) -> Result<()> {
    let init = manager.init_probe.0;
    let spec = spec(init);
    let paths = &manager.paths;
    let config = paths.etc_dir.join("rules.toml");
    let binary = paths.binary_path(&spec);
    let state = paths.spec_state_dir(&spec);
    if matches!(
        action,
        Action::Install | Action::Uninstall { .. } | Action::Restart
    ) {
        ensure!(manager.privilege.euid() == 0, ServiceError::NotRoot);
        let unit = paths.unit_path(&spec, init);
        check_unit(&unit, &spec, init)?;
        if matches!(action, Action::Restart) {
            ensure!(
                unit.try_exists()?,
                "the standalone service is not installed"
            );
        }
    }
    if matches!(action, Action::Install | Action::Uninstall { purge: true }) {
        for path in [&config, &binary, &state] {
            reject_links(path)?;
        }
    }
    match action {
        Action::Install => {
            validate_rules(&config).context("check /etc/relvo/rules.toml before installation")?;
            manager.install(&spec, source)?;
            writeln!(output, "installed relvo")?;
        }
        Action::Uninstall { purge } => {
            manager.uninstall(&spec, purge)?;
            // Only the standalone CLI owns rules.toml.
            if purge && config.try_exists()? {
                fs::remove_file(config)?;
            }
        }
        Action::Status => {
            let status = match manager.status(&spec)? {
                ServiceStatus::Active => "active",
                ServiceStatus::Inactive => "inactive",
                ServiceStatus::Failed => "failed",
                ServiceStatus::Unknown => "unknown",
            };
            writeln!(output, "{status}")?;
        }
        Action::Logs => {
            let logs = manager.logs(&spec)?;
            write!(output, "{logs}")?;
            if !logs.is_empty() && !logs.ends_with('\n') {
                writeln!(output)?;
            }
        }
        Action::Restart => manager.restart(&spec)?,
    }
    Ok(())
}

/// Use the same bounded file reader and redacted rule decoding as foreground
/// startup. Installation never opens listeners or resolves remote endpoints.
fn validate_rules(path: &Path) -> Result<()> {
    ensure!(path.is_file(), "a regular rules file is required");
    let config = config::load(path, MemoryProfile::detect(false))?;
    let base = path.parent().context("missing configuration directory")?;
    let transports = config.trust.build(base, config.local_node)?;
    for row in config.rules {
        let mut rule: config::RuleConfig = config::decode(row)?;
        rule.proxy_settings(rule.transport()?)?;
        rule.take_path(config.local_node, &transports)?;
    }
    Ok(())
}

fn reject_links(path: &Path) -> Result<()> {
    for part in path.ancestors() {
        match part.symlink_metadata() {
            Ok(meta) => ensure!(!meta.is_symlink(), "service path contains a symbolic link"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// CLI-only installations can coexist with an operator-managed service of
/// the same name. Never overwrite or remove an unrecognized unit.
fn check_unit(path: &Path, spec: &ServiceSpec, init: InitSystem) -> Result<()> {
    reject_links(path)?;
    if !path.try_exists()? {
        return Ok(());
    }
    ensure!(path.is_file(), "unexpected service unit type");
    let expected = render(spec, init);
    let mut current = Vec::new();
    fs::File::open(path)?
        .take(u64::try_from(expected.len())? + 1)
        .read_to_end(&mut current)?;
    ensure!(
        current == expected.as_bytes(),
        "the existing relvo unit is not managed by this CLI"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
