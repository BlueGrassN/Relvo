//! Native service management for `systemd`, `OpenRC`, and `procd`.
//! Supports install, uninstall (with optional `--purge`), status, logs, and restart.
//!
//! `install`, `uninstall`, and `restart` require
//! euid 0, probed via `/proc/self/status` `Uid:` line (zero-dep, no
//! libc) through an injected [`PrivilegeProbe`]; refusal happens
//! **before any filesystem write or command**. The per-service
//! account is created by `install` when missing (system user via
//! the injected runner, root-only) and owns its own state
//! directory. The parent remains owned by root.
//!
//! All supervisor interaction goes through [`CommandRunner`] with
//! argv arrays (never shell strings). Production `Command::new`
//! lives only here under `service/` (and `updater/`); tests inject a
//! fake recording runner. Fixed FHS paths (`/usr/local/bin`,
//! `/etc/relvo`, `/var/lib/relvo`) are the defaults of [`PathSet`];
//! tests inject a tempdir-rooted `PathSet` so real `/etc` is never
//! touched. Install is idempotent and atomic (tmp+fsync+rename);
//! uninstall of an absent unit succeeds; `--purge` removes only
//! the binary, unit and active working directory. The operator's
//! `agent.toml` is preserved.

pub mod cli;
pub mod manager;
pub mod render;

pub use manager::ServiceManager;
pub(crate) mod control;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use render::{InitSystem, ServiceSpec};

/// Bounded supervisor output captured from any one command.
pub const MAX_COMMAND_OUTPUT: u64 = 64 * 1024;
/// Bounded `logs` output for the file-tailed inits (last 200 lines,
/// 64 KiB cap, matching the systemd `-n 200` shape).
pub const MAX_LOG_BYTES: u64 = 64 * 1024;
pub const MAX_LOG_LINES: usize = 200;

/// Service failures: static strings/kinds only, never raw command
/// output or paths containing secrets.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ServiceError {
    #[error("root privileges required")]
    NotRoot,
    #[error("init system not detected")]
    InitNotDetected,
    #[error("source binary missing or not executable")]
    SourceBinaryInvalid,
    #[error("OpenWrt state conflict under /var/lib/relvo (deploy/UPGRADING.md)")]
    StateConflict,
    #[error("filesystem operation failed")]
    Io(std::io::ErrorKind),
    #[error("supervisor command failed")]
    CommandFailed,
    #[error("supervisor command timed out")]
    Timeout,
    #[error("supervisor command could not be spawned")]
    CommandSpawn,
    #[error("invalid service name")]
    InvalidSpecName,
}

impl From<std::io::Error> for ServiceError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}

/// Coarse service state from `status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceStatus {
    Active,
    Inactive,
    Unknown,
    Failed,
}

/// Result of one supervisor command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    pub code: Option<i32>,
    pub stdout: String,
}

/// Runs one argv array (element 0 = program). Object-safe: tests
/// record argv and return canned outputs; production uses
/// `Command::new` (the only site in `service/`).
pub trait CommandRunner: Send + Sync {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, ServiceError>;
}

/// Run supervisor commands directly with `Command::new(argv[0]).args(argv[1..])`.
/// Restarts use a bounded runner. Other commands use `output()`, which
/// buffers all of stdout before truncating it to [`MAX_COMMAND_OUTPUT`].
/// These calls rely on trusted supervisors producing small outputs.
#[derive(Debug, Default)]
pub struct ProdCommandRunner;

impl CommandRunner for ProdCommandRunner {
    fn run(&self, argv: &[String]) -> Result<CommandOutput, ServiceError> {
        let (program, trailing) = argv.split_first().ok_or(ServiceError::CommandSpawn)?;
        if trailing.iter().any(|arg| arg == "restart") {
            return control::run_bounded(argv, control::RESTART_TIMEOUT);
        }
        let out = Command::new(program)
            .args(trailing)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound
                    && matches!(
                        program.as_str(),
                        "useradd" | "groupadd" | "adduser" | "addgroup"
                    )
                {
                    ServiceError::Io(error.kind())
                } else {
                    ServiceError::CommandSpawn
                }
            })?;
        let cap = usize::try_from(MAX_COMMAND_OUTPUT).unwrap_or(usize::MAX);
        let keep = out.stdout.len().min(cap);
        let capped = out.stdout[..keep].to_vec();
        Ok(CommandOutput {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&capped).into_owned(),
        })
    }
}

/// euid probe seam.
pub trait PrivilegeProbe: Send + Sync {
    fn euid(&self) -> u32;
}

/// Real probe: parse the effective uid (second field of the `Uid:`
/// line) from `/proc/self/status`. Zero dependencies.
#[derive(Debug, Default)]
pub struct ProcPrivilegeProbe;

impl PrivilegeProbe for ProcPrivilegeProbe {
    fn euid(&self) -> u32 {
        parse_euid(&fs::read_to_string("/proc/self/status").unwrap_or_default()).unwrap_or(u32::MAX)
    }
}

/// Parse effective uid from `/proc/self/status` text.
#[must_use]
pub fn parse_euid(status_text: &str) -> Option<u32> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next()?;
            return fields.next()?.parse().ok();
        }
    }
    None
}

/// Validate `spec.name`: a single path component with a restricted
/// alphabet. Checked at every manager entry point so purge paths can
/// never escape the FHS roots (`..`, `/`, prefix tricks rejected).
pub fn validate_spec_name(name: &str) -> Result<(), ServiceError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.contains("..")
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        });
    if ok {
        Ok(())
    } else {
        Err(ServiceError::InvalidSpecName)
    }
}

/// Init-detection probe seam: PID 1 comm + well-known path probes.
pub trait InitProbe: Send + Sync {
    fn detect(&self) -> Option<InitSystem>;
}

/// Production detector: `/proc/1/comm`, falling back to marker paths.
#[derive(Debug, Default)]
pub struct ProdInitProbe;

impl InitProbe for ProdInitProbe {
    fn detect(&self) -> Option<InitSystem> {
        let comm = fs::read_to_string("/proc/1/comm")
            .unwrap_or_default()
            .trim()
            .to_owned();
        detect_from(&comm, |p| Path::new(p).exists())
    }
}

/// Map a PID-1 comm string (+ path exists fn) to an init system.
#[must_use]
pub fn detect_from(comm: &str, exists: impl Fn(&str) -> bool) -> Option<InitSystem> {
    match comm.trim() {
        "systemd" => return Some(InitSystem::Systemd),
        "openrc-init" => return Some(InitSystem::OpenRc),
        "procd" => return Some(InitSystem::Procd),
        _ => {}
    }
    if exists("/run/systemd/system") {
        Some(InitSystem::Systemd)
    } else if exists("/sbin/openrc-run") {
        Some(InitSystem::OpenRc)
    } else if exists("/sbin/procd") {
        Some(InitSystem::Procd)
    } else {
        None
    }
}

/// Injectable filesystem roots (production FHS defaults; tempdir in
/// tests). `unit_dir` is the directory holding the rendered unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathSet {
    pub bin_dir: PathBuf,
    pub etc_dir: PathBuf,
    pub state_dir: PathBuf,
    pub unit_dir: PathBuf,
    pub log_dir: PathBuf,
}

impl PathSet {
    /// Production FHS layout.
    #[must_use]
    pub fn production(root_prefix: &Path) -> Self {
        Self {
            bin_dir: root_prefix.join("usr/local/bin"),
            etc_dir: root_prefix.join("etc/relvo"),
            state_dir: root_prefix.join("var/lib/relvo"),
            unit_dir: root_prefix.join("etc/systemd/system"),
            log_dir: root_prefix.join("var/log"),
        }
    }

    /// Production layout for a given init (unit dir differs).
    #[must_use]
    pub fn for_init(root_prefix: &Path, init: InitSystem) -> Self {
        let mut p = Self::production(root_prefix);
        if init == InitSystem::Procd {
            p.state_dir.clone_from(&p.etc_dir);
        }
        p.unit_dir = match init {
            InitSystem::Systemd => root_prefix.join("etc/systemd/system"),
            InitSystem::OpenRc | InitSystem::Procd => root_prefix.join("etc/init.d"),
        };
        p
    }

    #[must_use]
    pub fn binary_path(&self, spec: &ServiceSpec) -> PathBuf {
        self.bin_dir.join(binary_name(&spec.binary_path))
    }
    #[must_use]
    pub fn unit_path(&self, spec: &ServiceSpec, init: InitSystem) -> PathBuf {
        match init {
            InitSystem::Systemd => self.unit_dir.join(format!("{}.service", spec.name)),
            InitSystem::OpenRc | InitSystem::Procd => self.unit_dir.join(&spec.name),
        }
    }
    #[must_use]
    pub fn spec_state_dir(&self, spec: &ServiceSpec) -> PathBuf {
        self.state_dir.join(&spec.name)
    }
    #[must_use]
    pub fn log_path(&self, spec: &ServiceSpec) -> PathBuf {
        self.log_dir.join(format!("{}.log", spec.name))
    }
}

pub(crate) fn binary_name(path: &str) -> &str {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("relvo-agent")
}

/// Native service management with production filesystem paths.
#[derive(Debug, Default)]
pub struct ServiceModule;

impl ServiceModule {
    /// Production path set (FHS root `/`).
    #[must_use]
    pub fn production_paths(init: InitSystem) -> PathSet {
        PathSet::for_init(Path::new("/"), init)
    }
}
