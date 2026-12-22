//! Panel service installation for `systemd`, `OpenRC`, and `procd`.
//!
//! The panel implements service management locally to avoid a dependency
//! on `relvo_agent::service`. Both implementations use the same FHS layout,
//! role-specific account, direct supervisor commands, and effective UID check
//! via `/proc/self/status`. They also share conventions for init detection
//! (`detect_init_system`) and `logs()`. The panel systemd unit uses a
//! per-service state directory, unconditionally grants `CAP_NET_BIND_SERVICE`,
//! and passes the panel configuration path with `--config`.
//! See `ProdPanelCommandRunner` for output buffering limits.
//! `install()` also provisions the service account on the FHS
//! layout (create `relvo-panel` if missing, chown its state), mirroring
//! the agent manager and `deploy/install.sh`; tempdir-rooted
//! layouts skip both (see `is_fhs_layout`).
//!
//! `Command::new` here is confined to this service module (panel
//! counterpart of the agent's `service/` exception).

use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Panel service name / binary file name.
pub const PANEL_SERVICE_NAME: &str = "relvo-panel";
/// Default panel listen port (no bind capability needed at 8443).
pub const PANEL_LISTEN_PORT: u16 = 8443;

/// Which init system owns the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitSystem {
    Systemd,
    OpenRc,
    Procd,
}

/// Service identity for rendering (mirrors agent `ServiceSpec`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PanelServiceSpec {
    pub name: String,
    pub binary_path: String,
    pub description: String,
    pub user: String,
    pub group: String,
    pub state_dir: String,
    pub listen_port: Option<u16>,
}

impl Default for PanelServiceSpec {
    fn default() -> Self {
        Self {
            name: PANEL_SERVICE_NAME.into(),
            binary_path: "/usr/local/bin/relvo-panel".into(),
            description: "Relvo panel".into(),
            user: PANEL_SERVICE_NAME.into(),
            group: PANEL_SERVICE_NAME.into(),
            state_dir: "/var/lib/relvo".into(),
            listen_port: Some(PANEL_LISTEN_PORT),
        }
    }
}

impl PanelServiceSpec {
    fn needs_bind_capability(&self) -> bool {
        self.listen_port.is_some_and(|p| p < 1024)
    }
}

/// Per-service state dir (`{state}/{name}`): renderer parity with
/// the deploy templates puts cwd-relative defaults in the tree
/// `uninstall --purge` removes, not the shared `/var/lib/relvo`.
fn service_state(spec: &PanelServiceSpec) -> String {
    format!("{}/{}", spec.state_dir.trim_end_matches('/'), spec.name)
}

/// Panel config path the rendered units pass explicitly (deploy
/// parity: `install.sh` creates it empty-if-absent; empty TOML =
/// built-in defaults).
fn service_config(spec: &PanelServiceSpec) -> String {
    format!("/etc/relvo/{}.toml", spec.name)
}

/// systemd unit content. `CAP_NET_BIND_SERVICE` is unconditional
/// (Ambient + Bounding, deploy parity): the panel may be
/// reconfigured onto a privileged port at runtime, which the
/// renderer cannot know.
#[must_use]
pub fn render_systemd(spec: &PanelServiceSpec) -> String {
    let state = service_state(spec);
    format!(
        "[Unit]\nDescription={description}\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nType=simple\nExecStart={binary} --config {config}\nUser={user}\nGroup={group}\n\
WorkingDirectory={state}\nRestart=on-failure\nRestartSec=2s\nKillMode=control-group\n\
CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n\
ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nNoNewPrivileges=yes\n\
LimitNOFILE=1048576\nReadWritePaths={state}\n\n\
[Install]\nWantedBy=multi-user.target\n",
        description = spec.description,
        binary = spec.binary_path,
        config = service_config(spec),
        user = spec.user,
        group = spec.group,
        state = state,
    )
}

/// `OpenRC` init script content (deploy parity: per-service
/// directory + explicit `--config`).
#[must_use]
pub fn render_openrc(spec: &PanelServiceSpec) -> String {
    let cap_lines = if spec.needs_bind_capability() {
        "capabilities=\"CAP_NET_BIND_SERVICE\"\n"
    } else {
        ""
    };
    // `OpenRC` opens logs as the unprivileged service user. Ensure the
    // file exists before dropping privileges, including after rotation.
    format!(
        "#!/sbin/openrc-run\numask 077\nname=\"{name}\"\ndescription=\"{description}\"\n\
command=\"{binary}\"\ncommand_args=\"--config {config}\"\ncommand_user=\"{user}:{group}\"\n\
pidfile=\"/run/{name}.pid\"\ndirectory=\"{state}\"\ncommand_background=true\noutput_log=\"/var/log/{name}.log\"\nerror_log=\"/var/log/{name}.log\"\n{cap}start_pre() {{\n\tcheckpath -f -m 0600 -o \"$command_user\" \"$output_log\"\n}}\n",
        name = spec.name,
        description = spec.description,
        binary = spec.binary_path,
        config = service_config(spec),
        user = spec.user,
        group = spec.group,
        state = service_state(spec),
        cap = cap_lines,
    )
}

mod procd;
pub use procd::render_procd;

/// Render for a given init.
#[must_use]
pub fn render(spec: &PanelServiceSpec, init: InitSystem) -> String {
    match init {
        InitSystem::Systemd => render_systemd(spec),
        InitSystem::OpenRc => render_openrc(spec),
        InitSystem::Procd => render_procd(spec),
    }
}

fn a(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).collect()
}

/// Install argv sequences (argv arrays only, never shell strings).
#[must_use]
pub fn install_argv(name: &str, init: InitSystem) -> Vec<Vec<String>> {
    match init {
        InitSystem::Systemd => vec![
            a(&["systemctl", "daemon-reload"]),
            a(&["systemctl", "enable", "--now", name]),
        ],
        InitSystem::OpenRc => vec![
            a(&["rc-update", "add", name, "default"]),
            a(&["rc-service", name, "start"]),
        ],
        InitSystem::Procd => vec![
            vec![format!("/etc/init.d/{name}"), "enable".into()],
            vec![format!("/etc/init.d/{name}"), "start".into()],
        ],
    }
}

/// Uninstall argv sequences.
#[must_use]
pub fn uninstall_argv(name: &str, init: InitSystem) -> Vec<Vec<String>> {
    match init {
        InitSystem::Systemd => vec![a(&["systemctl", "disable", "--now", name])],
        InitSystem::OpenRc => vec![
            a(&["rc-service", name, "stop"]),
            a(&["rc-update", "del", name, "default"]),
        ],
        InitSystem::Procd => vec![
            vec![format!("/etc/init.d/{name}"), "stop".into()],
            vec![format!("/etc/init.d/{name}"), "disable".into()],
        ],
    }
}

/// Status argv.
#[must_use]
pub fn status_argv(name: &str, init: InitSystem) -> Vec<String> {
    match init {
        InitSystem::Systemd => a(&["systemctl", "is-active", name]),
        InitSystem::OpenRc => a(&["rc-service", name, "status"]),
        InitSystem::Procd => vec![format!("/etc/init.d/{name}"), "status".into()],
    }
}

/// Restart argv.
#[must_use]
pub fn restart_argv(name: &str, init: InitSystem) -> Vec<String> {
    match init {
        InitSystem::Systemd => a(&["systemctl", "restart", name]),
        InitSystem::OpenRc => a(&["rc-service", name, "restart"]),
        InitSystem::Procd => vec![format!("/etc/init.d/{name}"), "restart".into()],
    }
}

/// Bounded `logs` capture (mirrors agent): last 200 lines within
/// 64 KiB for the file-tailed inits.
pub const MAX_LOG_BYTES: u64 = 64 * 1024;
pub const MAX_LOG_LINES: usize = 200;

/// Logs argv: systemd `journalctl`; procd `logread -e <name>`
/// (procd stdout/stderr go to syslog); `OpenRC` reads the rendered
/// `output_log` file, so `None` here (mirrors agent `logs_argv`).
#[must_use]
pub fn logs_argv(name: &str, init: InitSystem) -> Option<Vec<String>> {
    match init {
        InitSystem::Systemd => Some(a(&["journalctl", "-u", name, "--no-pager", "-n", "200"])),
        InitSystem::Procd => Some(vec!["logread".into(), "-e".into(), name.into()]),
        InitSystem::OpenRc => None,
    }
}
/// Panel service failures (static strings only). Manual `Error`
/// impl: the panel crate has no `thiserror` edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanelServiceError {
    NotRoot,
    InitNotDetected,
    SourceBinaryInvalid,
    StateConflict,
    Io(std::io::ErrorKind),
    CommandFailed,
    CommandSpawn,
    InvalidSpecName,
}

impl std::fmt::Display for PanelServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::NotRoot => "root privileges required",
            Self::InitNotDetected => "init system not detected",
            Self::SourceBinaryInvalid => "source binary missing or not executable",
            Self::StateConflict => {
                "OpenWrt state conflict under /var/lib/relvo (deploy/UPGRADING.md)"
            }
            Self::Io(_) => "filesystem operation failed",
            Self::CommandFailed => "supervisor command failed",
            Self::CommandSpawn => "supervisor command could not be spawned",
            Self::InvalidSpecName => "invalid service name",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for PanelServiceError {}

impl From<std::io::Error> for PanelServiceError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}

/// Coarse state from `status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelServiceStatus {
    Active,
    Inactive,
    Unknown,
    Failed,
}

/// Supervisor runner seam (argv arrays only).
pub trait PanelCommandRunner: Send + Sync {
    fn run(&self, argv: &[String]) -> Result<(Option<i32>, String), PanelServiceError>;
}

/// Production runner (`Command::new` confined to this module).
/// Like the agent's `ProdCommandRunner`, this runner uses `output()`
/// to buffer all of stdout before truncating it to 64 KiB. This relies
/// on trusted supervisors producing small outputs.
#[derive(Debug, Default)]
pub struct ProdPanelCommandRunner;

impl PanelCommandRunner for ProdPanelCommandRunner {
    fn run(&self, argv: &[String]) -> Result<(Option<i32>, String), PanelServiceError> {
        let (program, trailing) = argv.split_first().ok_or(PanelServiceError::CommandSpawn)?;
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
                    PanelServiceError::Io(error.kind())
                } else {
                    PanelServiceError::CommandSpawn
                }
            })?;
        let mut capped = out.stdout;
        capped.truncate(64 * 1024);
        Ok((
            out.status.code(),
            String::from_utf8_lossy(&capped).into_owned(),
        ))
    }
}

/// euid probe seam.
pub trait PanelPrivilegeProbe: Send + Sync {
    fn euid(&self) -> u32;
}

/// Real probe via `/proc/self/status`.
#[derive(Debug, Default)]
pub struct ProcPanelPrivilegeProbe;

impl PanelPrivilegeProbe for ProcPanelPrivilegeProbe {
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

/// Production init detection (mirrors agent `ProdInitProbe`):
/// `/proc/1/comm`, falling back to marker paths. Used by the
/// `service` CLI dispatch in `main.rs`.
#[must_use]
pub fn detect_init_system() -> Option<InitSystem> {
    let comm = fs::read_to_string("/proc/1/comm")
        .unwrap_or_default()
        .trim()
        .to_owned();
    detect_from_comm(&comm, |p| Path::new(p).exists())
}

/// Map a PID-1 comm string (+ path-exists probe) to an init system.
#[must_use]
pub fn detect_from_comm(comm: &str, exists: impl Fn(&str) -> bool) -> Option<InitSystem> {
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

/// Injectable filesystem roots (FHS defaults; tempdir-rooted in tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PanelPathSet {
    pub bin_dir: PathBuf,
    pub etc_dir: PathBuf,
    pub state_dir: PathBuf,
    pub unit_dir: PathBuf,
    pub log_dir: PathBuf,
}

/// Validate `spec.name` (mirror of agent `validate_spec_name`):
/// single component, restricted alphabet, checked at manager entry.
pub fn validate_spec_name(name: &str) -> Result<(), PanelServiceError> {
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
        Err(PanelServiceError::InvalidSpecName)
    }
}

impl PanelPathSet {
    #[must_use]
    pub fn for_init(root_prefix: &Path, init: InitSystem) -> Self {
        Self {
            bin_dir: root_prefix.join("usr/local/bin"),
            etc_dir: root_prefix.join("etc/relvo"),
            state_dir: root_prefix.join(match init {
                InitSystem::Procd => "etc/relvo",
                InitSystem::Systemd | InitSystem::OpenRc => "var/lib/relvo",
            }),
            unit_dir: match init {
                InitSystem::Systemd => root_prefix.join("etc/systemd/system"),
                InitSystem::OpenRc | InitSystem::Procd => root_prefix.join("etc/init.d"),
            },
            log_dir: root_prefix.join("var/log"),
        }
    }

    #[must_use]
    pub fn binary_path(&self, spec: &PanelServiceSpec) -> PathBuf {
        self.bin_dir.join(
            Path::new(&spec.binary_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(PANEL_SERVICE_NAME),
        )
    }
    #[must_use]
    pub fn unit_path(&self, spec: &PanelServiceSpec, init: InitSystem) -> PathBuf {
        match init {
            InitSystem::Systemd => self.unit_dir.join(format!("{}.service", spec.name)),
            InitSystem::OpenRc | InitSystem::Procd => self.unit_dir.join(&spec.name),
        }
    }
    #[must_use]
    pub fn spec_state_dir(&self, spec: &PanelServiceSpec) -> PathBuf {
        self.state_dir.join(&spec.name)
    }
    #[must_use]
    fn config_path(&self, spec: &PanelServiceSpec) -> PathBuf {
        self.etc_dir.join(format!("{}.toml", spec.name))
    }
    #[must_use]
    pub fn log_path(&self, spec: &PanelServiceSpec) -> PathBuf {
        self.log_dir.join(format!("{}.log", spec.name))
    }
}

fn ignore_missing(result: std::io::Result<()>) -> std::io::Result<()> {
    match result {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Permission bits of `meta` (real mode on unix; exec bits assumed
/// on other platforms, where only the file check applies).
fn metadata_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        meta.permissions().mode()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o755
    }
}

#[cfg(unix)]
fn apply_mode(path: &Path, mode: u32) -> Result<(), PanelServiceError> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), PanelServiceError> {
    #[cfg(not(unix))]
    let _ = mode;
    let dir = path
        .parent()
        .ok_or(PanelServiceError::Io(std::io::ErrorKind::InvalidInput))?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.display().to_string().replace('/', "_")
    ));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        #[cfg(unix)]
        apply_mode(&tmp, mode)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Create the panel config file empty-if-absent (0644): every
/// rendered unit passes `--config {etc}/relvo-panel.toml` and
/// `Config::load` fails on a missing file, so a bare binary
/// `service install` (no `deploy/install.sh` run) would otherwise
/// crash-loop on first start. An existing operator-edited file is
/// never overwritten (`create_new`).
fn ensure_default_config(path: &Path) -> Result<(), PanelServiceError> {
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(b"# Relvo panel configuration (empty values = built-in defaults).\n")?;
            #[cfg(unix)]
            apply_mode(path, 0o644)?;
            file.sync_all()?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Panel service manager over injected seams.
pub struct PanelServiceManager<R: PanelCommandRunner, P: PanelPrivilegeProbe> {
    pub runner: R,
    pub privilege: P,
    pub paths: PanelPathSet,
    pub init: InitSystem,
}

impl<R: PanelCommandRunner, P: PanelPrivilegeProbe> PanelServiceManager<R, P> {
    pub fn new(runner: R, privilege: P, paths: PanelPathSet, init: InitSystem) -> Self {
        Self {
            runner,
            privilege,
            paths,
            init,
        }
    }

    fn require_root(&self) -> Result<(), PanelServiceError> {
        if self.privilege.euid() == 0 {
            Ok(())
        } else {
            Err(PanelServiceError::NotRoot)
        }
    }

    fn fixup(&self, mut argv: Vec<String>, spec: &PanelServiceSpec) -> Vec<String> {
        if self.init == InitSystem::Procd
            && let Some(first) = argv.first_mut()
        {
            *first = self
                .paths
                .unit_path(spec, self.init)
                .to_string_lossy()
                .into_owned();
        }
        argv
    }

    fn run_checked(&self, argv: &[String]) -> Result<(), PanelServiceError> {
        let (code, _) = self.runner.run(argv)?;
        if code == Some(0) {
            Ok(())
        } else {
            Err(PanelServiceError::CommandFailed)
        }
    }

    /// True only for the production `FHS` layout (see `install()`).
    #[cfg(unix)]
    fn is_fhs_layout(&self) -> bool {
        self.paths.bin_dir == Path::new("/usr/local/bin")
            && self.paths.etc_dir == Path::new("/etc/relvo")
            && self.paths.state_dir == Path::new("/var/lib/relvo")
    }

    /// Ensure the rendered unit's service user exists (FHS layout
    /// only; procd runs as root by convention). Mirrors the agent
    /// `ServiceManager` and the install script on shadow and `BusyBox` hosts.
    #[cfg(unix)]
    fn ensure_service_user(&self, spec: &PanelServiceSpec) -> Result<(), PanelServiceError> {
        if self.init == InitSystem::Procd || !self.is_fhs_layout() {
            return Ok(());
        }
        self.require_root()?;
        validate_spec_name(&spec.user)?;
        validate_spec_name(&spec.group)?;
        relvo_sys_io::service_account::ensure(
            &spec.user,
            &spec.group,
            &PanelServiceError::Io(std::io::ErrorKind::NotFound),
            PanelServiceError::CommandFailed,
            |argv| self.runner.run(argv).map(|out| out.0),
        )
    }

    /// Keep the shared parent traversable. Each service owns only its state directory.
    #[cfg(unix)]
    fn chown_service_dirs(&self, spec: &PanelServiceSpec) -> Result<(), PanelServiceError> {
        if self.init == InitSystem::Procd || !self.is_fhs_layout() {
            return Ok(());
        }
        let state = self.paths.spec_state_dir(spec);
        for (dir, owner, mode) in [
            (&self.paths.state_dir, "root:root".to_owned(), 0o755),
            (&state, format!("{}:{}", spec.user, spec.group), 0o700),
        ] {
            self.run_checked(&[
                "chown".to_owned(),
                owner,
                dir.to_string_lossy().into_owned(),
            ])?;
            apply_mode(dir, mode)?;
        }
        Ok(())
    }

    /// Install/re-install idempotently (root only, atomic binary+unit;
    /// FHS layout also provisions the service user + state-dir
    /// ownership, mirroring the agent manager and `deploy/install.sh`).
    pub fn install(
        &self,
        spec: &PanelServiceSpec,
        source_binary: &Path,
    ) -> Result<(), PanelServiceError> {
        validate_spec_name(&spec.name)?;
        self.require_root()?;
        let meta =
            fs::metadata(source_binary).map_err(|_| PanelServiceError::SourceBinaryInvalid)?;
        if !meta.is_file() || metadata_mode(&meta) & 0o111 == 0 {
            return Err(PanelServiceError::SourceBinaryInvalid);
        }
        // procd uses /etc. Do not start over conflicting state in /var.
        if self.init == InitSystem::Procd
            && let Some(root) = self.paths.etc_dir.parent().and_then(Path::parent)
        {
            let alternate = root.join("var/lib/relvo").join(&spec.name);
            if alternate.try_exists()?
                && (!alternate.is_dir() || fs::read_dir(alternate)?.next().transpose()?.is_some())
            {
                return Err(PanelServiceError::StateConflict);
            }
        }
        #[cfg(unix)]
        self.ensure_service_user(spec)?;
        fs::create_dir_all(&self.paths.bin_dir)?;
        if !self.paths.etc_dir.try_exists()? {
            fs::create_dir_all(&self.paths.etc_dir)?;
            #[cfg(unix)]
            apply_mode(&self.paths.etc_dir, 0o755)?;
        }
        fs::create_dir_all(self.paths.spec_state_dir(spec))?;
        #[cfg(unix)]
        self.chown_service_dirs(spec)?;
        ensure_default_config(&self.paths.config_path(spec))?;
        let staged = self.paths.bin_dir.join(format!(".{}.new", spec.name));
        fs::copy(source_binary, &staged)?;
        #[cfg(unix)]
        apply_mode(&staged, 0o755)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&staged)?
            .sync_all()?;
        fs::rename(&staged, self.paths.binary_path(spec))?;
        fs::File::open(&self.paths.bin_dir)?.sync_all()?;
        atomic_write(
            &self.paths.unit_path(spec, self.init),
            render(spec, self.init).as_bytes(),
            if self.init == InitSystem::Systemd {
                0o644
            } else {
                0o755
            },
        )?;
        for argv in install_argv(&spec.name, self.init) {
            let argv = self.fixup(argv, spec);
            self.run_checked(&argv)?;
        }
        Ok(())
    }

    /// Purge the active working directory, panel config and executable only.
    pub fn uninstall(&self, spec: &PanelServiceSpec, purge: bool) -> Result<(), PanelServiceError> {
        validate_spec_name(&spec.name)?;
        self.require_root()?;
        let unit = self.paths.unit_path(spec, self.init);
        if unit.try_exists()? {
            for argv in uninstall_argv(&spec.name, self.init) {
                let argv = self.fixup(argv, spec);
                // Keep the unit and data available for retry if stopping fails.
                self.run_checked(&argv)?;
            }
            fs::remove_file(&unit)?;
            if self.init == InitSystem::Systemd {
                self.run_checked(&["systemctl".into(), "daemon-reload".into()])?;
            }
        }
        if purge {
            ignore_missing(fs::remove_dir_all(self.paths.spec_state_dir(spec)))?;
            ignore_missing(fs::remove_file(self.paths.config_path(spec)))?;
            ignore_missing(fs::remove_file(self.paths.binary_path(spec)))?;
        }
        Ok(())
    }

    /// Status via supervisor argv.
    pub fn status(&self, spec: &PanelServiceSpec) -> Result<PanelServiceStatus, PanelServiceError> {
        validate_spec_name(&spec.name)?;
        let argv = self.fixup(status_argv(&spec.name, self.init), spec);
        let (code, out) = self.runner.run(&argv)?;
        Ok(match (self.init, code) {
            (_, Some(0)) => PanelServiceStatus::Active,
            (InitSystem::Systemd, Some(3)) => PanelServiceStatus::Inactive,
            (InitSystem::Systemd, _) => PanelServiceStatus::Failed,
            (_, Some(3)) => PanelServiceStatus::Inactive,
            _ if out.contains("started") || out.contains("active") => PanelServiceStatus::Active,
            _ if out.contains("stopped") || out.contains("inactive") => {
                PanelServiceStatus::Inactive
            }
            _ => PanelServiceStatus::Unknown,
        })
    }

    /// Restart via supervisor (root only).
    pub fn restart(&self, spec: &PanelServiceSpec) -> Result<(), PanelServiceError> {
        validate_spec_name(&spec.name)?;
        self.require_root()?;
        let argv = self.fixup(restart_argv(&spec.name, self.init), spec);
        self.run_checked(&argv)
    }

    /// Recent logs (mirrors agent `ServiceManager::logs`):
    /// `journalctl` on systemd, `logread` tail on procd, bounded
    /// file tail (seek to last [`MAX_LOG_BYTES`], last
    /// [`MAX_LOG_LINES`] lines) on `OpenRC`.
    pub fn logs(&self, spec: &PanelServiceSpec) -> Result<String, PanelServiceError> {
        validate_spec_name(&spec.name)?;
        if let Some(argv) = logs_argv(&spec.name, self.init) {
            let (_, out) = self.runner.run(&argv)?;
            if self.init == InitSystem::Procd {
                let lines: Vec<&str> = out.lines().collect();
                let start = lines.len().saturating_sub(MAX_LOG_LINES);
                return Ok(lines[start..].join("\n"));
            }
            return Ok(out);
        }
        let path = self.paths.log_path(spec);
        let mut file = fs::File::open(&path)?;
        let len = file.metadata()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(MAX_LOG_BYTES)))?;
        let mut buf = Vec::new();
        file.take(MAX_LOG_BYTES).read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(MAX_LOG_LINES);
        Ok(lines[start..].join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Root;
    impl PanelPrivilegeProbe for Root {
        fn euid(&self) -> u32 {
            0
        }
    }

    #[derive(Default)]
    struct Supervisor {
        calls: AtomicUsize,
        fail_at: usize,
    }

    impl PanelCommandRunner for Supervisor {
        fn run(&self, _: &[String]) -> Result<(Option<i32>, String), PanelServiceError> {
            let call = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
            Ok((Some(i32::from(call == self.fail_at)), String::new()))
        }
    }

    #[cfg(unix)]
    #[test]
    fn named_install_and_purge_leave_the_default_instance_untouched() {
        let spec = PanelServiceSpec {
            name: "relvo-panel-east".into(),
            binary_path: "/usr/local/bin/relvo-panel-east".into(),
            ..PanelServiceSpec::default()
        };
        let base = PanelServiceSpec::default();
        for init in [InitSystem::Systemd, InitSystem::OpenRc, InitSystem::Procd] {
            let root = std::env::temp_dir().join(format!("relvo-{}", uuid::Uuid::new_v4()));
            let paths = PanelPathSet::for_init(&root, init);
            let original = [
                paths.binary_path(&base),
                paths.config_path(&base),
                paths.unit_path(&base, init),
                paths.spec_state_dir(&base).join("panel.db"),
            ];
            for path in &original {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, "existing").unwrap();
            }
            let executable = root.join("input");
            fs::write(&executable, "candidate").unwrap();
            apply_mode(&executable, 0o755).unwrap();
            let unit = paths.unit_path(&spec, init);
            let config = paths.config_path(&spec);
            let manager = PanelServiceManager::new(Supervisor::default(), Root, paths, init);
            manager.install(&spec, &executable).unwrap();
            assert!(config.is_file());
            assert!(
                fs::read_to_string(&unit)
                    .unwrap()
                    .contains("/etc/relvo/relvo-panel-east.toml")
            );
            manager.uninstall(&spec, true).unwrap();
            assert!(!unit.exists() && !config.exists());
            for path in &original {
                assert_eq!(fs::read_to_string(path).unwrap(), "existing");
            }
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn procd_rejects_conflicting_state_before_installing_a_unit() {
        let root = std::env::temp_dir().join(format!("relvo-{}", uuid::Uuid::new_v4()));
        let paths = PanelPathSet::for_init(&root, InitSystem::Procd);
        let spec = PanelServiceSpec::default();
        assert_eq!(
            paths.spec_state_dir(&spec),
            root.join("etc/relvo/relvo-panel")
        );
        assert!(render_procd(&spec).contains("\"$NAME\" \"/etc/relvo/relvo-panel\" \"$PROG\""));
        let alternate = root.join("var/lib/relvo/relvo-panel");
        fs::create_dir_all(&alternate).unwrap();
        fs::write(alternate.join("panel.db"), b"database").unwrap();
        let manager =
            PanelServiceManager::new(Supervisor::default(), Root, paths, InitSystem::Procd);
        assert_eq!(
            manager.install(&spec, &std::env::current_exe().unwrap()),
            Err(PanelServiceError::StateConflict)
        );
        assert_eq!(fs::read(alternate.join("panel.db")).unwrap(), b"database");
        assert!(!root.join("etc").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn uninstall_preserves_panel_data_after_supervisor_error_and_allows_retry() {
        let spec = PanelServiceSpec::default();
        for init in [InitSystem::Systemd, InitSystem::OpenRc, InitSystem::Procd] {
            for purge in [false, true] {
                // The second step is daemon-reload on systemd and disabling
                // the service on OpenRC and procd.
                for fail_at in [1, 2] {
                    let root = std::env::temp_dir().join(format!("relvo-{}", uuid::Uuid::new_v4()));
                    let paths = PanelPathSet::for_init(&root, init);
                    let unit = paths.unit_path(&spec, init);
                    let files = [
                        paths.binary_path(&spec),
                        paths.etc_dir.join("relvo-panel.toml"),
                        paths.spec_state_dir(&spec).join("panel.db"),
                        paths.spec_state_dir(&spec).join("secrets/ca_master.key"),
                    ];
                    let preserved = [
                        paths.etc_dir.join("relvo-panel.toml.bak"),
                        paths.etc_dir.join("relvo-panel.other"),
                        paths.etc_dir.join("agent.toml"),
                        if init == InitSystem::Procd {
                            root.join("var/lib/relvo/relvo-panel/other.db")
                        } else {
                            paths.etc_dir.join("relvo-panel/other.db")
                        },
                    ];
                    for file in files.iter().chain([&unit]).chain(&preserved) {
                        fs::create_dir_all(file.parent().unwrap()).unwrap();
                        fs::write(file, "fixture").unwrap();
                    }
                    let runner = Supervisor {
                        fail_at,
                        ..Default::default()
                    };
                    let manager = PanelServiceManager::new(runner, Root, paths, init);
                    assert_eq!(
                        manager.uninstall(&spec, purge),
                        Err(PanelServiceError::CommandFailed)
                    );
                    assert_eq!(manager.runner.calls.load(Ordering::Relaxed), fail_at);
                    assert_eq!(unit.exists(), init != InitSystem::Systemd || fail_at == 1);
                    for file in &files {
                        assert_eq!(fs::read_to_string(file).unwrap(), "fixture");
                    }
                    manager.uninstall(&spec, purge).unwrap();
                    manager.uninstall(&spec, purge).unwrap();
                    assert!(!unit.exists());
                    assert!(files.iter().all(|file| file.exists() != purge));
                    for other in &preserved {
                        assert_eq!(fs::read_to_string(other).unwrap(), "fixture");
                    }
                    fs::remove_dir_all(root).unwrap();
                }
            }
        }
    }

    #[test]
    fn panel_uses_the_same_role_and_config_on_each_init() {
        let spec = PanelServiceSpec::default();
        let openrc = render_openrc(&spec);
        assert!(openrc.contains("command_user=\"relvo-panel:relvo-panel\""));
        assert!(openrc.contains("command_args=\"--config /etc/relvo/relvo-panel.toml\""));
        assert!(openrc.contains("umask 077\n"));
        assert!(openrc.contains(
            "start_pre() {\n\tcheckpath -f -m 0600 -o \"$command_user\" \"$output_log\"\n}"
        ));
        let procd = render_procd(&spec);
        assert!(procd.contains("cd \"$1\" && shift && exec \"$@\""));
        assert!(!procd.contains("procd_set_param cwd"));
        assert!(procd.contains("\"--config\" \"/etc/relvo/relvo-panel.toml\""));
        assert!(!procd.contains("command_user="));
    }

    #[test]
    fn golden_systemd_panel() {
        let spec = PanelServiceSpec::default();
        let expected = "[Unit]\nDescription=Relvo panel\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=/usr/local/bin/relvo-panel --config /etc/relvo/relvo-panel.toml\nUser=relvo-panel\nGroup=relvo-panel\nWorkingDirectory=/var/lib/relvo/relvo-panel\nRestart=on-failure\nRestartSec=2s\nKillMode=control-group\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nNoNewPrivileges=yes\nLimitNOFILE=1048576\nReadWritePaths=/var/lib/relvo/relvo-panel\n\n[Install]\nWantedBy=multi-user.target\n";
        assert_eq!(render_systemd(&spec), expected);
    }

    #[test]
    fn bind_capability_unconditional() {
        let low = PanelServiceSpec {
            listen_port: Some(443),
            ..PanelServiceSpec::default()
        };
        assert!(render_systemd(&low).contains("CAP_NET_BIND_SERVICE"));
        assert!(render_systemd(&PanelServiceSpec::default()).contains("CAP_NET_BIND_SERVICE"));
        assert!(
            render_systemd(&PanelServiceSpec::default())
                .contains("AmbientCapabilities=CAP_NET_BIND_SERVICE")
        );
    }

    #[test]
    fn default_config_created_only_when_absent() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "relvo-panel-cfg-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("relvo-panel.toml");
        ensure_default_config(&path).expect("create default config");
        let created = fs::read_to_string(&path).expect("read created config");
        assert!(created.starts_with("# Relvo panel configuration"));
        fs::write(&path, "listen_port = 9443\n").expect("seed operator config");
        ensure_default_config(&path).expect("keep operator config");
        assert_eq!(
            fs::read_to_string(&path).expect("read operator config"),
            "listen_port = 9443\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_euid_real_and_fake() {
        assert_eq!(parse_euid("Uid:\t0\t0\t0\t0\n"), Some(0));
        assert_eq!(parse_euid("Uid:\t1000\t1000\t0\t0\n"), Some(1000));
        assert_eq!(parse_euid("Name:\tx\n"), None);
    }

    #[test]
    fn detect_from_comm_cases() {
        let never = |_: &str| false;
        assert_eq!(
            detect_from_comm("systemd\n", never),
            Some(InitSystem::Systemd)
        );
        assert_eq!(
            detect_from_comm("openrc-init", never),
            Some(InitSystem::OpenRc)
        );
        assert_eq!(detect_from_comm("procd", never), Some(InitSystem::Procd));
        assert_eq!(detect_from_comm("other", never), None);
        assert_eq!(
            detect_from_comm("other", |p| p == "/sbin/openrc-run"),
            Some(InitSystem::OpenRc)
        );
    }

    #[test]
    fn logs_argv_shapes() {
        assert_eq!(
            logs_argv("relvo-panel", InitSystem::Systemd).unwrap()[0],
            "journalctl"
        );
        assert_eq!(
            logs_argv("relvo-panel", InitSystem::Procd).unwrap(),
            vec!["logread", "-e", "relvo-panel"]
        );
        assert_eq!(logs_argv("relvo-panel", InitSystem::OpenRc), None);
    }
}

#[cfg(all(test, unix))]
#[path = "service/account_tests.rs"]
mod account_tests;
