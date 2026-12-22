//! `ServiceManager` implementation (split from `mod.rs` for the
//! per-file size cap): install/uninstall/status/logs/restart over
//! injected `CommandRunner`/`PrivilegeProbe`/`InitProbe` seams.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::{
    CommandOutput, CommandRunner, InitProbe, MAX_LOG_BYTES, MAX_LOG_LINES, PathSet, PrivilegeProbe,
    ServiceError, ServiceStatus, binary_name, render, validate_spec_name,
};
use crate::service::render::{InitSystem, ServiceSpec};
fn fsync_dir(dir: &Path) -> Result<(), ServiceError> {
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Permission bits of `meta`: real mode on unix; on other
/// platforms there is no mode to interrogate, so executability is
/// taken from the file check alone (constant with the exec bits
/// set, matching the sys-io cfg-fallback precedent).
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
fn apply_mode(path: &Path, mode: u32) -> Result<(), ServiceError> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Atomic write: tmp file in the same directory, fsync, rename,
/// fsync dir. Mode applied before rename.
fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ServiceError> {
    #[cfg(not(unix))]
    let _ = mode;
    let dir = path
        .parent()
        .ok_or(ServiceError::Io(std::io::ErrorKind::InvalidInput))?;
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
    fsync_dir(dir)
}
/// The service manager, parameterized by injected seams.
pub struct ServiceManager<R: CommandRunner, P: PrivilegeProbe, I: InitProbe> {
    pub runner: R,
    pub privilege: P,
    pub init_probe: I,
    pub paths: PathSet,
}

impl<R: CommandRunner, P: PrivilegeProbe, I: InitProbe> ServiceManager<R, P, I> {
    pub fn new(runner: R, privilege: P, init_probe: I, paths: PathSet) -> Self {
        Self {
            runner,
            privilege,
            init_probe,
            paths,
        }
    }

    fn require_root(&self) -> Result<(), ServiceError> {
        if self.privilege.euid() == 0 {
            Ok(())
        } else {
            Err(ServiceError::NotRoot)
        }
    }

    fn detect(&self) -> Result<InitSystem, ServiceError> {
        self.init_probe
            .detect()
            .ok_or(ServiceError::InitNotDetected)
    }

    /// Rewrite procd argv[0] to the (possibly remapped) unit path.
    fn fixup(
        argv: Vec<String>,
        spec: &ServiceSpec,
        init: InitSystem,
        paths: &PathSet,
    ) -> Vec<String> {
        if init != InitSystem::Procd {
            return argv;
        }
        let mut argv = argv;
        if let Some(first) = argv.first_mut() {
            *first = paths.unit_path(spec, init).to_string_lossy().into_owned();
        }
        argv
    }

    fn run_checked(&self, argv: &[String]) -> Result<CommandOutput, ServiceError> {
        let out = self.runner.run(argv)?;
        if out.code == Some(0) {
            Ok(out)
        } else {
            Err(ServiceError::CommandFailed)
        }
    }

    /// True only for the production FHS layout (the layout the
    /// production constructor in `main.rs` builds). Tempdir-rooted
    /// layouts (tests, embedders) manage their own users; this
    /// manager provisions the service account only where the
    /// rendered unit's fixed FHS paths actually apply.
    #[cfg(unix)]
    fn is_fhs_layout(&self) -> bool {
        self.paths.bin_dir == Path::new("/usr/local/bin")
            && self.paths.etc_dir == Path::new("/etc/relvo")
            && self.paths.state_dir == Path::new("/var/lib/relvo")
    }

    /// Ensure the rendered unit's service user exists (created
    /// idempotently; root-only, procd runs as root by convention).
    /// No-op outside unix and outside the FHS layout. Creation
    /// goes through the injected runner (argv arrays only) so the
    /// supervisor seam stays the single command channel.
    #[cfg(unix)]
    fn ensure_service_user(
        &self,
        spec: &ServiceSpec,
        init: InitSystem,
    ) -> Result<(), ServiceError> {
        if init == InitSystem::Procd || !self.is_fhs_layout() {
            return Ok(());
        }
        self.require_root()?;
        validate_spec_name(&spec.user)?;
        validate_spec_name(&spec.group)?;
        relvo_sys_io::service_account::ensure(
            &spec.user,
            &spec.group,
            &ServiceError::Io(std::io::ErrorKind::NotFound),
            ServiceError::CommandFailed,
            |argv| self.runner.run(argv).map(|out| out.code),
        )
    }

    /// Keep the shared parent traversable. Each service owns only its state directory.
    #[cfg(unix)]
    fn chown_service_dirs(&self, spec: &ServiceSpec, init: InitSystem) -> Result<(), ServiceError> {
        if init == InitSystem::Procd || !self.is_fhs_layout() {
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

    /// Install (or re-install idempotently): ensure the service
    /// user (FHS layout only), copy `source_binary` to the FHS bin
    /// path atomically, provision the state directory for the
    /// service account, write the unit, then enable+start via
    /// the supervisor. Refuses before any write when not root or
    /// the source is invalid.
    pub fn install(
        &self,
        spec: &ServiceSpec,
        source_binary: &Path,
    ) -> Result<InitSystem, ServiceError> {
        validate_spec_name(&spec.name)?;
        self.require_root()?;
        let meta = fs::metadata(source_binary).map_err(|_| ServiceError::SourceBinaryInvalid)?;
        if !meta.is_file() || metadata_mode(&meta) & 0o111 == 0 {
            return Err(ServiceError::SourceBinaryInvalid);
        }
        let init = self.detect()?;
        // procd uses /etc. Do not start over conflicting state in /var.
        if init == InitSystem::Procd
            && let Some(root) = self.paths.etc_dir.parent().and_then(Path::parent)
        {
            let alternate = root.join("var/lib/relvo").join(&spec.name);
            if alternate.try_exists()?
                && (!alternate.is_dir() || fs::read_dir(alternate)?.next().transpose()?.is_some())
            {
                return Err(ServiceError::StateConflict);
            }
        }
        #[cfg(unix)]
        self.ensure_service_user(spec, init)?;
        fs::create_dir_all(&self.paths.bin_dir)?;
        if !self.paths.etc_dir.try_exists()? {
            fs::create_dir_all(&self.paths.etc_dir)?;
            #[cfg(unix)]
            apply_mode(&self.paths.etc_dir, 0o755)?;
        }
        fs::create_dir_all(self.paths.spec_state_dir(spec))?;
        #[cfg(unix)]
        self.chown_service_dirs(spec, init)?;
        let staged = self
            .paths
            .bin_dir
            .join(format!(".{}.new", binary_name(&spec.binary_path)));
        fs::copy(source_binary, &staged)?;
        #[cfg(unix)]
        apply_mode(&staged, 0o755)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&staged)?
            .sync_all()?;
        fs::rename(&staged, self.paths.binary_path(spec))?;
        fsync_dir(&self.paths.bin_dir)?;
        let unit = render::render(spec, init);
        atomic_write(
            &self.paths.unit_path(spec, init),
            unit.as_bytes(),
            if init == InitSystem::Systemd {
                0o644
            } else {
                0o755
            },
        )?;
        for argv in render::install_argv(&spec.name, init) {
            let argv = Self::fixup(argv, spec, init, &self.paths);
            self.run_checked(&argv)?;
        }
        Ok(init)
    }

    /// Purge only the active working directory and binary. Keep the
    /// operator's config and other services' data in the shared parent.
    pub fn uninstall(&self, spec: &ServiceSpec, purge: bool) -> Result<(), ServiceError> {
        validate_spec_name(&spec.name)?;
        self.require_root()?;
        let init = self.detect()?;
        let unit = self.paths.unit_path(spec, init);
        if unit.try_exists()? {
            for argv in render::uninstall_argv(&spec.name, init) {
                let argv = Self::fixup(argv, spec, init, &self.paths);
                // Keep the unit and data available for retry if stopping fails.
                self.run_checked(&argv)?;
            }
            fs::remove_file(&unit)?;
            if init == InitSystem::Systemd {
                self.run_checked(&["systemctl".into(), "daemon-reload".into()])?;
            }
        }
        if purge {
            ignore_missing(fs::remove_dir_all(self.paths.spec_state_dir(spec)))?;
            ignore_missing(fs::remove_file(self.paths.binary_path(spec)))?;
        }
        Ok(())
    }

    /// Status via the supervisor argv for the detected init.
    pub fn status(&self, spec: &ServiceSpec) -> Result<ServiceStatus, ServiceError> {
        validate_spec_name(&spec.name)?;
        let init = self.detect()?;
        let argv = Self::fixup(
            render::status_argv(&spec.name, init),
            spec,
            init,
            &self.paths,
        );
        let out = self.runner.run(&argv)?;
        Ok(match (init, out.code) {
            (_, Some(0)) => ServiceStatus::Active,
            (InitSystem::Systemd, Some(3)) => ServiceStatus::Inactive,
            (InitSystem::Systemd, _) => ServiceStatus::Failed,
            (_, Some(3)) => ServiceStatus::Inactive,
            _ => {
                if out.stdout.contains("stopped") || out.stdout.contains("inactive") {
                    ServiceStatus::Inactive
                } else if out.stdout.contains("started") || out.stdout.contains("active") {
                    ServiceStatus::Active
                } else {
                    ServiceStatus::Unknown
                }
            }
        })
    }

    /// Recent logs: `journalctl` on systemd; bounded file tail
    /// (last [`MAX_LOG_LINES`] lines within [`MAX_LOG_BYTES`]) else.
    pub fn logs(&self, spec: &ServiceSpec) -> Result<String, ServiceError> {
        validate_spec_name(&spec.name)?;
        let init = self.detect()?;
        if let Some(argv) = render::logs_argv(&spec.name, init) {
            let out = self.run_checked(&argv)?;
            if init == InitSystem::Procd {
                let lines: Vec<&str> = out.stdout.lines().collect();
                let start = lines.len().saturating_sub(MAX_LOG_LINES);
                return Ok(lines[start..].join("\n"));
            }
            return Ok(out.stdout);
        }
        // OpenRC: bounded tail of the rendered output_log file —
        // seek to the last MAX_LOG_BYTES instead of reading the head.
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

    /// Restart via the supervisor (root required).
    pub fn restart(&self, spec: &ServiceSpec) -> Result<(), ServiceError> {
        self.restart_service(spec, false)
    }

    /// Called by the watchdog only after the previous executable is restored.
    pub(crate) fn restart_restored(&self, spec: &ServiceSpec) -> Result<(), ServiceError> {
        self.restart_service(spec, true)
    }

    fn restart_service(&self, spec: &ServiceSpec, restored: bool) -> Result<(), ServiceError> {
        validate_spec_name(&spec.name)?;
        self.require_root()?;
        let init = self.detect()?;
        let argv = Self::fixup(
            render::restart_argv(&spec.name, init),
            spec,
            init,
            &self.paths,
        );
        match self.runner.run(&argv)?.code {
            Some(0) => Ok(()),
            // A crashing replacement can exhaust the unit's start burst before
            // rollback. Reset only that unit and retry the known-good file once.
            Some(_) if restored && init == InitSystem::Systemd => {
                self.run_checked(&["systemctl".into(), "reset-failed".into(), spec.name.clone()])?;
                self.run_checked(&argv)?;
                Ok(())
            }
            _ => Err(ServiceError::CommandFailed),
        }
    }
}

fn ignore_missing(result: std::io::Result<()>) -> std::io::Result<()> {
    match result {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(all(test, unix))]
#[path = "account_tests.rs"]
mod account_tests;

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod recovery_tests;
