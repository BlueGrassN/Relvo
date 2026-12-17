//! A local administrator invokes the installed program with a signed task.
//! No agent-writable inbox, runtime key overrides, or remote privilege grant.
use std::{
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use super::{InitProbe, InitSystem, ProcPrivilegeProbe, ProdInitProbe, ServiceSpec};
use crate::{
    config::AgentConfig,
    service::{PrivilegeProbe, control, render::restart_argv, validate_spec_name},
    updater::{
        CommandSelfTestRunner, CreateRemoveWriteProbe, DownloadError, FetchFuture, PackageFetcher,
        RestartHook, SelfReexecSpawner, Updater, UpdaterModule, parse_release_pubkey,
        validate_task,
    },
};
use prost::Message;
use relvo_crypto::Zeroizing;
use relvo_proto::v1::UpgradeTask;

mod target;

const UNTRUSTED: &str = "expected a root-owned regular file with protected parent directories";

/// Operate on absolute paths with no symlink or untrusted writable component.
/// In particular a service-owned directory may never be a staging location.
fn protected(path: &Path, directory: bool) -> Result<fs::Metadata, &'static str> {
    if !path.is_absolute()
        || path.to_str().is_none()
        || !path.canonicalize().is_ok_and(|p| p == path)
    {
        return Err(UNTRUSTED);
    }
    for ancestor in path.ancestors().skip(1) {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| UNTRUSTED)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(UNTRUSTED);
        }
    }
    let meta = fs::symlink_metadata(path).map_err(|_| UNTRUSTED)?;
    if meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || (directory && !meta.is_dir())
        || (!directory && !meta.is_file())
    {
        return Err(UNTRUSTED);
    }
    Ok(meta)
}

pub(super) fn service_for(current: &Path) -> Result<ServiceSpec, &'static str> {
    if ProcPrivilegeProbe.euid() != 0 {
        return Err("the local system administrator must run service upgrade as root");
    }
    if ProdInitProbe.detect() != Some(InitSystem::Systemd) {
        return Err("service upgrade requires systemd");
    }
    let bad = "expected the installed relvo-agent or relvo-agent-<instance> executable";
    let name = current.file_name().and_then(|n| n.to_str()).ok_or(bad)?;
    validate_spec_name(name).map_err(|_| bad)?;
    if name != "relvo-agent"
        && !name.strip_prefix("relvo-agent-").is_some_and(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
    {
        return Err(bad);
    }
    Ok(ServiceSpec {
        name: name.into(),
        ..ServiceSpec::agent()
    })
}

/// The old control loop alone can take five seconds to shut down when
/// the panel is unavailable. Bound this first restart inside the watchdog's
/// health interval. Rollback retains the shorter service control deadline.
struct InitialRestart(String);

impl RestartHook for InitialRestart {
    fn restart(&self) -> Result<(), String> {
        let argv = restart_argv(&self.0, InitSystem::Systemd);
        let outcome =
            control::run_bounded(&argv, Duration::from_secs(12)).map_err(|e| e.to_string())?;
        if outcome.code != Some(0) {
            return Err("systemd rejected the signed replacement restart".into());
        }
        Ok(())
    }
}

struct LocalPackage(PathBuf);

impl PackageFetcher for LocalPackage {
    fn fetch<'a>(
        &'a self,
        _: &'a str,
        _: Option<Zeroizing<String>>,
        limit: u64,
        _: &'a [String],
    ) -> FetchFuture<'a> {
        Box::pin(async move {
            let mut data = Vec::new();
            File::open(&self.0)
                .and_then(|file| file.take(limit + 1).read_to_end(&mut data))
                .map_err(|_| DownloadError::Transport)?;
            if data.len() as u64 > limit {
                return Err(DownloadError::TooLarge);
            }
            Ok(data)
        })
    }
}

fn read_task(path: &Path) -> Result<UpgradeTask, &'static str> {
    let mut bytes = Zeroizing::new(Vec::new());
    let bad = "invalid signed UpgradeTask protobuf";
    let limit = 64 * 1024;
    File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|_| bad)?;
    if bytes.len() as u64 > limit {
        return Err(bad);
    }
    UpgradeTask::decode(bytes.as_slice()).map_err(|_| bad)
}

fn admin_directory(dir: &Path) -> Result<File, &'static str> {
    let bad = "cannot secure the administrator upgrade directory";
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(bad),
    }
    if protected(dir, true)?.mode() & 0o077 != 0 {
        return Err(bad);
    }
    let lock = File::open(dir).map_err(|_| bad)?;
    lock.try_lock()
        .map_err(|_| "the administrator upgrade directory is busy")?;
    Ok(lock)
}

fn now() -> i64 {
    UNIX_EPOCH
        .elapsed()
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

pub(super) fn install(config_path: &Path, manifest: &Path, package: &Path) -> Result<(), String> {
    let current = std::env::current_exe().map_err(|_| "installed executable unavailable")?;
    let spec = service_for(&current)?;
    for path in [current.as_path(), config_path, manifest, package] {
        protected(path, false)?;
    }
    let task = read_task(manifest)?;
    let (agent, base) = AgentConfig::load(config_path).map_err(|e| e.startup_message())?;
    let state = agent.identity.state_dir_path(&base);
    let admin = current.with_file_name(format!(".{}.upgrade", spec.name));
    let mut config = UpdaterModule::config(
        spec.name.clone(),
        &agent,
        current.clone(),
        admin.clone(),
        Some(config_path.to_owned()),
    );
    // The watchdog has its own 22s deadline, followed by a bounded restart.
    // Don't interrupt a rollback by racing the same timeout in the caller.
    config.healthy_ack_timeout += Duration::from_secs(6);
    let key = parse_release_pubkey(config.release_pubkey.as_deref()).map_err(|e| e.to_string())?;
    let origins = config.normalized_origins().map_err(|e| e.to_string())?;
    validate_task(&task, now(), &origins, &key).map_err(|e| e.to_string())?;
    let _lock = admin_directory(&admin)?;
    target::verify(&spec.name, &current, config_path)?;
    let updater = Updater {
        config,
        fetcher: LocalPackage(package.into()),
        self_test: CommandSelfTestRunner::default(),
        watchdog: SelfReexecSpawner::for_system_service(state),
        restart_hook: InitialRestart(spec.name),
        write_probe: CreateRemoveWriteProbe,
        sink: Arc::new(|report| eprintln!("signed service upgrade: {:?}", report.stage_state())),
        token_provider: Arc::new(|| None),
        now_unix: Arc::new(now),
        commit_rename: Arc::new(|source, dest| fs::rename(source, dest)),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot initialize upgrade runtime")?;
    runtime
        .block_on(updater.run(&task))
        .map_err(|e| e.to_string())?;
    Ok(())
}
