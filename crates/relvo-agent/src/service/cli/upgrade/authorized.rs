//! Explicit, single-task local approval for an unprivileged system service.
//! The operator supplies a protected publisher-signed task file. The running
//! service may supply only the exact artifact, never a path or command.
use super::{
    AgentConfig, InitProbe, InitSystem, ProdInitProbe, UpdaterModule, install, now,
    parse_release_pubkey, protected, read_task, service_for, target, validate_task,
};
use crate::{
    conn::{make_envelope, now_unix},
    service::validate_spec_name,
    supervisor::LateBoundSink,
    updater::{PackageFetcher, UpdaterConfig, check_and_record_seen_task},
};
use prost::Message;
use relvo_proto::v1::{UpgradeStage, UpgradeStatusReport, UpgradeTask, control_envelope::Payload};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{
        DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(300);
const TRANSFER: Duration = Duration::from_secs(60);

fn locations(exe: &Path) -> Option<(PathBuf, PathBuf)> {
    let name = exe.file_name()?.to_str()?;
    validate_spec_name(name).ok()?;
    if !name.starts_with("relvo-agent") {
        return None;
    }
    Some((
        PathBuf::from(format!("/run/{name}.upgrade.sock")),
        PathBuf::from(format!("/run/{name}.upgrade.result")),
    ))
}

fn version(input: &str) -> Option<[u64; 3]> {
    let mut parts = input.split('.');
    let mut values = [0; 3];
    for part in &mut values {
        let text = parts.next()?;
        *part = text.parse().ok()?;
        if part.to_string() != text {
            return None;
        }
    }
    parts.next().is_none().then_some(values)
}

pub(super) fn check(config: &UpdaterConfig, task: &UpgradeTask) -> Result<Vec<String>, String> {
    let key = parse_release_pubkey(config.release_pubkey.as_deref()).map_err(|e| e.to_string())?;
    let origins = config.normalized_origins().map_err(|e| e.to_string())?;
    validate_task(task, now(), &origins, &key).map_err(|e| e.to_string())?;
    if task.requires_panel_token
        || !matches!((version(&task.target_version),version(env!("CARGO_PKG_VERSION"))),
        (Some(next),Some(current)) if next>=current)
    {
        return Err("unsupported version, downgrade or unavailable credential".into());
    }
    Ok(origins)
}

fn commitment(task: &UpgradeTask) -> [u8; 32] {
    Sha256::digest(task.encode_to_vec()).into()
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

async fn receive(stream: &mut UnixStream, task: &UpgradeTask, out: &Path) -> io::Result<()> {
    let mut id = [0u8; 32];
    stream.read_exact(&mut id).await?;
    if id != commitment(task) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .await?;
    let size = tokio::io::copy(&mut stream.take(task.package_size_bytes + 1), &mut file).await?;
    if size != task.package_size_bytes {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.sync_all().await
}

fn principal(pid: u32) -> io::Result<(u32, u32)> {
    let info = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let effective = |name: &str| {
        info.lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))
    };
    Ok((effective("Uid:")?, effective("Gid:")?))
}

async fn accept(
    path: &Path,
    target: &Path,
    manifest: &UpgradeTask,
    pid: u32,
    gid: u32,
) -> Result<Cleanup, String> {
    let listener = UnixListener::bind(path).map_err(|_| "could not bind protected local socket")?;
    let socket = Cleanup(path.into());
    chown(path, None, Some(gid)).map_err(|_| "socket group")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .map_err(|_| "socket permissions")?;
    let (mut stream, _) = timeout(WAIT, listener.accept())
        .await
        .map_err(|_| "authorization expired")?
        .map_err(|_| "cannot accept signed package")?;
    let peer = stream.peer_cred().map_err(|_| "missing peer credentials")?;
    if peer.pid().and_then(|id| u32::try_from(id).ok()) != Some(pid)
        || principal(pid).ok() != Some((peer.uid(), peer.gid()))
        || peer.gid() != gid
    {
        return Err("not the active service process".into());
    }
    timeout(TRANSFER, receive(&mut stream, manifest, target))
        .await
        .map_err(|_| "package timeout")?
        .map_err(|_| "invalid approved package stream")?;
    Ok(socket)
}

fn publish(result: &Path, task: &UpgradeTask, gid: u32, success: bool) -> io::Result<()> {
    let report = UpgradeStatusReport {
        task_id: task.task_id.clone(),
        success,
        active_version: if success {
            task.target_version.clone()
        } else {
            String::new()
        },
        stage_state: if success {
            UpgradeStage::Succeeded
        } else {
            UpgradeStage::Failed
        } as i32,
        reported_at_unix: now(),
        ..Default::default()
    };
    let temp = result.with_extension(format!("new-{}", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let _cleanup = Cleanup(temp.clone());
    file.write_all(&report.encode_to_vec())?;
    chown(&temp, None, Some(gid))?;
    file.set_permissions(fs::Permissions::from_mode(0o640))?;
    file.sync_all()?;
    fs::rename(temp, result)
}

pub(crate) fn authorize(config: &Path, manifest: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|_| "installed executable unavailable")?;
    let spec = service_for(&exe)?;
    for path in [exe.as_path(), config, manifest] {
        protected(path, false)?;
    }
    protected(Path::new("/run"), true)?;
    let (socket, result) = locations(&exe).ok_or("unsupported installed name")?;
    let task = read_task(manifest)?;
    let (agent, _) = AgentConfig::load(config).map_err(|e| e.startup_message())?;
    let staging = exe.with_file_name(format!(".{}.approved-{}", spec.name, uuid::Uuid::new_v4()));
    let options = UpdaterModule::config(
        spec.name.clone(),
        &agent,
        exe.clone(),
        staging.clone(),
        Some(config.into()),
    );
    check(&options, &task)?;
    let init = ProdInitProbe.detect().ok_or("unknown init system")?;
    let pid = target::verify(&spec.name, &exe, config, init)?;
    let (uid, gid) = principal(pid).map_err(|_| "cannot determine service identity")?;
    if init != InitSystem::Procd && (uid == 0 || gid == 0) {
        return Err("expected an unprivileged service".into());
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|_| "cannot stage approved package")?;
    let package = staging.join("candidate");
    let outcome = (|| {
        let _guard = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "cannot start local listener")?
            .block_on(accept(&socket, &package, &task, pid, gid))?;
        // Revalidate the authorized task and current service after the handoff.
        if task != read_task(manifest)?
            || target::verify(&spec.name, &exe, config, init).ok() != Some(pid)
        {
            return Err("approved task or service changed".into());
        }
        check(&options, &task)?;
        let status = install(config, manifest, &package);
        publish(&result, &task, gid, status.is_ok())
            .map_err(|_| "cannot publish upgrade result")?;
        status
    })();
    let _ = fs::remove_file(package);
    let _ = fs::remove_dir(staging);
    outcome
}

/// A protected install never falls back to an in-process rename. This
/// includes native supervisors that run services as administrators.
pub(crate) fn managed(exe: &Path) -> bool {
    use crate::service::{PrivilegeProbe, ProcPrivilegeProbe};
    ProcPrivilegeProbe.euid() == 0
        || !exe
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.uid() != 0)
}

fn available(exe: &Path) -> bool {
    locations(exe)
        .and_then(|(path, _)| path.symlink_metadata().ok())
        .is_some_and(|m| m.uid() == 0 && m.file_type().is_socket() && m.mode() & 0o777 == 0o660)
}

/// The unprivileged service independently validates every task before I/O.
pub(crate) async fn deliver(
    config: &UpdaterConfig,
    fetcher: &impl PackageFetcher,
    task: &UpgradeTask,
) -> Result<(), String> {
    let origins = check(config, task)?;
    let (socket, _) = locations(&config.current_binary).ok_or("invalid installed name")?;
    if !available(&config.current_binary) {
        return Err("one-time local administrator approval is required".into());
    }
    check_and_record_seen_task(&config.state_dir, &task.task_id).map_err(|e| e.to_string())?;
    let package = fetcher
        .fetch(&task.package_url, None, task.package_size_bytes, &origins)
        .await
        .map_err(|e| e.to_string())?;
    if package.len() as u64 != task.package_size_bytes
        || crate::proxy_dial::hex_encode(&Sha256::digest(&package)) != task.sha256_hex
    {
        return Err("invalid signed artifact".into());
    }
    timeout(TRANSFER, async {
        let mut stream = UnixStream::connect(&socket).await?;
        if stream.peer_cred()?.uid() != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        stream.write_all(&commitment(task)).await?;
        stream.write_all(&package).await?;
        stream.shutdown().await
    })
    .await
    .map_err(|_| "local handoff timeout")?
    .map_err(|_| "local package handoff failed")?;
    // A successful replacement always exits this process. If the helper
    // rejected the candidate before restart, report immediately on the
    // existing connection rather than waiting for a reconnect or timeout.
    for _ in 0..45 {
        if !socket.exists() {
            return Err("local validation or restart failed".into());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err("local service did not restart".into())
}

/// The original process exits during a service restart. The fresh authenticated
/// connection forwards only the root-owned final watchdog outcome.
pub(crate) fn report_on_reconnect(sender: Arc<LateBoundSink>, node_id: String) {
    let Some((socket, result)) = std::env::current_exe().ok().and_then(|exe| locations(&exe))
    else {
        return;
    };
    tokio::spawn(async move {
        for _ in 0..45 {
            if socket.exists() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            if let Ok(meta) = result.symlink_metadata()
                && meta.uid() == 0
                && meta.is_file()
                && meta.mode() & 0o777 == 0o640
                && meta.len() <= 4096
                && let Ok(bytes) = fs::read(&result)
                && let Ok(mut report) = UpgradeStatusReport::decode(bytes.as_slice())
                && now_unix().abs_diff(report.reported_at_unix) < 300
                && (!report.success || report.active_version == env!("CARGO_PKG_VERSION"))
            {
                report.node_id = node_id;
                sender.send(make_envelope(
                    Payload::UpgradeStatusReport(report),
                    "",
                    "",
                    now_unix(),
                ));
            }
            break;
        }
    });
}

#[cfg(test)]
mod tests;
