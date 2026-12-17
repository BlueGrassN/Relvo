//! Download and verify the complete signed binary before the commit phase.

use super::{
    PackageFetcher, RestartHook, SelfTestRunner, Updater, UpdaterError, WatchdogSpawner,
    WriteProbe, preflight::PreflightOk,
};
use relvo_crypto::Zeroizing;
use relvo_proto::v1::{UpgradeStage, UpgradeTask};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::Path};

impl<F: PackageFetcher, S: SelfTestRunner, W: WatchdogSpawner, H: RestartHook, P: WriteProbe>
    Updater<F, S, W, H, P>
{
    pub(super) async fn download_stage_verify(
        &self,
        task: &UpgradeTask,
        ready: &PreflightOk,
        staged: &Path,
        token: Option<Zeroizing<String>>,
    ) -> Result<(), UpdaterError> {
        self.report(task, UpgradeStage::Downloading, false, "", "downloading");
        let bytes = self
            .fetcher
            .fetch(
                &task.package_url,
                token,
                task.package_size_bytes,
                &ready.trusted,
            )
            .await
            .map_err(UpdaterError::Download)?;
        if bytes.len() as u64 != task.package_size_bytes {
            return Err(UpdaterError::SizeMismatch);
        }
        self.report(task, UpgradeStage::Verifying, false, "", "verifying");
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(staged)?;
            #[cfg(unix)]
            restrict_600(&f)?;
            let mut hasher = Sha256::new();
            let mut written: u64 = 0;
            for chunk in bytes.chunks(64 * 1024) {
                hasher.update(chunk);
                written += chunk.len() as u64;
                if written > task.package_size_bytes {
                    let _ = fs::remove_file(staged);
                    return Err(UpdaterError::SizeMismatch);
                }
                f.write_all(chunk)?;
            }
            f.sync_all()?;
            if written != task.package_size_bytes {
                let _ = fs::remove_file(staged);
                return Err(UpdaterError::SizeMismatch);
            }
            let digest: [u8; 32] = hasher.finalize().into();
            if !ct_eq(&digest, &ready.expected_sha) {
                let _ = fs::remove_file(staged);
                return Err(UpdaterError::ShaMismatch);
            }
        }
        #[cfg(unix)]
        chmod_755(staged)?;
        if let Err(e) = self.self_test.self_test(staged, &ready.config_path) {
            let _ = fs::remove_file(staged);
            return Err(UpdaterError::SelfTest(e));
        }
        Ok(())
    }
}

/// Constant-time-ish equality for digests (no early exit on mismatch
/// position for equal-length inputs).
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(unix)]
fn restrict_600(f: &fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    f.set_permissions(fs::Permissions::from_mode(0o600))
}

#[cfg(unix)]
fn chmod_755(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o755))
}
