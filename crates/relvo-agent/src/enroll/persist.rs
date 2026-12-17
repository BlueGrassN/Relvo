//! 0600 credential persistence for enrolled identity material.
//!
//! Writes go to a fresh temp file in the target directory created
//! with mode `0600` (`OpenOptionsExt`), synced, then renamed over
//! the destination (atomic on the same filesystem). The state
//! directory is created `0700`. Reads are size-bounded via
//! [`crate::config::read_limited_text`].

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use uuid::Uuid;

use super::EnrollError;
use crate::config::read_limited_text;

/// Cap for private-key PEM text (keys are small).
pub const MAX_KEY_BYTES: u64 = 256 * 1024;
/// Cap for certificate / CA PEM text.
pub const MAX_CERT_BYTES: u64 = 1024 * 1024;
/// Cap for the node-id and endpoints text files.
pub const MAX_SMALL_TEXT_BYTES: u64 = 64 * 1024;

/// Create `dir` (and parents) if missing, `0700` on unix.
pub fn ensure_state_dir(dir: &Path) -> Result<(), EnrollError> {
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).map_err(EnrollError::from_io)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(EnrollError::from_io)?;
    }
    Ok(())
}

/// Atomically write `bytes` to `path` with `0600` permissions.
/// Parent directories are created via [`ensure_state_dir`] by callers
/// (or here, for the immediate parent).
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), EnrollError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_state_dir(parent)?;
    }
    let stamp = Uuid::new_v4();
    let mut tmp_name = path.file_name().map_or_else(
        || "identity.tmp".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    write!(tmp_name, ".tmp-{stamp}").map_err(|_| EnrollError::InvalidText)?;
    let tmp: PathBuf = path.with_file_name(tmp_name);
    let write_result = (|| -> Result<(), EnrollError> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&tmp).map_err(EnrollError::from_io)?;
        file.write_all(bytes).map_err(EnrollError::from_io)?;
        file.sync_all().map_err(EnrollError::from_io)?;
        drop(file);
        #[cfg(unix)]
        {
            // Belt and braces: mode on create can be masked by umask
            // races on some filesystems; enforce before the rename so
            // the credential is never visible under looser perms.
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .map_err(EnrollError::from_io)?;
        }
        fs::rename(&tmp, path).map_err(EnrollError::from_io)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

/// Bounded text read for a persisted identity file.
pub fn read_identity_text(path: &Path, max: u64) -> Result<String, EnrollError> {
    read_limited_text(path, max).map_err(|error| match error {
        crate::config::ConfigError::Read(kind) => EnrollError::Io(kind),
        crate::config::ConfigError::TooLarge => EnrollError::TooLarge,
        _ => EnrollError::InvalidText,
    })
}

/// Extract the DER body of the first PEM block named `label`
/// (used to feed `NodeCertificate::from_pem` its PKCS#8 key DER).
pub fn pem_block_der(pem: &str, label: &str) -> Result<Vec<u8>, EnrollError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut body = String::new();
    let mut inside = false;
    let mut found = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == begin {
            inside = true;
            found = true;
            continue;
        }
        if trimmed == end {
            break;
        }
        if inside {
            body.push_str(trimmed);
        }
    }
    if !found {
        return Err(EnrollError::InvalidText);
    }
    crate::proxy_dial::base64_decode(&body).map_err(|_| EnrollError::InvalidText)
}
