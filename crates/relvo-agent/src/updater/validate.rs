//! `UpgradeTask` validation and canonical signing payload.
//!
//! Offline release signature: domain prefix `relvo-v1|upgrade|`, then fields in
//! the order `task_id`, `target_version`, `package_url`, `sha256_hex`,
//! `requires_panel_token` (1 byte `0x00`/`0x01`, proto field 6),
//! `issued_at_unix`, `expires_at_unix`, `target_os`, `target_arch`,
//! `package_size_bytes`. Strings use `u32be(len)||utf8` as in
//! `docs/protocol.md` §4.1.8. Timestamps use `i64be` and the package size
//! uses `u64be`. The offline signer signs exactly these bytes with the
//! Ed25519 release key. The agent verifies the signature with the configured
//! release public key (hex or base64) and rejects a missing or empty key.
//! `UpgradeTask` has no `cluster_epoch` field, so the signature carries
//! no epoch binding.
//!
//! Receiver obligations (`docs/protocol.md` §4.1.5, all fail-closed):
//! (1) `expires > issued` and now (±300s skew) inside the window;
//! (2) https URL whose origin exactly matches the trusted panel-origin
//! set including port normalization, redirects re-checked per hop;
//! (3) `target_os`/`target_arch` non-empty lowercase exact runtime
//! match; (4) `package_size_bytes > 0` hard cap with exact byte count,
//! `sha256_hex` 64 lowercase hex, Ed25519 signature 64 bytes (88-char
//! standard base64) — all verified before any swap/restart.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use relvo_proto::v1::UpgradeTask;

use relvo_crypto::upgrade_signing::{self, WindowError};
pub use relvo_crypto::upgrade_signing::{
    CLOCK_SKEW_SECONDS, MAX_TASK_TTL_SECS, task_projection_safe_id,
};
/// Replay ledger filename inside the updater state dir.
pub const REPLAY_LEDGER_FILE: &str = "upgrade-seen.txt";
/// Bound on persisted seen task ids; oldest entries trim FIFO.
pub const MAX_SEEN_ENTRIES: usize = 1024;
/// Bounded ledger read (well above `MAX_SEEN_ENTRIES` short ids).
const MAX_LEDGER_BYTES: u64 = 2 * 1024 * 1024;
/// Domain separator for the upgrade signing payload (single source
/// of truth: `relvo_crypto::upgrade_signing`, shared with the offline signer).
pub const SIGNING_DOMAIN: &[u8] = relvo_crypto::upgrade_signing::UPGRADE_SIGNING_DOMAIN;
/// Maximum redirect hops followed manually by the fetcher.
pub const MAX_REDIRECTS: usize = 3;

/// Validation failures. Variants carry no URLs, signatures, or secrets.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ValidateError {
    #[error("empty task_id")]
    EmptyTaskId,
    #[error("invalid task_id")]
    InvalidTaskId,
    #[error("empty target_version")]
    EmptyTargetVersion,
    #[error("invalid validity window")]
    InvalidWindow,
    #[error("task not yet valid")]
    NotYetValid,
    #[error("task expired")]
    Expired,
    #[error("invalid sha256_hex")]
    InvalidSha256,
    #[error("invalid ed25519 signature encoding")]
    InvalidSignatureEncoding,
    #[error("invalid package_size_bytes")]
    InvalidPackageSize,
    #[error("target_os/target_arch mismatch")]
    PlatformMismatch,
    #[error("package_url is not a trusted https origin")]
    UntrustedOrigin,
    #[error("task validity exceeds maximum TTL")]
    ExcessiveTtl,
    #[error("upgrade task already seen (replay)")]
    Replay,
    #[error("upgrade replay ledger corrupt or unreadable")]
    CorruptReplayLedger,
    #[error("missing release public key")]
    MissingReleaseKey,
}

/// Canonical bytes the release key signs (see module doc). Delegates
/// to `relvo_crypto::upgrade_signing` — the exact function the panel
/// hub verifies, so signer and verifier cannot drift.
#[must_use]
pub fn canonical_signing_payload(task: &UpgradeTask) -> Vec<u8> {
    relvo_crypto::upgrade_signing::canonical_upgrade_payload(
        &relvo_crypto::upgrade_signing::UpgradeSigningFields {
            task_id: &task.task_id,
            target_version: &task.target_version,
            package_url: &task.package_url,
            sha256_hex: &task.sha256_hex,
            requires_panel_token: task.requires_panel_token,
            issued_at_unix: task.issued_at_unix,
            expires_at_unix: task.expires_at_unix,
            target_os: &task.target_os,
            target_arch: &task.target_arch,
            package_size_bytes: task.package_size_bytes,
        },
    )
}

/// Runtime `target_os` token (GOOS-style lowercase).
#[must_use]
pub fn runtime_os() -> &'static str {
    std::env::consts::OS
}

/// Runtime `target_arch` token (`x86_64`/`aarch64`).
#[must_use]
pub fn runtime_arch() -> &'static str {
    std::env::consts::ARCH
}

fn is_lower_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Normalized `scheme://host:effective_port` for an https URL, or
/// `None` if not https / no host / userinfo present. Host is
/// lower-cased by `Url`; the default https port 443 is filled in so
/// `https://h` and `https://h:443` normalize identically.
#[must_use]
pub fn normalized_origin(url: &reqwest::Url) -> Option<String> {
    if url.scheme() != "https" || url.username() != "" || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?;
    if host.is_empty() {
        return None;
    }
    let port = url.port_or_known_default()?;
    Some(format!("https://{host}:{port}"))
}

/// Parse a trusted-origin entry (`https://host[:port]`, path ignored
/// only if `/`) into normalized form.
pub fn normalize_trusted_origin(raw: &str) -> Result<String, ValidateError> {
    let url = reqwest::Url::parse(raw).map_err(|_| ValidateError::UntrustedOrigin)?;
    if (url.path() != "/" && !url.path().is_empty())
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ValidateError::UntrustedOrigin);
    }
    normalized_origin(&url).ok_or(ValidateError::UntrustedOrigin)
}

/// True iff `raw_url` is https and its normalized origin is in the
/// trusted set (entries already normalized via
/// [`normalize_trusted_origin`]).
#[must_use]
pub fn is_trusted_url(raw_url: &str, trusted_origins: &[String]) -> bool {
    let Ok(url) = reqwest::Url::parse(raw_url) else {
        return false;
    };
    validate_trusted_url(&url, trusted_origins).is_ok()
}

/// Validate a parsed URL against the trusted-origin set.
pub fn validate_trusted_url(
    url: &reqwest::Url,
    trusted_origins: &[String],
) -> Result<String, ValidateError> {
    let origin = normalized_origin(url).ok_or(ValidateError::UntrustedOrigin)?;
    if trusted_origins.iter().any(|t| t == &origin) {
        Ok(origin)
    } else {
        Err(ValidateError::UntrustedOrigin)
    }
}

/// Resolve one redirect hop manually: `location` (possibly relative)
/// is resolved against `current`, must stay https, must keep the
/// **same origin** (protocol §4.1.5: cross-origin redirects rejected),
/// and that origin must remain trusted.
pub fn resolve_redirect(
    current: &reqwest::Url,
    location: &str,
    trusted_origins: &[String],
) -> Result<reqwest::Url, ValidateError> {
    let next = current
        .join(location)
        .map_err(|_| ValidateError::UntrustedOrigin)?;
    let cur_origin = normalized_origin(current).ok_or(ValidateError::UntrustedOrigin)?;
    let next_origin = validate_trusted_url(&next, trusted_origins)?;
    if next_origin != cur_origin {
        return Err(ValidateError::UntrustedOrigin);
    }
    Ok(next)
}

/// Strict lowercase-hex decode (32-byte output for sha256).
pub fn decode_sha256_hex(value: &str) -> Result<[u8; 32], ValidateError> {
    if value.len() != 64 {
        return Err(ValidateError::InvalidSha256);
    }
    let mut out = [0_u8; 32];
    for (i, pair) in value.as_bytes().chunks(2).enumerate() {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(byte: u8) -> Result<u8, ValidateError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(ValidateError::InvalidSha256),
    }
}

/// Strict standard-base64 decode of a 64-byte Ed25519 signature:
/// exactly 88 chars, canonical `==` padding, no whitespace.
pub fn decode_signature_b64(value: &str) -> Result<[u8; 64], ValidateError> {
    upgrade_signing::decode_signature_b64(value)
        .map_err(|_| ValidateError::InvalidSignatureEncoding)
}

/// Decode the pinned release trust root without consulting the panel CA.
pub fn parse_release_pubkey(
    encoded: Option<&str>,
) -> Result<relvo_crypto::ed25519::VerifyingKey, ValidateError> {
    upgrade_signing::parse_release_pubkey(encoded).map_err(|_| ValidateError::MissingReleaseKey)
}

/// Validate every §4.1.5 shape/window/platform/origin obligation and
/// the Ed25519 signature over the canonical payload. Pure: no network,
/// no filesystem. `now_unix` is injected for testability.
pub fn validate_task(
    task: &UpgradeTask,
    now_unix: i64,
    trusted_origins: &[String],
    release_key: &relvo_crypto::ed25519::VerifyingKey,
) -> Result<(), ValidateError> {
    if task.task_id.is_empty() {
        return Err(ValidateError::EmptyTaskId);
    }
    if !task_projection_safe_id(&task.task_id) {
        return Err(ValidateError::InvalidTaskId);
    }
    if task.target_version.is_empty() {
        return Err(ValidateError::EmptyTargetVersion);
    }
    upgrade_signing::validate_window(task.issued_at_unix, task.expires_at_unix, now_unix).map_err(
        |error| match error {
            WindowError::Invalid => ValidateError::InvalidWindow,
            WindowError::ExcessiveTtl => ValidateError::ExcessiveTtl,
            WindowError::NotYetValid => ValidateError::NotYetValid,
            WindowError::Expired => ValidateError::Expired,
        },
    )?;
    decode_sha256_hex(&task.sha256_hex)?;
    let signature = decode_signature_b64(&task.ed25519_sig_b64)?;
    if !(1..=upgrade_signing::MAX_PACKAGE_BYTES).contains(&task.package_size_bytes) {
        return Err(ValidateError::InvalidPackageSize);
    }
    if !is_lower_token(&task.target_os)
        || !is_lower_token(&task.target_arch)
        || task.target_os != runtime_os()
        || task.target_arch != runtime_arch()
    {
        return Err(ValidateError::PlatformMismatch);
    }
    let url = reqwest::Url::parse(&task.package_url).map_err(|_| ValidateError::UntrustedOrigin)?;
    if url.fragment().is_some() {
        return Err(ValidateError::UntrustedOrigin);
    }
    validate_trusted_url(&url, trusted_origins)?;
    let payload = canonical_signing_payload(task);
    relvo_crypto::ed25519::verify(release_key, &payload, &signature)
        .map_err(|_| ValidateError::InvalidSignatureEncoding)
}

/// Read the persisted seen-task ledger. Missing file = empty
/// ledger. Any corrupt line (blank, non-safe-id, oversized) or IO
/// failure fails closed: callers must reject the task, never accept
/// on a dubious ledger.
pub fn seen_task_ids(state_dir: &Path) -> Result<Vec<String>, ValidateError> {
    let path = state_dir.join(REPLAY_LEDGER_FILE);
    let mut file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            tracing::error!(kind = %e.kind(), "upgrade replay ledger unreadable; failing closed");
            return Err(ValidateError::CorruptReplayLedger);
        }
    };
    let mut text = String::new();
    if std::io::Read::by_ref(&mut file)
        .take(MAX_LEDGER_BYTES + 1)
        .read_to_string(&mut text)
        .is_err()
        || text.len() as u64 > MAX_LEDGER_BYTES
        || !text.is_ascii()
    {
        tracing::error!("upgrade replay ledger corrupt or oversized; failing closed");
        return Err(ValidateError::CorruptReplayLedger);
    }
    let mut ids = Vec::new();
    for line in text.lines() {
        if !task_projection_safe_id(line) {
            tracing::error!("upgrade replay ledger has a corrupt line; failing closed");
            return Err(ValidateError::CorruptReplayLedger);
        }
        if !ids.contains(&line.to_owned()) {
            ids.push(line.to_owned());
        }
    }
    Ok(ids)
}

fn fsync_ledger_dir(dir: &Path) -> Result<(), ValidateError> {
    fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| ValidateError::CorruptReplayLedger)
}

fn write_ledger(state_dir: &Path, ids: &[String]) -> Result<(), ValidateError> {
    let tmp = state_dir.join(format!(".{REPLAY_LEDGER_FILE}.tmp{}", std::process::id()));
    let write = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        for id in ids {
            f.write_all(format!("{id}\n").as_bytes())?;
        }
        f.sync_all()?;
        fs::rename(&tmp, state_dir.join(REPLAY_LEDGER_FILE))?;
        Ok(())
    })();
    if write.is_err() {
        let _ = fs::remove_file(&tmp);
        tracing::error!("upgrade replay ledger write failed; failing closed");
        return Err(ValidateError::CorruptReplayLedger);
    }
    fsync_ledger_dir(state_dir)
}

/// Reject a previously seen task id, else persist it BEFORE any
/// download (append + fsync; FIFO-trimmed rewrite at the bound).
/// Fail-closed on corrupt/unreadable/unwritable ledger.
pub fn check_and_record_seen_task(state_dir: &Path, task_id: &str) -> Result<(), ValidateError> {
    if !task_projection_safe_id(task_id) {
        return Err(ValidateError::InvalidTaskId);
    }
    let mut ids = seen_task_ids(state_dir)?;
    if ids.iter().any(|seen| seen == task_id) {
        return Err(ValidateError::Replay);
    }
    if ids.len() >= MAX_SEEN_ENTRIES {
        let drop = ids.len() + 1 - MAX_SEEN_ENTRIES;
        tracing::warn!(
            dropped = drop,
            "upgrade replay ledger at bound; trimming oldest entries"
        );
        ids.drain(..drop);
        ids.push(task_id.to_owned());
        return write_ledger(state_dir, &ids);
    }
    let path = state_dir.join(REPLAY_LEDGER_FILE);
    let appended = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)?;
        f.write_all(format!("{task_id}\n").as_bytes())?;
        f.sync_all()
    })();
    if appended.is_err() {
        tracing::error!("upgrade replay ledger append failed; failing closed");
        return Err(ValidateError::CorruptReplayLedger);
    }
    fsync_ledger_dir(state_dir)
}
