//! Signed `EndpointsUpdate` verification and shared endpoint state.
//! Extracted from `conn.rs` for the per-file line cap.

use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::EndpointsUpdate;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::config::{read_limited_text, validate_wss_endpoint};
use crate::proxy_dial::{Endpoint, parse_spki_pin};

use super::{ConnError, ENDPOINTS_FRESHNESS_SECS};

/// Shared, hot-swappable endpoint/pin/panel-key state.
#[derive(Clone)]
pub struct EndpointsState {
    pub endpoints: Vec<Endpoint>,
    pub pins: Vec<[u8; 32]>,
    pub pins_hex: Vec<String>,
    pub panel_key: Option<VerifyingKey>,
    pub cluster_epoch: String,
    /// Highest numeric `EndpointsUpdate.epoch` ever accepted by this
    /// agent (audit P0-4 monotonic guard). Updates with
    /// `epoch <= last_epoch` are stale replays and rejected after
    /// signature+freshness pass. Persisted to `epoch_state_path`
    /// (decimal text) before a successful verification returns, and
    /// reloaded from it at wiring time, so the guard survives
    /// reconnects and restarts.
    pub last_epoch: u64,
    /// File holding `last_epoch` (inside the agent state dir, written
    /// `0600` via the enroll persist helper). `None` = in-memory only
    /// (monotonic within process life; logged, never silently assumed
    /// durable).
    pub epoch_state_path: Option<PathBuf>,
}

impl fmt::Debug for EndpointsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointsState")
            .field("endpoints", &self.endpoints.len())
            .field("pins", &self.pins_hex.len())
            .field("panel_key", &self.panel_key.as_ref().map(|_| "[SET]"))
            .field("cluster_epoch", &self.cluster_epoch)
            .field("last_epoch", &self.last_epoch)
            .field("epoch_state_path", &self.epoch_state_path)
            .finish()
    }
}

impl EndpointsState {
    /// Point this state at its `last_epoch` persist file and reload
    /// the persisted epoch (missing file = `0`, first boot). A corrupt
    /// file fails closed instead of silently resetting the guard.
    pub fn set_epoch_state_path(&mut self, path: PathBuf) -> Result<(), ConnError> {
        let loaded = load_last_epoch(&path)?;
        self.last_epoch = loaded.max(self.last_epoch);
        self.epoch_state_path = Some(path);
        Ok(())
    }
}

/// Load the persisted endpoints epoch (`Ok(0)` when no file exists yet).
pub fn load_last_epoch(path: &Path) -> Result<u64, ConnError> {
    if !path.exists() {
        return Ok(0);
    }
    let text = read_limited_text(path, 64)
        .map_err(|_| ConnError::Rejected("endpoints epoch state unreadable"))?;
    text.trim()
        .parse::<u64>()
        .map_err(|_| ConnError::Rejected("endpoints epoch state corrupt"))
}

/// Persist `epoch` atomically (`0600`, temp+rename+fsync via the enroll
/// persist helper). Caller treats failure as best-effort-but-loud.
fn persist_last_epoch(path: &Path, epoch: u64) -> Result<(), ConnError> {
    crate::enroll::persist::write_secret_file(path, format!("{epoch}\n").as_bytes())
        .map_err(|_| ConnError::Rejected("endpoints epoch persist failed"))
}

/// A verified endpoint rotation, ready to swap in atomically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEndpoints {
    pub endpoints: Vec<String>,
    pub pins_hex: Vec<String>,
    pub pins: Vec<[u8; 32]>,
    pub cluster_epoch: String,
    /// Numeric monotonic epoch carried by the update (audit P0-4).
    pub epoch: u64,
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "list lengths come from in-memory Vecs far below u32::MAX"
)]
fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Canonical `EndpointsUpdate` signature input (protocol §4.1.8):
/// `relvo-v1|endpoints|` ‖ len-prefixed epoch ‖ `u64be(epoch)` ‖
/// `i64be(issued)` ‖ wire-order endpoints ‖ sorted-deduped pins,
/// every list length-prefixed `u32be`.
#[allow(
    clippy::cast_possible_truncation,
    reason = "list lengths come from in-memory Vecs far below u32::MAX"
)]
#[must_use]
pub fn endpoints_sign_input(update: &EndpointsUpdate) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"relvo-v1|endpoints|");
    push_len_prefixed(&mut out, update.cluster_epoch.as_bytes());
    out.extend_from_slice(&update.epoch.to_be_bytes());
    out.extend_from_slice(&update.issued_at_unix.to_be_bytes());
    out.extend_from_slice(&(update.agent_endpoints.len() as u32).to_be_bytes());
    for endpoint in &update.agent_endpoints {
        push_len_prefixed(&mut out, endpoint.as_bytes());
    }
    let mut pins: Vec<&String> = update.panel_spki_pins.iter().collect();
    pins.sort();
    pins.dedup();
    out.extend_from_slice(&(pins.len() as u32).to_be_bytes());
    for pin in pins {
        push_len_prefixed(&mut out, pin.as_bytes());
    }
    out
}

/// Verify an `EndpointsUpdate` fail-closed (§4.1.1/§4.1.8): epoch
/// and signature present, `cluster_epoch` bound to the caller's
/// current trusted epoch (mismatch rejects the whole update; an
/// empty trusted epoch means no binding is available yet), every
/// pin 64-lowercase-hex, every endpoint `wss`, `issued_at_unix`
/// within ±300s, signature valid under the trusted panel key.
/// Numeric monotonicity (audit P0-4) is enforced last, after
/// signature+freshness pass: `update.epoch <= state.last_epoch`
/// is a stale replay and rejects the whole update. On success the
/// new epoch is persisted to `state.epoch_state_path` (best-effort
/// fsync, loud warn on failure; in-memory only with a debug log
/// when no path is configured) and `state.last_epoch` advances
/// BEFORE this returns `Ok`. Any failure rejects the *whole*
/// update — no partial adoption, no epoch advance.
pub fn verify_endpoints_update(
    update: &EndpointsUpdate,
    panel_key: &VerifyingKey,
    trusted_epoch: &str,
    now_unix: i64,
    state: &mut EndpointsState,
) -> Result<VerifiedEndpoints, ConnError> {
    if update.cluster_epoch.is_empty() {
        return Err(ConnError::Rejected("empty cluster_epoch"));
    }
    if !trusted_epoch.is_empty() && update.cluster_epoch != trusted_epoch {
        return Err(ConnError::Rejected("epoch mismatch"));
    }
    if update.panel_signature.len() != 64 {
        return Err(ConnError::Rejected("missing panel signature"));
    }
    if update.agent_endpoints.is_empty()
        || update.agent_endpoints.len() > relvo_proto::MAX_CONTROL_ENDPOINTS
        || update.panel_spki_pins.len() > relvo_proto::MAX_CONTROL_ENDPOINTS
    {
        return Err(ConnError::Rejected("invalid endpoint or pin count"));
    }
    for endpoint in &update.agent_endpoints {
        validate_wss_endpoint(endpoint).map_err(|_| ConnError::Rejected("invalid endpoint"))?;
    }
    let mut pins = Vec::with_capacity(update.panel_spki_pins.len());
    for pin_hex in &update.panel_spki_pins {
        pins.push(parse_spki_pin(pin_hex).map_err(|_| ConnError::Rejected("invalid pin"))?);
    }
    if update.issued_at_unix == 0
        || update.issued_at_unix.abs_diff(now_unix) > ENDPOINTS_FRESHNESS_SECS as u64
    {
        return Err(ConnError::Rejected("stale endpoints update"));
    }
    let signature: [u8; 64] = update
        .panel_signature
        .as_slice()
        .try_into()
        .map_err(|_| ConnError::Rejected("bad signature length"))?;
    relvo_crypto::ed25519::verify(panel_key, &endpoints_sign_input(update), &signature)
        .map_err(|_| ConnError::Rejected("signature mismatch"))?;
    if update.epoch <= state.last_epoch {
        tracing::warn!(
            epoch = update.epoch,
            last_epoch = state.last_epoch,
            "endpoints update rejected: stale numeric epoch"
        );
        return Err(ConnError::Rejected("stale endpoints epoch"));
    }
    match &state.epoch_state_path {
        Some(path) => {
            if let Err(error) = persist_last_epoch(path, update.epoch) {
                tracing::warn!(
                    error = %error,
                    epoch = update.epoch,
                    "endpoints epoch persist failed; monotonic guard is in-memory only"
                );
            }
        }
        None => {
            tracing::debug!(
                epoch = update.epoch,
                "endpoints epoch guard in-memory only (no persist path configured)"
            );
        }
    }
    state.last_epoch = update.epoch;
    Ok(VerifiedEndpoints {
        endpoints: update.agent_endpoints.clone(),
        pins_hex: update.panel_spki_pins.clone(),
        pins,
        cluster_epoch: update.cluster_epoch.clone(),
        epoch: update.epoch,
    })
}
