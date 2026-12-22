//! Panel-signature verification for signed snapshots (protocol §4.1.6).
//!
//! Order of checks (any failure rejects the whole message fail-closed):
//! 1. empty `cluster_epoch` — rejected before any verification work;
//! 2. unknown **required** extension — a `required_extensions` entry the
//!    receiver does not recognize rejects the whole batch/snapshot;
//!    unlisted unknown `pro_extensions` keys are ignored (spec);
//! 3. recomputed canonical `snapshot_hash` must equal the carried hash;
//! 4. `panel_signature` must be a valid Ed25519 signature by the panel key
//!    over the 32-byte recomputed hash itself;
//! 5. `issued_at_unix` freshness within ±[`VerifyOptions::max_skew_secs`]
//!    (default 300 s, the §4.1.1口径; disabled only for replaying locally
//!    persisted, previously verified messages at startup).

use std::collections::HashSet;

use relvo_crypto::ed25519::{self, VerifyingKey};
use relvo_proto::v1::{FullSnapshot, RuleSpec, SignedDeltaBatch, rule_delta_op};
use relvo_proto::{
    SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY, SIGNED_TUNNEL_ROLE_CAPABILITY,
    SIGNED_UDP_MUX_CAPABILITY,
};
use thiserror::Error;

use super::canonical::{delta_snapshot_hash, full_snapshot_hash};

/// Default freshness window for `issued_at_unix` (§4.1.1: ±300 s).
pub const DEFAULT_MAX_SKEW_SECS: i64 = 300;

#[derive(Debug, Error)]
pub enum SnapshotVerifyError {
    #[error("cluster_epoch is empty")]
    EmptyClusterEpoch,
    #[error("unknown required extension: {0}")]
    UnknownRequiredExtension(String),
    #[error("tunnel assignment missing required capability marker")]
    MissingTunnelCapability,
    #[error("private transport missing its assignment or required capability marker")]
    MissingTransportCapability,
    #[error("signed grant missing its assignment or required capability marker")]
    MissingGrantCapability,
    #[error("snapshot_hash does not match canonical recomputation")]
    SnapshotHashMismatch,
    #[error("panel signature verification failed")]
    InvalidPanelSignature,
    #[error("issued_at_unix {issued_at_unix} outside freshness window around {now_unix}")]
    StaleIssuedAt { issued_at_unix: i64, now_unix: i64 },
}

/// Verification policy injected by the runtime (known extension keys come
/// from the agent's enrolled feature set. The standard signed-tunnel-role
/// capability is implemented independently of optional extension keys).
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub known_extensions: HashSet<String>,
    pub max_skew_secs: i64,
    /// Skip the freshness check. Only for startup replay of locally
    /// persisted messages that were verified when first accepted.
    pub check_freshness: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            known_extensions: HashSet::new(),
            max_skew_secs: DEFAULT_MAX_SKEW_SECS,
            check_freshness: true,
        }
    }
}

fn check_transport_markers(
    rule: &RuleSpec,
    required: &[String],
) -> Result<(), SnapshotVerifyError> {
    use relvo_proto::stage::CAPABILITY;
    if let Some(guard) = &rule.guard
        && !guard.pro_extensions.is_empty()
        && (guard.pro_extensions.len() > 2
            || guard
                .pro_extensions
                .keys()
                .any(|key| !required.contains(key))
            || rule
                .tunnel_assignment
                .as_ref()
                .is_some_and(|role| role.role != i32::from(relvo_proto::v1::TunnelRole::Ingress)))
    {
        return Err(SnapshotVerifyError::MissingTransportCapability);
    }
    let staged = rule.pro_extensions.contains_key(CAPABILITY);
    if rule
        .pro_extensions
        .keys()
        .any(|k| relvo_proto::stage::is_policy(k))
        || rule
            .hops
            .iter()
            .flat_map(|h| h.pro_extensions.keys())
            .any(|key| relvo_proto::stage::is_policy(key) && (!staged || !required.contains(key)))
    {
        return Err(SnapshotVerifyError::MissingTransportCapability);
    }
    if staged && (rule.tunnel_assignment.is_none() || !required.iter().any(|s| s == CAPABILITY))
        || rule.tunnel_assignment.is_some() && staged != relvo_proto::requires_route_stage(rule)
    {
        return Err(SnapshotVerifyError::MissingTransportCapability);
    }
    if let Some(assignment) = &rule.tunnel_assignment {
        for (key, marker) in rule
            .pro_extensions
            .iter()
            .filter(|(key, _)| relvo_proto::is_ingress_policy(key))
        {
            if assignment.role != i32::from(relvo_proto::v1::TunnelRole::Egress)
                || rule.pro_extensions.len() != 1
                || rule.hops.len() != 1
                || marker != b"1"
                || !required.contains(key)
            {
                return Err(SnapshotVerifyError::MissingTransportCapability);
            }
        }
    }
    for hop in &rule.hops {
        // Only the runtime can attach the verified rule stage to its first dial.
        if hop
            .pro_extensions
            .contains_key(relvo_proto::stage::CAPABILITY)
        {
            return Err(SnapshotVerifyError::MissingTransportCapability);
        }
        for key in hop
            .pro_extensions
            .keys()
            .filter(|key| relvo_proto::is_ingress_policy(key))
        {
            if !(rule
                .tunnel_assignment
                .as_ref()
                .is_some_and(|role| role.role == i32::from(relvo_proto::v1::TunnelRole::Ingress))
                && rule.hops.len() == 1
                && hop.pro_extensions.len() == 1
                && matches!(hop.scheme.as_str(), "tls" | "wss")
                && required.contains(key))
            {
                return Err(SnapshotVerifyError::MissingTransportCapability);
            }
        }
        let scheme = hop.scheme.trim();
        if relvo_proto::is_extension_scheme(scheme)
            && !(rule.tunnel_assignment.is_some()
                && hop.scheme == scheme
                && hop
                    .pro_extensions
                    .get(scheme)
                    .is_some_and(|version| version == b"1")
                && required.contains(&hop.scheme))
        {
            return Err(SnapshotVerifyError::MissingTransportCapability);
        }
    }
    Ok(())
}

fn check_required_extensions<'a>(
    required: &[String],
    known: &HashSet<String>,
    rules: impl Iterator<Item = &'a RuleSpec>,
) -> Result<(), SnapshotVerifyError> {
    let signed_roles = required.iter().any(|s| s == SIGNED_TUNNEL_ROLE_CAPABILITY);
    let grants = required.iter().any(|s| s == SIGNED_GRANT_CAPABILITY);
    for rule in rules {
        if rule.tunnel_assignment.is_some() && !signed_roles {
            return Err(SnapshotVerifyError::MissingTunnelCapability);
        }
        let bound = rule.pro_extensions.contains_key(SIGNED_PEER_CAPABILITY);
        let peer = rule
            .hops
            .iter()
            .any(|hop| hop.origin == i32::from(relvo_proto::v1::NodeOrigin::Peer));
        if (bound || peer)
            && (!bound
                || !peer
                || !grants
                || !required.iter().any(|key| key == SIGNED_PEER_CAPABILITY)
                || rule.tunnel_assignment.is_none()
                || !rule.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY))
        {
            return Err(SnapshotVerifyError::MissingGrantCapability);
        }
        if let Some(marker) = rule.pro_extensions.get(SIGNED_UDP_MUX_CAPABILITY)
            && (marker != b"1"
                || rule.tunnel_assignment.is_none()
                || rule.protocol != i32::from(relvo_proto::v1::Protocol::Udp)
                || !required.iter().any(|key| key == SIGNED_UDP_MUX_CAPABILITY))
        {
            return Err(SnapshotVerifyError::MissingTransportCapability);
        }
        check_transport_markers(rule, required)?;
        let extension = rule.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY);
        let presentation = rule.tunnel_assignment.is_some()
            && rule
                .hops
                .iter()
                .any(|h| h.grant_id.is_some() || h.proof.is_some());
        if (extension || presentation) && (!grants || rule.tunnel_assignment.is_none()) {
            return Err(SnapshotVerifyError::MissingGrantCapability);
        }
    }
    let mut sorted: Vec<&String> = required.iter().collect();
    sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    for extension in sorted {
        if !matches!(
            extension.as_str(),
            SIGNED_TUNNEL_ROLE_CAPABILITY | relvo_proto::stage::CAPABILITY
        ) && !known.contains(extension)
        {
            return Err(SnapshotVerifyError::UnknownRequiredExtension(
                extension.clone(),
            ));
        }
    }
    Ok(())
}

fn check_freshness(
    issued_at_unix: i64,
    now_unix: i64,
    options: &VerifyOptions,
) -> Result<(), SnapshotVerifyError> {
    if !options.check_freshness {
        return Ok(());
    }
    let skew = u64::try_from(options.max_skew_secs.max(0)).unwrap_or(u64::MAX);
    if issued_at_unix.abs_diff(now_unix) > skew {
        return Err(SnapshotVerifyError::StaleIssuedAt {
            issued_at_unix,
            now_unix,
        });
    }
    Ok(())
}

fn verify_signature(
    key: &VerifyingKey,
    computed_hash: &[u8; 32],
    carried_hash: &[u8],
    signature: &[u8],
) -> Result<(), SnapshotVerifyError> {
    if carried_hash != computed_hash.as_slice() {
        return Err(SnapshotVerifyError::SnapshotHashMismatch);
    }
    let signature: &[u8; 64] = signature
        .try_into()
        .map_err(|_| SnapshotVerifyError::InvalidPanelSignature)?;
    ed25519::verify(key, computed_hash, signature)
        .map_err(|_| SnapshotVerifyError::InvalidPanelSignature)
}

/// Verify a [`SignedDeltaBatch`]; on success returns the verified hash.
pub fn verify_delta(
    batch: &SignedDeltaBatch,
    key: &VerifyingKey,
    options: &VerifyOptions,
    now_unix: i64,
) -> Result<[u8; 32], SnapshotVerifyError> {
    if batch.cluster_epoch.is_empty() {
        return Err(SnapshotVerifyError::EmptyClusterEpoch);
    }
    let rules = batch.ops.iter().filter_map(|op| match &op.op {
        Some(rule_delta_op::Op::Rule(rule)) => Some(rule),
        _ => None,
    });
    check_required_extensions(&batch.required_extensions, &options.known_extensions, rules)?;
    let computed = delta_snapshot_hash(batch);
    verify_signature(key, &computed, &batch.snapshot_hash, &batch.panel_signature)?;
    check_freshness(batch.issued_at_unix, now_unix, options)?;
    Ok(computed)
}

/// Verify a [`FullSnapshot`]; on success returns the verified hash.
pub fn verify_full(
    full: &FullSnapshot,
    key: &VerifyingKey,
    options: &VerifyOptions,
    now_unix: i64,
) -> Result<[u8; 32], SnapshotVerifyError> {
    if full.cluster_epoch.is_empty() {
        return Err(SnapshotVerifyError::EmptyClusterEpoch);
    }
    check_required_extensions(
        &full.required_extensions,
        &options.known_extensions,
        full.rules.iter(),
    )?;
    let computed = full_snapshot_hash(full);
    verify_signature(key, &computed, &full.snapshot_hash, &full.panel_signature)?;
    check_freshness(full.issued_at_unix, now_unix, options)?;
    Ok(computed)
}
