//! Forward offline-signed tasks without rewriting any authenticated field.
//! Agent-specific platform, origin and replay checks remain on the receiver.

use relvo_crypto::{
    ed25519::{self, VerifyingKey},
    upgrade_signing::{self, embedded_release_pubkey, parse_release_pubkey},
};
use relvo_proto::{
    Message,
    v1::{UpgradeTask, control_envelope::Payload},
};
use uuid::Uuid;

use super::{Hub, now_unix};
use crate::error::ApiError;

/// Upper bound for a single offline task file, including its HTTPS URL.
pub const MAX_TASK_BYTES: usize = 16 * 1024;

/// Canonical `UpgradeTask` signature input, byte-exact with the
/// agent verifier (`relvo-agent` `updater::validate`). Both sides
/// delegate to `relvo_crypto::upgrade_signing` (single source).
#[must_use]
pub fn upgrade_task_sign_input(task: &UpgradeTask) -> Vec<u8> {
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

/// Shared metadata checks for offline producers and the forwarding hub.
/// There is no trust in a producer-supplied key or in the panel identity.
pub fn validate_upgrade_metadata(task: &UpgradeTask, now: i64) -> Result<(), ApiError> {
    let invalid = || ApiError::bad_request("invalid upgrade task metadata");
    if task.encoded_len() > MAX_TASK_BYTES
        || !upgrade_signing::task_projection_safe_id(&task.task_id)
        || task.target_version.trim().is_empty()
        || task.target_os != "linux"
        || !matches!(task.target_arch.as_str(), "x86_64" | "aarch64")
        || !(1..=upgrade_signing::MAX_PACKAGE_BYTES).contains(&task.package_size_bytes)
        || task.sha256_hex.len() != 64
        || !task
            .sha256_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(invalid());
    }
    upgrade_signing::validate_window(task.issued_at_unix, task.expires_at_unix, now)
        .map_err(|_| ApiError::bad_request("invalid upgrade task time window"))?;
    let url = reqwest::Url::parse(&task.package_url).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn verify_for_forwarding(
    task: &UpgradeTask,
    panel: &VerifyingKey,
) -> Result<(), ApiError> {
    let release = parse_release_pubkey(embedded_release_pubkey().as_deref())
        .map_err(|_| ApiError::internal("release verification key missing or invalid"))?;
    verify_with_key(task, panel, &release)
}

fn verify_with_key(
    task: &UpgradeTask,
    panel: &VerifyingKey,
    release: &VerifyingKey,
) -> Result<(), ApiError> {
    if panel == release {
        return Err(ApiError::internal(
            "panel and release keys must be distinct",
        ));
    }
    validate_upgrade_metadata(task, now_unix())?;
    let signature = upgrade_signing::decode_signature_b64(&task.ed25519_sig_b64)
        .map_err(|_| ApiError::bad_request("invalid upgrade task signature encoding"))?;
    ed25519::verify(release, &upgrade_task_sign_input(task), &signature)
        .map_err(|_| ApiError::bad_request("invalid upgrade task signature"))
}

impl Hub {
    /// Queue an existing, signed task. The common send path verifies the
    /// signature against the build-time publisher pin before enqueueing.
    pub fn issue_upgrade_task(&self, node_id: Uuid, task: UpgradeTask) -> Result<String, ApiError> {
        self.send_to_node(node_id, Payload::UpgradeTask(task))
    }

    /// Accept only the exact single-message encoding emitted by offline
    /// tooling. Reject unknown, duplicated or trailing fields instead of
    /// silently changing the imported task during re-encoding.
    pub fn issue_upgrade_task_bytes(
        &self,
        node_id: Uuid,
        bytes: &[u8],
    ) -> Result<String, ApiError> {
        let invalid = || ApiError::bad_request("invalid offline upgrade task");
        if bytes.is_empty() || bytes.len() > MAX_TASK_BYTES {
            return Err(invalid());
        }
        let task = UpgradeTask::decode(bytes).map_err(|_| invalid())?;
        if task.encode_to_vec() != bytes {
            return Err(invalid());
        }
        self.issue_upgrade_task(node_id, task)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publisher_signature_is_required_and_cannot_be_the_panel_identity() {
        let publisher = ed25519::generate_keypair().unwrap();
        let release = publisher.verifying_key();
        let panel = ed25519::generate_keypair().unwrap().verifying_key();
        let now = now_unix();
        let mut task = UpgradeTask {
            task_id: "test1".into(),
            target_version: "2".into(),
            package_url: "https://panel.example/download".into(),
            sha256_hex: "ab".repeat(32),
            ed25519_sig_b64: String::new(),
            requires_panel_token: false,
            issued_at_unix: now,
            expires_at_unix: now + 3600,
            target_os: "linux".into(),
            target_arch: "aarch64".into(),
            package_size_bytes: 12,
        };
        task.ed25519_sig_b64 = upgrade_signing::encode_signature_b64(&ed25519::sign(
            &publisher,
            &upgrade_task_sign_input(&task),
        ));
        verify_with_key(&task, &panel, &release).unwrap();
        assert!(verify_with_key(&task, &release, &release).is_err());
        assert!(verify_with_key(&task, &release, &panel).is_err());
        task.requires_panel_token = true;
        assert!(verify_with_key(&task, &panel, &release).is_err());
    }
}
