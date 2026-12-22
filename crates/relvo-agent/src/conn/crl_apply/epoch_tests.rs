#![cfg(test)]

use super::{Arc, CrlApplyTarget, CrlUpdate, CrlVerifier, wall_now_secs};
use relvo_crypto::{crl::wire_crl_payload, ed25519};
use relvo_proto::v1::ResumeCheck;

#[test]
fn disconnect_between_snapshot_and_crl_preserves_revocations_and_retries_after_restart() {
    let key = ed25519::generate_keypair().unwrap();
    let public = key.verifying_key();
    let new_target = || CrlApplyTarget::new(Arc::new(CrlVerifier::new(public)));
    let update = |epoch: &str, version: u64, issued: i64| {
        let serials = vec![String::from("01")];
        let payload = wire_crl_payload(epoch, version, issued, &serials);
        CrlUpdate {
            cluster_epoch: epoch.to_owned(),
            crl_version: version,
            issued_at_unix: issued,
            panel_signature: ed25519::sign(&key, &payload).to_vec(),
            revoked_serial_hex: serials,
        }
    };
    let file = std::env::temp_dir().join(format!("relvo-epoch-{}", uuid::Uuid::new_v4()));
    let original = new_target();
    original.set_wire_persist_path(file.clone());
    let now = wall_now_secs();
    original
        .apply(&public, "old", &update("old", 7, now - 2))
        .unwrap();
    let restarted = new_target();
    assert_eq!(restarted.seed(&file, &public).unwrap(), Some(7));
    std::fs::remove_file(file).unwrap();
    let baseline = ResumeCheck {
        cluster_epoch: "new".into(),
        config_version: 11,
        snapshot_hash: vec![9; 32],
        crl_version: 7,
        ..Default::default()
    };
    for target in [&original, &restarted] {
        assert!(
            target
                .apply(&public, "new", &update("new", 6, now))
                .is_err()
        );
        assert!(
            target
                .apply(&public, "new", &update("new", 7, now - 3))
                .is_err()
        );
        let mut retry = baseline.clone();
        target.bind_resume(&mut retry);
        assert!(retry.refresh_crl);
        assert_eq!(retry.cluster_epoch, baseline.cluster_epoch);
        assert_eq!(retry.crl_version, 7);
        assert_eq!(retry.config_version, 11);
        assert_eq!(retry.snapshot_hash, baseline.snapshot_hash);
        assert_eq!(target.verifier().current_version(), 7);
        target
            .apply(&public, "new", &update("new", 7, now))
            .unwrap();
        let mut healthy = baseline.clone();
        target.bind_resume(&mut healthy);
        assert_eq!(healthy, baseline);
        assert!(!target.refresh_due("new", now + 86_399));
        assert!(target.refresh_due("new", now + 86_400));
        assert!(target.refresh_due("new", now + 86_430));
    }
}
