//! Offline publisher → authenticated hub session. The opt-in fixture is
//! produced by scripts/test-release.py --check-managed-upgrade with a fresh build-time pin.
use super::{HubLimits, Payload, Uuid, connect, envelope, make_world, next_payload, now_unix};
use relvo_crypto::{ed25519, upgrade_signing};
use relvo_panel_core::hub::upgrade::{MAX_TASK_BYTES, upgrade_task_sign_input};
use relvo_proto::{Message, v1::UpgradeTask};
use std::{fs, io::Write, path::PathBuf};

#[tokio::test]
async fn rejects_panel_identity_unsigned_and_malformed_upgrades_in_every_send_path() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let now = now_unix();
    let mut task = UpgradeTask {
        task_id: "upgrade-1".into(),
        target_version: "9.9.9".into(),
        package_url: "https://panel.example:8443/pkg/relvo-agent.new".into(),
        sha256_hex: "ab".repeat(32),
        ed25519_sig_b64: String::new(),
        requires_panel_token: false,
        issued_at_unix: now - 60,
        expires_at_unix: now + 3600,
        target_os: "linux".into(),
        target_arch: "x86_64".into(),
        package_size_bytes: 4096,
    };
    let hub = &world.hub;
    let node = agent.node_id;
    assert!(hub.issue_upgrade_task(node, task.clone()).is_err());
    task.ed25519_sig_b64 = upgrade_signing::encode_signature_b64(&ed25519::sign(
        &world.panel_key,
        &upgrade_task_sign_input(&task),
    ));
    assert!(hub.issue_upgrade_task(node, task.clone()).is_err());
    assert!(
        hub.send_to_node(node, Payload::UpgradeTask(task.clone()))
            .is_err()
    );
    assert!(
        hub.send_envelope(node, envelope(Payload::UpgradeTask(task), "", ""))
            .is_err()
    );
    for invalid in [vec![], vec![0xff], vec![0; MAX_TASK_BYTES + 1]] {
        assert!(hub.issue_upgrade_task_bytes(node, &invalid).is_err());
    }
    assert!(agent.out_rx.try_recv().is_err());
}

#[tokio::test]
#[ignore = "requires the throwaway publisher and signed task from scripts/test-release.py --check-managed-upgrade"]
async fn forwards_offline_release_fixture() {
    let dir = PathBuf::from(std::env::var_os("RELVO_UPGRADE_FIXTURE_DIR").unwrap());
    let input = fs::read(dir.join("relvo-agent.task.pb")).unwrap();
    let mut task = UpgradeTask::decode(input.as_slice()).unwrap();
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let hub = &world.hub;
    let node = agent.node_id;
    assert!(
        hub.issue_upgrade_task_bytes(Uuid::new_v4(), &input)
            .is_err()
    );
    task.package_size_bytes += 1;
    assert!(hub.issue_upgrade_task(node, task).is_err());
    let mut repeated = input.clone();
    repeated.extend_from_slice(&input);
    assert!(hub.issue_upgrade_task_bytes(node, &repeated).is_err());
    assert!(agent.out_rx.try_recv().is_err());

    let id = hub
        .issue_upgrade_task_bytes(node, &input)
        .expect("forward original");
    assert_ne!(id, "");
    let Payload::UpgradeTask(received) = next_payload(&mut agent.out_rx).await else {
        panic!("expected exact signed upgrade task")
    };
    let bytes = received.encode_to_vec();
    assert_eq!(bytes, input);
    let mut output = fs::File::create_new(dir.join("received.task.pb")).unwrap();
    output.write_all(&bytes).unwrap();
}
