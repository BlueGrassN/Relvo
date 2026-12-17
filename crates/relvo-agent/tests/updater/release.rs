use super::{
    Ordering, UpdaterError, base64_encode, canonical_signing_payload, fs, keypair, make_fixture,
    sha_hex, signed_task,
};
use relvo_agent::{
    config::AgentConfig,
    updater::{UpdaterModule, normalize_trusted_origin, parse_release_pubkey, validate_task},
};
use relvo_crypto::{Zeroizing, ed25519};
use relvo_proto::{Message, v1::UpgradeTask};
use std::{path::PathBuf, sync::Arc};

fn mounted_panel() -> AgentConfig {
    AgentConfig::from_toml_str(
        r#"
        [enroll]
        base_url = "https://panel.example:8443/hidden"
        [identity]
        state_dir = "state"
    "#,
    )
    .unwrap()
}

#[test]
fn enroll_path_yields_exact_https_origin_with_port() {
    let mut config = mounted_panel();
    assert_eq!(
        UpdaterModule::trusted_origins_from_agent_config(&config),
        ["https://panel.example:8443"]
    );
    for malformed in [
        "https://user@panel.example/hidden",
        "http://panel.example/hidden",
        "https://panel.example/?query",
        "https://panel.example/#fragment",
    ] {
        config.enroll.as_mut().unwrap().base_url = malformed.into();
        assert_eq!(
            UpdaterModule::trusted_origins_from_agent_config(&config),
            Vec::<String>::new()
        );
        assert!(normalize_trusted_origin(malformed).is_err());
    }
    assert!(normalize_trusted_origin("https://panel.example/hidden").is_err());
    config.enroll.as_mut().unwrap().base_url = "https://PANEL.example/secret".into();
    assert_eq!(
        UpdaterModule::trusted_origins_from_agent_config(&config),
        ["https://panel.example:443"]
    );
}

#[tokio::test]
async fn required_token_must_exist_before_replay_recording_or_download() {
    let (key, pin) = keypair();
    let fixture = make_fixture(Some(pin), true, true);
    let bytes = b"test bytes";
    *fixture.fetcher.result.lock().unwrap() = Ok(bytes.to_vec());
    let mut task = signed_task(&key, bytes, None);
    task.requires_panel_token = true;
    task.ed25519_sig_b64 = base64_encode(&ed25519::sign(&key, &canonical_signing_payload(&task)));
    for token in [None, Some(""), Some("   ")] {
        let mut updater = fixture.updater(true);
        updater.token_provider =
            Arc::new(move || token.map(|value| Zeroizing::new(value.to_owned())));
        assert!(matches!(
            updater.run(&task).await,
            Err(UpdaterError::MissingPanelToken)
        ));
        assert_eq!(fixture.fetcher.calls.load(Ordering::Relaxed), 0);
        assert!(!fixture.state_dir.join("upgrade-seen.txt").exists());
    }
    fixture.updater(true).run(&task).await.unwrap();
    assert!(fixture.fetcher.saw_token.load(Ordering::Relaxed));
}

#[test]
#[ignore = "requires the forwarded task from scripts/test-release.py --check-managed-upgrade"]
fn accepts_offline_release_fixture() {
    let dir = PathBuf::from(std::env::var_os("RELVO_UPGRADE_FIXTURE_DIR").unwrap());
    let task =
        UpgradeTask::decode(fs::read(dir.join("received.task.pb")).unwrap().as_slice()).unwrap();
    let make = |agent: &AgentConfig| {
        UpdaterModule::config("node", agent, dir.join("current"), dir.join("state"), None)
    };
    let mut agent = mounted_panel();
    let cfg = make(&agent);
    let pin = parse_release_pubkey(cfg.release_pubkey.as_deref()).unwrap();
    let trusted = cfg.normalized_origins().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = i64::try_from(now).unwrap();
    validate_task(&task, now, &trusted, &pin).unwrap();
    assert!(validate_task(&task, now, &trusted, &keypair().0.verifying_key()).is_err());
    assert!(validate_task(&task, now, &["https://panel.example:443".into()], &pin).is_err());
    let bytes = fs::read(dir.join("relvo-agent")).unwrap();
    assert_eq!(sha_hex(&bytes), task.sha256_hex);
    assert_eq!(bytes.len() as u64, task.package_size_bytes);
    agent.panel_public_key_hex = Some(ed25519::public_key_to_hex(&pin));
    assert!(make(&agent).release_pubkey.is_none());
}
