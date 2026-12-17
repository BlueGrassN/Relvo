//! The real serve configuration boundary, without starting a Panel or a listener.
use std::fs;

use relvo_control_config::PublicControlError as Reason;
use relvo_panel::config::Config;

const PRIVATE: &str = "secret_base_path = '/ops'\npanel_domain = 'panel.example.invalid'\n";
const PUBLIC: &str = "enabled = true\nendpoint = 'wss://control.example.invalid/control/public'\n";

fn denied(private: &str, fields: &str, reason: Reason) {
    let text = format!("{private}\n[public_control]\n{fields}\n");
    let error =
        Config::from_toml(&text).expect_err("public selection must not yield a Panel config");
    assert_eq!(error.downcast_ref::<Reason>(), Some(&reason));
}

#[test]
fn web_does_not_implicitly_advertise_agent_control() {
    let default = relvo_panel::serve::load_config(None).unwrap();
    assert!(default.listen.ip().is_loopback());
    assert_eq!(default.effective_agent_endpoints(), Vec::<String>::new());
    for suffix in ["", "\n[public_control]\nenabled = false"] {
        let config = Config::from_toml(&format!("{PRIVATE}{suffix}")).unwrap();
        assert_eq!(config.effective_agent_endpoints(), Vec::<String>::new());
    }
}

#[test]
fn web_domain_does_not_fill_a_missing_explicit_address_or_trust_record() {
    denied(PRIVATE, "enabled = true", Reason::InvalidEndpoint);
    denied(PRIVATE, PUBLIC, Reason::MissingPanelIdentity);
    denied(
        PRIVATE,
        &format!("{PUBLIC}panel_identity_file = 'panel.identity'"),
        Reason::MissingRevocationBaseline,
    );
    denied(
        PRIVATE,
        "enabled = true\nendpoint = 'wss://panel.example.invalid/ops/agent-ws'",
        Reason::PrivateEndpointCollision,
    );
    denied(
        PRIVATE,
        "enabled = false\nendpoint = 'wss://control.example.invalid/control/public'",
        Reason::DisabledWithDetails,
    );
}

#[test]
fn serve_loader_refuses_complete_declarations_with_or_without_existing_files() {
    let dir = std::env::temp_dir().join(format!("relvo-stage-a-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    let config = dir.join("panel.toml");
    let identity = dir.join("synthetic-identity");
    let baseline = dir.join("synthetic-baseline");
    let database = dir.join("unused.db");
    // These local references are just configuration, never signed records.
    fs::write(&config, format!(
        "database_path = '{}'\n{PRIVATE}[public_control]\n{PUBLIC}panel_identity_file = '{}'\nrevocation_baseline_file = '{}'\n",
        database.display(), identity.display(), baseline.display()
    )).unwrap();
    for present in [false, true] {
        if present {
            fs::write(&identity, "synthetic identity placeholder").unwrap();
            fs::write(&baseline, "synthetic baseline placeholder").unwrap();
        }
        let error = relvo_panel::serve::load_config(Some(&config)).unwrap_err();
        assert_eq!(error.downcast_ref::<Reason>(), Some(&Reason::Unavailable));
        assert!(!database.exists());
    }
    fs::remove_dir_all(dir).unwrap();
}
