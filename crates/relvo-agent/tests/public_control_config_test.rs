//! Stage A: only ordinary operator-owned, synthetic configuration is parsed.
use relvo_agent::config::{AgentConfig, ConfigError};
use relvo_control_config::PublicControlError as Reason;

const PRIVATE: &str = r#"
agent_endpoints = ["wss://private.example.invalid/ops/agent-ws"]
panel_spki_pins = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
panel_public_key_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
[enroll]
base_url = "https://private.example.invalid"
[identity]
state_dir = "local-state"
"#;
const ADDRESS: &str = "wss://control.example.invalid:8443/control/public";
const IDENTITY: &str = "panel_identity_file = 'records/panel-identity'";
const BASELINE: &str = "revocation_baseline_file = 'records/revocation-baseline'";

fn denied(private: &str, fields: &str, expected: Reason) {
    let text = format!("{private}\n[public_control]\n{fields}\n");
    let error = AgentConfig::from_toml_str(&text).expect_err("must not produce a runtime config");
    assert_eq!(error, ConfigError::PublicControl(expected));
    assert_eq!(error.startup_message(), expected.message());
}

#[test]
fn absent_or_explicitly_off_preserves_private_config() {
    for section in ["", "\n[public_control]\nenabled = false"] {
        let config = AgentConfig::from_toml_str(&format!("{PRIVATE}{section}")).unwrap();
        assert_eq!(
            config.endpoints().unwrap()[0].url,
            "wss://private.example.invalid/ops/agent-ws"
        );
        assert_eq!(config.spki_pins().unwrap(), vec![[0xaa; 32]]);
        assert_eq!(
            config.enroll.unwrap().base_url,
            "https://private.example.invalid"
        );
    }
    let error = AgentConfig::from_toml_str("unknown = 42").unwrap_err();
    assert_eq!(error.startup_message(), "invalid agent configuration");
}

#[test]
fn managed_agent_rejects_retired_cdn_origin_fields() {
    let fields = [
        "cdn_origin_cert_file = 'origin.pem'",
        "cdn_origin_key_file = 'origin.key'",
        "cdn_origin_path = '/ws'",
    ];
    let all = fields.join("\n");
    for setting in fields.into_iter().chain([all.as_str()]) {
        let config = format!("{setting}\n{PRIVATE}");
        assert_eq!(
            AgentConfig::from_toml_str(&config).unwrap_err(),
            ConfigError::Parse("toml")
        );
    }
}

#[test]
fn an_explicit_switch_and_exact_wss_address_are_required() {
    let wrong_shape = format!("public_control = [false]\n{PRIVATE}");
    assert_eq!(
        AgentConfig::from_toml_str(&wrong_shape).unwrap_err(),
        ConfigError::PublicControl(Reason::InvalidSection)
    );
    denied(PRIVATE, "", Reason::InvalidSection);
    denied(
        PRIVATE,
        "endpoint = 'wss://example.invalid/control'",
        Reason::InvalidSection,
    );
    denied(
        PRIVATE,
        &format!("enabled = false\n{IDENTITY}"),
        Reason::DisabledWithDetails,
    );
    denied(PRIVATE, "enabled = true", Reason::InvalidEndpoint);
    for address in [
        "https://control.example.invalid/control/public",
        "wss://control.example.invalid",
        "wss://control.example.invalid:0/control/public",
        "wss://control.example.invalid/control/public?mode=a",
        "wss://control.example.invalid/control/public#version",
    ] {
        denied(
            PRIVATE,
            &format!("enabled = true\nendpoint = '{address}'"),
            Reason::InvalidEndpoint,
        );
    }
}

#[test]
fn private_key_or_pin_settings_and_claimed_verification_are_not_public_evidence() {
    let start = format!("enabled = true\nendpoint = '{ADDRESS}'");
    denied(
        PRIVATE,
        &format!("{start}\n{BASELINE}"),
        Reason::MissingPanelIdentity,
    );
    denied(
        PRIVATE,
        &format!("{start}\n{IDENTITY}"),
        Reason::MissingRevocationBaseline,
    );
    denied(
        PRIVATE,
        &format!("{start}\n{IDENTITY}\nrevocation_baseline_file = 'records/panel-identity'"),
        Reason::ConflictingRecords,
    );
    denied(
        PRIVATE,
        &format!("{start}\n{IDENTITY}\n{BASELINE}\npanel_verified = true"),
        Reason::InvalidSection,
    );
}

#[test]
fn public_request_cannot_reuse_a_private_control_path() {
    denied(
        PRIVATE,
        "enabled = true\nendpoint = 'wss://other.example.invalid/ops/agent-ws'",
        Reason::PrivateEndpointCollision,
    );
    let private = PRIVATE.replace(
        "private.example.invalid/ops/agent-ws",
        "PRIVATE.example.invalid:443/configured/path",
    );
    denied(
        &private,
        "enabled = true\nendpoint = 'wss://private.example.invalid/configured/path'",
        Reason::PrivateEndpointCollision,
    );
}

#[test]
fn separate_valid_declarations_still_cannot_produce_a_runtime_config() {
    for address in [ADDRESS, "wss://[2001:db8::1]:443/control/public"] {
        denied(
            PRIVATE,
            &format!("enabled = true\nendpoint = '{address}'\n{IDENTITY}\n{BASELINE}"),
            Reason::Unavailable,
        );
    }
}
