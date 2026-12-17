//! Policy checks on the actual settings and runtime dispatch entry points.
//! TLS wire tests use a private loopback fixture in notify/smtp/tests.rs.

use relvo_panel_core::error::ErrorCode;
use relvo_panel_core::security::settings_patch::validate_settings;
use relvo_panel_core::security::{AlertConfig, AlertEvent, Notifier, SecuritySettings};

fn settings() -> SecuritySettings {
    SecuritySettings {
        alert_smtp_enabled: true,
        alert_smtp_host: Some("Relay.example.invalid.".into()),
        alert_smtp_from: Some("panel+test@example.invalid".into()),
        alert_smtp_to: Some("ops@example.invalid".into()),
        ..SecuritySettings::default()
    }
}

fn rejected(settings: &SecuritySettings, code: ErrorCode) {
    let stored = validate_settings(settings).expect_err("reject before saving");
    assert_eq!(stored.code, code);
    let mut config = AlertConfig::from_settings(settings, None, None);
    config.allow_loopback_http = true;
    let runtime = config.validate().expect_err("reject legacy settings too");
    assert_eq!(runtime.code, code);
    assert_eq!(runtime.message, stored.message);
    let standalone = Notifier::new(config).expect_err("reject invalid SMTP-only notifier");
    assert_eq!(standalone.code, code);
}

#[test]
fn smtp_relay_blocklist_includes_metadata_private_and_loopback_hosts() {
    for host in [
        "0.1.2.3",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "168.63.129.16",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "LOCALHOST.",
        "mail.localhost.",
        "METADATA.",
        "Metadata.Google.Internal.",
    ] {
        rejected(
            &SecuritySettings {
                alert_smtp_host: Some(host.into()),
                ..settings()
            },
            ErrorCode::SsrfBlocked,
        );
    }
    rejected(
        &SecuritySettings {
            alert_smtp_port: 25,
            ..settings()
        },
        ErrorCode::SsrfBlocked,
    );
}

#[test]
fn smtp_validation_is_identical_on_write_and_when_reloading_legacy_settings() {
    for port in [465, 587, 2525] {
        let settings = SecuritySettings {
            alert_smtp_port: port,
            ..settings()
        };
        validate_settings(&settings).expect("valid relay settings");
        let config = AlertConfig::from_settings(&settings, None, None);
        config.validate().expect("valid runtime config");
        assert_eq!(i32::from(config.smtp.expect("smtp").port), port);
    }
    for port in [-1, 0, 65_536] {
        rejected(
            &SecuritySettings {
                alert_smtp_port: port,
                ..settings()
            },
            ErrorCode::ValidationFailed,
        );
    }
    for host in [
        "",
        "smtp://example.invalid",
        "user@relay.example.invalid",
        "relay:587",
        "127.1",
        "[::1]",
        "relay..",
        "smtp\r\n.invalid",
    ] {
        rejected(
            &SecuritySettings {
                alert_smtp_host: Some(host.into()),
                ..settings()
            },
            ErrorCode::ValidationFailed,
        );
    }
    for value in [
        None,
        Some(""),
        Some("invalid"),
        Some("a@b,b@c"),
        Some("a@b\r\nBcc:other@example.invalid"),
        Some("a@b\0"),
        Some("<a@example.invalid>"),
    ] {
        let address = value.map(str::to_owned);
        rejected(
            &SecuritySettings {
                alert_smtp_from: address.clone(),
                ..settings()
            },
            ErrorCode::ValidationFailed,
        );
        rejected(
            &SecuritySettings {
                alert_smtp_to: address,
                ..settings()
            },
            ErrorCode::ValidationFailed,
        );
    }
}

#[tokio::test]
async fn disabled_smtp_never_submits_or_invalidates_other_channels() {
    let disabled = SecuritySettings {
        alert_smtp_enabled: false,
        alert_smtp_host: Some("127.0.0.1".into()),
        alert_smtp_port: 25,
        ..settings()
    };
    validate_settings(&disabled).expect("ignore disabled relay");
    let mut config = AlertConfig::from_settings(&disabled, None, None);
    assert!(config.smtp.is_none());
    // A manually supplied routing record must not override disabled status.
    config.smtp = AlertConfig::from_settings(&settings(), None, None).smtp;
    #[expect(deprecated, reason = "panel binary uses the ring provider")]
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("provider");
    let notifier = Notifier::new(config).expect("disabled");
    let event = AlertEvent {
        event_type: "quota_alert".into(),
        title: "Test".into(),
        message: "Example".into(),
        occurred_at_unix: 123,
    };
    let report = notifier.dispatch(&event).await;
    assert!(!report.smtp_attempted);
    assert!(report.is_clean());
    let err = notifier.send_smtp(&event).await.expect_err("disabled");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
}
