//! Runtime secrets can be missing even when stored routing passed validation.

use relvo_crypto::Zeroizing;
use relvo_panel_core::security::NotifyReport;
use relvo_panel_core::security::settings_patch::validate_settings;

use super::{
    AlertConfig, AlertEvent, ErrorCode, Notifier, SecuritySettings, SmtpConfig, fake_alert_server,
    install_alert_provider,
};

fn event() -> AlertEvent {
    AlertEvent {
        event_type: "quota_alert".into(),
        title: "Traffic".into(),
        message: "Quota reached".into(),
        occurred_at_unix: 123,
    }
}

#[tokio::test]
async fn missing_runtime_token_leaves_webhook_usable_and_reports_each_failure() {
    install_alert_provider();
    let settings = SecuritySettings {
        alert_tg_enabled: true,
        alert_tg_chat_id: Some("private-room".into()),
        alert_webhook_enabled: true,
        alert_webhook_url: Some("https://hooks.example.invalid/private-hook".into()),
        alert_smtp_enabled: true,
        alert_smtp_host: Some("relay.example.invalid".into()),
        alert_smtp_port: 587,
        alert_smtp_from: Some("panel@example.invalid".into()),
        alert_smtp_to: Some("ops@example.invalid".into()),
        ..SecuritySettings::default()
    };
    validate_settings(&settings).expect("valid persisted settings");
    let secret = Zeroizing::new("private-bearer".to_owned());
    let mut config = AlertConfig::from_settings(&settings, None, Some(secret));
    let (addr, requests) = fake_alert_server(1).await;
    config.webhook_url = Some(format!("http://{addr}/private-hook"));
    config.allow_loopback_http = true;
    let error = config.validate().expect_err("strict preflight");
    assert_eq!(error.code, ErrorCode::ValidationFailed);
    assert_eq!(error.message, "telegram bot token required");
    let notifier = Notifier::new(config).expect("valid webhook");
    // Locally reject this subject before DNS to prove that SMTP was reached.
    let alert = AlertEvent {
        title: "invalid\r\nsubject".into(),
        ..event()
    };
    let report = notifier.dispatch(&alert).await;
    assert!(report.telegram_attempted && report.webhook_attempted && report.smtp_attempted);
    assert_eq!(
        report.errors,
        [
            "telegram: VALIDATION_FAILED: telegram bot token required",
            "smtp: invalid SMTP subject"
        ]
    );
    let debug = format!("{notifier:?} {report:?}");
    for needle in [
        "private-room",
        "private-hook",
        "private-bearer",
        "example.invalid",
    ] {
        assert!(!debug.contains(needle), "routing details exposed");
    }
    let captured = requests.lock().expect("webhook capture");
    assert_eq!(captured.len(), 1);
    assert!(captured[0].starts_with("POST /private-hook "));
    assert!(captured[0].contains("Quota reached"));
    assert!(
        captured[0]
            .to_ascii_lowercase()
            .contains("authorization: bearer private-bearer")
    );
}

#[tokio::test]
async fn invalid_webhook_does_not_suppress_telegram_or_bypass_url_checks() {
    install_alert_provider();
    let (addr, requests) = fake_alert_server(1).await;
    let config = AlertConfig {
        tg_enabled: true,
        tg_chat_id: Some("42".into()),
        tg_bot_token: Some(Zeroizing::new("synthetic".into())),
        tg_api_base: format!("http://{addr}"),
        webhook_enabled: true,
        webhook_url: Some(format!("http://{addr}/hook#invalid")),
        allow_loopback_http: true,
        ..AlertConfig::default()
    };
    let err = config.validate().expect_err("invalid destination");
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let notifier = Notifier::with_client(config, client).expect("Telegram remains usable");
    let alert = event();
    let blocked = notifier
        .send_webhook(&alert)
        .await
        .expect_err("direct webhook");
    assert_eq!(blocked.code, err.code);
    let report = notifier.dispatch(&alert).await;
    assert!(report.telegram_attempted && report.webhook_attempted && !report.smtp_attempted);
    assert_eq!(
        report.errors,
        ["webhook: VALIDATION_FAILED: invalid alert destination url"]
    );
    let captured = requests.lock().expect("Telegram capture");
    assert_eq!(captured.len(), 1);
    assert!(captured[0].contains("/sendMessage "));
}

#[tokio::test]
async fn blocked_routes_never_dial_and_disabled_routes_never_dispatch() {
    install_alert_provider();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let endpoint = format!("https://{}", listener.local_addr().expect("address"));
    let mut config = AlertConfig {
        tg_enabled: true,
        tg_chat_id: Some("42".into()),
        tg_bot_token: Some(Zeroizing::new("synthetic".into())),
        tg_api_base: endpoint.clone(),
        webhook_url: Some(endpoint),
        smtp: Some(SmtpConfig {
            host: "relay.example.invalid".into(),
            port: 25,
            from: "panel@example.invalid".into(),
            to: "ops@example.invalid".into(),
        }),
        ..AlertConfig::default()
    };
    let strict = Notifier::new(config.clone()).expect_err("single channel still fails early");
    assert_eq!(strict.code, ErrorCode::SsrfBlocked);
    config.webhook_enabled = true;
    config.smtp_enabled = true;
    let notifier = Notifier::new(config.clone()).expect("per-channel reporting");
    let alert = event();
    let blocked = notifier
        .send_telegram(&alert)
        .await
        .expect_err("direct telegram");
    assert_eq!(blocked.code, strict.code);
    let report = notifier.dispatch(&alert).await;
    assert_eq!(
        report.errors,
        [
            "telegram: SSRF_BLOCKED: Alert destination is not allowed",
            "webhook: SSRF_BLOCKED: Alert destination is not allowed",
            "smtp: Alert destination is not allowed",
        ]
    );
    config.tg_enabled = false;
    config.webhook_enabled = false;
    config.smtp_enabled = false;
    config.allow_loopback_http = true;
    let disabled = Notifier::new(config).expect("disabled");
    assert_eq!(disabled.dispatch(&alert).await, NotifyReport::default());
    for result in [
        disabled.send_telegram(&alert).await,
        disabled.send_webhook(&alert).await,
    ] {
        assert_eq!(
            result.expect_err("disabled").code,
            ErrorCode::ValidationFailed
        );
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}
