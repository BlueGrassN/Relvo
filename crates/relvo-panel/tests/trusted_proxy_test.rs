//! Exercise per-client lockouts through the production panel binary.
mod common;

use common::{ADMIN_EMAIL, ADMIN_PASSWORD, Panel, temp_dir};
use reqwest::{Client, StatusCode};
use std::time::Duration;

async fn login(
    panel: &Panel,
    client: &Client,
    forwarded: &str,
    email: &str,
    password: &str,
) -> StatusCode {
    client
        .post(panel.url("/api/v1/auth/login"))
        .header("X-Forwarded-For", forwarded)
        .json(&serde_json::json!({"email": email, "password": password}))
        .send()
        .await
        .expect("real login")
        .status()
}

#[tokio::test]
async fn trusted_proxy_does_not_share_login_budget_and_untrusted_peer_cannot_spoof() {
    let mut panel = Panel::spawn(
        temp_dir("trusted-proxy"),
        "",
        "trusted_proxy_ips = ['127.0.0.1']\n",
    )
    .await;
    let proxy = Client::builder()
        .timeout(Duration::from_secs(10))
        .local_address("127.0.0.1".parse::<std::net::IpAddr>().unwrap())
        .build()
        .unwrap();
    let untrusted = Client::builder()
        .timeout(Duration::from_secs(10))
        .local_address("127.0.0.2".parse::<std::net::IpAddr>().unwrap())
        .build()
        .unwrap();

    for i in 0..20 {
        let addr = format!("198.51.100.{}", 1 + i % 4);
        assert_eq!(
            login(
                &panel,
                &proxy,
                &addr,
                &format!("failed{i}@example.invalid"),
                "wrong-fixture-password"
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        login(&panel, &proxy, "198.51.100.10", ADMIN_EMAIL, ADMIN_PASSWORD).await,
        StatusCode::OK
    );

    // Untrusted direct requests cannot use XFF to distribute failures.
    for i in 0..20 {
        assert_eq!(
            login(
                &panel,
                &untrusted,
                &format!("192.0.2.{}", i + 1),
                &format!("spoof{i}@example.invalid"),
                "wrong-fixture-password"
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        login(
            &panel,
            &untrusted,
            "192.0.2.250",
            ADMIN_EMAIL,
            ADMIN_PASSWORD
        )
        .await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // IP lockout of the untrusted caller must leave authenticated proxy
    // clients (and their own distinct per-client budgets) unaffected.
    assert_eq!(
        login(&panel, &proxy, "198.51.100.11", ADMIN_EMAIL, ADMIN_PASSWORD).await,
        StatusCode::OK
    );
    panel.stop().await;
}

#[test]
fn forwarding_allowlist_is_optional_and_external_only() {
    use relvo_panel::config::Config;
    assert_eq!(
        Config::default().trusted_proxy_ips,
        [] as [std::net::IpAddr; 0]
    );
    assert!(Config::from_toml("trusted_proxy_ips=['127.0.0.1']").is_err());
    let prefix = "tls_termination='external'\npanel_domain='panel.example.test'\n";
    for bad in [
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "::ffff:0.0.0.0",
        "127.0.0.0/8",
        "*",
    ] {
        assert!(
            Config::from_toml(&format!("{prefix}trusted_proxy_ips=['{bad}']")).is_err(),
            "{bad}"
        );
    }
    assert!(Config::from_toml(&format!("{prefix}trusted_proxy_ips=['127.0.0.1','::1']")).is_ok());
}
