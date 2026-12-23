//! Limited readiness probe for an offline copy. It never mounts application
//! routes, opens a controller, renews certificates or starts background jobs.
use std::{path::Path, sync::Arc, time::Duration};

use anyhow::{Context, ensure};
use relvo_panel_core::{
    backup::PENDING_MARKER_FILENAME,
    migration::{Schema, community_schema},
};

use crate::{
    acme,
    assemble::{Assembled, assemble_with_schema},
    config::Config,
    router, server,
};

pub fn configuration(path: Option<&Path>) -> anyhow::Result<Config> {
    let config = super::load_config(Some(path.context("check-startup requires --config")?))?;
    validate(&config)?;
    let dir = config.effective_secret_dir();
    ensure!(
        dir.join("ca_master.key").is_file()
            && !dir
                .join("backup-staging")
                .join(PENDING_MARKER_FILENAME)
                .try_exists()?,
        "missing identity or pending restore"
    );
    if let Some(file) = config.database_url().strip_prefix("sqlite://") {
        ensure!(
            Path::new(file.split('?').next().unwrap_or_default()).is_file(),
            "missing database copy"
        );
    }
    Ok(config)
}

fn validate(config: &Config) -> anyhow::Result<()> {
    ensure!(
        config.listen.ip().is_loopback()
            && config.private_control_listen.is_none()
            && !config.acme.enabled
            && config.tls_key_path.is_some()
            && config.tls_cert_path.is_some(),
        "startup probe requires loopback HTTPS, a manual key pair and no control listener"
    );
    Ok(())
}

pub async fn prepare(config: &Config, schema: Schema) -> anyhow::Result<Assembled> {
    validate(config)?;
    assemble_with_schema(
        &config.database_url(),
        &config.secret_base_path,
        &config.panel_domain,
        &config.effective_agent_endpoints(),
        &config.effective_secret_dir(),
        schema,
    )
    .await
}

pub async fn health_only(config: &Config) -> anyhow::Result<()> {
    validate(config)?;
    let tls = super::prepare_tls(
        config,
        &config.effective_secret_dir().join("acme"),
        &Arc::new(acme::ChallengeStore::new()),
        async { Ok(false) },
    )
    .await?;
    ensure!(tls.is_native(), "startup probe requires HTTPS");
    let path = format!("{}/api/v1/health", config.secret_base_path);
    let web = axum::Router::new().route(&path, axum::routing::get(router::health_handler));
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let (shutdown, _receiver) = server::shutdown_channel();
    tokio::time::timeout(
        Duration::from_secs(30),
        tls.serve(listener, web, shutdown, Duration::from_secs(2), || async {
            false
        }),
    )
    .await
    .context("startup probe expired")?
}

pub async fn run(path: Option<&Path>) -> anyhow::Result<()> {
    let config = configuration(path)?;
    let _assembled = prepare(&config, community_schema()).await?;
    health_only(&config).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_requires_exclusive_local_https() {
        let mut config = Config {
            listen: "127.0.0.1:8443".parse().unwrap(),
            ..Config::default()
        };
        assert!(validate(&config).is_err());
        config.tls_cert_path = Some("cert.pem".into());
        config.tls_key_path = Some("key.pem".into());
        assert!(validate(&config).is_ok());
        config.private_control_listen = Some("127.0.0.1:9443".parse().unwrap());
        assert!(validate(&config).is_err());
        config.private_control_listen = None;
        config.acme.enabled = true;
        assert!(validate(&config).is_err());
        config.acme.enabled = false;
        config.listen = "0.0.0.0:8443".parse().unwrap();
        assert!(validate(&config).is_err());
    }
}
