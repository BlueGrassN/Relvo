//! Shared TLS gate. First issuance blocks application start; an installed
//! identity does not need to reach its issuer to begin serving HTTPS.
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::{Extension, Router, routing::get};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::server::tls_state::{LiveCertificate, TlsIdentity, TlsSource};
use crate::{acme, config::Config, server};

#[path = "tls_challenge.rs"]
mod challenge;
#[path = "tls_renewal.rs"]
mod renewal;

/// One-shot configuration for existing callers that do not own a listener.
pub async fn resolve_tls_config(
    config: &Config,
    cert_dir: &Path,
    challenges: &acme::SharedChallenges,
) -> anyhow::Result<Option<Arc<rustls::ServerConfig>>> {
    resolve_tls_config_with_binding(config, cert_dir, challenges, async { Ok(true) }).await
}

pub async fn resolve_tls_config_with_binding(
    config: &Config,
    cert_dir: &Path,
    challenges: &acme::SharedChallenges,
    permit_first_order: impl Future<Output = anyhow::Result<bool>>,
) -> anyhow::Result<Option<Arc<rustls::ServerConfig>>> {
    let prepared = prepare_tls(config, cert_dir, challenges, permit_first_order).await?;
    prepared
        .source
        .map(|source| {
            source
                .for_handshake(chrono::Utc::now().timestamp())
                .map(|(config, _)| config)
                .ok_or_else(|| anyhow::anyhow!("no currently valid HTTPS identity"))
        })
        .transpose()
}

/// A loaded transport policy and its optional native ACME renewal worker.
/// The worker is scoped to the application server, not a detached task.
pub struct PreparedTls {
    source: Option<TlsSource>,
    renewal: Option<Renewal>,
    pub(super) control: Option<Box<super::control::PrivateControl>>,
}

struct Renewal {
    config: Config,
    dir: PathBuf,
    challenges: acme::SharedChallenges,
    live: LiveCertificate,
}

impl PreparedTls {
    #[must_use]
    pub fn is_native(&self) -> bool {
        self.source.is_some()
    }

    /// Serve the HTTPS application and run exactly one renewal loop. Cancel
    /// pending issuance at shutdown, then let the normal application drain
    /// complete. No ACME work is spawned for a manual pair or proxy.
    pub async fn serve<Fut: Future<Output = bool>>(
        self,
        listener: TcpListener,
        router: Router,
        shutdown_tx: watch::Sender<bool>,
        drain_timeout: Duration,
        permit_renewal: impl Fn() -> Fut,
    ) -> anyhow::Result<()> {
        let Some(control) = self.control else {
            return self
                .serve_web(listener, router, shutdown_tx, drain_timeout, permit_renewal)
                .await;
        };
        let router = control.web(router);
        let web = Self {
            control: None,
            ..self
        };
        let result = tokio::try_join!(
            web.serve_web(
                listener,
                router,
                shutdown_tx.clone(),
                drain_timeout,
                permit_renewal
            ),
            Box::pin(control.serve(shutdown_tx.clone(), drain_timeout)),
        );
        shutdown_tx.send_replace(true);
        result.map(|((), ())| ())
    }

    async fn serve_web<Fut: Future<Output = bool>>(
        self,
        listener: TcpListener,
        router: Router,
        shutdown_tx: watch::Sender<bool>,
        drain_timeout: Duration,
        permit_renewal: impl Fn() -> Fut,
    ) -> anyhow::Result<()> {
        let shutdown_rx = shutdown_tx.subscribe();
        let serving = super::serve_bounded_with_tls(
            listener,
            router,
            self.source,
            shutdown_tx,
            drain_timeout,
        );
        let Some(renewal) = self.renewal else {
            return serving.await;
        };
        tokio::pin!(serving);
        tokio::select! {
            result = &mut serving => result,
            () = renewal::run(renewal, shutdown_rx, permit_renewal) => serving.await,
        }
    }
}

/// Prepare the endpoint for plaintext loopback/proxy, manual TLS, or native
/// ACME. If the ACME cache is still valid, start immediately irrespective of
/// remaining life. Only a missing/unusable pair waits for a successful order.
pub async fn prepare_tls(
    config: &Config,
    cert_dir: &Path,
    challenges: &acme::SharedChallenges,
    permit_first_order: impl Future<Output = anyhow::Result<bool>>,
) -> anyhow::Result<PreparedTls> {
    if !config.acme.enabled {
        let source = match (&config.tls_cert_path, &config.tls_key_path) {
            (Some(cert), Some(key)) => {
                let names = config.tls_name()?.into_iter().collect::<Vec<_>>();
                Some(TlsSource::Manual(LiveCertificate::new(
                    server::tls_server_identity(cert, key, &names)?,
                )))
            }
            (None, None) => None,
            _ => anyhow::bail!("tls_cert_path and tls_key_path must be set together"),
        };
        return Ok(PreparedTls {
            source,
            renewal: None,
            control: None,
        });
    }
    if config.tls_cert_path.is_some() || config.tls_key_path.is_some() {
        anyhow::bail!("configure either tls_cert_path/tls_key_path or acme.enabled, not both");
    }
    acme::check_directory(&config.acme, cert_dir)?;
    if config.listen.port() != 443 {
        tracing::info!(listen = %config.listen, "native TLS uses this configured socket; forward the public HTTPS port here if different");
    }
    let identity = match acme::cached_identity(&config.acme, cert_dir) {
        Ok(identity) => identity,
        Err(cache_err) => {
            tracing::info!(%cache_err, "no usable installed ACME material; first issuance is required");
            if !permit_first_order.await? {
                anyhow::bail!(
                    "automatic HTTPS requires an approved domain binding before ordering a certificate; verify first activation, or configure a manual certificate or trusted external TLS termination"
                );
            }
            provision_acme_material(config, cert_dir, challenges, None).await?
        }
    };
    let live = LiveCertificate::new(identity);
    Ok(PreparedTls {
        source: Some(
            if config.acme.challenge == crate::config::AcmeChallenge::TlsAlpn01
                && config.challenge_listener()? == config.listen
            {
                TlsSource::Alpn(Some(live.clone()), challenges.clone())
            } else {
                TlsSource::Acme(live.clone())
            },
        ),
        control: None,
        renewal: Some(Renewal {
            config: config.clone(),
            dir: cert_dir.to_owned(),
            challenges: challenges.clone(),
            live,
        }),
    })
}

async fn provision_acme_material(
    config: &Config,
    cert_dir: &Path,
    challenges: &acme::SharedChallenges,
    renew_after: Option<i64>,
) -> anyhow::Result<TlsIdentity> {
    let address = config.challenge_listener()?;
    provision_on(
        &config.acme,
        address,
        cert_dir,
        challenges,
        renew_after,
        address == config.listen,
    )
    .await
}

/// Order with a dedicated, temporary validation listener. Dropping this
/// future releases the port and discards any pending validation answers.
pub async fn provision_dedicated(
    config: &crate::config::AcmeConfig,
    address: std::net::SocketAddr,
    cert_dir: &Path,
    renew_after: Option<i64>,
) -> anyhow::Result<TlsIdentity> {
    let challenges = Arc::new(acme::ChallengeStore::new());
    provision_on(config, address, cert_dir, &challenges, renew_after, false).await
}

async fn provision_on(
    config: &crate::config::AcmeConfig,
    address: std::net::SocketAddr,
    cert_dir: &Path,
    challenges: &acme::SharedChallenges,
    renew_after: Option<i64>,
    on_https_socket: bool,
) -> anyhow::Result<TlsIdentity> {
    if config.challenge == crate::config::AcmeChallenge::TlsAlpn01 {
        let order = tokio::time::timeout(
            Duration::from_secs(300),
            acme::provision_identity(config, cert_dir, challenges, renew_after),
        );
        let result = if on_https_socket && renew_after.is_some() {
            // Renewal shares the HTTPS listener and its handshake limits.
            order.await
        } else {
            let socket = TcpListener::bind(address).await.map_err(|err| {
                anyhow::anyhow!("cannot bind TLS-ALPN-01 listener {address}: {err}")
            })?;
            tokio::select! {
                validation=server::serve_validation(socket,challenges.clone())=> {
                    validation?;
                    anyhow::bail!("TLS-ALPN-01 listener stopped during issuance")
                }
                issued=order=>issued,
            }
        };
        return Ok(result
            .map_err(|_| {
                anyhow::anyhow!(
                    "TLS-ALPN-01 order exceeded deadline; verify TCP 443 forwarding to {address}"
                )
            })??
            .1);
    }
    let listener = TcpListener::bind(address).await.map_err(|err| {
        anyhow::anyhow!("cannot bind dedicated HTTP-01 listener {address}: {err}; route public TCP 80 to acme.challenge_listen or configure manual/external TLS")
    })?;
    let challenge_router = Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(acme::challenge_handler),
        )
        .layer(Extension(challenges.clone()));
    // The response and order futures are scoped together; completion, timeout
    // or shutdown drops the listener without waiting for idle HTTP clients.
    let responding = axum::serve(
        challenge::ChallengeListener::new(listener),
        challenge_router,
    );
    tokio::select! {
        result = std::future::IntoFuture::into_future(responding) => {
            result?;
            anyhow::bail!("HTTP-01 challenge listener stopped before issuance completed")
        }
        result = tokio::time::timeout(Duration::from_secs(300), acme::provision_identity(config, cert_dir, challenges, renew_after)) => {
            Ok(result.map_err(|_| anyhow::anyhow!("HTTP-01 order exceeded its deadline; verify public TCP 80 forwarding to {address}"))??.1)
        }
    }
}
