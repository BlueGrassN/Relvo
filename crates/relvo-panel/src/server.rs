//! Serve plain HTTP or terminate TLS in process.
//!
//! The axum `Listener` runs a bounded queue of concurrent
//! `tokio-rustls` handshakes. Hyper sees only completed TLS
//! streams, and dropping the listener drops pending work. PEM
//! parsing is deliberately minimal (bounded reads, first matching block).
//!
//! Shutdown: a `watch` channel ([`shutdown_channel`]) carries the
//! SIGINT/SIGTERM signal to both axum's graceful-shutdown future
//! and long-lived handler streams (SSE forwarders subscribe and
//! end themselves) so a connected browser cannot hang the drain.

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use base64::Engine as _;
use rustls::ServerConfig;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[path = "server/tls_state.rs"]
pub(crate) mod tls_state;
use tls_state::TlsSource;
pub use tls_state::{TlsIdentity, WebCertificate, WebCertificateStatus};
#[path = "server/tls_listener.rs"]
mod tls_listener;
use tls_listener::TlsListener;
pub(crate) use tls_listener::serve_validation;
#[path = "server/trusted_proxy.rs"]
mod trusted_proxy;

/// Cumulative deadline for an admitted TCP socket to establish TLS.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded read ceiling for PEM files.
const MAX_PEM_BYTES: u64 = 1024 * 1024;

/// Peer address for TLS connections. A local newtype is required:
/// axum's `Connected` impl for `SocketAddr` lives in axum itself
/// (orphan rule), so the TLS branch carries `PeerAddr` and the
/// bridge middleware below rewrites it to
/// `ConnectInfo<SocketAddr>` before handlers run.
#[derive(Debug, Clone)]
struct PeerAddr(SocketAddr, Option<ClientLeaf>);

#[derive(Clone, Debug)]
pub(crate) struct ClientLeaf(pub(crate) CertificateDer<'static>);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TlsListener>>
    for PeerAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsListener>) -> Self {
        let leaf = stream
            .io()
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .cloned()
            .map(ClientLeaf);
        Self(*stream.remote_addr(), leaf)
    }
}

/// Rewrite `ConnectInfo<PeerAddr>` to `ConnectInfo<SocketAddr>`.
async fn tls_connect_info_bridge(
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    mark_https_request(&mut request);
    if let Some(peer) = request
        .extensions()
        .get::<axum::extract::ConnectInfo<PeerAddr>>()
    {
        let PeerAddr(addr, leaf) = peer.0.clone();
        if let Some(leaf) = leaf {
            request.extensions_mut().insert(leaf);
        }
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
    }
    next.run(request).await
}

// Authentication handlers consult this transport indication when issuing
// cookies. Never let a client-supplied header downgrade a known HTTPS origin.
fn mark_https_request(request: &mut axum::extract::Request) {
    request.headers_mut().insert(
        "x-forwarded-proto",
        axum::http::HeaderValue::from_static("https"),
    );
}

/// In the explicitly selected, loopback-only external termination mode, all
/// application requests belong to the configured HTTPS origin.
pub fn with_external_tls_origin(config: &crate::config::Config, router: Router) -> Router {
    if config.tls_termination != crate::config::TlsTermination::External {
        return router;
    }
    let trusted = Arc::new(config.trusted_proxy_ips.clone());
    router.layer(axum::middleware::map_request(
        move |mut request: axum::extract::Request| {
            let trusted = Arc::clone(&trusted);
            async move {
                mark_https_request(&mut request);
                trusted_proxy::apply(&mut request, &trusted);
                request
            }
        },
    ))
}

/// Create the shared shutdown watch channel. The sender is fired
/// by [`serve_http`]'s signal task; receivers are handed to
/// long-lived handlers (SSE) via the router and to axum's
/// graceful-shutdown future.
#[must_use]
pub fn shutdown_channel() -> (watch::Sender<bool>, watch::Receiver<bool>) {
    watch::channel(false)
}

/// Serve `router` on `listener` with graceful shutdown on
/// SIGTERM/SIGINT. The OS signal is broadcast on `shutdown_tx`
/// (long-lived streams end themselves) and also drives axum's
/// graceful drain, which then closes listeners and waits for
/// in-flight connections to finish.
pub async fn serve_http(
    listener: TcpListener,
    router: Router,
    tls: Option<Arc<ServerConfig>>,
    shutdown_tx: watch::Sender<bool>,
) -> anyhow::Result<()> {
    serve_http_with_tls(listener, router, tls.map(TlsSource::Static), shutdown_tx).await
}

pub(crate) async fn serve_http_with_tls(
    listener: TcpListener,
    router: Router,
    tls: Option<TlsSource>,
    shutdown_tx: watch::Sender<bool>,
) -> anyhow::Result<()> {
    // The private listener shares the web signal task and shutdown watch.
    if !matches!(&tls, Some(TlsSource::Private(_))) {
        let tx = shutdown_tx.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            let _ = tx.send(true);
        });
    }
    // Graceful-shutdown future: fires on watch set by the signal
    // task OR directly by a test/embedding caller holding a clone.
    let mut graceful_rx = shutdown_tx.subscribe();
    let shutdown = async move {
        let _ = graceful_rx.wait_for(|value| *value).await;
    };
    let result = if let Some(tls) = tls {
        let router = if let Some(certificate) = tls.web_certificate() {
            router.layer(axum::Extension(certificate))
        } else {
            router
        };
        let tls_listener = TlsListener::new(listener, tls);
        let router = router.layer(axum::middleware::from_fn(tls_connect_info_bridge));
        let service = router.into_make_service_with_connect_info::<PeerAddr>();
        axum::serve(tls_listener, service)
            .with_graceful_shutdown(shutdown)
            .await
    } else {
        let service = router.into_make_service_with_connect_info::<SocketAddr>();
        axum::serve(listener, service)
            .with_graceful_shutdown(shutdown)
            .await
    };
    result.map_err(|err| anyhow::anyhow!("http server failed: {err}"))
}

/// Combined SIGINT + SIGTERM future.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to install SIGINT handler");
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => tracing::warn!(error = %err, "failed to install SIGTERM handler"),
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => tracing::info!("shutdown signal received (SIGINT)"),
        () = terminate => tracing::info!("shutdown signal received (SIGTERM)"),
    }
}

/// Build a rustls `ServerConfig` from bounded-read PEM files.
pub fn tls_server_config(cert_path: &Path, key_path: &Path) -> anyhow::Result<Arc<ServerConfig>> {
    tls_server_config_for_names(cert_path, key_path, &[])
}

pub(crate) fn tls_server_config_for_names(
    cert_path: &Path,
    key_path: &Path,
    names: &[String],
) -> anyhow::Result<Arc<ServerConfig>> {
    Ok(load_tls(cert_path, key_path, names)?.config)
}

pub fn tls_server_identity(
    cert_path: &Path,
    key_path: &Path,
    names: &[String],
) -> anyhow::Result<TlsIdentity> {
    let loaded = load_tls(cert_path, key_path, names)?;
    let (not_before, not_after) = loaded
        .dates
        .ok_or_else(|| anyhow::anyhow!("expected a named TLS certificate"))?;
    Ok(TlsIdentity {
        config: loaded.config,
        fingerprint: loaded.fingerprint,
        not_before,
        not_after,
    })
}

struct LoadedTls {
    fingerprint: String,
    config: Arc<ServerConfig>,
    dates: Option<(i64, i64)>,
}

fn load_tls(cert_path: &Path, key_path: &Path, names: &[String]) -> anyhow::Result<LoadedTls> {
    let cert_text = relvo_crypto::Zeroizing::new(read_bounded_text(cert_path)?);
    let key_text = relvo_crypto::Zeroizing::new(read_bounded_text(key_path)?);
    let certs: Vec<CertificateDer<'static>> = pem_blocks(&cert_text, &["CERTIFICATE"])
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    if certs.is_empty() {
        anyhow::bail!("no CERTIFICATE block in {}", cert_path.display());
    }
    let fingerprint = relvo_panel_core::services::auth::sha256::sha256_hex(certs[0].as_ref());
    let dates = if names.is_empty() {
        Some(relvo_crypto::ca::certificate_validity_unix(&certs[0])?)
    } else {
        Some(crate::acme::validate_leaf(
            &certs[0],
            names,
            chrono::Utc::now().timestamp(),
        )?)
    };
    let (key_label, key_der) = pem_blocks_labeled(
        &key_text,
        &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
    )
    .into_iter()
    .next()
    .ok_or_else(|| anyhow::anyhow!("no PRIVATE KEY block in {}", key_path.display()))?;
    let private_key = match key_label.as_str() {
        "RSA PRIVATE KEY" => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(key_der)),
        "EC PRIVATE KEY" => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key_der)),
        _ => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
    };
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, private_key)
        .map_err(|err| anyhow::anyhow!("invalid TLS key pair: {err}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(LoadedTls {
        fingerprint,
        config: Arc::new(config),
        dates,
    })
}

pub(crate) fn read_bounded_text(path: &Path) -> anyhow::Result<String> {
    let mut file = std::fs::File::open(path)
        .map_err(|err| anyhow::anyhow!("cannot open {}: {err}", path.display()))?;
    let mut text = String::new();
    file.by_ref()
        .take(MAX_PEM_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|err| anyhow::anyhow!("cannot read {}: {err}", path.display()))?;
    if text.len() as u64 > MAX_PEM_BYTES {
        anyhow::bail!("{} exceeds {} bytes", path.display(), MAX_PEM_BYTES);
    }
    Ok(text)
}

/// Extract DER bytes for every PEM block whose label is in `labels`.
fn pem_blocks(text: &str, labels: &[&str]) -> Vec<Vec<u8>> {
    pem_blocks_labeled(text, labels)
        .into_iter()
        .map(|(_label, der)| der)
        .collect()
}

/// Label-preserving variant used for TLS private-key typing.
fn pem_blocks_labeled(text: &str, labels: &[&str]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + "-----BEGIN ".len()..];
        let Some(end_label) = after.find("-----") else {
            break;
        };
        let label = &after[..end_label];
        let body_start = start + "-----BEGIN ".len() + end_label + "-----".len();
        let Some(body_end_rel) = rest[body_start..].find("-----END ") else {
            break;
        };
        let body = &rest[body_start..body_start + body_end_rel];
        if labels.contains(&label) {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(compact) {
                out.push((label.to_owned(), der));
            }
        }
        rest = &rest[body_start + body_end_rel..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_block_extraction_finds_certificates() {
        // Exercise a real public certificate. The ephemeral private key is
        // never serialized, written, printed or embedded in the fixture.
        let pair = rcgen::KeyPair::generate().expect("test key");
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).expect("parameters");
        let leaf = params.self_signed(&pair).expect("test certificate");
        let pem = leaf.pem();
        assert_eq!(
            pem_blocks(&pem, &["CERTIFICATE"]),
            vec![leaf.der().as_ref().to_vec()]
        );
        assert_eq!(pem_blocks(&pem, &["PRIVATE KEY"]), Vec::<Vec<u8>>::new());
    }
}
