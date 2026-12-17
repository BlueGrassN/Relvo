//! The web service accepts enrollment only. Agent WebSocket upgrades require
//! a private mTLS listener whose identity is independent of the Web origin.
use crate::router::agent_settings as settings;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, ensure};
use axum::extract::{State, WebSocketUpgrade};
use axum::response::Response;
use axum::{Extension, Router, routing::get};
use relvo_crypto::ca::{MtlsPeerPolicy, certificate_validity_unix};
use relvo_panel_core::hub::{Hub, ws};
use relvo_panel_core::services::ca::{CaService, control::ControlPeer};
use relvo_panel_core::state::AppState;
use relvo_panel_core::{ApiError, ErrorCode};
use settings::Address;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use super::PreparedTls;
use crate::config::{Config, TlsTermination};
use crate::server::ClientLeaf;
use crate::server::tls_state::{LiveCertificate, TlsIdentity, TlsSource};

const OVERLAP: Duration = Duration::from_secs(600);

struct Bound {
    address: Address,
    live: LiveCertificate,
    stop: watch::Sender<bool>,
    previous_host: Option<String>,
}

pub(super) struct PrivateControl {
    commands: mpsc::Sender<settings::Request>,
    requests: mpsc::Receiver<settings::Request>,
    config: Config,
    state: AppState,
    ca: Arc<CaService>,
    hub: Arc<Hub>,
    initial: Option<(Address, TcpListener, TlsIdentity)>,
    current: Option<Bound>,
    previous: Option<Bound>,
    tasks: JoinSet<anyhow::Result<()>>,
}

impl PreparedTls {
    pub async fn with_private_control(
        mut self,
        config: &Config,
        state: &AppState,
        hub: &Arc<Hub>,
    ) -> anyhow::Result<Self> {
        config.validate()?;
        if !self.is_native() && config.tls_termination != TlsTermination::External {
            ensure!(
                config.private_control_listen.is_none(),
                "private control requires HTTPS enrollment (manual TLS, ACME or external TLS)"
            );
            state.agent_endpoints.send_replace(Vec::new());
            return Ok(self);
        }
        let ca = state.ca_service.clone().context("missing control CA")?;
        ensure!(
            ca.cluster_epoch() == hub.cluster_epoch(),
            "control CA epoch mismatch"
        );
        let (commands, requests) = mpsc::channel(8);
        let mut control = PrivateControl {
            commands,
            requests,
            config: config.clone(),
            state: state.clone(),
            ca,
            hub: hub.clone(),
            initial: None,
            current: None,
            previous: None,
            tasks: JoinSet::new(),
        };
        let saved = Address::load(&state.db).await?;
        if let Some(mut address) = saved {
            // Keep the administration surface reachable to correct a saved
            // setting if the port became unavailable while we were stopped.
            match control.prepare(&mut address).await {
                Ok((Some(listener), cert)) => control.initial = Some((address, listener, cert)),
                Ok((None, _)) => anyhow::bail!("missing initial private control listener"),
                Err(error) => {
                    tracing::error!(%error, "cannot restore Agent listener, update connection settings");
                }
            }
        } else if let Some(bind) = config.private_control_listen {
            let address = config
                .effective_agent_endpoints()
                .first()
                .and_then(|raw| Address::from_endpoint(raw))
                .context("invalid Agent address")?;
            let cert = identity(&control.ca, &address.host, None).await?;
            let listener = ws::bind_control_listener(bind)
                .with_context(|| format!("cannot bind private control listener {bind}"))?;
            control.initial = Some((address, listener, cert));
        }
        state.agent_endpoints.send_replace(
            control
                .initial
                .as_ref()
                .map(|(addr, _, _)| addr.endpoint(&state.secret_base_path))
                .into_iter()
                .collect(),
        );
        self.control = Some(Box::new(control));
        Ok(self)
    }
}

async fn identity(
    ca: &CaService,
    host: &str,
    previous: Option<&str>,
) -> anyhow::Result<TlsIdentity> {
    let policy = MtlsPeerPolicy::new(ca.refresh_control_crl().await?);
    let (leaf, bundle) = ca.control_credentials_during_move(host, previous)?;
    let (not_before, not_after) = certificate_validity_unix(leaf.certificate_der())?;
    let mut config = policy.server_config(&bundle, &leaf)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsIdentity {
        config: Arc::new(config),
        not_before,
        not_after,
    })
}

#[derive(Clone)]
struct ControlState {
    hub: Arc<Hub>,
    ca: Arc<CaService>,
    shutdown: watch::Receiver<bool>,
}

async fn upgrade(
    State(state): State<ControlState>,
    Extension(leaf): Extension<ClientLeaf>,
    socket: WebSocketUpgrade,
) -> Result<Response, relvo_panel_core::ApiError> {
    let peer = ControlPeer::from_tls(state.ca, leaf.0.as_ref().to_vec(), state.shutdown)?;
    Ok(ws::private_agent_upgrade(state.hub, socket, peer))
}

impl PrivateControl {
    pub(super) fn web(&self, router: Router) -> Router {
        router.layer(Extension(self.commands.clone()))
    }

    fn bound(&self, port: u16) -> Option<&Bound> {
        self.current
            .iter()
            .chain(self.previous.iter())
            .find(|item| item.address.port == port)
    }

    fn moving(&self) -> bool {
        self.previous.is_some()
            || self
                .current
                .as_ref()
                .is_some_and(|b| b.previous_host.is_some())
    }

    async fn prepare(
        &self,
        address: &mut Address,
    ) -> Result<(Option<TcpListener>, TlsIdentity), ApiError> {
        address.host = self
            .config
            .control_host(&address.host, address.port)
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ValidationFailed,
                    "Invalid Agent host, HTTPS origin or conflicting port",
                )
            })?;
        let prior = self.bound(address.port);
        let listener = if prior.is_some() {
            None
        } else {
            Some(bind(address)?)
        };
        let alias = prior.map(|b| b.address.host.as_str());
        let cert = identity(&self.ca, &address.host, alias)
            .await
            .map_err(|err| {
                tracing::error!(%err, "cannot prepare private Agent certificate");
                ApiError::internal("Cannot issue Agent certificate")
            })?;
        Ok((listener, cert))
    }

    fn start(
        &mut self,
        address: Address,
        listener: TcpListener,
        cert: TlsIdentity,
        drain_timeout: Duration,
    ) -> Bound {
        let (stop, shutdown) = crate::server::shutdown_channel();
        let path = format!("{}/agent-ws", self.state.secret_base_path);
        let mut private = Router::new().route(&path, get(upgrade));
        if let Some(base) = self.config.private_control_previous_base_path.as_deref()
            && base != self.state.secret_base_path
        {
            private = private.route(&format!("{base}/agent-ws"), get(upgrade));
        }
        let private = private.with_state(ControlState {
            hub: self.hub.clone(),
            ca: self.ca.clone(),
            shutdown,
        });
        let live = LiveCertificate::new(cert);
        tracing::info!(port = address.port, "private Agent listener ready");
        self.tasks.spawn(super::serve_bounded_with_tls(
            listener,
            private,
            Some(TlsSource::Private(live.clone())),
            stop.clone(),
            drain_timeout,
        ));
        Bound {
            address,
            live,
            stop,
            previous_host: None,
        }
    }

    async fn apply(
        &mut self,
        mut address: Address,
        save_as: Option<uuid::Uuid>,
        drain_timeout: Duration,
    ) -> Result<Address, ApiError> {
        let (listener, cert) = self.prepare(&mut address).await?;
        let Some(actor) = save_as else {
            return Ok(address);
        };
        address.save(&self.state.db, actor).await?;
        if let Some(listener) = listener {
            self.retire();
            self.previous = self.current.take();
            self.current = Some(self.start(address.clone(), listener, cert, drain_timeout));
        } else {
            if self
                .previous
                .as_ref()
                .is_some_and(|old| old.address.port == address.port)
            {
                std::mem::swap(&mut self.current, &mut self.previous);
            }
            let active = self
                .current
                .as_mut()
                .ok_or_else(|| ApiError::internal("Agent listener unavailable"))?;
            if active.address != address {
                active.live.publish(cert);
                active.previous_host =
                    Some(std::mem::replace(&mut active.address, address.clone()).host);
            }
        }
        let next = vec![address.endpoint(&self.state.secret_base_path)];
        let prior = self.state.agent_endpoints.send_replace(next.clone());
        if !prior.is_empty() && prior != next {
            self.push().await;
        }
        Ok(address)
    }

    async fn push(&self) {
        if !self.hub.connected_nodes().is_empty()
            && let Err(err) = self
                .hub
                .notify_endpoints_changed(self.state.control_endpoints(), Vec::new())
                .await
        {
            tracing::error!(%err, "could not push updated Agent address");
        }
    }

    fn retire(&mut self) {
        if let Some(old) = self.previous.take() {
            old.stop.send_replace(true);
        }
    }

    pub(super) async fn serve(
        mut self,
        shutdown: watch::Sender<bool>,
        drain_timeout: Duration,
    ) -> anyhow::Result<()> {
        let mut shutdown_rx = shutdown.subscribe();
        let mut changes = self.ca.control_changes();
        if let Some((address, listener, cert)) = self.initial.take() {
            self.current = Some(self.start(address, listener, cert, drain_timeout));
        }
        let mut refresh = tokio::time::interval(Duration::from_hours(24));
        refresh.tick().await;
        let mut retry = tokio::time::interval(Duration::from_secs(60));
        let mut retirement = tokio::time::Instant::now();
        loop {
            tokio::select! {
                () = async { let _ = shutdown_rx.wait_for(|value| *value).await; } => break,
                Some(result) = self.tasks.join_next() => { result??; },
                Some(request) = self.requests.recv() => {
                    let saving = request.save_as.is_some();
                    let reply = self.apply(request.address, request.save_as, drain_timeout).await;
                    if saving && reply.is_ok() {
                        retirement = tokio::time::Instant::now() + OVERLAP;
                        retry.reset();
                    }
                    let _ = request.reply.send(reply);
                },
                () = tokio::time::sleep_until(retirement), if self.moving() => {
                    self.retire();
                    if let Some(active) = self.current.as_mut()
                        && active.previous_host.take().is_some()
                    {
                        self.refresh().await?;
                    }
                },
                _ = retry.tick(), if self.moving() => self.push().await,
                result = changes.changed() => {
                    result.context("control CA channel closed")?;
                    self.refresh().await?;
                }
                _ = refresh.tick() => self.refresh().await?,
            }
        }
        self.retire();
        if let Some(current) = self.current.take() {
            current.stop.send_replace(true);
        }
        while let Some(result) = self.tasks.join_next().await {
            result??;
        }
        Ok(())
    }

    async fn refresh(&self) -> anyhow::Result<()> {
        for bound in self.current.iter().chain(self.previous.iter()) {
            bound.live.publish(
                identity(
                    &self.ca,
                    &bound.address.host,
                    bound.previous_host.as_deref(),
                )
                .await?,
            );
        }
        Ok(())
    }
}

fn bind(address: &Address) -> Result<TcpListener, ApiError> {
    // Dual-stack wildcard when available, including for a DNS name with AAAA.
    let dual = ws::bind_dual_control_listener(address.port);
    let listener = match dual {
        Err(error)
            if !matches!(
                error.kind(),
                std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
            ) && !matches!(address.host.parse::<IpAddr>(), Ok(IpAddr::V6(_))) =>
        {
            ws::bind_control_listener(SocketAddr::from(([0, 0, 0, 0], address.port)))
        }
        other => other,
    };
    listener.map_err(|error| {
        tracing::warn!(%error, port = address.port, "cannot bind Agent listener");
        ApiError::new(ErrorCode::Conflict, "Agent port is unavailable")
    })
}
