//! Admin-only configuration. The listener task serializes bind, commit, and
//! publication so an HTTP client disconnect cannot interrupt a saved change.
use axum::{
    Extension, Json, Router,
    extract::State,
    http::Method,
    routing::{get, post},
};
use relvo_panel_core::{
    ApiError, ErrorCode,
    dto::ApiResponse,
    routes::auth::AuthSubjectExtractor,
    security::{
        admin::require_security_admin,
        audit::{AuditService, OUTCOME_SUCCESS},
        notify_config::is_blocked_ip,
    },
    state::AppState,
};
use sea_orm::{ConnectionTrait, DatabaseConnection, Statement, TransactionTrait};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// Additional advertised address routed to the same private mTLS listener.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentAlternate {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentAddress {
    pub host: String,
    pub port: u16,
    /// In dial order after the primary, up to 63 distinct additional addresses.
    #[serde(default)]
    pub alternates: Vec<AgentAlternate>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct AgentSettings {
    host: String,
    port: u16,
    alternates: Vec<AgentAlternate>,
    configured: bool,
    suggested_ip: Option<String>,
}

impl AgentAlternate {
    fn parse(endpoint: &str) -> Option<Self> {
        let url = reqwest::Url::parse(endpoint).ok()?;
        let host = url.host_str()?.trim_matches(['[', ']']).to_owned();
        Some(Self {
            host,
            port: url.port_or_known_default()?,
        })
    }
}

impl AgentAddress {
    pub(crate) fn hosts(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.host.as_str()).chain(self.alternates.iter().map(|a| a.host.as_str()))
    }

    pub(crate) fn endpoints(&self, base: &str) -> Vec<String> {
        std::iter::once((&self.host, self.port))
            .chain(self.alternates.iter().map(|a| (&a.host, a.port)))
            .map(|(name, port)| {
                let host = if name.contains(':') {
                    format!("[{name}]")
                } else {
                    name.clone()
                };
                let port = if port == 443 {
                    String::new()
                } else {
                    format!(":{port}")
                };
                format!("wss://{host}{port}{base}/agent-ws")
            })
            .collect()
    }

    pub(crate) fn from_endpoints(endpoints: &[String]) -> Option<Self> {
        let (first, rest) = endpoints.split_first()?;
        let primary = AgentAlternate::parse(first)?;
        Some(Self {
            host: primary.host,
            port: primary.port,
            alternates: rest
                .iter()
                .map(|e| AgentAlternate::parse(e))
                .collect::<Option<_>>()?,
        })
    }

    pub(crate) fn normalize(&mut self, config: &crate::config::Config) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.alternates.len() < relvo_proto::MAX_CONTROL_ENDPOINTS,
            "too many addresses"
        );
        self.host = config.control_host(&self.host, self.port)?;
        let mut seen = std::collections::HashSet::from([(self.host.clone(), self.port)]);
        for alternate in &mut self.alternates {
            alternate.host = config.control_host(&alternate.host, alternate.port)?;
            anyhow::ensure!(
                seen.insert((alternate.host.clone(), alternate.port)),
                "duplicate address"
            );
        }
        Ok(())
    }

    pub(crate) async fn load(db: &DatabaseConnection) -> anyhow::Result<Option<Self>> {
        let stmt = Statement::from_string(
            db.get_database_backend(),
            "SELECT host, port, alternates FROM agent_control WHERE id=1",
        );
        let Some(row) = db.query_one_raw(stmt).await? else {
            return Ok(None);
        };
        Ok(Some(Self {
            host: row.try_get("", "host")?,
            port: row.try_get::<i32>("", "port")?.try_into()?,
            alternates: serde_json::from_str(&row.try_get::<String>("", "alternates")?)?,
        }))
    }

    pub(crate) async fn save(&self, db: &DatabaseConnection, actor: Uuid) -> Result<(), ApiError> {
        let txn = db.begin().await?;
        // Both SQLite and PostgreSQL accept numbered $ parameters.
        txn.execute_raw(Statement::from_sql_and_values(
            db.get_database_backend(),
            "INSERT INTO agent_control(id, host, port, alternates) VALUES (1, $1, $2, $3)
             ON CONFLICT(id) DO UPDATE SET host=excluded.host, port=excluded.port, alternates=excluded.alternates",
            [self.host.clone().into(), i32::from(self.port).into(), serde_json::json!(self.alternates).to_string().into()],
        ))
        .await?;
        AuditService::record_in(
            &txn,
            Some(actor),
            "agent.control_updated",
            None,
            None,
            None,
            OUTCOME_SUCCESS,
            Some(serde_json::json!(self)),
        )
        .await?;
        txn.commit().await?;
        Ok(())
    }
}

/// A route lookup, with no packets sent and no third party IP lookup. A NAT
/// or private route cannot reveal a public address: let the operator specify it.
fn suggested_ip() -> Option<String> {
    [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")]
        .into_iter()
        .find_map(|(bind, destination)| {
            let socket = UdpSocket::bind(bind).ok()?;
            socket.connect(destination).ok()?;
            let ip = socket.local_addr().ok()?.ip().to_canonical();
            (!is_blocked_ip(ip)
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V6(v6) if v6.segments()[..2] == [0x2001,0xdb8]))
            .then(|| ip.to_string())
        })
}

pub(crate) struct Request {
    pub address: AgentAddress,
    pub save_as: Option<Uuid>,
    pub reply: oneshot::Sender<Result<AgentAddress, ApiError>>,
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/settings/agent", get(current).put(apply))
        .route("/settings/agent/check", post(apply))
        .layer(axum::middleware::map_response(super::private_no_store))
}

type Response = Result<Json<ApiResponse<AgentSettings>>, ApiError>;

async fn current(
    State(state): State<AppState>,
    AuthSubjectExtractor(actor): AuthSubjectExtractor,
) -> Response {
    require_security_admin(&state.authorizer, &actor, None).await?;
    let active = AgentAddress::from_endpoints(&state.control_endpoints());
    let configured = active.is_some();
    // A failed bind at boot disables enrollment but keeps the saved
    // values visible so the admin can correct or retry the address.
    let address = match active {
        Some(active) => active,
        None => AgentAddress::load(&state.db)
            .await
            .map_err(|_| ApiError::internal("Cannot read Agent settings"))?
            .unwrap_or_else(|| AgentAddress {
                host: String::new(),
                port: 9443,
                alternates: Vec::new(),
            }),
    };
    Ok(Json(ApiResponse::new(AgentSettings {
        host: address.host,
        port: address.port,
        alternates: address.alternates,
        configured,
        suggested_ip: suggested_ip(),
    })))
}

async fn apply(
    State(state): State<AppState>,
    AuthSubjectExtractor(actor): AuthSubjectExtractor,
    method: Method,
    commands: Option<Extension<mpsc::Sender<Request>>>,
    Json(address): Json<AgentAddress>,
) -> Response {
    require_security_admin(&state.authorizer, &actor, None).await?;
    let Some(Extension(commands)) = commands else {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "Configure HTTPS enrollment first",
        ));
    };
    let (reply, receive) = oneshot::channel();
    let save_as = (method == Method::PUT).then_some(actor.user_id);
    commands
        .try_send(Request {
            address,
            save_as,
            reply,
        })
        .map_err(|_| ApiError::new(ErrorCode::Conflict, "Agent settings are busy"))?;
    let address = receive
        .await
        .map_err(|_| ApiError::internal("Agent settings unavailable"))??;
    Ok(Json(ApiResponse::new(AgentSettings {
        host: address.host,
        port: address.port,
        alternates: address.alternates,
        configured: !state.control_endpoints().is_empty(),
        suggested_ip: suggested_ip(),
    })))
}
