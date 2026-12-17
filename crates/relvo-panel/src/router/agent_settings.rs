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

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Address {
    pub host: String,
    pub port: u16,
}

#[derive(Serialize)]
struct AgentSettings {
    host: String,
    port: u16,
    configured: bool,
    suggested_ip: Option<String>,
}

impl Address {
    pub(crate) fn endpoint(&self, base: &str) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("wss://{host}:{}{base}/agent-ws", self.port)
    }

    pub(crate) fn from_endpoint(endpoint: &str) -> Option<Self> {
        let url = reqwest::Url::parse(endpoint).ok()?;
        let host = url.host_str()?.trim_matches(['[', ']']).to_owned();
        Some(Self {
            host,
            port: url.port_or_known_default()?,
        })
    }

    pub(crate) async fn load(db: &DatabaseConnection) -> anyhow::Result<Option<Self>> {
        let stmt = Statement::from_string(
            db.get_database_backend(),
            "SELECT host, port FROM agent_control WHERE id=1",
        );
        let Some(row) = db.query_one_raw(stmt).await? else {
            return Ok(None);
        };
        Ok(Some(Self {
            host: row.try_get("", "host")?,
            port: row.try_get::<i32>("", "port")?.try_into()?,
        }))
    }

    pub(crate) async fn save(&self, db: &DatabaseConnection, actor: Uuid) -> Result<(), ApiError> {
        let txn = db.begin().await?;
        // Both SQLite and PostgreSQL accept numbered $ parameters.
        txn.execute_raw(Statement::from_sql_and_values(
            db.get_database_backend(),
            "INSERT INTO agent_control(id, host, port) VALUES (1, $1, $2)
             ON CONFLICT(id) DO UPDATE SET host=excluded.host, port=excluded.port",
            [self.host.clone().into(), i32::from(self.port).into()],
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
            Some(serde_json::json!({"host":self.host,"port":self.port})),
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
    pub address: Address,
    pub save_as: Option<Uuid>,
    pub reply: oneshot::Sender<Result<Address, ApiError>>,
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
    let active = state
        .control_endpoints()
        .first()
        .and_then(|url| Address::from_endpoint(url));
    let configured = active.is_some();
    // A failed bind at boot disables enrollment but keeps the saved
    // values visible so the admin can correct or retry the address.
    let address = match active {
        Some(active) => active,
        None => Address::load(&state.db)
            .await
            .map_err(|_| ApiError::internal("Cannot read Agent settings"))?
            .unwrap_or_else(|| Address {
                host: String::new(),
                port: 9443,
            }),
    };
    Ok(Json(ApiResponse::new(AgentSettings {
        host: address.host,
        port: address.port,
        configured,
        suggested_ip: suggested_ip(),
    })))
}

async fn apply(
    State(state): State<AppState>,
    AuthSubjectExtractor(actor): AuthSubjectExtractor,
    method: Method,
    commands: Option<Extension<mpsc::Sender<Request>>>,
    Json(address): Json<Address>,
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
        configured: !state.control_endpoints().is_empty(),
        suggested_ip: suggested_ip(),
    })))
}
