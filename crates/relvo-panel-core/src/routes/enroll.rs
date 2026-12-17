//! Agent enrollment endpoint (`POST /enroll`, protocol.md §4).
//!
//! Web HTTPS endpoint under the configured base path. Authentication
//! uses a short-lived enrollment token in the body. No browser cookie or
//! CSRF token is needed. The Web listener never upgrades agent sockets.
//!
//! Flow (fail-closed, token is the replay gate):
//! 1. validate the enrolled Ed25519 public key parses (before any
//!    consume, so a malformed key never burns a token);
//! 2. require the CA service to be wired (before consume, same
//!    reason);
//! 3. atomically consume the one-time token
//!    ([`NodeService::consume_enroll_token`] CAS): unknown,
//!    expired and replayed tokens all fail with the same generic
//!    `401 Unauthorized` — no oracle distinguishing them;
//! 4. load the token-bound node row, persist the enrolled public
//!    key onto it (the agent mints a fresh keypair at enroll time,
//!    so the hub's stored-key challenge can only ever verify
//!    against this value), and issue the 30-day node certificate
//!    for that key with SANs derived from the node's
//!    `public_addrs` (IP literals -> IP SANs, hostnames -> DNS
//!    SANs; the always-present assigned-node DNS SAN is added by
//!    the crypto layer).
//!
//! CSR: panel-core has no x509/CSR parsing dependency and this
//! change may not add one, so `csr_pem` is accepted but NOT
//! parsed or trusted — the `ed25519_pubkey` field is
//! authoritative for issuance (the agent derives both from the
//! same keypair). The token consume is never skipped or deferred
//! behind CSR checks. A token consumed by a request that later
//! fails issuance (internal error) stays consumed: retry needs a
//! freshly issued token, never a replay.
//!
//! Endpoints come from the active private listener, never the web origin.

use std::net::IpAddr;

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::routing::post;
use chrono::DateTime;
use sea_orm::{ActiveModelTrait, EntityTrait, Set};

use crate::dto::envelope::ApiResponse;
use crate::dto::node::{EnrollRequest, EnrollResponse};
use crate::entity::node;
use crate::error::ApiError;
use crate::services::node::NodeService;
use crate::services::node::validate::validate_hostname;
use crate::services::quota::map_db;
use crate::state::AppState;

/// `POST {secret}/enroll` — see module docs. The handler is
/// deliberately not behind session/CSRF middleware at any mount.
pub async fn enroll_handler(
    State(state): State<AppState>,
    hub: Option<axum::Extension<std::sync::Arc<crate::hub::Hub>>>,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<ApiResponse<EnrollResponse>>, ApiError> {
    // 1. Key shape first: a malformed key must not burn the token.
    let verifying = relvo_crypto::ed25519::public_key_from_hex(&req.ed25519_pubkey)
        .map_err(|_| ApiError::bad_request("Invalid enrolled public key"))?;
    let pubkey_hex = relvo_crypto::ed25519::public_key_to_hex(&verifying);
    // 2. CA wiring first, same reason.
    let ca = state
        .ca_service
        .clone()
        .ok_or_else(|| ApiError::internal("CA service not provisioned"))?;
    if state.control_endpoints().is_empty() {
        return Err(ApiError::new(
            crate::ErrorCode::Conflict,
            "Configure the Agent connection address before enrolling",
        ));
    }
    // 3. One-time token consume (CAS; generic 401 on any failure).
    let mut node_service = NodeService::new(state.db.clone(), state.panel_domain.clone());
    node_service
        .secret_base_path
        .clone_from(&state.secret_base_path);
    let node_id = node_service
        .consume_enroll_token(req.token.expose())
        .await?;
    // 4. Node row, enrolled key persisted, cert issued.
    let node_row = node::Entity::find_by_id(node_id)
        .one(&state.db)
        .await
        .map_err(map_db)?
        .ok_or_else(|| {
            tracing::error!(node_id = %node_id, "enroll token bound to missing node row");
            ApiError::internal("enrolled node not found")
        })?;
    let (dns, ips) = sans_from_public_addrs(&node_row.public_addrs)?;
    let mut active: node::ActiveModel = node_row.into();
    active.ed25519_pubkey = Set(pubkey_hex.clone());
    active.update(&state.db).await.map_err(map_db)?;
    let issued = ca.issue_node_cert(node_id, &dns, &ips, &pubkey_hex).await?;
    Ok(Json(ApiResponse::new(EnrollResponse {
        node_id,
        cert_pem: issued.cert_pem,
        ca_bundle_pem: issued.ca_bundle_pem,
        agent_endpoints: state.control_endpoints(),
        session_grant: hub
            .and_then(|hub| hub.session_data(node_id))
            .filter(|(_, bytes)| !bytes.is_empty())
            .map(|(_, bytes)| crate::services::auth::sha256::hex_encode(&bytes)),
        expires_at: DateTime::from_timestamp(issued.expires_at_unix, 0),
    })))
}

/// Split a node's validated `public_addrs` JSON array into DNS
/// SANs and IP SANs. Only host routes can identify a single node.
/// Reject malformed stored rows instead of issuing a partial certificate.
fn sans_from_public_addrs(
    value: &serde_json::Value,
) -> Result<(Vec<String>, Vec<IpAddr>), ApiError> {
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    let invalid = || ApiError::internal("invalid stored node public_addrs");
    for entry in value.as_array().ok_or_else(invalid)? {
        let trimmed = entry.as_str().ok_or_else(invalid)?.trim();
        let host_route = trimmed
            .strip_suffix("/32")
            .or_else(|| trimmed.strip_suffix("/128"))
            .unwrap_or(trimmed);
        let parsed = host_route.parse::<IpAddr>();
        let family_ok = parsed.as_ref().is_ok_and(|ip| {
            !trimmed.contains('/')
                || (ip.is_ipv4() && trimmed.ends_with("/32"))
                || (ip.is_ipv6() && trimmed.ends_with("/128"))
        });
        if let Ok(ip) = parsed
            && family_ok
        {
            ips.push(ip);
        } else if let Ok(host) = validate_hostname(trimmed, "public_addrs") {
            dns.push(host);
        } else {
            return Err(invalid());
        }
    }
    Ok((dns, ips))
}

pub fn router() -> Router<AppState> {
    Router::new().route("/enroll", post(enroll_handler))
}

#[cfg(test)]
mod tests {
    use super::sans_from_public_addrs;

    #[test]
    fn host_route_cidr_entries_become_bare_ip_sans() {
        let (dns, ips) = sans_from_public_addrs(&serde_json::json!([
            "8.8.8.8/32",
            "2001:db8::1/128",
            "9.9.9.9",
            "edge.example.com",
        ]))
        .unwrap();
        assert_eq!(dns, vec!["edge.example.com".to_owned()]);
        let rendered: Vec<String> = ips.iter().map(std::string::ToString::to_string).collect();
        assert_eq!(rendered, vec!["8.8.8.8", "2001:db8::1", "9.9.9.9"]);
    }

    #[test]
    fn invalid_stored_addresses_reject_the_entire_record() {
        use serde_json::json;
        for invalid in [
            json!("10.0.0.0/8"),
            json!("8.8.8.0/24"),
            json!("not a host!!"),
            json!(5),
        ] {
            assert!(sans_from_public_addrs(&json!(["edge.example.com", invalid])).is_err());
        }
        assert!(sans_from_public_addrs(&json!("edge.example.com")).is_err());
        assert_eq!(
            sans_from_public_addrs(&json!([])).unwrap(),
            (vec![], vec![])
        );
    }
}
