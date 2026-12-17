use super::{
    Arc, ControlEnvelope, ControlPeer, Hub, Payload, Uuid, make_envelope, mpsc, now_unix, queue,
};
use relvo_proto::v1::{AuthResponse, AuthResult};

/// Pre-auth exchange. `Some(node_id)` on success (`AuthResult`
/// accepted already queued); `None` = close (after a generic
/// rejection `AuthResult` when the peer sent an `AuthResponse`).
pub(super) async fn authenticate(
    hub: &Arc<Hub>,
    inbound: &mut mpsc::Receiver<ControlEnvelope>,
    outbound: &mpsc::Sender<ControlEnvelope>,
    expected_nonce: &[u8; 32],
    peer: &mut Option<ControlPeer>,
) -> Option<Uuid> {
    let envelope = tokio::select! {
        biased;
        () = super::peer_closed(peer) => return None,
        result = tokio::time::timeout(hub.limits.auth_timeout, inbound.recv()) => result.ok()??,
    };
    let Payload::AuthResponse(auth) = envelope.payload.clone()? else {
        return None;
    };
    match verify_auth(hub, &auth, expected_nonce, peer.as_ref()).await {
        Ok(node_id) => {
            let panel_hex = relvo_crypto::ed25519::public_key_to_hex(&hub.signer.verifying_key());
            let mut response = make_envelope(
                Payload::AuthResult(AuthResult {
                    accepted: true,
                    reason: String::new(),
                    panel_public_key_hex: panel_hex,
                    cluster_epoch: hub.cluster_epoch.clone(),
                }),
                "",
                "",
            );
            hub.extend_session(node_id, &mut response);
            queue(hub, None, outbound, response).then_some(node_id)
        }
        Err(reason) => {
            tracing::warn!(reason, "agent authentication rejected");
            if !queue(
                hub,
                None,
                outbound,
                make_envelope(
                    Payload::AuthResult(AuthResult {
                        accepted: false,
                        reason: "authentication failed".to_owned(),
                        panel_public_key_hex: String::new(),
                        cluster_epoch: hub.cluster_epoch.clone(),
                    }),
                    "",
                    "",
                ),
            ) {
                tracing::debug!("authentication rejection could not be delivered");
            }
            None
        }
    }
}

async fn verify_auth(
    hub: &Hub,
    auth: &AuthResponse,
    expected_nonce: &[u8; 32],
    peer: Option<&ControlPeer>,
) -> Result<Uuid, &'static str> {
    // Epoch echo: non-empty and equal to the hub epoch, and bound
    // cryptographically by the v2 challenge payload
    // (`relvo-challenge-v2|`). `verify_challenge`
    // recomputes the payload with this epoch, so a signature made
    // for another epoch fails even if the echoed field matches.
    if auth.cluster_epoch.is_empty() || auth.cluster_epoch != hub.cluster_epoch {
        return Err("epoch_echo_mismatch");
    }
    let node_id = Uuid::parse_str(&auth.node_id).map_err(|_| "node_id_not_uuid")?;
    if auth.nonce.as_slice() != expected_nonce.as_slice() {
        return Err("nonce_mismatch");
    }
    let key = hub
        .keys
        .node_key(node_id)
        .await
        .map_err(|_| "key_lookup_failed")?
        .ok_or("unknown_node")?;
    if let Some(peer) = peer {
        peer.verify(node_id, &key)?;
    }
    let signature: [u8; 64] = auth
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "bad_signature_length")?;
    relvo_crypto::ed25519::verify_challenge(
        &key,
        &auth.node_id,
        expected_nonce,
        auth.client_unix,
        &auth.cluster_epoch,
        &signature,
        now_unix(),
        &hub.nonce_cache,
    )
    .map_err(|_| "challenge_verification_failed")?;
    Ok(node_id)
}
