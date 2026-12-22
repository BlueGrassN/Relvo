//! Session envelope handling: challenge auth, resume, endpoint
//! rotation. Extracted from `run.rs` for the per-file line cap.

use std::sync::Arc;

use relvo_crypto::ed25519::{VerifyingKey, sign_challenge};
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{AuthResponse, ControlEnvelope};

use crate::proxy_dial::Endpoint;

use super::run::{MAX_SEEN_NONCES, send_envelope};
use super::tungstenite::TungsteniteConnection;
use super::{
    ConnError, ControlLoop, ResumeDecision, build_resume_check, decide_up_to_date, now_unix,
};

pub(super) fn resume_envelope(
    state: &super::ResumeState,
    session: Option<uuid::Uuid>,
) -> ControlEnvelope {
    let mut envelope = super::make_envelope(
        Payload::ResumeCheck(build_resume_check(state)),
        "",
        "",
        now_unix(),
    );
    envelope.pro_extensions.insert(
        relvo_proto::SIGNED_UDP_MUX_CAPABILITY.to_owned(),
        b"1".to_vec(),
    );
    if let Some(session) = session {
        envelope.pro_extensions.insert(
            relvo_proto::diag::THROUGHPUT_CAPABILITY.into(),
            session.as_bytes().to_vec(),
        );
    }
    envelope
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    AwaitingChallenge,
    AwaitingAuthResult,
    AwaitingResume,
    Steady,
}
#[allow(clippy::too_many_lines, reason = "single flat session state machine")]
pub(super) async fn handle_envelope(
    control: &Arc<ControlLoop>,
    ws: &mut TungsteniteConnection,
    envelope: ControlEnvelope,
    phase: &mut Phase,
    panel_key: &mut Option<VerifyingKey>,
    resume_local: &mut Option<super::ResumeState>,
    session_epoch: &mut String,
) -> Result<(), ConnError> {
    if *phase == Phase::Steady
        && envelope.payload.is_none()
        && let Some(client) = control.identity.flow.get()
        && crate::flow::dispatch(client.as_ref(), &envelope)
    {
        return Ok(());
    }
    if *phase == Phase::Steady
        && envelope.payload.is_none()
        && let Some(client) = control.identity.inspection.get()
        && crate::inspection::dispatch(client.as_ref(), &envelope)
    {
        return Ok(());
    }
    let payload = envelope.payload.clone().ok_or(ConnError::Transport)?;
    match payload {
        Payload::Challenge(challenge) => {
            if *phase != Phase::AwaitingChallenge {
                return Err(ConnError::Auth("unexpected challenge"));
            }
            if challenge.cluster_epoch.is_empty() {
                return Err(ConnError::Auth("challenge without cluster_epoch"));
            }
            let nonce: [u8; 32] = challenge
                .nonce
                .as_slice()
                .try_into()
                .map_err(|_| ConnError::Auth("bad challenge nonce length"))?;
            {
                let mut seen = control
                    .seen_nonces
                    .lock()
                    .map_err(|_| ConnError::Transport)?;
                if seen.len() >= MAX_SEEN_NONCES {
                    return Err(ConnError::Auth("challenge nonce cache full"));
                }
                if !seen.insert(nonce) {
                    return Err(ConnError::Auth("replayed challenge nonce"));
                }
            }
            session_epoch.clone_from(&challenge.cluster_epoch);
            // Sign with the server's timestamp and the challenge's
            // cluster epoch: the v2 challenge payload
            // (`relvo-challenge-v2|`, relvo_crypto) binds the epoch
            // into the signature, so a challenge signed for one
            // epoch never verifies for another (audit P0-4). The
            // panel enforces the ±60s window and its nonce cache on
            // receipt.
            let signature = sign_challenge(
                &control.identity.signing_key,
                &control.identity.node_id_string(),
                &nonce,
                challenge.server_unix,
                &challenge.cluster_epoch,
            );
            let auth_response = AuthResponse {
                node_id: control.identity.node_id_string(),
                nonce: challenge.nonce.clone(),
                client_unix: challenge.server_unix,
                signature: signature.to_vec(),
                agent_version: control.config.agent_version.clone(),
                cluster_epoch: challenge.cluster_epoch.clone(),
            };
            let response =
                super::make_envelope(Payload::AuthResponse(auth_response), "", "", now_unix());
            send_envelope(ws, &response).await?;
            *phase = Phase::AwaitingAuthResult;
            Ok(())
        }
        Payload::AuthResult(result) => {
            if *phase != Phase::AwaitingAuthResult {
                return Err(ConnError::Auth("unexpected auth result"));
            }
            if !result.accepted {
                return Err(ConnError::Auth("panel rejected authentication"));
            }
            // Epoch binding (audit P0-4): the panel must echo the
            // session epoch. Local epoch = session epoch, falling
            // back to the LinkState-pinned epoch. Rules:
            // - panel epoch non-empty, local non-empty, unequal
            //   -> reject (cross-epoch AuthResult never adopts);
            // - panel epoch empty while local is known -> reject
            //   (the both-non-empty hole is closed);
            // - local empty + panel non-empty -> first-boot
            //   adoption, allowed ONCE: the epoch is pinned into
            //   LinkState below and every later session must match;
            // - both empty -> no epoch to bind (unreachable after
            //   a challenge, which requires an epoch); proceed.
            let local_epoch = if session_epoch.is_empty() {
                control.link.state.read().await.cluster_epoch.clone()
            } else {
                session_epoch.clone()
            };
            if result.cluster_epoch.is_empty() {
                if !local_epoch.is_empty() {
                    return Err(ConnError::Auth("auth result epoch mismatch"));
                }
            } else if !local_epoch.is_empty() && result.cluster_epoch != local_epoch {
                return Err(ConnError::Auth("auth result epoch mismatch"));
            }
            let parsed_key = if result.panel_public_key_hex.is_empty() {
                None
            } else {
                Some(parse_panel_key(&result.panel_public_key_hex)?)
            };
            // Panel-key pinning (audit P0-4): a pinned key (bootstrap
            // config key seeded into LinkState, or a key adopted and
            // pinned by an earlier session) is never rotated by a
            // bare AuthResult. Mismatch fails the connection step
            // loudly and adopts nothing. With no pinned key, the
            // first AuthResult key is adopted (TOFU-once) and pinned
            // into LinkState for later sessions in this process;
            // cross-restart pinning is the supervisor's job via
            // `AgentRuntime::set_panel_verify_key` persistence.
            let pinned_key = match panel_key {
                Some(key) => Some(*key),
                None => control.link.state.read().await.panel_key,
            };
            if let (Some(pinned), Some(adopted)) = (pinned_key, parsed_key)
                && pinned != adopted
            {
                tracing::error!(
                    "panel public key in AuthResult does not match pinned panel key; refusing adoption"
                );
                return Err(ConnError::Auth("panel public key mismatch"));
            }
            if let Some(key) = parsed_key {
                *panel_key = Some(key);
            }
            if !result.cluster_epoch.is_empty() || parsed_key.is_some() {
                let mut state = control.link.state.write().await;
                if let Some(key) = parsed_key {
                    state.panel_key = Some(key);
                }
                if !result.cluster_epoch.is_empty() {
                    state.cluster_epoch.clone_from(&result.cluster_epoch);
                    session_epoch.clone_from(&result.cluster_epoch);
                }
            }
            control.identity.receive_extension(&envelope);
            let local = control.resume.resume_state();
            let session = control.probes.as_ref().map(|probes| probes.begin());
            let mut envelope = resume_envelope(&local, session);
            if let (Some(target), Some(Payload::ResumeCheck(check))) =
                (control.crl_target(), envelope.payload.as_mut())
            {
                target.bind_resume(check);
            }
            *resume_local = Some(local);
            send_envelope(ws, &envelope).await?;
            *phase = Phase::AwaitingResume;
            Ok(())
        }
        Payload::Heartbeat(_) if *phase == Phase::Steady => {
            control.identity.receive_extension(&envelope);
            Ok(())
        }
        Payload::ErrorDetail(error)
            if *phase == Phase::AwaitingResume && error.code == "snapshot_unavailable" =>
        {
            // The hub leaves the socket open. Neither heartbeats nor the
            // steady-state snapshot retry can run before the initial resume.
            // Reconnect with backoff and leave queued reports untouched.
            tracing::warn!("initial snapshot unavailable, retrying control connection");
            Err(ConnError::Transport)
        }
        Payload::UpToDate(up_to_date) => {
            if *phase != Phase::AwaitingResume {
                tracing::warn!("ignoring unsolicited up-to-date reply");
                return Ok(());
            }
            let local = resume_local.as_ref().ok_or(ConnError::Transport)?;
            if decide_up_to_date(local, &up_to_date) == ResumeDecision::Mismatch
                || !local.cluster_epoch.is_empty() && local.cluster_epoch != *session_epoch
            {
                return Err(ConnError::Auth("up-to-date version mismatch"));
            }
            sync(control, envelope, session_epoch).await?;
            *phase = Phase::Steady;
            Ok(())
        }
        Payload::EndpointsUpdate(update) => {
            match panel_key.as_ref() {
                None => {
                    tracing::warn!("endpoints update rejected: no trusted panel key");
                }
                Some(key) => {
                    let trusted_epoch = if session_epoch.is_empty() {
                        control.link.state.read().await.cluster_epoch.clone()
                    } else {
                        session_epoch.clone()
                    };
                    // One write guard spans verification (signature,
                    // freshness, numeric-epoch monotonicity + persist)
                    // and the atomic swap, so a replay cannot race the
                    // `last_epoch` advance. The guard is dropped before
                    // the handler await below.
                    let mut state = control.link.state.write().await;
                    match super::verify_endpoints_update(
                        &update,
                        key,
                        &trusted_epoch,
                        now_unix(),
                        &mut state,
                    ) {
                        Ok(verified) => {
                            apply_endpoints_update(&mut state, &verified);
                            drop(state);
                            control
                                .handler
                                .on_endpoints_updated(&verified.endpoints, &verified.pins_hex)
                                .await;
                        }
                        Err(error) => {
                            tracing::warn!(error = %error, "endpoints update rejected");
                        }
                    }
                }
            }
            Ok(())
        }
        Payload::CrlUpdate(update) => {
            // Consumed here (audit P0-4): forwarding a wire CRL to the
            // generic handler would apply it unverified (or drop its
            // type). The installed target verifies the epoch-bound
            // signature and installs it into the shared verifier.
            // Every failure path logs at error/warn — never a silent Ok.
            let epoch = if session_epoch.is_empty() {
                control.link.state.read().await.cluster_epoch.clone()
            } else {
                session_epoch.clone()
            };
            match control.crl_target() {
                None => {
                    tracing::error!(
                        crl_version = update.crl_version,
                        "wire CRL dropped: no CRL target installed (supervisor must call set_crl_target)"
                    );
                }
                Some(target) => match panel_key.as_ref() {
                    None => {
                        tracing::error!(
                            crl_version = update.crl_version,
                            "wire CRL dropped: no trusted panel key"
                        );
                    }
                    Some(_) if epoch.is_empty() => {
                        tracing::error!(
                            crl_version = update.crl_version,
                            "wire CRL dropped: no trusted cluster epoch"
                        );
                    }
                    Some(key) => match target.apply(key, &epoch, &update) {
                        Ok(version) => {
                            tracing::info!(crl_version = version, "wire CRL applied");
                        }
                        Err(error) => {
                            tracing::warn!(
                                error = %error,
                                crl_version = update.crl_version,
                                "wire CRL rejected"
                            );
                        }
                    },
                },
            }
            Ok(())
        }
        Payload::DiagThroughputCommand(_) if *phase != Phase::Steady => Err(ConnError::Auth(
            "diagnostic before snapshot synchronization",
        )),
        Payload::SignedDeltaBatch(_) | Payload::FullSnapshot(_) => {
            if !matches!(phase, Phase::AwaitingResume | Phase::Steady) {
                return Err(ConnError::Auth("snapshot before authentication"));
            }
            sync(control, envelope, session_epoch).await?;
            *phase = Phase::Steady;
            Ok(())
        }
        _ => {
            control.handler.on_envelope(envelope).await;
            Ok(())
        }
    }
}

async fn sync(
    control: &ControlLoop,
    envelope: ControlEnvelope,
    epoch: &str,
) -> Result<(), ConnError> {
    let ticket = control.reports.begin(epoch);
    if !control.handler.on_sync(envelope, ticket).await {
        return Err(ConnError::Transport);
    }
    Ok(())
}

fn parse_panel_key(hex_text: &str) -> Result<VerifyingKey, ConnError> {
    if hex_text.len() != 64 {
        return Err(ConnError::Auth("bad panel public key length"));
    }
    let bytes = crate::proxy_dial::hex_decode_lower(hex_text)
        .map_err(|_| ConnError::Auth("bad panel public key hex"))?;
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| ConnError::Auth("bad panel public key length"))?;
    VerifyingKey::from_bytes(&array).map_err(|_| ConnError::Auth("bad panel public key"))
}

/// Swap a verified rotation into `state` (caller holds the write
/// guard; `state.last_epoch` already advanced inside verification).
/// Parse failures here drop individual endpoints — verification has
/// already validated every endpoint as `wss`, so this is unreachable
/// in practice and mirrors the prior tolerant swap.
fn apply_endpoints_update(state: &mut super::EndpointsState, verified: &super::VerifiedEndpoints) {
    state.endpoints = verified
        .endpoints
        .iter()
        .filter_map(|raw| Endpoint::parse(raw).ok())
        .collect();
    state.pins.clone_from(&verified.pins);
    state.pins_hex.clone_from(&verified.pins_hex);
    state.cluster_epoch.clone_from(&verified.cluster_epoch);
    state.last_epoch = verified.epoch;
}
