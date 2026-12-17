//! Negotiated configuration and durable status recovery on resume.

use relvo_proto::v1::{ControlEnvelope, ResumeCheck, control_envelope::Payload};
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::hub::handlers::{error_detail, queue};
use crate::hub::{Hub, NodeSnapshot, make_envelope, push};

pub(super) async fn resume_offers(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    envelope: &ControlEnvelope,
    check: &ResumeCheck,
) -> bool {
    if check.protocol_revision != relvo_proto::CONTROL_PROTOCOL_REVISION {
        tracing::warn!(%node_id, revision = check.protocol_revision, "unsupported control protocol revision");
        return false;
    }
    let offered = match envelope
        .pro_extensions
        .get(relvo_proto::SIGNED_UDP_MUX_CAPABILITY)
    {
        None => false,
        Some(marker) if marker == b"1" => true,
        Some(_) => {
            tracing::warn!(%node_id,"malformed UDP capability offer");
            return false;
        }
    };
    let diag_session = match envelope
        .pro_extensions
        .get(relvo_proto::diag::THROUGHPUT_CAPABILITY)
    {
        None => None,
        Some(bytes) => {
            let Ok(id) = Uuid::from_slice(bytes) else {
                return false;
            };
            if id.is_nil() {
                return false;
            }
            Some(id)
        }
    };
    handle_resume(hub, node_id, outbound, check, offered, diag_session).await
}

async fn handle_resume(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    check: &ResumeCheck,
    offered: bool,
    diag_session: Option<Uuid>,
) -> bool {
    let lock = hub.push_lock(node_id);
    let _guard = lock.lock().await;
    let Some(slot) = hub
        .slot(node_id)
        .filter(|slot| slot.tx.same_channel(outbound))
    else {
        return false;
    };
    if *slot.diag_session.get_or_init(|| diag_session) != diag_session
        || *slot.udp_mux.get_or_init(|| offered) != offered
    {
        // Immutable per authenticated connection; a changed client must
        // reconnect and receive a fresh capability-specific generation.
        tracing::warn!(%node_id, "snapshot capability changed within one session");
        return false;
    }
    let (crl_version_now, crl_update) = match hub.crl.current() {
        Ok((version, update)) => (version, Some(update)),
        Err(err) => {
            tracing::warn!(node_id = %node_id, error = %err, "CRL source unavailable on resume");
            (0, None)
        }
    };
    let snap = match hub.snapshot_for_slot(node_id, &slot).await {
        Ok(snap) => snap,
        Err(err) => {
            tracing::warn!(node_id = %node_id, error = %err, "snapshot source failed on resume");
            return queue(
                hub,
                Some(node_id),
                outbound,
                make_envelope(
                    error_detail("snapshot_unavailable", "snapshot temporarily unavailable"),
                    "",
                    "",
                ),
            );
        }
    };
    let first_resume = slot.resumed.set(()).is_ok();
    let mut primary = resume_payload(hub, node_id, check, &snap);
    let replay = matches!(primary, Payload::UpToDate(_)) && needs_replay(hub, node_id, &snap).await;
    if replay {
        primary = push::full_payload(hub, &snap);
    }
    if !queue(
        hub,
        Some(node_id),
        outbound,
        make_envelope(primary.clone(), "", ""),
    ) {
        return false;
    }
    match &primary {
        Payload::SignedDeltaBatch(batch) => {
            let delta_hash: [u8; 32] = batch
                .snapshot_hash
                .as_slice()
                .try_into()
                .unwrap_or(snap.full_hash);
            hub.note_sent_delta(node_id, &snap, delta_hash);
        }
        Payload::FullSnapshot(_) => hub.note_sent_full(node_id, &snap),
        _ => {}
    }
    // An empty verifier and an authenticated empty CRL both advertise
    // version zero. Seed a newly negotiated tunnel session once, keeping
    // the usual monotonic catch-up for subsequent checks.
    let bootstrap_crl = first_resume && check.crl_version == 0 && crl_version_now == 0;
    if (check.crl_version < crl_version_now || bootstrap_crl)
        && let Some(update) = crl_update
    {
        return queue(
            hub,
            Some(node_id),
            outbound,
            make_envelope(Payload::CrlUpdate(update), "", ""),
        );
    }
    true
}

fn resume_payload(hub: &Hub, node_id: Uuid, check: &ResumeCheck, snap: &NodeSnapshot) -> Payload {
    let epoch_ok = !check.cluster_epoch.is_empty() && check.cluster_epoch == hub.cluster_epoch;
    let baseline = hub
        .sent
        .get(&node_id)
        .map(|b| (b.snapshot.clone(), b.expected_hash));
    let claimed_matches = baseline.as_ref().is_some_and(|(base_snap, expected)| {
        check.config_version == base_snap.config_version
            && check.snapshot_hash.as_slice() == expected.as_slice()
    });
    // 304 only when the agent's claimed state is exactly the
    // baseline AND baseline content equals current content. The
    // reply echoes the agent's claimed crl_version (agent
    // `decide_up_to_date` requires exact equality with its local
    // state); CRL catch-up trails as its own CrlUpdate.
    if epoch_ok && claimed_matches {
        match &baseline {
            Some((base_snap, _))
                if base_snap.full_hash == snap.full_hash
                    && base_snap.config_version == snap.config_version =>
            {
                Payload::UpToDate(relvo_proto::v1::UpToDate {
                    config_version: snap.config_version,
                    crl_version: check.crl_version,
                })
            }
            Some((base_snap, _)) => push::update_payload(hub, base_snap, snap),
            None => push::full_payload(hub, snap),
        }
    } else {
        push::full_payload(hub, snap)
    }
}

// A matching hash proves the configuration arrived. It cannot prove
// that the final ACK made it back to storage before a disconnect.
async fn needs_replay(hub: &Hub, node_id: Uuid, snap: &NodeSnapshot) -> bool {
    if hub
        .sent
        .get(&node_id)
        .is_some_and(|sent| !sent.retry_status.is_empty())
    {
        return true;
    }
    match hub.statuses.needs_replay(node_id, snap).await {
        Ok(needed) => needed,
        Err(error) => {
            tracing::warn!(%node_id, %error, "status lookup failed on resume; requesting signed replay");
            true
        }
    }
}
