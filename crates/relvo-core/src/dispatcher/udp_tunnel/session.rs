//! One tracked association owns admission, dialing, the framed pump and replies.
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{
    Activity, Handler, Listener, OpenedUdpTunnel, Queued, open_udp_tunnel_session, queue::Losses,
    record,
};
use crate::metrics::UdpSessionGauge;
use crate::udp::{is_transient_udp_error, pump_with_pacing, touch};

pub(super) async fn run(
    listener: Arc<Listener>,
    handler: Arc<Handler>,
    peer: SocketAddr,
    (first, pending): (Queued, crate::guard::GuardPermit),
    out_rx: mpsc::Receiver<Queued>,
    retire: CancellationToken,
    activity: Arc<Activity>,
) -> SocketAddr {
    let _lease = first.lease();
    let opening = open_udp_tunnel_session(&handler, peer, listener.local, first.as_ref());
    let opened = tokio::select! {
        biased;
        () = retire.cancelled() => return peer,
        result = tokio::time::timeout_at(first.deadline, opening) => match result {
            Ok(Some(opened)) => opened,
            Ok(None) => return peer,
            Err(error) => {
                tracing::warn!(%peer, %error, "UDP tunnel initial packet expired during admission");
                record(&handler.log, "UDP tunnel initial packet expired");
                return peer;
            }
        },
    };
    drop(pending);
    // KeepExisting only pins established associations. Never release an
    // unconfirmed generation's buffered datagrams after a replacement.
    if !Arc::ptr_eq(&handler, &listener.slot.load()) {
        tracing::warn!(%peer, dropped = out_rx.len()+1, "UDP tunnel route changed during admission");
        return peer;
    }
    let OpenedUdpTunnel {
        permit: _permit,
        stream,
        tunnel_session: _session,
    } = opened;
    activity.established.store(true, Ordering::Release);
    let config = &handler.tcp.config;
    let metrics = config.metrics.as_ref();
    let _gauge = metrics.map(UdpSessionGauge::track);
    if let Some(metrics) = metrics {
        metrics.total_conns.add(1);
    }
    let buckets = config.rate_buckets();
    let (in_tx, in_rx) = mpsc::channel::<Bytes>(4);
    let replies = send_replies(
        &listener,
        &handler,
        peer,
        in_rx,
        &retire,
        &activity,
        buckets.as_deref(),
    );
    let losses = Losses::default();
    let pump = pump_with_pacing(
        stream,
        Some(first),
        out_rx,
        in_tx,
        |packet: Queued| {
            let (handler, hard_stop, losses, buckets) =
                (&handler, &listener.hard_stop, &losses, buckets.as_deref());
            async move {
                if !packet.ready(buckets).await || hard_stop.is_cancelled() {
                    losses.note(handler, "UDP tunnel queued datagram expired or retired");
                    return None;
                }
                Some(packet)
            }
        },
        |size| {
            if let Some(metrics) = metrics {
                metrics.raw_in.add(size as u64);
                metrics.add_forwarded(size as u64);
            }
        },
    );
    let drive = async {
        let (result, ()) = tokio::join!(pump, replies);
        if let Err(error) = result {
            tracing::warn!(%peer, %error, "UDP tunnel pump failed");
            record(&handler.log, "UDP tunnel pump failed");
        }
    };
    tokio::pin!(drive);
    tokio::select! {
        () = &mut drive => {},
        () = retire.cancelled() => {
            if let Err(error) = tokio::time::timeout(Duration::from_secs(2), drive).await {
                tracing::warn!(%peer, %error, "UDP tunnel association drain timed out");
            }
        }
    }
    peer
}

async fn send_replies(
    listener: &Listener,
    handler: &Handler,
    peer: SocketAddr,
    mut in_rx: mpsc::Receiver<Bytes>,
    retire: &CancellationToken,
    activity: &Activity,
    buckets: Option<&crate::tcp::pacing::RateBuckets>,
) {
    let metrics = handler.tcp.config.metrics.as_ref();
    let mut send_errors: u64 = 0;
    while let Some(packet) = in_rx.recv().await {
        if retire.is_cancelled() || listener.hard_stop.is_cancelled() {
            continue;
        }
        if let Some(buckets) = buckets {
            buckets.download.acquire(packet.len()).await;
        }
        let sent = tokio::select! {
            biased;
            () = retire.cancelled() => continue,
            () = listener.hard_stop.cancelled() => continue,
            result = listener.socket.send_to(&packet,peer) => result,
        };
        match sent {
            Ok(sent) if sent == packet.len() => {
                touch(&activity.last_ms, listener.now_ms());
                if let Some(metrics) = metrics {
                    metrics.raw_out.add(sent as u64);
                    metrics.add_forwarded(sent as u64);
                }
            }
            Ok(sent) => {
                tracing::warn!(%peer, sent, expected = packet.len(), "short UDP tunnel reply send");
                break;
            }
            Err(error) if is_transient_udp_error(&error) => {
                send_errors = send_errors.saturating_add(1);
                if send_errors == 1 || send_errors.is_multiple_of(1024) {
                    tracing::warn!(%peer, %error, errors = send_errors, "UDP tunnel reply send failed transiently");
                }
            }
            Err(error) => {
                tracing::warn!(%peer, %error, "UDP tunnel reply send failed");
                break;
            }
        }
    }
}
