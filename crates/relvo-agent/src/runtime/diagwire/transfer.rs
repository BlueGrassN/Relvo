//! No forwarding callbacks, grants or billing counters are consulted here.
use futures_util::{StreamExt, TryStreamExt, stream};
use std::{pin::Pin, sync::Arc, time::Duration};

use relvo_core::{
    CoreError,
    tunnel_server::{TunnelPolicy, diagnostic::AcceptedDiag},
};
use relvo_diag::{
    reachability::{AuthenticatedLeg, DiagnosticScope},
    throughput::{Receipt, ThroughputGrant, Window},
};
use relvo_proto::v1::{
    DiagProgressEvent, DiagStage, DiagThroughputPermit, ErrorDetail, control_envelope::Payload,
};

use super::{
    DiagState, Probes, denied,
    session::{Lease, Measurement},
};
use crate::diag::{DiagSink, DialLeg, ReplyContext};

impl Measurement {
    fn grant(&self) -> Result<ThroughputGrant<'_>, CoreError> {
        ThroughputGrant::new(
            &self.permit.probe_id,
            &self.route,
            &self.permit.ingress_node_id,
            0,
        )
    }

    async fn upload(
        &self,
        state: &DiagState,
        dial: &DialLeg,
        window: &Window,
        ordinal: u8,
    ) -> Result<Receipt, CoreError> {
        let p = &self.permit;
        let hop = self
            .route
            .hops
            .first()
            .ok_or_else(|| denied("missing signed hop"))?;
        let leg = dial(hop.clone()).await?;
        if leg.session().peer_node_id() != Some(self.peer) {
            return Err(denied("measurement hop identity changed"));
        }
        let scope = DiagnosticScope::bind_with_gate(
            &self.route,
            &p.ingress_node_id,
            &p.source_node_id,
            &p.target_node_id,
            AuthenticatedLeg::Outgoing(leg.session()),
            state.gate(),
            &self.metrics,
        )?;
        scope
            .upload_window(self.grant()?, &leg, window, ordinal)
            .await
    }

    async fn measure(
        &self,
        state: &DiagState,
        dial: &DialLeg,
        window: &Window,
    ) -> Result<(Receipt, Duration), CoreError> {
        let count =
            u8::try_from(self.permit.streams).map_err(|_| denied("invalid stream count"))?;
        let mut streams = stream::iter(0..count)
            .map(|ordinal| self.upload(state, dial, window, ordinal))
            .buffer_unordered(usize::from(count));
        let mut result = Receipt::default();
        while let Some(receipt) = streams.try_next().await? {
            result.delivered_bytes += receipt.delivered_bytes;
            result.packets_received += receipt.packets_received;
            result.packets_sent += receipt.packets_sent;
            result.jitter_ms = receipt.jitter_ms;
        }
        Ok((result, window.progress().1))
    }

    async fn receive(
        &self,
        state: &DiagState,
        diag: AcceptedDiag<'_>,
        window: &Window,
        connect: &DialLeg,
    ) -> Result<(), CoreError> {
        let p = &self.permit;
        let scope = DiagnosticScope::bind_with_gate(
            &self.route,
            &p.ingress_node_id,
            &p.target_node_id,
            &p.source_node_id,
            AuthenticatedLeg::Incoming(diag.peer()),
            state.gate(),
            &self.metrics,
        )?;
        let next = if let Some(route) = &self.next {
            let hop = route
                .hops
                .first()
                .ok_or_else(|| denied("missing relay successor"))?;
            Some(relvo_diag::throughput::Continuation {
                local: &p.target_node_id,
                route,
                dial: connect(hop.clone()),
            })
        } else {
            None
        };
        let bytes = scope
            .serve_window(self.grant()?, diag, window, self.listener, next)
            .await?;
        tracing::info!(task=%p.task_id,bytes,"diagnostic upload received");
        Ok(())
    }
}

pub(crate) struct Receiver {
    pub probes: Arc<Probes>,
    pub dial: Arc<DialLeg>,
    pub routes: Arc<crate::runtime::signed::SignedRoutes>,
    pub local: uuid::Uuid,
    pub store: Arc<crate::snapshot::SnapshotStore>,
    pub epoch: String,
    pub version: u64,
    pub state: Arc<DiagState>,
}

impl TunnelPolicy for Receiver {
    fn diagnostic<'s, 'd, 'f>(
        &'s self,
        diag: AcceptedDiag<'d>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(self.echo(diag))
    }
    fn diagnostic_throughput<'s, 'd, 'f>(
        &'s self,
        diag: AcceptedDiag<'d>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            // A same-version signed full can replace the delta digest
            // without rebuilding listeners. Fence this server to its
            // original generation, then use the current verified digest.
            let generation = self
                .store
                .current()
                .filter(|s| s.cluster_epoch == self.epoch && s.config_version == self.version)
                .ok_or_else(|| denied("stale diagnostic receiver"))?;
            let lease = self.probes.incoming(&diag, &generation.snapshot_hash)?;
            lease
                .run(Box::pin(lease.job.receive(
                    &self.state,
                    diag,
                    &lease.window,
                    self.dial.as_ref(),
                )))
                .await
        })
    }
}

pub(super) fn start(
    lease: Lease,
    state: Arc<DiagState>,
    dial: Arc<DialLeg>,
    sink: Arc<DiagSink>,
    ctx: ReplyContext,
) {
    tokio::spawn(async move {
        let p = &lease.job.permit;
        sink(ctx.envelope(Payload::DiagProgressEvent(DiagProgressEvent {
            task_id: p.task_id.clone(),
            stage_state: DiagStage::Started as i32,
            seq: 1,
            ..Default::default()
        })));
        let job = lease.run(lease.job.measure(&state, dial.as_ref(), &lease.window));
        tokio::pin!(job);
        let mut seq = 2;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        let result = loop {
            tokio::select! {
                biased;
                result=&mut job=>break result.map_err(|error|{
                    tracing::warn!(task=%p.task_id,%error,"diagnostic upload failed");
                    "diag_failed"
                }),
                _=tick.tick()=>{
                    let (bytes,elapsed)=lease.window.progress();
                    sink(ctx.envelope(Payload::DiagProgressEvent(DiagProgressEvent{
                        task_id:p.task_id.clone(),
                        stage_state:DiagStage::Running as i32,
                        seq,
                        throughput_mbps:mbps(bytes,elapsed),
                        bytes_transferred:bytes,
                        packets_sent:if p.protocol=="udp"{bytes/1024}else{0},
                        ..Default::default()
                    })));
                    seq+=1;
                }
            }
        };
        finish(&sink, &ctx, p, seq, result);
    });
}

fn mbps(bytes: u32, elapsed: Duration) -> f64 {
    if elapsed.is_zero() {
        0.0
    } else {
        f64::from(bytes) * 8.0 / (elapsed.as_secs_f64() * 1e6)
    }
}

pub(super) fn finish(
    sink: &Arc<DiagSink>,
    ctx: &ReplyContext,
    p: &DiagThroughputPermit,
    seq: u32,
    result: Result<(Receipt, Duration), &'static str>,
) {
    let mut event = DiagProgressEvent {
        task_id: p.task_id.clone(),
        completed: true,
        seq,
        ..Default::default()
    };
    match result {
        Ok((probe, elapsed)) => {
            let reason = if probe.delivered_bytes == p.payload_bytes {
                "byte_limit"
            } else {
                "duration"
            };
            event.throughput_mbps = mbps(probe.delivered_bytes, elapsed);
            event.bytes_transferred = probe.delivered_bytes;
            event.packets_sent = probe.packets_sent;
            event.packets_received = probe.packets_received;
            event.jitter_ms = probe.jitter_ms;
            if probe.packets_sent > 0 {
                event.packet_loss_pct = f64::from(probe.packets_sent - probe.packets_received)
                    * 100.0
                    / f64::from(probe.packets_sent);
            }
            event.stage_state = DiagStage::Completed as i32;
            tracing::info!(task=%p.task_id,bytes=probe.delivered_bytes,elapsed_us=%elapsed.as_micros(),reason,"diagnostic upload acknowledged");
        }
        Err(code) => {
            event.stage_state = DiagStage::Failed as i32;
            event.error = Some(ErrorDetail {
                code: code.into(),
                message: "sender refused or failed measurement".into(),
                ..Default::default()
            });
        }
    }
    sink(ctx.envelope(Payload::DiagProgressEvent(event)));
}
