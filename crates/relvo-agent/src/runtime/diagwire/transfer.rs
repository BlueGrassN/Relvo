//! No forwarding callbacks, grants or billing counters are consulted here.
use std::{pin::Pin, sync::Arc};

use relvo_core::{
    CoreError,
    tunnel_server::{TunnelPolicy, diagnostic::AcceptedDiag},
};
use relvo_diag::{
    reachability::{AuthenticatedLeg, DiagnosticScope},
    throughput::{ThroughputGrant, ThroughputProbe},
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
        )?
        .with_payload_bytes(self.permit.payload_bytes)
    }

    async fn upload(
        &self,
        state: &DiagState,
        dial: &DialLeg,
    ) -> Result<ThroughputProbe, CoreError> {
        let p = &self.permit;
        let hop = self
            .route
            .hops
            .first()
            .ok_or_else(|| denied("missing signed hop"))?;
        let leg = dial(hop.clone()).await?;
        if leg
            .session()
            .peer_node_id()
            .is_some_and(|id| id != self.peer)
        {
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
            .upload_window(self.grant()?, &leg, p.duration_secs)
            .await
    }

    async fn receive(&self, state: &DiagState, diag: AcceptedDiag<'_>) -> Result<(), CoreError> {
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
        let bytes = scope
            .serve_window(self.grant()?, diag, p.duration_secs)
            .await?;
        tracing::info!(task=%p.task_id,bytes,"diagnostic upload received");
        Ok(())
    }
}

pub(crate) struct Receiver {
    pub probes: Arc<Probes>,
    pub store: Arc<crate::snapshot::SnapshotStore>,
    pub epoch: String,
    pub version: u64,
    pub state: Arc<DiagState>,
}

impl TunnelPolicy for Receiver {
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
            lease.run(lease.job.receive(&self.state, diag)).await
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
        let result = lease
            .run(lease.job.upload(&state, dial.as_ref()))
            .await
            .map_err(|error| {
                tracing::warn!(task=%p.task_id,%error,"diagnostic upload failed");
                "diag_failed"
            });
        finish(&sink, &ctx, p, result);
    });
}

pub(super) fn finish(
    sink: &Arc<DiagSink>,
    ctx: &ReplyContext,
    p: &DiagThroughputPermit,
    result: Result<ThroughputProbe, &'static str>,
) {
    let mut event = DiagProgressEvent {
        task_id: p.task_id.clone(),
        completed: true,
        seq: 2,
        ..Default::default()
    };
    match result {
        Ok(probe) => {
            let reason = if probe.delivered_bytes == p.payload_bytes {
                "byte_limit"
            } else {
                "duration"
            };
            event.throughput_mbps = probe.mbps();
            event.stage_state = DiagStage::Completed as i32;
            tracing::info!(task=%p.task_id,bytes=probe.delivered_bytes,elapsed_us=%probe.elapsed.as_micros(),reason,"diagnostic upload acknowledged");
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
