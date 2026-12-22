//! Correlate independent agent-local steps into one browser-visible path.
//! A failed hop is retained, so later successful steps identify the fault.
use super::{
    ApiError, DiagProgressEvent, DiagTaskRequest, DiagViewer, Duration, HubDiagTaskDispatcher,
    Payload, Uuid, await_completion, conflict,
};
use crate::hub::{handlers, web};
use relvo_proto::v1::{DiagStage, ErrorDetail};

struct Pending<'a> {
    registry: &'a crate::hub::PendingRegistry,
    correlation: String,
    message: String,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.registry
            .remove_pending(&self.correlation, &self.message);
    }
}

impl HubDiagTaskDispatcher {
    pub(super) async fn one_segment(
        &self,
        node: Uuid,
        req: DiagTaskRequest,
        wait: Duration,
    ) -> Result<DiagProgressEvent, ApiError> {
        let correlation = Uuid::new_v4().to_string();
        let task = req.task_id.clone();
        let (message, mut rx) = self.hub.dispatch_web_request(
            node,
            Payload::DiagTaskRequest(req),
            &correlation,
            None,
        )?;
        let _pending = Pending {
            registry: self.hub.pending(),
            correlation,
            message,
        };
        await_completion(&mut rx, wait, &task).await
    }

    pub(super) async fn publish_series(
        &self,
        node: Uuid,
        event: &DiagProgressEvent,
        principal: DiagViewer,
    ) {
        let Ok(mut payload) = serde_json::to_value(web::project_diag_progress(
            event,
            self.hub.snapshots.path_limit(),
        )) else {
            return;
        };
        web::mark_viewer(&mut payload, Some(principal));
        handlers::publish(&self.hub, "diag.progress", Some(node), payload).await;
    }

    pub(super) async fn series(
        &self,
        node: Uuid,
        request: &DiagTaskRequest,
        principal: DiagViewer,
        wait: Duration,
    ) -> Result<DiagProgressEvent, ApiError> {
        let changed = || conflict("changed", "no current contiguous signed path for this task");
        let path = self
            .hub
            .diagnostic_path(node, &request.rule_id)
            .ok_or_else(changed)?;
        if request.target_host != path.host || request.target_port != path.port {
            return Err(changed());
        }
        let mut result = DiagProgressEvent {
            task_id: request.task_id.clone(),
            seq: 1,
            stage_state: DiagStage::Started.into(),
            ..Default::default()
        };
        self.publish_series(node, &result, principal).await;
        let first = if request.include_hops {
            0
        } else {
            path.hops.len()
        };
        for (index, from) in path.nodes.iter().copied().enumerate().skip(first) {
            if index > first {
                // The previous receiving role releases its shared diagnostic gate
                // with a 500 ms cooldown before this node can originate a probe.
                tokio::time::sleep(Duration::from_millis(550)).await;
            }
            if !path.current(&self.hub) {
                return Err(changed());
            }
            let next = path.nodes.get(index + 1);
            let local = DiagTaskRequest {
                task_id: Uuid::new_v4().to_string(),
                include_hops: next.is_some(),
                next_node_id: next.map(ToString::to_string).unwrap_or_default(),
                ..request.clone()
            };
            let mut event = self.one_segment(from, local, wait).await?;
            if !path.current(&self.hub) {
                return Err(changed());
            }
            if let Some(mut point) = event.segments.pop() {
                if !event.segments.is_empty()
                    || point.from_node_id != from.to_string()
                    || next.is_some_and(|id| point.to_label != id.to_string())
                    || (next.is_none() && point.to_label != format!("{}:{}", path.host, path.port))
                {
                    return Err(changed());
                }
                point.hop_index = u32::try_from(index).map_err(|_| changed())?;
                if next.is_some() {
                    self.record_segments(std::slice::from_ref(&point));
                }
                if !point.reachable && event.error.is_some() {
                    result.error = Some(ErrorDetail {
                        code: "diag_failed".into(),
                        message: "tunnel connection failed".into(),
                        ..Default::default()
                    });
                }
                result.segments.push(point);
            } else {
                result.error = Some(event.error.take().unwrap_or_else(|| ErrorDetail {
                    code: "diag_failed".into(),
                    message: "missing segment result".into(),
                    ..Default::default()
                }));
            }
            result.seq += 1;
            result.completed = next.is_none();
            result.stage_state = match (result.completed, result.error.is_some()) {
                (false, _) => DiagStage::Running,
                (true, false) => DiagStage::Completed,
                (true, true) => DiagStage::Failed,
            }
            .into();
            self.publish_series(node, &result, principal).await;
        }
        Ok(result)
    }
}
