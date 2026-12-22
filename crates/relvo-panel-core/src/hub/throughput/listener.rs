//! An authenticated ingress check uses the assigned adjacent receiver and
//! exactly one confirmed port. Clients cannot supply a host, port or vantage.
use super::{
    BUSY, CHANGED, DiagOperation, DiagStage, DiagThroughputPermit, DiagViewer, Duration, Endpoint,
    HANDSHAKE_SECS, Hub, Payload, Uuid, now_unix,
};
use crate::{
    entity::{node, route_node_status},
    error::{ApiError, ErrorCode},
    routes::diag::listener::{ListenerCheck, ListenerResult},
};
use relvo_proto::v1::{Protocol, RuleSpec};
use sea_orm::{DatabaseConnection, EntityTrait};
use std::net::{IpAddr, SocketAddr};

fn denied() -> ApiError {
    ApiError::new(
        ErrorCode::Conflict,
        "the signed listener or its enrolled successor is unavailable",
    )
}

fn registered_ip(node: &node::Model, spec: &RuleSpec, port: u16) -> Option<IpAddr> {
    let bound = spec.listen_addr.parse::<IpAddr>().ok()?.to_canonical();
    let addresses = |value: &serde_json::Value| -> Vec<IpAddr> {
        value
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let literal = entry.as_str()?.split('/').next()?;
                Some(literal.parse::<IpAddr>().ok()?.to_canonical())
            })
            .collect()
    };
    let public = addresses(&node.public_addrs);
    // A public NAT address must come from the operator's node record.
    // LAN is limited to an explicitly enrolled, non-wildcard bind.
    let ip = public
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4() == bound.is_ipv4())
        .or_else(|| {
            (!bound.is_unspecified() && addresses(&node.listen_ips).contains(&bound))
                .then_some(bound)
        })?;
    relvo_core::guard::validate_resolved_endpoint(
        SocketAddr::new(ip, port),
        bound == ip && !bound.is_unspecified(),
    )
    .ok()
    .map(|endpoint| endpoint.ip())
}

async fn confirmed_listener(
    db: &DatabaseConnection,
    node_id: Uuid,
    rule_id: Uuid,
    local: &RuleSpec,
    port: u16,
    version: u64,
) -> Result<(IpAddr, bool), ApiError> {
    let status = route_node_status::current_by_id(rule_id, node_id)
        .one(db)
        .await?
        .ok_or_else(denied)?;
    let node = node::Entity::find_by_id(node_id)
        .one(db)
        .await?
        .ok_or_else(denied)?;
    let ip = registered_ip(&node, local, port).ok_or_else(denied)?;
    let listening = matches!(status.state.as_str(), "bound" | "synced")
        && status.last_error.is_empty()
        && u64::try_from(status.applied_version) == Ok(version)
        && status.actual_listen_port == Some(i32::from(port));
    Ok((ip, listening))
}

impl Hub {
    pub(crate) async fn check_listener(
        &self,
        db: &DatabaseConnection,
        node_id: Uuid,
        request: ListenerCheck,
        viewer: DiagViewer,
    ) -> Result<ListenerResult, ApiError> {
        let rule_id = request.rule_id;
        let rule = rule_id.to_string();
        let path = self.diagnostic_path(node_id, &rule).ok_or_else(denied)?;
        let peer = *path.nodes.get(1).ok_or_else(denied)?;
        let _reservation = self
            .measurements
            .reserve([node_id, peer])
            .ok_or_else(|| ApiError::new(ErrorCode::Conflict, BUSY))?;
        let ((ingress, a), (successor, b)) =
            tokio::try_join!(Endpoint::load(self, node_id), Endpoint::load(self, peer))
                .map_err(|_| denied())?;
        let local = a
            .rules
            .iter()
            .find(|r| r.rule_id == rule)
            .ok_or_else(denied)?;
        let remote = b
            .rules
            .iter()
            .find(|r| r.rule_id == rule)
            .ok_or_else(denied)?;
        let port = u16::try_from(local.listen_port_start).map_err(|_| denied())?;
        if local.protocol != i32::from(Protocol::Tcp)
            || local.listen_port_start != local.listen_port_end
            || remote.listen_port_start != local.listen_port_start
            || remote.listen_port_end != local.listen_port_end
            || remote.listen_addr != local.listen_addr
            || !path.current(self)
        {
            return Err(denied());
        }
        let (ip, listening) =
            confirmed_listener(db, node_id, rule_id, local, port, ingress.version).await?;
        let mut result = ListenerResult {
            node_id,
            rule_id,
            listening,
            reachable: false,
            latency_ms: 0.0,
            checked_from_node_id: peer,
        };
        if !listening {
            return Ok(result);
        }
        let issued = now_unix();
        let hop = path.hops.first().ok_or_else(denied)?;
        let permit = DiagThroughputPermit {
            task_id: request.task_id.to_string(),
            probe_id: Uuid::new_v4().to_string(),
            rule_id: rule,
            rule_version: remote.version,
            operation: DiagOperation::Listener.into(),
            cluster_epoch: self.cluster_epoch().into(),
            ingress_node_id: node_id.to_string(),
            source_node_id: node_id.to_string(),
            target_node_id: peer.to_string(),
            scheme: hop.scheme.clone(),
            endpoint: hop.endpoint.clone(),
            listener_ip: ip.to_string(),
            protocol: "tcp".into(),
            streams: 1,
            duration_secs: 2,
            issued_at_unix: issued,
            expires_at_unix: issued + 2 + HANDSHAKE_SECS,
            ..Default::default()
        };
        if !relvo_proto::diag::allows_edge(remote, &permit, &permit.target_node_id)
            || !ingress.current(self)
            || !successor.current(self)
        {
            return Err(denied());
        }
        let mut reply = successor.dispatch(self, permit, Some(viewer))?;
        let Ok(Some(Payload::DiagProgressEvent(event))) =
            tokio::time::timeout(Duration::from_secs(5), reply.next()).await
        else {
            return Err(denied());
        };
        if !ingress.current(self) || !successor.current(self) || !path.current(self) {
            return Err(ApiError::new(ErrorCode::Conflict, CHANGED));
        }
        let [point] = event.segments.as_slice() else {
            return Err(denied());
        };
        if !event.completed
            || event.error.is_some()
            || event.stage_state != i32::from(DiagStage::Completed)
            || event.task_id != request.task_id.to_string()
            || point.from_node_id != peer.to_string()
            || point.to_label != node_id.to_string()
            || !point.latency_ms.is_finite()
            || point.latency_ms < 0.0
        {
            return Err(denied());
        }
        result.reachable = point.reachable;
        result.latency_ms = point.latency_ms;
        Ok(result)
    }
}
