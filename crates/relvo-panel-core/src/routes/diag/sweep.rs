//! Poll signed, directed adjacencies in disjoint batches so two concurrent
//! probes never contend for the same node's diagnostic permit.
use super::{
    DiagTaskRequest, Duration, Hub, HubDiagTaskDispatcher, MATRIX_CAPACITY,
    MATRIX_SWEEP_CONCURRENCY, MATRIX_SWEEP_INTERVAL, Uuid,
};
use relvo_proto::v1::{RouteLifecycleState, TunnelDirection, TunnelRole};
use std::collections::{BTreeMap, HashSet, VecDeque};
use tokio::time::Instant;

type Pair = (Uuid, Uuid);
type Step = (Pair, DiagTaskRequest);

fn candidates(hub: &Hub) -> BTreeMap<Pair, DiagTaskRequest> {
    let mut edges = BTreeMap::new();
    for source in hub.connected_nodes() {
        let Some(sent) = hub.sent.get(&source) else {
            continue;
        };
        let local = source.to_string();
        for rule in &sent.snapshot.rules {
            if rule.lifecycle_state != i32::from(RouteLifecycleState::Active)
                || rule.tunnel_direction != i32::from(TunnelDirection::Forward)
                || rule.targets.len() != 1
                || rule
                    .pro_extensions
                    .contains_key(relvo_proto::SIGNED_GRANT_CAPABILITY)
                || rule
                    .pro_extensions
                    .contains_key(relvo_proto::SIGNED_PEER_CAPABILITY)
            {
                continue;
            }
            let index = match relvo_proto::validate_tunnel_assignment(rule, &local) {
                Ok(TunnelRole::Ingress) => 0,
                Ok(TunnelRole::Relay) => 1,
                _ => continue,
            };
            for hop in hub.diagnostic_choices(source, rule, index) {
                let Ok(target) = hop.node_id.parse::<Uuid>() else {
                    continue;
                };
                if !hub.is_connected(target) {
                    continue;
                }
                edges
                    .entry((source, target))
                    .or_insert_with(|| DiagTaskRequest {
                        task_id: Uuid::new_v4().to_string(),
                        rule_id: rule.rule_id.clone(),
                        target_host: rule.targets[0].host.clone(),
                        target_port: rule.targets[0].port,
                        probe_count: 3,
                        timeout_ms: 2000,
                        include_hops: true,
                        next_node_id: target.to_string(),
                    });
            }
        }
    }
    edges
}

fn batch(queue: &mut VecDeque<Step>) -> Vec<Step> {
    let mut busy = HashSet::new();
    let mut items = Vec::new();
    for _ in 0..queue.len() {
        let Some(item @ ((from, to), _)) = queue.pop_front() else {
            break;
        };
        if busy.contains(&from) || busy.contains(&to) {
            queue.push_back(item);
            continue;
        }
        busy.extend([from, to]);
        items.push(item);
        if items.len() == MATRIX_SWEEP_CONCURRENCY {
            break;
        }
    }
    items
}

async fn probe(dispatcher: &HubDiagTaskDispatcher, ((node_id, target), req): Step) {
    let Ok(_permit) = dispatcher.limiter.try_acquire(Uuid::nil()) else {
        return;
    };
    if let Ok(event) = dispatcher
        .one_segment(node_id, req, Duration::from_secs(7))
        .await
        && let [point] = event.segments.as_slice()
        && point.from_node_id == node_id.to_string()
        && point.to_label == target.to_string()
    {
        dispatcher.record_segments(&event.segments);
    }
}

pub(super) async fn measure(hub: &Hub, dispatcher: &HubDiagTaskDispatcher, cursor: usize) -> usize {
    let deadline = Instant::now() + MATRIX_SWEEP_INTERVAL - Duration::from_secs(8);
    let mut queue: VecDeque<_> = candidates(hub).into_iter().collect();
    let count = queue.len();
    if count == 0 {
        return 0;
    }
    queue.rotate_left(cursor % count);
    queue.truncate(MATRIX_CAPACITY);
    let mut visited = 0;
    while !queue.is_empty() && Instant::now() < deadline {
        let group = batch(&mut queue);
        visited += group.len();
        futures_util::future::join_all(group.into_iter().map(|step| probe(dispatcher, step))).await;
        // The standard permit has a 500 ms cooldown after release.
        tokio::time::sleep(Duration::from_millis(550)).await;
    }
    (cursor + visited) % count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directed_pairs_with_a_common_node_never_overlap_or_disappear() {
        let [a, b, c, d] = std::array::from_fn(|_| Uuid::new_v4());
        let mut queue = [(a, b), (b, c), (b, a), (c, d)]
            .into_iter()
            .map(|pair| (pair, DiagTaskRequest::default()))
            .collect();
        let mut take = || {
            batch(&mut queue)
                .into_iter()
                .map(|step| step.0)
                .collect::<Vec<_>>()
        };
        assert_eq!(take(), vec![(a, b), (c, d)]);
        assert_eq!(take(), vec![(b, c)]);
        assert_eq!(take(), vec![(b, a)]);
        assert_eq!(take(), vec![]);
    }
}
