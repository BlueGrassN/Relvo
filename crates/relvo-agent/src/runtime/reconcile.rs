//! Reconcile a verified recipient view and its per-rule ACKs. Only an epoch
//! replacement resets the manager; within one epoch listeners and established
//! TCP sessions follow actual changes to their individual rule.
use std::collections::{HashMap, HashSet};
use std::io;

use relvo_core::engine::{RuleManager, Runtime};
use relvo_core::sockopt::SocketOptions;
use relvo_proto::v1::{ErrorDetail, RouteNodeStatusReport, SyncState};
use tracing::warn;
use uuid::Uuid;

use super::compile::{self, CompileStatus, RuleCompileOutcome};
use super::{AgentRuntime, MANAGER_SHUTDOWN_TIMEOUT, RuntimeError};
use crate::snapshot::Snapshot;

pub(super) struct ReconcileOutcome {
    pub outcomes: Vec<RuleCompileOutcome>,
    pub bind_conflicts: HashSet<Uuid>,
    pub tunnel_rotated: bool,
    pub tunnel_stale: bool,
}

impl AgentRuntime {
    pub(super) fn status_reports(
        &self,
        outcomes: &[RuleCompileOutcome],
        now: i64,
        bind_conflicts: Option<&HashSet<Uuid>>,
    ) -> Vec<RouteNodeStatusReport> {
        outcomes
            .iter()
            .map(|outcome| {
                let (sync_state, error) = match &outcome.status {
                    CompileStatus::Applied => (SyncState::Applied, None),
                    CompileStatus::SkippedInactive => (
                        SyncState::Pending,
                        Some(ErrorDetail {
                            code: "inactive".into(),
                            message: "rule lifecycle is not active".into(),
                            ..Default::default()
                        }),
                    ),
                    CompileStatus::Failed(message) => (
                        SyncState::Failed,
                        Some(ErrorDetail {
                            code: "apply_failed".into(),
                            message: message.clone(),
                            // Only a fresh bind attempt can authorize a port
                            // retry. Never infer the cause from error text.
                            params: if bind_conflicts
                                .is_some_and(|ids| ids.contains(&outcome.rule_id))
                            {
                                [("io_kind".to_owned(), "AddrInUse".to_owned())].into()
                            } else {
                                HashMap::new()
                            },
                        }),
                    ),
                };
                RouteNodeStatusReport {
                    node_id: self.config.node_id.to_string(),
                    rule_id: outcome.rule_id.to_string(),
                    version: outcome.version,
                    sync_state: i32::from(sync_state),
                    actual_listen_port: outcome.actual_listen_port,
                    error,
                    reported_at_unix: now,
                }
            })
            .collect()
    }

    async fn prepare_epoch(&mut self, generation: &Snapshot) {
        if self
            .manager_epoch
            .as_ref()
            .is_some_and(|epoch| epoch != &generation.cluster_epoch)
        {
            if let Some(manager) = self.manager.take()
                && tokio::time::timeout(MANAGER_SHUTDOWN_TIMEOUT, manager.shutdown())
                    .await
                    .is_err()
            {
                warn!("previous epoch's RuleManager shutdown timed out");
            }
            self.rule_cache = compile::RuleCache::new();
        }
    }

    pub(super) async fn reconcile_engine(
        &mut self,
        generation: &Snapshot,
        outgoing: Option<&Snapshot>,
    ) -> Result<ReconcileOutcome, RuntimeError> {
        let force = self
            .tunnel_lifetime
            .advance(&self.config, outgoing, generation);
        if let Some(old) = outgoing {
            self.sampler
                .retire_changed(&self.diag_state, old, generation, false);
        }
        self.prepare_epoch(generation).await;
        let diag_state = self.diag_state.clone();
        let registry = self.registry.clone();
        let metrics_for = move |rule_id: Uuid| super::metrics_arc(&diag_state, &registry, rule_id);
        let params = compile::CompileParams {
            metrics_for: &metrics_for,
            direct_options: SocketOptions {
                bind_ip: self.config.direct_bind_ip,
                recv_buffer_size: self.config.socket_buffer_bytes,
                send_buffer_size: self.config.socket_buffer_bytes,
                ..SocketOptions::default()
            },
        };
        // One assigned role, one local operation: only an ingress creates
        // a user listener; a relay/exit installs a receive policy (port 0).
        let signed = self.tunnel_lifetime.routes.as_ref();
        let compiled = compile::compile_snapshot_checked(
            generation,
            &params,
            &mut self.rule_cache,
            self.config.selector_factory.is_some()
                && self
                    .config
                    .known_extensions
                    .contains(relvo_core::tcp::DIRECT_TARGETS),
            |id, _| {
                signed.map_or(
                    compile::Disposition::Reject("missing signed generation"),
                    |s| s.disposition(id),
                )
            },
        );
        let manager = self.manager.get_or_insert_with(|| {
            RuleManager::new_with_socket_buffer(
                Runtime {
                    local_node: self.config.node_id,
                    routes: HashMap::new(), // each verified view supplies its own paths
                    transports: self.transports.clone(),
                    dns: self.dns.clone(),
                    pipes: self.pipes.clone(),
                    udp_workers: self.config.udp_workers,
                    udp_capacity: self.config.udp_capacity,
                    udp_idle_secs: self.config.udp_idle_secs,
                },
                self.config.socket_buffer_bytes,
            )
            .with_automatic_udp_queues(self.config.automatic_udp_queues)
            .with_selector_factory(if self.config.grant_factory.is_some() {
                Some(
                    self.tunnel_lifetime
                        .ingress
                        .factory(self.config.selector_factory.clone()),
                )
            } else {
                self.config.selector_factory.clone()
            })
        });
        self.manager_epoch = Some(generation.cluster_epoch.clone());
        manager.set_verified_udp_mux_rules(mux_ingresses(generation, &compiled.rules));
        let failures = manager
            .apply_verified_view(&compiled.rules, &compiled.routes, &force)
            .await;
        let serving: HashSet<_> = compiled
            .rules
            .iter()
            .filter(|rule| manager.serves(rule))
            .map(|rule| rule.tcp.rule_id)
            .collect();
        let mut outcomes = compiled.outcomes;
        let bind_conflicts = report_bind_results(&mut outcomes, &serving, &failures);
        if let Some(hook) = self
            .reconcile_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            hook();
        }
        let (tunnel_rotated, tunnel_stale) = self.rotate_tunnel(generation);
        self.record_outcomes(generation, &outcomes);
        Ok(ReconcileOutcome {
            outcomes,
            bind_conflicts,
            tunnel_rotated,
            tunnel_stale,
        })
    }
}

/// Report only verified placements that actually made it into the live engine.
fn report_bind_results(
    outcomes: &mut [RuleCompileOutcome],
    serving: &HashSet<Uuid>,
    failures: &HashMap<Uuid, io::Error>,
) -> HashSet<Uuid> {
    let mut conflicts = HashSet::new();
    for outcome in outcomes {
        if let Some(error) = failures.get(&outcome.rule_id) {
            if error.kind() == io::ErrorKind::AddrInUse {
                conflicts.insert(outcome.rule_id);
            }
            warn!(rule_id = %outcome.rule_id, %error, "engine rule not applied");
            outcome.status = CompileStatus::Failed(format!("engine apply: {error}"));
            outcome.actual_listen_port = 0;
        } else if outcome.status == CompileStatus::Applied
            && outcome.actual_listen_port != 0
            && !serving.contains(&outcome.rule_id)
        {
            outcome.status = CompileStatus::Failed("listener not serving after apply".to_owned());
            outcome.actual_listen_port = 0;
        }
    }
    conflicts
}

/// Only a verified ingress assignment compiled for this recipient can opt
/// its static route into the shared stream protocol.
fn mux_ingresses<'a>(
    generation: &'a Snapshot,
    rules: &'a [std::sync::Arc<relvo_core::engine::Rule>],
) -> impl Iterator<Item = Uuid> + 'a {
    rules.iter().filter_map(|rule| {
        let id = rule.tcp.rule_id;
        let spec = generation.rules.get(&id)?;
        (spec
            .tunnel_assignment
            .as_ref()
            .is_some_and(|a| a.role == i32::from(relvo_proto::v1::TunnelRole::Ingress))
            && spec.protocol == i32::from(relvo_proto::v1::Protocol::Udp)
            && spec
                .pro_extensions
                .get(relvo_proto::SIGNED_UDP_MUX_CAPABILITY)
                .is_some_and(|marker| marker == b"1"))
        .then_some(id)
    })
}
