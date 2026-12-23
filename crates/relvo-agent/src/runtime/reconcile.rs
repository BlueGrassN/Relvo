//! Reconcile a verified recipient view and its per-rule ACKs. Only an epoch
//! replacement resets the manager; within one epoch listeners and established
//! TCP sessions follow actual changes to their individual rule.
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;

use relvo_core::engine::{RuleManager, Runtime};
use relvo_core::sockopt::SocketOptions;
use relvo_proto::v1::{RouteLifecycleState, RouteNodeStatusReport, UpToDate};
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
    /// A receiver is usable only when this server was built from the
    /// very same receiver table that was published by reconciliation.
    /// The supervisor additionally checks the listener for its scheme.
    pub(crate) fn tunnel_installed(&self, generation: &Snapshot) -> bool {
        self.tunnel_server.is_some()
            && !self.tunnel_stale()
            && self.tunnel_lifetime.routes.as_ref().is_some_and(|routes| {
                routes.belongs_to(generation)
                    && self
                        .tunnel_policy
                        .as_ref()
                        .is_some_and(|p| p.installed(routes))
            })
    }

    /// A 304 confirms the signed view. It does not apply rules or prove that
    /// any listener is still serving. Check every local placement again.
    pub(crate) fn resume_statuses(
        &mut self,
        session_epoch: &str,
        reply: &UpToDate,
        now: i64,
    ) -> Option<(Arc<Snapshot>, Vec<RouteNodeStatusReport>)> {
        let generation = self.current_snapshot();
        // A queued apply may have completed after ResumeCheck. On cold start,
        // the persisted snapshot alone cannot identify a live generation.
        let Some(generation) = generation.filter(|g| {
            g.cluster_epoch == session_epoch
                && g.config_version == reply.config_version
                && self.crl_verifier.current_version() == reply.crl_version
                && self.manager_epoch.as_deref() == Some(session_epoch)
        }) else {
            self.retry_snapshot = true;
            return None;
        };
        let (Some(manager), Some(routes)) = (
            self.manager.as_ref(),
            self.tunnel_lifetime
                .routes
                .as_ref()
                .filter(|r| r.belongs_to(&generation)),
        ) else {
            warn!("runtime not reconciled during resume; requesting a signed checkpoint");
            self.retry_snapshot = true;
            return None;
        };
        let mut outcomes = Vec::with_capacity(generation.rules.len());
        for (&rule_id, rule) in &generation.rules {
            let mut actual_listen_port = 0;
            let status = if rule.lifecycle_state == i32::from(RouteLifecycleState::Active) {
                match routes.disposition(rule_id) {
                    compile::Disposition::Reject(reason) => CompileStatus::Failed(reason.into()),
                    compile::Disposition::Receiver => {
                        let stage = rule
                            .pro_extensions
                            .get(relvo_proto::stage::CAPABILITY)
                            .map(|raw| relvo_proto::stage::Stage::parse(raw))
                            .transpose();
                        if stage == Ok(routes.stage(rule_id)) {
                            CompileStatus::Applied
                        } else {
                            CompileStatus::Failed("signed route stage is not installed".into())
                        }
                    }
                    compile::Disposition::Ingress => {
                        if let Some(compiled) = self.rule_cache.current(rule_id, rule)
                            && manager.serves(compiled)
                        {
                            actual_listen_port = u32::from(*compiled.ports.start());
                            CompileStatus::Applied
                        } else {
                            CompileStatus::Failed("current rule listener is not serving".into())
                        }
                    }
                }
            } else {
                CompileStatus::SkippedInactive
            };
            outcomes.push(RuleCompileOutcome {
                rule_id,
                version: rule.version,
                status,
                actual_listen_port,
            });
        }
        Some((generation, self.status_reports(&outcomes, now, None)))
    }

    // compile_snapshot_checked clears the epoch-bound entries while
    // retaining configured admission, inspection and audit providers.
    async fn prepare_epoch(&mut self, generation: &Snapshot) {
        if self
            .manager_epoch
            .as_ref()
            .is_some_and(|epoch| epoch != &generation.cluster_epoch)
            && let Some(manager) = self.manager.take()
            && tokio::time::timeout(MANAGER_SHUTDOWN_TIMEOUT, manager.shutdown())
                .await
                .is_err()
        {
            warn!("previous epoch's RuleManager shutdown timed out");
        }
    }

    fn live_pacing_rules(
        &self,
        outgoing: Option<&Snapshot>,
        generation: &Snapshot,
    ) -> HashMap<Uuid, Arc<relvo_core::engine::Rule>> {
        let mut pacing = HashMap::new();
        if let Some(old) = outgoing {
            for (&id, spec) in &old.rules {
                if super::lifetime::pacing_only(old, generation, id)
                    && let Some(live) = self.rule_cache.current(id, spec)
                {
                    pacing.insert(id, live.clone());
                }
            }
        }
        pacing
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
        let (outcomes, bind_conflicts) =
            self.reconcile_listeners(generation, outgoing, &force).await;
        let (tunnel_rotated, tunnel_stale) = self.rotate_tunnel(generation);
        Ok(ReconcileOutcome {
            outcomes,
            bind_conflicts,
            tunnel_rotated,
            tunnel_stale,
        })
    }

    /// A retry of the installed signed view must not rotate its tunnel
    /// admission policy, reset traffic accounting, or retire live sessions.
    pub(super) async fn reconcile_listeners(
        &mut self,
        generation: &Snapshot,
        outgoing: Option<&Snapshot>,
        force: &HashSet<Uuid>,
    ) -> (Vec<RuleCompileOutcome>, HashSet<Uuid>) {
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
        let pacing = self.live_pacing_rules(outgoing, generation);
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
            .apply_verified_view_with_pacing(&compiled.rules, &compiled.routes, force, &pacing)
            .await;
        record_publication(generation.config_version, failures.len());
        let mut outcomes = compiled.outcomes;
        let bind_conflicts =
            report_bind_results(&mut outcomes, &compiled.rules, manager, &failures);
        if let Some(hook) = self
            .reconcile_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            hook();
        }
        self.record_outcomes(generation, &outcomes);
        (outcomes, bind_conflicts)
    }
}

fn record_publication(version: u64, failures: usize) {
    tracing::debug!(
        target: "relvo_agent::status_timing",
        config_version = version,
        monotonic_us = relvo_core::sockopt::listener_elapsed_us(),
        failures,
        "listener publication complete"
    );
}

/// Report only verified placements that actually made it into the live engine.
fn report_bind_results(
    outcomes: &mut [RuleCompileOutcome],
    rules: &[Arc<relvo_core::engine::Rule>],
    manager: &RuleManager,
    failures: &HashMap<Uuid, io::Error>,
) -> HashSet<Uuid> {
    let mut conflicts = HashSet::new();
    // The compiler emits ingress rules in outcome order. Walk them together
    // instead of building a second index of all live listeners on every delta.
    // Consume the matching rule even if binding failed, and never attribute
    // the next ingress to a receiver, skipped rule or different UUID.
    let mut ingresses = rules.iter().peekable();
    for outcome in outcomes {
        let rule = ingresses.next_if(|rule| rule.tcp.rule_id == outcome.rule_id);
        if let Some(error) = failures.get(&outcome.rule_id) {
            if manager.waiting_udp_rebind(outcome.rule_id) {
                // The port still belongs to a retired local generation.
                // Request a fresh signed replay after it closes; don't
                // trigger a panel-side automatic port reassignment.
                outcome.status = CompileStatus::Failed(
                    "previous UDP listener is draining; bind will be retried".into(),
                );
            } else {
                if error.kind() == io::ErrorKind::AddrInUse {
                    conflicts.insert(outcome.rule_id);
                }
                outcome.status = CompileStatus::Failed(format!("engine apply: {error}"));
            }
            warn!(rule_id = %outcome.rule_id, %error, "engine rule not applied");
            outcome.actual_listen_port = 0;
        } else if outcome.status == CompileStatus::Applied
            && outcome.actual_listen_port != 0
            && !rule.is_some_and(|rule| manager.serves(rule))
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
