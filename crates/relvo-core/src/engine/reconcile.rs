//! Stage complete per-rule publications without disturbing live sessions.
//! The standalone API remains all-or-nothing; a verified recipient view may
//! instead publish its valid rules together, with an error for each failed rule.
use relvo_proto::v1::{CutoffMode, Protocol};
use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::io;
use std::sync::{Arc, Weak};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{Active, Rule, RuleManager, invalid, ownership::Reservations, rates};
use crate::ResolvedHop;
use crate::dispatcher::{Change, Handler, ListenerKey, Plan, TcpBind, TcpRoutes};
use crate::metrics::RuleMetrics;
use crate::tcp::pacing::RateBuckets;

#[derive(Default)]
struct SniGroup {
    handlers: HashMap<String, Arc<Handler>>,
    publish: Option<(Uuid, TcpBind)>,
}

struct Staged {
    sni: HashMap<ListenerKey, SniGroup>,
    // Every prior generation is still live, verified and reserved in keys.
    // In this case next contains only the new rules.
    retain_active: bool,
    next: HashMap<Uuid, Active>,
    keys: Reservations,
    changes: Vec<(ListenerKey, Uuid, Change)>,
    rates: Vec<rates::RateUpdate>,
}

#[derive(Default)]
struct Inherited<'a> {
    draining: Option<Arc<CancellationToken>>,
    pacing: Option<&'a Arc<Rule>>,
    // The manager has already dropped the old Active during a TCP handover.
    // This is its managed pair for the SAME rule, never another port owner's.
    handover_pair: Option<&'a Arc<RateBuckets>>,
}

struct Handover<'a> {
    rule: &'a Arc<Rule>,
    managed_pair: Option<Arc<RateBuckets>>,
}

impl Staged {
    fn new(manager: &RuleManager) -> Self {
        Self {
            sni: HashMap::new(),
            retain_active: false,
            next: HashMap::new(),
            keys: Reservations::new(manager),
            changes: Vec::new(),
            rates: Vec::new(),
        }
    }

    fn remember_sni(&mut self, active: &Active) {
        if let Some(name) = active.rule.shared_sni() {
            for (key, handler) in &active.sni_handlers {
                self.sni
                    .entry(*key)
                    .or_default()
                    .handlers
                    .insert(name.to_owned(), handler.clone());
            }
        }
    }

    fn add(
        &mut self,
        manager: &RuleManager,
        rule: &Arc<Rule>,
        path: &[ResolvedHop],
        force: bool,
        inherited: Inherited<'_>,
    ) -> io::Result<()> {
        let id = rule.tcp.rule_id;
        if id.is_nil() || self.next.contains_key(&id) {
            return Err(invalid("empty or duplicate rule identity"));
        }
        let (mut active, update) = manager.generation(rule, path, force, inherited)?;
        let mut plans = Vec::new();
        if active.keys.is_empty() || !manager.serving(&active) {
            active.keys.clear();
            active.sni_handlers.clear();
            manager.plan(&mut active, &mut plans)?;
            if rule.shared_sni().is_some() {
                for (key, _, plan) in plans.drain(..) {
                    let Plan::Tcp(handler) = plan else {
                        return Err(invalid("shared SNI requires a TCP listener"));
                    };
                    active.sni_handlers.push((key, handler));
                }
            }
        }
        self.keys.check(manager, id, &active.keys, force, |key| {
            rule.shared_sni().is_some_and(|name| {
                self.sni
                    .get(&key)
                    .is_some_and(|group| !group.handlers.contains_key(name))
            })
        })?;
        // A late port-range bind failure drops only this rule's unpublished
        // sockets. Never expose a partial range or successively apply subsets:
        // an omitted healthy ForceTerminate rule would lose its live sessions.
        let changes = plans
            .into_iter()
            .map(|(key, owner, plan)| {
                manager
                    .bind(
                        key,
                        plan,
                        force || rule.cutoff == CutoffMode::ForceTerminate,
                    )
                    .map(|change| (key, owner, change))
            })
            .collect::<io::Result<Vec<_>>>()?;
        // One staged bind per exact socket. Do not add this name to any
        // sibling's publication until every socket in its range succeeded.
        let binds = active
            .sni_handlers
            .iter()
            .filter(|(key, _)| {
                self.sni
                    .get(key)
                    .is_none_or(|group| group.publish.is_none())
            })
            .map(|(key, _)| manager.bind_tcp(*key, None).map(|bind| (*key, bind)))
            .collect::<io::Result<Vec<_>>>()?;
        self.remember_sni(&active);
        for (key, bind) in binds {
            self.sni.entry(key).or_default().publish = Some((id, bind));
        }
        self.keys.accept(&active.keys);
        self.changes.extend(changes);
        self.rates.extend(update);
        self.next.insert(id, active);
        Ok(())
    }
}

impl RuleManager {
    /// The caller has verified unique IDs, no forced cutoffs and partitioned
    /// the view by exact Arc identity and live sockets. Equal cardinality then
    /// proves coverage of the prior view. Also compare its independent signed
    /// paths before retaining any handler. Shared SNI requires republishing
    /// complete membership, even when only one new name is being added.
    fn reserve_unchanged<S: BuildHasher>(
        &mut self,
        staged: &mut Staged,
        unchanged: &mut Vec<&Arc<Rule>>,
        replacements: &[&Arc<Rule>],
        routes: &HashMap<Uuid, Vec<ResolvedHop>, S>,
    ) {
        if self.active.is_empty()
            || unchanged.len() != self.active.len()
            || !self.retiring.is_empty()
            || replacements.iter().any(|rule| rule.shared_sni().is_some())
            || self.active.iter().any(|(id, active)| {
                active.keys.is_empty()
                    || active.rule.shared_sni().is_some()
                    || active.path.as_ref() != routes.get(id).map_or(&[][..], Vec::as_slice)
            })
        {
            return;
        }
        // Reserve before bind. The normal conflict check still rejects exact
        // and wildcard overlaps, including any port in a partially valid range.
        self.active.reserve(replacements.len());
        self.view_sessions.retain(|_, weak| weak.strong_count() > 0);
        for (&id, active) in &self.active {
            staged.keys.accept(&active.keys);
            // The prior view may have been installed by the standalone API.
            self.view_sessions
                .insert(id, Arc::downgrade(&active.sessions));
        }
        staged.retain_active = true;
        unchanged.clear();
    }

    fn generation(
        &self,
        rule: &Arc<Rule>,
        path: &[ResolvedHop],
        force: bool,
        inherited: Inherited<'_>,
    ) -> io::Result<(Active, Option<rates::RateUpdate>)> {
        let id = rule.tcp.rule_id;
        let old = self.active.get(&id);
        let same = old.filter(|a| Arc::ptr_eq(&a.rule, rule) && a.path.as_ref() == path);
        if !force && let Some(active) = same {
            return Ok((active.clone(), None));
        }
        if same.is_none() && old.is_some_and(|a| rule.version <= a.rule.version) {
            return Err(invalid("replacement requires a newer version"));
        }
        if rule.guard.policy.is_some() && rule.tcp.rate_buckets.is_some() {
            return Err(invalid("caller-owned buckets cannot bypass flow policy"));
        }
        let (rates, update) = rates::stage(
            old.and_then(rates::managed_pair)
                .or(inherited.handover_pair),
            &rule.tcp,
            rule.guard.policy.as_ref(),
        );
        // Replacing the multiplexer's watch value retires the entire UDP
        // carrier. For a verified rate-only change its existing handlers
        // already hold this very pair. Commit the new rates with the batch.
        if !force
            && update.is_some()
            && self.signed_udp_mux.contains(&id)
            && rule.protocol == Protocol::Udp
            && rule.cutoff == CutoffMode::KeepExisting
            && let (Some(prior), Some(current)) = (inherited.pacing, old)
            && Arc::ptr_eq(prior, &current.rule)
            && current.path.as_ref() == path
            && self.serving(current)
        {
            let mut retained = current.clone();
            retained.rule = rule.clone();
            return Ok((retained, update));
        }
        let metrics = rule.tcp.metrics.clone().unwrap_or_else(|| {
            old.map_or_else(
                || Arc::new(RuleMetrics::default()),
                |active| active.metrics.clone(),
            )
        });
        Ok((
            Active {
                sessions: old
                    .map(|a| a.sessions.clone())
                    .or(inherited.draining)
                    .filter(|_| !force && rule.cutoff == CutoffMode::KeepExisting)
                    .unwrap_or_else(|| Arc::new(self.root.child_token())),
                log: metrics.errors.clone(),
                metrics,
                rates,
                rule: rule.clone(),
                path: Arc::from(path),
                preparation: None,
                keys: Vec::new(),
                sni_handlers: Vec::new(),
            },
            update,
        ))
    }

    async fn publish(
        &mut self,
        mut staged: Staged,
        cut: impl Fn(Uuid, &Active, Option<&Active>) -> bool,
    ) {
        // No fallible work after this point. Make the admitted rates visible
        // before installing replacement handlers, not while staging binds.
        for rate in staged.rates {
            rate.publish();
        }
        // Publish the complete membership, including removals where all
        // surviving handlers are unchanged, in one atomic swap per socket.
        for (key, group) in staged.sni {
            if let Some((owner, bind)) = group.publish {
                staged
                    .changes
                    .push((key, owner, bind(TcpRoutes::from_sni(group.handlers))));
            }
        }
        let mut handovers = Vec::new();
        for (key, owner, change) in staged.changes {
            // The signed cutoff already cancelled this drain. Transfer its
            // join handle only at publication, after every staged bind succeeded.
            let draining = self.retiring.remove(&key).map(|old| old.task);
            if let Some(ready) = self.install(key, change, draining) {
                handovers.push(ready);
            }
            self.owners.insert(key, owner);
        }
        if !staged.retain_active {
            for (&id, old) in &self.active {
                if !cut(id, old, staged.next.get(&id)) {
                    continue;
                }
                old.sessions.cancel();
                // Replaced listeners already stopped via socket handover.
                // A removed UDP group would otherwise drain until its idle TTL.
                for key in &old.keys {
                    if !staged.keys.wanted.contains(key)
                        && let Some(stop) = self
                            .listeners
                            .get(key)
                            .and_then(crate::dispatcher::PortDispatcher::stop_token)
                    {
                        stop.cancel();
                    }
                }
            }
        }
        for retired in self.retiring.values() {
            if let Some(stop) = &retired.stop
                && staged
                    .next
                    .get(&retired.owner)
                    .is_some_and(|a| a.rule.cutoff == CutoffMode::ForceTerminate)
            {
                stop.cancel();
            }
        }
        for active in staged.next.values_mut() {
            self.prepare(active);
        }
        if staged.retain_active {
            self.active.extend(staged.next);
        } else {
            self.active = staged.next;
            self.retire_removed(&staged.keys.wanted).await;
        }
        for ready in handovers {
            if let Err(error) = ready.await {
                tracing::error!(%error, "replacement listener failed before starting");
            }
        }
    }

    /// Reconcile the complete desired set atomically with the startup route graph.
    /// Increase the rule version for replacements; the same Arc repairs stopped
    /// listeners. An omitted UDP key is reserved until its asynchronous drain exits.
    pub async fn apply(&mut self, rules: &[Arc<Rule>]) -> io::Result<()> {
        self.retiring
            .retain(|_, retired| !retired.task.is_finished());
        if let Some(budget) = &mut self.udp_queues {
            budget.plan(rules, self.rt.udp_capacity);
        }
        let mut staged = Staged::new(self);
        for rule in rules {
            let path = self
                .rt
                .routes
                .get(&rule.tcp.rule_id)
                .map_or(&[][..], Vec::as_slice);
            staged.add(self, rule, path, false, Inherited::default())?;
        }
        self.publish(staged, |_, old, next| {
            next.is_none_or(|a| !Arc::ptr_eq(&a.rule, &old.rule))
                && next.unwrap_or(old).rule.cutoff == CutoffMode::ForceTerminate
        })
        .await;
        Ok(())
    }

    /// A wildcard/specific TCP rebind can conflict with the departing kernel
    /// listener even though the new view is unambiguous. Identify only failed
    /// rules overlapping a TCP key this publication actually takes down.
    fn handovers<'a>(
        &self,
        staged: &Staged,
        rules: &'a [Arc<Rule>],
        failures: &HashMap<Uuid, io::Error>,
    ) -> Vec<Handover<'a>> {
        if failures.is_empty() || staged.retain_active {
            return Vec::new();
        }
        let released: HashSet<_> = self
            .owners
            .keys()
            .filter(|key| key.1 == Protocol::Tcp && !staged.keys.wanted.contains(key))
            .map(|(addr, _)| (addr.is_ipv4(), addr.port()))
            .collect();
        if released.is_empty() {
            return Vec::new();
        }
        rules
            .iter()
            .filter(|r| {
                matches!(r.protocol, Protocol::Tcp | Protocol::TcpUdp)
                    && failures
                        .get(&r.tcp.rule_id)
                        .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse)
                    && r.ports.clone().any(|port| {
                        released.contains(&(r.listen_ip.to_canonical().is_ipv4(), port))
                    })
            })
            .map(|rule| Handover {
                rule,
                managed_pair: self
                    .active
                    .get(&rule.tcp.rule_id)
                    .and_then(rates::managed_pair)
                    .cloned(),
            })
            .collect()
    }

    /// One repair after the departing descriptors are closed. Seed the stage
    /// with every surviving handler: unrelated listeners and force cutoffs
    /// must not be republished or applied a second time.
    async fn finish_handovers<S: BuildHasher>(
        &mut self,
        retry: Vec<Handover<'_>>,
        routes: &HashMap<Uuid, Vec<ResolvedHop>, S>,
        failures: &mut HashMap<Uuid, io::Error>,
    ) {
        if retry.is_empty() {
            return;
        }
        let mut staged = Staged::new(self);
        for (&id, active) in &self.active {
            staged.keys.accept(&active.keys);
            staged.remember_sni(active);
            staged.next.insert(id, active.clone());
        }
        for Handover { rule, managed_pair } in retry {
            let id = rule.tcp.rule_id;
            let path = routes.get(&id).map_or(&[][..], Vec::as_slice);
            let inherited = Inherited {
                draining: self.view_sessions.get(&id).and_then(Weak::upgrade),
                handover_pair: managed_pair.as_ref(),
                pacing: None,
            };
            match staged.add(self, rule, path, false, inherited) {
                Ok(()) => {
                    failures.remove(&id);
                    if let Some(active) = staged.next.get(&id) {
                        self.view_sessions
                            .insert(id, Arc::downgrade(&active.sessions));
                    }
                }
                Err(error) => {
                    failures.insert(id, error);
                }
            }
        }
        self.publish(staged, |_, _, _| false).await;
    }

    /// Apply a verified recipient's complete ingress view, including this generation's
    /// immutable paths. A bad rule is omitted, never left serving stale authority.
    /// A previously serving unchanged rule wins a conflict with another rule.
    /// `force` denotes actual policy changes requiring an immediate TCP cutoff,
    /// including omissions. The publisher must already have verified epoch and revisions.
    pub async fn apply_verified_view<S: BuildHasher, T: BuildHasher>(
        &mut self,
        rules: &[Arc<Rule>],
        routes: &HashMap<Uuid, Vec<ResolvedHop>, S>,
        force: &HashSet<Uuid, T>,
    ) -> HashMap<Uuid, io::Error> {
        self.apply_verified_view_with_pacing(rules, routes, force, &HashMap::new())
            .await
    }

    /// `pacing` identifies the exact prior fully verified rule for each
    /// multiplexed UDP ingress whose signed policy changed only in byte rates
    /// or burst. Callers must compare all other fields, including extensions.
    pub async fn apply_verified_view_with_pacing<S: BuildHasher, T: BuildHasher, H: BuildHasher>(
        &mut self,
        rules: &[Arc<Rule>],
        routes: &HashMap<Uuid, Vec<ResolvedHop>, S>,
        force: &HashSet<Uuid, T>,
        pacing: &HashMap<Uuid, Arc<Rule>, H>,
    ) -> HashMap<Uuid, io::Error> {
        self.retiring
            .retain(|_, retired| !retired.task.is_finished());
        if let Some(budget) = &mut self.udp_queues {
            budget.plan(rules, self.rt.udp_capacity);
        }
        let mut staged = Staged::new(self);
        let mut failures = HashMap::new();
        let mut seen = HashSet::with_capacity(rules.len());
        let duplicates: HashSet<_> = rules
            .iter()
            .map(|r| r.tcp.rule_id)
            .filter(|id| !seen.insert(*id))
            .collect();
        let (mut unchanged, replacements): (Vec<_>, Vec<_>) = rules
            .iter()
            .partition(|r| self.serves(r) && !force.contains(&r.tcp.rule_id));
        if duplicates.is_empty() && force.is_empty() {
            self.reserve_unchanged(&mut staged, &mut unchanged, &replacements, routes);
        }
        for rule in unchanged.into_iter().chain(replacements) {
            let id = rule.tcp.rule_id;
            let path = routes.get(&id).map_or(&[][..], Vec::as_slice);
            let inherited = Inherited {
                draining: self.view_sessions.get(&id).and_then(Weak::upgrade),
                handover_pair: None,
                pacing: pacing.get(&id),
            };
            if duplicates.contains(&id) {
                failures.insert(id, invalid("duplicate rule identity"));
            } else if let Err(error) = staged.add(self, rule, path, force.contains(&id), inherited)
            {
                failures.insert(id, error);
            }
        }
        // Unlike the standalone API, recipient views carry signed cutoff across
        // periods where the rule has no listener. Never keep a TCP flow alive by
        // deleting the UUID under graceful drain and reusing it before hard cut.
        for retired in self.retiring.values() {
            if force.contains(&retired.owner)
                && let Some(stop) = &retired.stop
            {
                stop.cancel();
            }
        }
        for id in force {
            if let Some(signal) = self.view_sessions.remove(id).and_then(|w| w.upgrade()) {
                signal.cancel();
            }
        }
        if !staged.retain_active {
            self.view_sessions.retain(|_, weak| weak.strong_count() > 0);
        }
        for (&id, active) in &staged.next {
            self.view_sessions
                .insert(id, Arc::downgrade(&active.sessions));
        }
        let retry = self.handovers(&staged, rules, &failures);
        // Capture blockers before publication: a retiring task may finish
        // during the await (or a different owner may be withdrawn by this
        // same view). Continue to retry that verified intent once its
        // reservations are gone, never by inheriting the old socket.
        let mut deferred = self.deferred_udp_rebinds(&staged.keys.wanted, rules, &failures);
        self.publish(staged, |id, _, _| force.contains(&id)).await;
        self.finish_handovers(retry, routes, &mut failures).await;
        deferred.retain(|id, _| {
            failures
                .get(id)
                .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse)
        });
        self.deferred_udp_rebinds = deferred;
        if !failures.is_empty() {
            for rule in rules {
                if let Some(error) = failures.get(&rule.tcp.rule_id)
                    && let Some(metrics) = &rule.tcp.metrics
                {
                    metrics.note_failure(crate::ringlog::io_label(error, "apply"));
                }
            }
        }
        failures
    }
}

#[cfg(test)]
mod test_rates {
    use std::num::{NonZeroU64, NonZeroUsize};

    use relvo_proto::v1::{DnsPolicy, PortMapMode};
    use relvo_sys_io::PipePool;
    use relvo_transport::registry::TransportRegistry;
    use tokio::net::TcpListener;

    use super::*;
    use crate::TargetEndpoint;
    use crate::dns::DnsResolver;
    use crate::engine::Runtime;
    use crate::guard::GuardModule;
    use crate::tcp::TcpConfig;

    fn rule(id: Uuid, port: u16, version: u64, upload: u64, download: u64) -> Arc<Rule> {
        Arc::new(Rule {
            version,
            listen_ip: [127, 0, 0, 1].into(),
            ports: port..=port,
            mapping: PortMapMode::PortToPort,
            protocol: Protocol::Tcp,
            cutoff: CutoffMode::KeepExisting,
            hops: Vec::new(),
            target: TargetEndpoint {
                host: "198.18.0.1".to_owned(),
                port: 8443,
                dns_policy: DnsPolicy::System,
                weight: 1,
                allow_private_lan: true,
            },
            guard: Arc::new(GuardModule::default()),
            tcp: TcpConfig {
                rule_id: id,
                rate_up_bytes_per_sec: upload,
                rate_down_bytes_per_sec: download,
                ..TcpConfig::default()
            },
            udp_proxy: crate::udp::UdpProxyConfig::default(),
            udp_idle_override: None,
        })
    }

    fn test_manager() -> RuleManager {
        RuleManager::new(Runtime {
            local_node: Uuid::new_v4(),
            routes: HashMap::new(),
            transports: Arc::new(TransportRegistry::new()),
            dns: Arc::new(DnsResolver::new().unwrap()),
            pipes: Arc::new(PipePool::new(2, 65536)),
            udp_workers: NonZeroUsize::MIN,
            udp_capacity: NonZeroUsize::MIN,
            udp_idle_secs: NonZeroU64::MIN,
        })
    }

    async fn free_port() -> u16 {
        TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn wildcard(rule: &mut Arc<Rule>) {
        Arc::get_mut(rule).unwrap().listen_ip = std::net::Ipv4Addr::UNSPECIFIED.into();
    }

    #[tokio::test]
    async fn verified_add_preserves_existing_generation_and_reservations() {
        let mut manager = test_manager();
        let (routes, keep) = (HashMap::new(), HashSet::new());
        let id = Uuid::new_v4();
        let port = free_port().await;
        let live = rule(id, port, 1, 120, 240);
        manager.apply(std::slice::from_ref(&live)).await.unwrap();
        let sessions = manager.active[&id].sessions.clone();
        let rates = manager.active[&id].rates.clone().unwrap();
        let keys = manager.active[&id].keys.as_ptr();
        let extra = rule(Uuid::new_v4(), free_port().await, 1, 300, 400);
        let exact = rule(Uuid::new_v4(), port, 1, 1, 1);
        let mut overlapping = rule(Uuid::new_v4(), port, 1, 10, 20);
        wildcard(&mut overlapping);
        let failures = manager
            .apply_verified_view(
                &[
                    exact.clone(),
                    extra.clone(),
                    overlapping.clone(),
                    live.clone(),
                ],
                &routes,
                &keep,
            )
            .await;
        assert_eq!(failures.len(), 2);
        for conflict in [&exact, &overlapping] {
            assert_eq!(
                failures[&conflict.tcp.rule_id].kind(),
                io::ErrorKind::AddrInUse
            );
        }
        assert!(manager.serves(&live) && manager.serves(&extra));
        assert_eq!(manager.active[&id].keys.as_ptr(), keys);
        assert!(Arc::ptr_eq(&sessions, &manager.active[&id].sessions));
        assert!(Arc::ptr_eq(
            &rates,
            manager.active[&id].rates.as_ref().unwrap()
        ));
        assert_eq!(manager.listeners().count(), 2);
        // Dropping a previously standalone rule from a graceful view must
        // not lose the ability to cut off its draining sessions later.
        assert!(
            manager
                .apply_verified_view(&[extra], &routes, &keep)
                .await
                .is_empty()
        );
        assert!(!sessions.is_cancelled());
        assert!(
            manager
                .apply_verified_view(&[], &routes, &HashSet::from([id]))
                .await
                .is_empty()
        );
        assert!(sessions.is_cancelled());
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn verified_add_cannot_retain_a_duplicate_or_changed_signed_path() {
        let mut manager = test_manager();
        let id = Uuid::new_v4();
        let live = rule(id, free_port().await, 1, 0, 0);
        let keep = HashSet::new();
        manager.apply(std::slice::from_ref(&live)).await.unwrap();
        let other = rule(Uuid::new_v4(), free_port().await, 1, 0, 0);
        let routes = HashMap::from([(
            id,
            vec![ResolvedHop {
                hop_index: 0,
                node_id: Uuid::new_v4(),
                scheme: "tcp".into(),
                endpoint: "127.0.0.1:443".into(),
                via_endpoint: None,
                server_name: None,
                pinned_spki_sha256: None,
                tunnel_credential: None,
                grant: None,
                pro_extensions: HashMap::new(),
            }],
        )]);
        let failures = manager
            .apply_verified_view(&[live.clone(), other.clone()], &routes, &keep)
            .await;
        assert!(failures.contains_key(&id));
        assert!(!manager.serves(&live) && manager.serves(&other));
        // Duplicate IDs must not let a count match disguise a missing rule.
        assert!(
            manager
                .apply_verified_view(&[live.clone(), other.clone()], &HashMap::new(), &keep)
                .await
                .is_empty()
        );
        let failures = manager
            .apply_verified_view(&[live.clone(), live.clone()], &HashMap::new(), &keep)
            .await;
        assert!(failures.contains_key(&id));
        assert!(!manager.serves(&live) && !manager.serves(&other));
        assert_eq!(manager.listeners().count(), 0);
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn staged_rate_changes_require_a_successful_publication() {
        let (id, unrelated) = (Uuid::new_v4(), Uuid::new_v4());
        let mut manager = test_manager();
        let occupied = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let blocked = occupied.local_addr().unwrap().port();
        let available = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = available.local_addr().unwrap().port();
        drop(available);

        manager.apply(&[rule(id, port, 1, 100, 200)]).await.unwrap();
        let live = manager.active[&id].rates.clone().unwrap();
        let rates = || (live.upload.rate_for_test(), live.download.rate_for_test());
        let second = rule(id, port, 2, 0, 500);
        let failure = manager
            .apply(&[second.clone(), rule(unrelated, blocked, 2, 20, 30)])
            .await;
        assert_eq!(failure.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(manager.version(id), Some(1));
        assert_eq!(rates(), (100, 200));

        manager.apply(&[second]).await.unwrap();
        assert!(Arc::ptr_eq(
            manager.active[&id].rates.as_ref().unwrap(),
            &live
        ));
        assert_eq!(rates(), (0, 500));

        let mut rejected = rule(id, blocked, 3, 10, 20);
        let metrics = Arc::new(RuleMetrics::default());
        Arc::get_mut(&mut rejected).unwrap().tcp.metrics = Some(metrics.clone());
        let failures = manager
            .apply_verified_view(&[rejected], &HashMap::new(), &HashSet::new())
            .await;
        assert_eq!(failures[&id].kind(), io::ErrorKind::AddrInUse);
        let recent = metrics.recent_failures();
        assert_eq!(recent.len(), 1);
        assert!(recent[0].0 > 0);
        assert_eq!(recent[0].1, "address_in_use");
        assert_eq!(manager.version(id), None);
        assert_eq!(
            rates(),
            (0, 500),
            "the retired generation still owns its committed pair"
        );
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_handover_keeps_the_issued_rate_pair_in_both_directions() {
        let mut manager = test_manager();
        let id = Uuid::new_v4();
        let port = free_port().await;
        let routes = HashMap::new();
        let keep = HashSet::new();
        assert!(
            manager
                .apply_verified_view(&[rule(id, port, 1, 100, 200)], &routes, &keep)
                .await
                .is_empty()
        );
        let alive = manager.active[&id].sessions.clone();
        let old_pair = manager.active[&id].rates.clone().unwrap();
        let rates = || {
            (
                old_pair.upload.rate_for_test(),
                old_pair.download.rate_for_test(),
            )
        };

        let mut widened = rule(id, port, 2, 80, 160);
        wildcard(&mut widened);
        let mut initial_stage = Staged::new(&manager);
        assert_eq!(
            initial_stage
                .add(&manager, &widened, &[], false, Inherited::default())
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse,
            "the test must exercise the second-stage path, not ordinary publication",
        );
        assert_eq!(
            rates(),
            (100, 200),
            "the first failed bind did not touch the old pair"
        );
        assert!(
            manager
                .apply_verified_view(&[widened], &routes, &keep)
                .await
                .is_empty()
        );
        assert!(manager.listeners().any(|key| key.0.ip().is_unspecified()));
        assert!(Arc::ptr_eq(
            manager.active[&id].rates.as_ref().unwrap(),
            &old_pair
        ));
        assert!(Arc::ptr_eq(&manager.active[&id].sessions, &alive));
        assert!(!alive.is_cancelled());
        assert_eq!(rates(), (80, 160));

        let mut narrowed = rule(id, port, 3, 60, 120);
        Arc::get_mut(&mut narrowed).unwrap().cutoff = CutoffMode::ForceTerminate;
        assert!(
            manager
                .apply_verified_view(&[narrowed], &routes, &HashSet::from([id]))
                .await
                .is_empty()
        );
        assert!(manager.listeners().any(|key| key.0.ip().is_loopback()));
        assert!(Arc::ptr_eq(
            manager.active[&id].rates.as_ref().unwrap(),
            &old_pair
        ));
        assert!(!Arc::ptr_eq(&manager.active[&id].sessions, &alive));
        assert!(alive.is_cancelled());
        assert!(!manager.active[&id].sessions.is_cancelled());
        assert_eq!(rates(), (60, 120));
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn an_external_socket_can_block_handover_without_retuning_the_old_pair() {
        let mut manager = test_manager();
        let id = Uuid::new_v4();
        let port = free_port().await;
        let routes = HashMap::new();
        let keep = HashSet::new();
        let neighbor = TcpListener::bind((std::net::Ipv4Addr::new(127, 0, 0, 2), port))
            .await
            .unwrap();
        assert!(
            manager
                .apply_verified_view(&[rule(id, port, 1, 40, 80)], &routes, &keep)
                .await
                .is_empty()
        );
        let old_pair = manager.active[&id].rates.clone().unwrap();
        let old_session = manager.active[&id].sessions.clone();

        let mut widened = rule(id, port, 2, 15, 20);
        wildcard(&mut widened);
        let result = manager
            .apply_verified_view(&[widened], &routes, &keep)
            .await;
        assert_eq!(result[&id].kind(), io::ErrorKind::AddrInUse);
        assert!(
            manager.listeners().next().is_none(),
            "old listener was actually retired"
        );
        assert_eq!(neighbor.local_addr().unwrap().port(), port);
        assert_eq!(
            (
                old_pair.upload.rate_for_test(),
                old_pair.download.rate_for_test()
            ),
            (40, 80)
        );
        assert!(!old_session.is_cancelled());
        manager.shutdown().await;
    }

    #[tokio::test]
    async fn preset_rate_pair_remains_caller_owned_during_handover() {
        let mut manager = test_manager();
        let id = Uuid::new_v4();
        let port = free_port().await;
        let routes = HashMap::new();
        let keep = HashSet::new();
        let preset = Arc::new(RateBuckets::new(75, 125, 10));
        let mut first = rule(id, port, 1, 100, 200);
        Arc::get_mut(&mut first).unwrap().tcp.rate_buckets = Some(preset.clone());
        assert!(
            manager
                .apply_verified_view(&[first], &routes, &keep)
                .await
                .is_empty()
        );

        let mut retained = rule(id, port, 2, 88, 99);
        wildcard(&mut retained);
        Arc::get_mut(&mut retained).unwrap().tcp.rate_buckets = Some(preset.clone());
        assert!(
            manager
                .apply_verified_view(&[retained], &routes, &keep)
                .await
                .is_empty()
        );
        assert!(Arc::ptr_eq(
            manager.active[&id].rates.as_ref().unwrap(),
            &preset
        ));

        let mut owned = rule(id, port, 3, 50, 66);
        Arc::get_mut(&mut owned).unwrap().cutoff = CutoffMode::ForceTerminate;
        assert!(
            manager
                .apply_verified_view(&[owned], &routes, &HashSet::from([id]))
                .await
                .is_empty()
        );
        assert!(!Arc::ptr_eq(
            manager.active[&id].rates.as_ref().unwrap(),
            &preset
        ));
        assert_eq!(preset.upload.rate_for_test(), 75);
        assert_eq!(preset.download.rate_for_test(), 125);
        assert_eq!(
            manager.active[&id]
                .rates
                .as_ref()
                .unwrap()
                .upload
                .rate_for_test(),
            50
        );
        manager.shutdown().await;
    }
}
