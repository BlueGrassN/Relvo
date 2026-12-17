//! Bounded to one exact signed input + compiled rule per live ingress.
//! Only the panel-generated row revision is not a semantic rule change.
use relvo_core::ResolvedHop;
use relvo_core::engine::Rule;
use relvo_core::guard::GuardOccupancy;
use relvo_proto::v1::RuleSpec;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use uuid::Uuid;

struct Entry {
    spec: RuleSpec,
    compiled: (Arc<Rule>, Vec<ResolvedHop>),
}

#[derive(Default)]
pub struct RuleCache {
    epoch: Option<String>,
    entries: HashMap<Uuid, Entry>,
    occupancy: HashMap<Uuid, Weak<GuardOccupancy>>,
}

impl RuleCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn enter_epoch(&mut self, epoch: &str) {
        if self.epoch.as_deref() != Some(epoch) {
            self.entries.clear();
            self.occupancy.clear();
            self.epoch = Some(epoch.to_owned());
        }
    }

    /// Do not keep a retired rule allocated. A live handler or its permit
    /// keeps the entire occupancy ledger alive across removal/re-addition.
    pub(super) fn occupancy_for(&mut self, id: Uuid) -> Arc<GuardOccupancy> {
        if let Some(ledger) = self.occupancy.get(&id).and_then(Weak::upgrade) {
            return ledger;
        }
        let ledger = Arc::new(GuardOccupancy::default());
        self.occupancy.insert(id, Arc::downgrade(&ledger));
        ledger
    }

    pub(super) fn get(
        &mut self,
        id: Uuid,
        spec: &RuleSpec,
        bind_ip: Option<std::net::IpAddr>,
    ) -> Option<&(Arc<Rule>, Vec<ResolvedHop>)> {
        let entry = self.entries.get_mut(&id)?;
        copy_revision(&mut entry.spec, spec);
        // Generated whole-message equality includes maps regardless of wire ordering,
        // role, user, cutoff, credential, target, guard and any future policy field.
        (&entry.spec == spec && entry.compiled.0.tcp.direct_options.bind_ip == bind_ip)
            .then_some(&entry.compiled)
    }

    pub(super) fn insert(
        &mut self,
        id: Uuid,
        spec: &RuleSpec,
        compiled: (Arc<Rule>, Vec<ResolvedHop>),
    ) {
        self.entries.insert(
            id,
            Entry {
                spec: spec.clone(),
                compiled,
            },
        );
    }

    pub(super) fn retain(&mut self, keep: &HashSet<Uuid>) {
        self.entries.retain(|id, _| keep.contains(id));
        self.occupancy.retain(|_, ledger| ledger.strong_count() > 0);
    }
}

/// A validated grant lease refresh only changes its opaque envelope. The
/// engine path still contains the exact proof, grant ID and signed policy.
/// Rejected grants are excluded before the cache is consulted.
pub(in crate::runtime) fn copy_revision(a: &mut RuleSpec, b: &RuleSpec) {
    use relvo_proto::SIGNED_GRANT_CAPABILITY;
    a.version = b.version;
    if let Some(old) = a.pro_extensions.get_mut(SIGNED_GRANT_CAPABILITY)
        && let Some(new) = b.pro_extensions.get(SIGNED_GRANT_CAPABILITY)
    {
        old.clone_from(new);
    }
}
