//! Immutable per-generation verification. A retained grant budget is mutable
//! only for accounting and lease renewal after the view has been committed.
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use relvo_core::tunnel_server::GrantBudget;
use relvo_core::{CoreError, PeerGrantVerifier, VerifiedPeerGrant};
use relvo_crypto::Zeroizing;
use relvo_proto::SIGNED_GRANT_CAPABILITY;
use relvo_proto::v1::{RuleSpec, TunnelRole};
use relvo_transport::frame::{FLAG_HAS_GRANT, RvFrameHeader};
use uuid::Uuid;

use super::super::{GrantAuthorization, RuntimeConfig};
use crate::conn::now_unix;

const MAX_BUDGETS: usize = 16_384;
const MAX_PER_PREDECESSOR: usize = 4_096;

struct Account {
    rule: Uuid,
    terms: Terms,
    peers: HashSet<Uuid>,
    budget: Arc<GrantBudget>,
}

// Grant identity includes the signature. Reusing an ID with another payload
// cannot buy a fresh account, even if the original rule was briefly removed.
#[derive(PartialEq, Eq)]
struct Terms {
    id: Uuid,
    proof: Zeroizing<Vec<u8>>,
    bytes: u64,
    rate: u64,
    expiry: i64,
}

#[derive(Default)]
pub(in crate::runtime) struct Ledger {
    accounts: HashMap<Uuid, Account>,
    per_peer: HashMap<Uuid, usize>,
}

impl Ledger {
    pub(super) fn prune(&mut self) {
        let now = now_unix();
        self.accounts.retain(|_, entry| entry.terms.expiry > now);
        self.per_peer.clear();
        for peer in self.accounts.values().flat_map(|a| &a.peers) {
            *self.per_peer.entry(*peer).or_default() += 1;
        }
    }

    // Validate all additions before releasing any old memberships. A rejected
    // renewal must leave both the retained account and every peer count intact.
    fn replace_peers(
        counts: &mut HashMap<Uuid, usize>,
        previous: &HashSet<Uuid>,
        next: &HashSet<Uuid>,
    ) -> Result<(), &'static str> {
        if next
            .difference(previous)
            .any(|peer| counts.get(peer).copied().unwrap_or(0) >= MAX_PER_PREDECESSOR)
        {
            return Err("grant accounting capacity reached");
        }
        for peer in previous.difference(next) {
            if let Some(count) = counts.get_mut(peer) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(peer);
                }
            }
        }
        for peer in next.difference(previous) {
            *counts.entry(*peer).or_default() += 1;
        }
        Ok(())
    }

    fn account(
        &mut self,
        config: &RuntimeConfig,
        rule: Uuid,
        terms: Terms,
        peers: HashSet<Uuid>,
        deadline: i64,
    ) -> Result<Arc<GrantBudget>, &'static str> {
        if let Some(account) = self.accounts.get_mut(&terms.id) {
            if account.rule != rule || account.terms != terms {
                return Err("grant ID reissued with different terms or rule");
            }
            if account.peers != peers {
                Self::replace_peers(&mut self.per_peer, &account.peers, &peers)?;
                account.peers = peers;
            }
            return Ok(account.budget.clone());
        }
        if self.accounts.len() >= MAX_BUDGETS {
            return Err("grant accounting capacity reached");
        }
        Self::replace_peers(&mut self.per_peer, &HashSet::new(), &peers)?;
        let checkpoint = config
            .state_dir
            .join("grant-usage")
            .join(terms.id.to_string());
        let budget = Arc::new(
            GrantBudget::new(terms.bytes, terms.rate, deadline).with_checkpoint(checkpoint),
        );
        self.accounts.insert(
            terms.id,
            Account {
                rule,
                terms,
                peers,
                budget: budget.clone(),
            },
        );
        Ok(budget)
    }
}

struct Lease {
    id: Uuid,
    proof: Zeroizing<Vec<u8>>,
    auth: GrantAuthorization,
    budget: Option<Arc<GrantBudget>>,
}

#[derive(Default)]
pub(in crate::runtime) struct Grants {
    by_rule: HashMap<Uuid, Lease>,
    ids: HashSet<Uuid>,
    pub(in crate::runtime) ingress_deadline: Option<i64>,
}

impl Grants {
    pub(super) fn stage(
        &mut self,
        config: &RuntimeConfig,
        epoch: &str,
        rule: Uuid,
        spec: &RuleSpec,
        ledger: &mut Ledger,
    ) -> Result<(), &'static str> {
        if !config.known_extensions.contains(SIGNED_GRANT_CAPABILITY) {
            return Err("unsupported grant capability");
        }
        let factory = config
            .grant_factory
            .as_ref()
            .ok_or("missing grant verifier factory")?;
        let [hop] = spec.hops.as_slice() else {
            return Err("missing grant hop");
        };
        let id = hop
            .grant_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or("invalid grant ID")?;
        let proof = Zeroizing::new(hop.proof.clone().ok_or("missing grant proof")?);
        let assignment = spec
            .tunnel_assignment
            .as_ref()
            .ok_or("missing grant assignment")?;
        let auth = factory(epoch, config.node_id, spec)?;
        if auth.expires_at_unix <= now_unix()
            || auth.expires_at_unix > auth.grant_expires_at_unix
            || auth.max_bytes_total == 0
            || auth.rate_bps == 0
        {
            return Err("expired grant or invalid limits");
        }
        if !self.ids.insert(id) {
            return Err("grant reused across rules");
        }
        let budget = if assignment.role == i32::from(TunnelRole::Egress) {
            let terms = Terms {
                id,
                proof: proof.clone(),
                bytes: auth.max_bytes_total,
                rate: auth.rate_bps,
                expiry: auth.grant_expires_at_unix,
            };
            let peers = assignment
                .predecessor_node_ids
                .iter()
                .map(|p| Uuid::parse_str(p))
                .collect::<Result<_, _>>()
                .map_err(|_| "invalid grant predecessor")?;
            Some(ledger.account(config, rule, terms, peers, auth.expires_at_unix)?)
        } else {
            self.ingress_deadline = Some(
                self.ingress_deadline
                    .map_or(auth.expires_at_unix, |previous| {
                        previous.min(auth.expires_at_unix)
                    }),
            );
            None
        };
        self.by_rule.insert(
            rule,
            Lease {
                id,
                proof,
                auth,
                budget,
            },
        );
        Ok(())
    }

    pub(in crate::runtime) fn budgets(&self) -> HashMap<Uuid, Arc<GrantBudget>> {
        self.by_rule
            .values()
            .filter_map(|l| Some((l.id, l.budget.clone()?)))
            .collect()
    }

    pub(in crate::runtime) fn commit(&self) {
        for lease in self.by_rule.values() {
            if let Some(budget) = &lease.budget {
                budget.renew(lease.auth.expires_at_unix);
            }
        }
    }

    pub(in crate::runtime) fn continuous(&self, next: &Self, rule: Uuid) -> bool {
        let (Some(a), Some(b)) = (self.by_rule.get(&rule), next.by_rule.get(&rule)) else {
            return false;
        };
        a.id == b.id
            && a.proof == b.proof
            && a.auth.expires_at_unix > now_unix()
            && a.auth.grant_expires_at_unix == b.auth.grant_expires_at_unix
            && a.auth.max_bytes_total == b.auth.max_bytes_total
            && a.auth.rate_bps == b.auth.rate_bps
    }

    pub(super) fn live_ingress(
        &self,
        rule: Uuid,
        presentation: &relvo_core::types::HopGrant,
    ) -> bool {
        self.by_rule.get(&rule).is_some_and(|lease| {
            lease.budget.is_none()
                && lease.id == presentation.grant_id
                && lease.proof.as_slice() == presentation.proof.as_slice()
                && lease.auth.expires_at_unix > now_unix()
        })
    }

    pub(super) fn permits(&self, frame: &RvFrameHeader) -> bool {
        match (self.by_rule.get(&frame.rule_id), &frame.grant) {
            (None, None) => frame.flags == 0,
            (Some(lease), Some(grant)) => {
                frame.flags == FLAG_HAS_GRANT
                    && lease.budget.is_some()
                    && lease.auth.expires_at_unix > now_unix()
                    && grant.grant_id == lease.id
                    && grant.proof.as_slice() == lease.proof.as_slice()
            }
            _ => false,
        }
    }
}

impl PeerGrantVerifier for Grants {
    fn verify_grant<'s, 'p, 'f>(
        &'s self,
        grant_id: Uuid,
        proof: &'p [u8],
        rule: Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedPeerGrant, CoreError>> + Send + 'f>>
    where
        's: 'f,
        'p: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let denied =
                || CoreError::InvalidGrant("grant outside active signed authorization".into());
            let lease = self
                .by_rule
                .get(&rule)
                .filter(|l| {
                    l.budget.is_some()
                        && l.id == grant_id
                        && l.proof.as_slice() == proof
                        && l.auth.expires_at_unix > now_unix()
                })
                .ok_or_else(denied)?;
            let checked = lease
                .auth
                .verifier
                .verify_grant(grant_id, proof, rule)
                .await?;
            if checked.subject_rule_id != Some(rule)
                || checked.grant_id != grant_id
                || checked.max_speed_bps != Some(lease.auth.rate_bps)
                || checked.expires_at_unix != lease.auth.expires_at_unix
            {
                return Err(denied());
            }
            Ok(checked)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_memberships_change_atomically_without_replacing_the_budget() {
        let key = relvo_crypto::ed25519::generate_keypair().unwrap();
        let config = RuntimeConfig::new(Uuid::new_v4(), key.verifying_key(), std::env::temp_dir());
        let [rule, id, old, full, new] = std::array::from_fn(|_| Uuid::new_v4());
        let terms = || Terms {
            id,
            proof: Zeroizing::new(vec![9; 64]),
            bytes: 32,
            rate: 16,
            expiry: i64::MAX,
        };
        let mut ledger = Ledger::default();
        let budget = ledger
            .account(&config, rule, terms(), [old].into(), i64::MAX)
            .unwrap();
        ledger.per_peer.insert(full, MAX_PER_PREDECESSOR);
        assert!(
            ledger
                .account(&config, rule, terms(), [new, full].into(), i64::MAX)
                .is_err()
        );
        assert_eq!(ledger.accounts[&id].peers, [old].into());
        assert_eq!(
            ledger.per_peer,
            [(old, 1), (full, MAX_PER_PREDECESSOR)].into()
        );

        let renewed = ledger
            .account(&config, rule, terms(), [new].into(), i64::MAX)
            .unwrap();
        assert!(Arc::ptr_eq(&budget, &renewed));
        assert_eq!(
            ledger.per_peer,
            [(new, 1), (full, MAX_PER_PREDECESSOR)].into()
        );
        ledger.prune();
        assert_eq!(ledger.per_peer, [(new, 1)].into());
    }
}
