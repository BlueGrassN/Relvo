//! Signed identity, audience and lifetime checks for externally authorized routes.
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;

use relvo_core::tunnel_server::FlowPermit;
use relvo_core::{CoreError, PeerGrantVerifier, VerifiedPeerGrant};
use relvo_crypto::Zeroizing;
use relvo_proto::SIGNED_GRANT_CAPABILITY;
use relvo_proto::v1::{RuleSpec, TunnelRole};
use relvo_transport::frame::{FLAG_HAS_GRANT, FLAG_PROXY_PROTO, RvFrameHeader};
use uuid::Uuid;

use super::super::{GrantAuthorization, RuntimeConfig};
use crate::conn::now_unix;

struct Lease {
    id: Uuid,
    proof: Zeroizing<Vec<u8>>,
    auth: GrantAuthorization,
    receiver: bool,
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
        provider: &mut super::Provider,
    ) -> Result<(), &'static str> {
        if !config.known_extensions.contains(SIGNED_GRANT_CAPABILITY) {
            return Err("unsupported grant capability");
        }
        let provider = provider
            .as_deref_mut()
            .ok_or("missing grant verifier factory")?;
        let Some(hop) = spec.hops.first() else {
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
        if self.ids.contains(&id) {
            return Err("grant reused across rules");
        }
        let auth = provider.authorize(epoch, config.node_id, spec)?;
        if auth.expires_at_unix <= now_unix() {
            return Err("expired grant");
        }
        self.ids.insert(id);
        let receiver = matches!(
            TunnelRole::try_from(assignment.role),
            Ok(TunnelRole::Egress | TunnelRole::Relay)
        );
        if !receiver {
            self.ingress_deadline = Some(
                self.ingress_deadline
                    .map_or(auth.expires_at_unix, |previous| {
                        previous.min(auth.expires_at_unix)
                    }),
            );
        }
        self.by_rule.insert(
            rule,
            Lease {
                id,
                proof,
                auth,
                receiver,
            },
        );
        Ok(())
    }

    pub(in crate::runtime) fn commit(&self) {
        for lease in self.by_rule.values() {
            lease.auth.verifier.publish();
        }
    }

    pub(in crate::runtime) fn continuous(&self, next: &Self, rule: Uuid) -> bool {
        let (Some(a), Some(b)) = (self.by_rule.get(&rule), next.by_rule.get(&rule)) else {
            return false;
        };
        a.id == b.id
            && a.proof == b.proof
            && a.auth.expires_at_unix > now_unix()
            && a.receiver == b.receiver
            && a.auth
                .verifier
                .continuity()
                .is_some_and(|key| !key.is_empty() && Some(key) == b.auth.verifier.continuity())
    }

    pub(super) fn live_ingress(
        &self,
        rule: Uuid,
        presentation: &relvo_core::types::HopGrant,
    ) -> bool {
        self.by_rule.get(&rule).is_some_and(|lease| {
            !lease.receiver
                && lease.id == presentation.grant_id
                && lease.proof.as_slice() == presentation.proof.as_slice()
                && lease.auth.expires_at_unix > now_unix()
        })
    }

    pub(super) fn present(
        &self,
        rule: Uuid,
        grant: &mut relvo_core::types::HopGrant,
    ) -> Result<(), CoreError> {
        let lease = self
            .by_rule
            .get(&rule)
            .filter(|_| self.live_ingress(rule, grant))
            .ok_or_else(|| CoreError::InvalidGrant("inactive stream authorization".into()))?;
        grant.proof = lease.auth.verifier.present(&grant.proof)?;
        Ok(())
    }

    pub(super) fn permits(&self, frame: &RvFrameHeader, sends_proxy: bool) -> bool {
        match (self.by_rule.get(&frame.rule_id), &frame.grant) {
            (None, None) => frame.flags == if sends_proxy { FLAG_PROXY_PROTO } else { 0 },
            (Some(lease), Some(grant)) => {
                !sends_proxy
                    && frame.flags == FLAG_HAS_GRANT
                    && lease.receiver
                    && lease.auth.expires_at_unix > now_unix()
                    && grant.grant_id == lease.id
                    && lease
                        .auth
                        .verifier
                        .matches_presentation(&lease.proof, &grant.proof)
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
                    l.receiver
                        && l.id == grant_id
                        && l.auth.verifier.matches_presentation(&l.proof, proof)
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
                || checked.expires_at_unix != lease.auth.expires_at_unix
            {
                return Err(denied());
            }
            Ok(checked)
        })
    }

    fn open_flow(&self, checked: &VerifiedPeerGrant) -> Result<Box<dyn FlowPermit>, CoreError> {
        let lease = checked
            .subject_rule_id
            .and_then(|id| self.by_rule.get(&id))
            .filter(|lease| {
                lease.receiver
                    && lease.id == checked.grant_id
                    && lease.auth.expires_at_unix == checked.expires_at_unix
                    && checked.expires_at_unix > now_unix()
            })
            .ok_or_else(|| {
                CoreError::InvalidGrant("grant outside active signed authorization".into())
            })?;
        lease.auth.verifier.open_flow(checked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_transport::frame::{FLAG_REVERSE_DIR, FrameCmd};

    #[test]
    fn signed_rule_must_match_the_exact_proxy_flag() {
        let grants = Grants::default();
        for cmd in [FrameCmd::TcpConnect, FrameCmd::UdpMux] {
            let mut header = RvFrameHeader {
                flags: 0,
                hop_ttl: 1,
                rule_id: Uuid::new_v4(),
                cmd,
                plan: None,
                target: "example.org:443".into(),
                grant: None,
            };
            assert!(grants.permits(&header, false));
            assert!(!grants.permits(&header, true));
            header.flags = FLAG_PROXY_PROTO;
            assert!(grants.permits(&header, true));
            assert!(!grants.permits(&header, false));
            for extra in [FLAG_REVERSE_DIR, FLAG_HAS_GRANT, 0x80] {
                header.flags = FLAG_PROXY_PROTO | extra;
                assert!(!grants.permits(&header, true));
                assert!(!grants.permits(&header, false));
            }
        }
    }
}
