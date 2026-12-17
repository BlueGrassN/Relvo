//! Immutable, locally preset material. No values below are parsed from a
//! peer's declarations. Reborrow this owned snapshot for B2; do not extend a
//! borrow to 'static, leak a per-attempt view or replace it between checks.

use std::sync::Arc;

use relvo_control_identity_material::{
    AgentMaterial, Baseline, CandidateLeaves, Digest, EligibilityRow, IssuanceRow, LeafRow,
    LocalClock, LocalInputs, LocalTrust, MaterialError, NodeId, PanelMaterial, PanelRecords,
    PublicKey, RegistrationRow, SignedCrl,
};
use rustls::pki_types::{CertificateDer, UnixTime};

#[derive(Clone)]
pub(super) struct CrlObject {
    pub epoch: &'static str,
    pub version: u64,
    pub issued_at: i64,
    pub serials: Vec<String>,
    pub signature: [u8; 64],
}

#[derive(Clone)]
pub(super) struct View {
    pub baseline: Baseline<'static>,
    pub root: CertificateDer<'static>,
    pub panel_key: PublicKey,
    pub leaf_binding: Baseline<'static>,
    pub inventory: Vec<LeafRow>,
    pub crl: CrlObject,
}

impl View {
    fn inputs(&self) -> LocalInputs<'_> {
        LocalInputs {
            trust: LocalTrust {
                baseline: self.baseline,
                issuer_der: &self.root,
                panel_key: self.panel_key,
            },
            crl: SignedCrl {
                epoch: self.crl.epoch,
                version: self.crl.version,
                issued_at: self.crl.issued_at,
                serials: &self.crl.serials,
                signature: &self.crl.signature,
            },
            leaf_binding: self.leaf_binding,
            leaves: &self.inventory,
        }
    }
}

#[derive(Clone)]
pub(super) struct AgentPolicy {
    pub view: Arc<View>,
    pub node: NodeId,
    pub pin: Digest,
}

impl AgentPolicy {
    pub fn check(
        &self,
        selected_node: &CertificateDer<'_>,
        peer_service: &[CertificateDer<'_>],
        clock: &mut LocalClock,
        now: UnixTime,
    ) -> Result<(), MaterialError> {
        AgentMaterial::new(&self.view.inputs(), self.node, self.pin)?.check(
            CandidateLeaves {
                service: peer_service,
                node: std::slice::from_ref(selected_node),
            },
            clock,
            i64::try_from(now.as_secs()).ok(),
        )
    }
}

#[derive(Clone)]
pub(super) struct NodeDirectory {
    pub binding: Baseline<'static>,
    pub issuances: Vec<IssuanceRow>,
    pub registrations: Vec<RegistrationRow>,
    pub eligibility: Vec<EligibilityRow>,
}

#[derive(Clone)]
pub(super) struct PanelPolicy {
    pub view: Arc<View>,
    pub directory: Arc<NodeDirectory>,
}

impl PanelPolicy {
    pub fn check(
        &self,
        selected_service: &CertificateDer<'_>,
        peer_node: &[CertificateDer<'_>],
        clock: &mut LocalClock,
        now: UnixTime,
    ) -> Result<(), MaterialError> {
        let dir = &self.directory;
        PanelMaterial::new(
            &self.view.inputs(),
            PanelRecords {
                binding: dir.binding,
                issuances: &dir.issuances,
                registrations: &dir.registrations,
                eligibility: &dir.eligibility,
            },
        )?
        .check(
            CandidateLeaves {
                service: std::slice::from_ref(selected_service),
                node: peer_node,
            },
            clock,
            i64::try_from(now.as_secs()).ok(),
        )
    }
}
