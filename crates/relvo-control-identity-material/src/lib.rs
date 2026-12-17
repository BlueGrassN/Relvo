#![forbid(unsafe_code)]
//! Stage B local material checks, without a transport, private keys, or I/O.
//! Candidate certificates are inputs, not evidence of TLS selection or
//! possession. Success creates no authenticated identity, session, or grant.

mod authority;
mod leaf;

use authority::{Authority, PanelIndex};
use ring::digest::{SHA256, digest};
use rustls::pki_types::CertificateDer;

pub type Digest = [u8; 32];
pub type Serial = [u8; 20];
pub type NodeId = [u8; 16];
pub type PublicKey = [u8; 32];

pub const SERVICE_NAME: &str = "panel.control.relvo.invalid";

/// Redacted local failure categories. None is a wire response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaterialError {
    Clock,
    Window,
    Anchor,
    ChainShape,
    Chain,
    Certificate,
    CertificateRole,
    ServicePin,
    View,
    LeafInventory,
    RevocationObject,
    RevocationSignature,
    Revoked,
    Issuance,
    Registration,
    Eligibility,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Window {
    pub from: i64,
    pub until: i64,
}

impl Window {
    fn is_ordered(self) -> bool {
        self.from < self.until
    }

    fn contains(self, now: i64) -> bool {
        self.from <= now && now < self.until
    }
}

/// Independently fixed per side. In particular, the signature hash is not
/// inferred from the current CRL; it names exactly which object is expected.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Baseline<'a> {
    pub panel_id: Digest,
    pub epoch: &'a str,
    pub issuer_der_hash: Digest,
    pub version: u64,
    pub crl_signature_hash: Digest,
    pub window: Window,
}

#[derive(Clone, Copy)]
pub struct LocalTrust<'a> {
    pub baseline: Baseline<'a>,
    pub issuer_der: &'a [u8],
    pub panel_key: PublicKey,
}

/// The existing epoch-bound CRL object, not a new wire or storage format.
#[derive(Clone, Copy)]
pub struct SignedCrl<'a> {
    pub epoch: &'a str,
    pub version: u64,
    pub issued_at: i64,
    pub serials: &'a [String],
    pub signature: &'a [u8],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum LeafRole {
    Service,
    Node,
}

#[derive(Clone, Copy)]
pub struct LeafRow {
    pub serial: Serial,
    pub role: LeafRole,
    pub der_hash: Digest,
}

#[derive(Clone, Copy)]
pub struct LocalInputs<'a> {
    pub trust: LocalTrust<'a>,
    pub crl: SignedCrl<'a>,
    // All inventory serials are interpreted only in this pre-provisioned view.
    pub leaf_binding: Baseline<'a>,
    pub leaves: &'a [LeafRow],
}

/// Row in the scope defined by `PanelRecords::binding`, not keyed by UUID alone.
#[derive(Clone, Copy)]
pub struct IssuanceRow {
    pub serial: Serial,
    pub node: NodeId,
    pub der_hash: Digest,
    pub spki_hash: Digest,
    pub validity: Window,
}

#[derive(Clone, Copy)]
pub struct RegistrationRow {
    pub node: NodeId,
    pub key: PublicKey,
}

#[derive(Clone, Copy)]
pub struct EligibilityRow {
    pub node: NodeId,
    pub key: PublicKey,
    pub allow_public_control_identity: bool,
    pub disabled: bool,
    pub validity: Window,
}

#[derive(Clone, Copy)]
pub struct PanelRecords<'a> {
    pub binding: Baseline<'a>,
    pub issuances: &'a [IssuanceRow],
    pub registrations: &'a [RegistrationRow],
    pub eligibility: &'a [EligibilityRow],
}

/// Exactly one certificate per side is required, with no intermediate list.
#[derive(Clone, Copy)]
pub struct CandidateLeaves<'a> {
    pub service: &'a [CertificateDer<'a>],
    pub node: &'a [CertificateDer<'a>],
}

/// Per-attempt check of trusted local wall-clock samples. Callers must supply
/// only local values and discard the attempt on any failed material check.
#[derive(Default)]
pub struct LocalClock {
    last: Option<i64>,
    failed: bool,
}

impl LocalClock {
    fn read(&mut self, now: Option<i64>) -> Result<i64, MaterialError> {
        let Some(now) =
            now.filter(|&now| !self.failed && now >= 0 && self.last.is_none_or(|last| now >= last))
        else {
            self.failed = true;
            return Err(MaterialError::Clock);
        };
        self.last = Some(now);
        Ok(now)
    }
}

/// Agent-side locked local material. It does not have Panel registration data.
pub struct AgentMaterial<'a> {
    authority: Authority<'a>,
    assigned_node: NodeId,
    service_pin: Digest,
}

impl<'a> AgentMaterial<'a> {
    pub fn new(
        inputs: &LocalInputs<'a>,
        assigned_node: NodeId,
        service_pin: Digest,
    ) -> Result<Self, MaterialError> {
        if assigned_node == [0; 16] {
            return Err(MaterialError::CertificateRole);
        }
        if service_pin == [0; 32] {
            return Err(MaterialError::ServicePin);
        }
        Ok(Self {
            authority: Authority::new(inputs)?,
            assigned_node,
            service_pin,
        })
    }

    pub fn check(
        &self,
        leaves: CandidateLeaves<'_>,
        clock: &mut LocalClock,
        now: Option<i64>,
    ) -> Result<(), MaterialError> {
        let checked = self.authority.check(leaves, clock.read(now)?)?;
        if checked.service.spki_hash != self.service_pin {
            return Err(MaterialError::ServicePin);
        }
        checked.node.require_node_assignment(self.assigned_node)
    }
}

/// Panel-side locked local material. No node claim is accepted from a peer.
pub struct PanelMaterial<'a> {
    authority: Authority<'a>,
    nodes: PanelIndex,
}

impl<'a> PanelMaterial<'a> {
    pub fn new(inputs: &LocalInputs<'a>, records: PanelRecords<'_>) -> Result<Self, MaterialError> {
        let authority = Authority::new(inputs)?;
        let nodes = PanelIndex::new(records, &authority)?;
        Ok(Self { authority, nodes })
    }

    pub fn check(
        &self,
        leaves: CandidateLeaves<'_>,
        clock: &mut LocalClock,
        now: Option<i64>,
    ) -> Result<(), MaterialError> {
        let now = clock.read(now)?;
        let checked = self.authority.check(leaves, now)?;
        self.nodes.check(&checked.node, now)
    }
}

fn full_hash(bytes: &[u8]) -> Digest {
    let mut result = [0; 32];
    result.copy_from_slice(digest(&SHA256, bytes).as_ref());
    result
}

fn is_stage_b_serial(serial: &Serial) -> bool {
    (1..=0x7f).contains(&serial[0])
}
