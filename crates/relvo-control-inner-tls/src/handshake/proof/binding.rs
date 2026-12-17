//! Project each endpoint's own checked local material and authenticated TLS
//! leaves into B1's canonical encoding. The projection is not a trust check.

use std::{num::NonZeroU16, sync::Arc, time::Instant};

use relvo_control_identity_material::{Digest, LeafRole, NodeId, RegistrationRow, Serial};
use relvo_crypto::{
    ed25519::{SigningKey, VerifyingKey, public_key_to_pem},
    pinning::spki_sha256,
};
use relvo_public_identity_wire::{
    IdentityRecord, InnerExporterMaterial, TranscriptBytes, TranscriptMaterial,
};
use ring::digest::{SHA256, digest};
use rustls::{
    Connection,
    pki_types::{CertificateDer, SubjectPublicKeyInfoDer, UnixTime, pem::PemObject},
    time_provider::TimeProvider,
};
use zeroize::Zeroizing;

use super::{Agent, Challenges, Exchange, Failure, Live, Local, Panel, Report, Step, budget};
use crate::handshake::{
    Clock, FullPair, Pair,
    memory::{Flight, Pump, Queue, receive, send},
};
use crate::{
    material::{AgentPolicy, PanelPolicy, View},
    verify::{AgentVerifier, PanelVerifier},
};

pub(super) struct Endpoint<V> {
    pub(super) tls: Connection,
    pub(super) verifier: Arc<V>,
    pub(super) clock: Arc<Clock>,
    pub(super) binding: Zeroizing<[u8; 32]>,
    pub(super) public_port: NonZeroU16,
    pub(super) deadline: Instant,
}

impl<V> Endpoint<V> {
    pub(super) fn receive(
        &mut self,
        inbound: &mut Queue,
        flight: Flight,
    ) -> Result<IdentityRecord, Failure> {
        receive(&mut self.tls, inbound, flight, self.deadline)
    }

    pub(super) fn send(
        &mut self,
        outbound: &mut Queue,
        record: &IdentityRecord,
        flight: Flight,
    ) -> Result<(), Failure> {
        send(&mut self.tls, outbound, record, flight, self.deadline)
    }

    fn now(&self) -> Result<UnixTime, Failure> {
        budget(self.deadline)?;
        self.clock
            .current_time()
            .filter(|t| t.as_secs() > 0)
            .ok_or(Failure::Clock)
    }
}

pub(super) struct Checked<'a, P> {
    pub(super) policy: &'a P,
    service: &'a CertificateDer<'static>,
    node: &'a CertificateDer<'static>,
    pub(super) seconds: u64,
}

impl Endpoint<AgentVerifier> {
    pub(super) fn recheck(&self) -> Result<Checked<'_, AgentPolicy>, Failure> {
        let now = self.now()?;
        let (policy, node) = self.verifier.frozen_inputs();
        let Some([service]) = self.tls.peer_certificates() else {
            return Err(Failure::Material);
        };
        self.verifier
            .check_actual(std::slice::from_ref(service), now)
            .map_err(|_| Failure::Material)?;
        Ok(Checked {
            policy,
            service,
            node,
            seconds: now.as_secs(),
        })
    }
}

impl Endpoint<PanelVerifier> {
    pub(super) fn recheck(&self) -> Result<Checked<'_, PanelPolicy>, Failure> {
        let now = self.now()?;
        let (policy, service) = self.verifier.frozen_inputs();
        let Some([node]) = self.tls.peer_certificates() else {
            return Err(Failure::Material);
        };
        self.verifier
            .check_actual(std::slice::from_ref(node), now)
            .map_err(|_| Failure::Material)?;
        Ok(Checked {
            policy,
            service,
            node,
            seconds: now.as_secs(),
        })
    }
}

pub(super) fn hash(input: &[u8]) -> Digest {
    let mut result = [0; 32];
    result.copy_from_slice(digest(&SHA256, input).as_ref());
    result
}

pub(super) fn application_key(raw: &[u8; 32]) -> Result<VerifyingKey, Failure> {
    VerifyingKey::from_bytes(raw)
        .ok()
        .filter(|key| !key.is_weak())
        .ok_or(Failure::Material)
}

pub(super) struct LeafFacts<'a> {
    view: &'a View,
    service_leaf: Digest,
    service_spki: Digest,
    node_leaf: Digest,
    node_spki: Digest,
    serial: Serial,
}

impl<'a> LeafFacts<'a> {
    fn checked<P>(checked: &Checked<'a, P>, view: &'a View) -> Result<Self, Failure> {
        let node_leaf = hash(checked.node);
        // B2 read the *actual* DER serial (exactly 20 positive bytes), checked
        // that its unique inventory row binds this role and DER hash, and
        // rejected all duplicate hashes. Reverse that already verified mapping
        // in the very same immutable view, with no second X.509 parser.
        let mut inventory = view
            .inventory
            .iter()
            .filter(|row| row.role == LeafRole::Node && row.der_hash == node_leaf);
        let row = inventory.next().ok_or(Failure::Material)?;
        if inventory.next().is_some() {
            return Err(Failure::Material);
        }
        Ok(Self {
            view,
            service_leaf: hash(checked.service),
            service_spki: spki_sha256(checked.service).map_err(|_| Failure::Material)?,
            node_leaf,
            node_spki: spki_sha256(checked.node).map_err(|_| Failure::Material)?,
            serial: row.serial,
        })
    }

    pub(super) fn encode<V>(
        &self,
        endpoint: &Endpoint<V>,
        node: NodeId,
        challenges: &Challenges,
    ) -> Result<TranscriptBytes, Failure> {
        TranscriptMaterial {
            public_port: endpoint.public_port,
            epoch: self.view.baseline.epoch,
            panel_id: hash(&self.view.panel_key),
            node,
            issuer: hash(&self.view.root),
            service_leaf: self.service_leaf,
            service_spki: self.service_spki,
            node_leaf: self.node_leaf,
            node_spki: self.node_spki,
            node_serial: self.serial,
            crl_version: self.view.crl.version,
            crl_sig_hash: hash(&self.view.crl.signature),
            na: challenges.na,
            np: challenges.np,
            ta: challenges.ta,
            tp: challenges.tp,
            inner_exporter: InnerExporterMaterial::from_unverified_bytes(*endpoint.binding),
        }
        .encode()
        .map_err(|_| Failure::Format)
    }

    pub(super) fn require_node_key(&self, key: &SigningKey) -> Result<(), Failure> {
        // Derive SPKI from the application key's *public* component using the
        // existing Ed25519 and rustls encoders, not a hand-written ASN.1 form.
        let pem = public_key_to_pem(&key.verifying_key()).map_err(|_| Failure::Material)?;
        let spki = SubjectPublicKeyInfoDer::from_pem_slice(pem.as_bytes())
            .map_err(|_| Failure::Material)?;
        if hash(spki.as_ref()) != self.node_spki {
            return Err(Failure::Material);
        }
        Ok(())
    }
}

impl<'a> Checked<'a, AgentPolicy> {
    pub(super) fn leaf_facts(&self) -> Result<LeafFacts<'a>, Failure> {
        LeafFacts::checked(self, &self.policy.view)
    }
}

impl<'a> Checked<'a, PanelPolicy> {
    pub(super) fn leaf_facts(&self) -> Result<LeafFacts<'a>, Failure> {
        LeafFacts::checked(self, &self.policy.view)
    }

    pub(super) fn registration(&self, leaves: &LeafFacts<'_>) -> Result<RegistrationRow, Failure> {
        // B2 already checked this exact issuance and its role, validity, SPKI,
        // registry key and eligibility. No field in AgentHello picks a row.
        let directory = &self.policy.directory;
        let issuance = directory
            .issuances
            .iter()
            .find(|row| row.serial == leaves.serial && row.der_hash == leaves.node_leaf)
            .ok_or(Failure::Material)?;
        directory
            .registrations
            .iter()
            .find(|row| row.node == issuance.node)
            .copied()
            .ok_or(Failure::Material)
    }
}

impl<'a> Exchange<'a> {
    pub(super) fn begin(
        case: &'static str,
        mut pair: Pair,
        agent: &Local<'a>,
        panel: &Local<'a>,
        split_delivery: bool,
    ) -> Result<Self, Failure> {
        let mut carrier = Pump::default();
        carrier.to_agent.tiny_chunks = split_delivery;
        carrier.to_panel.tiny_chunks = split_delivery;
        carrier.drive(&mut pair)?;
        // Do not re-create either connection or reset the carrier after this
        // completed-handshake gate. In memory the two starts coincide; both
        // endpoints carry that original, never reset, cumulative deadline.
        let FullPair {
            pair,
            agent_binding,
            panel_binding,
        } = pair.into_full()?;
        let checks = pair.checks;
        let agent = Agent {
            end: Endpoint {
                tls: pair.agent,
                verifier: checks.agent,
                clock: checks.agent_clock,
                binding: agent_binding,
                public_port: agent.port,
                deadline: checks.deadline,
            },
            key: agent.key,
            hello: None,
            awaiting: None,
        };
        let panel = Panel {
            end: Endpoint {
                tls: pair.panel,
                verifier: checks.panel,
                clock: checks.panel_clock,
                binding: panel_binding,
                public_port: panel.port,
                deadline: checks.deadline,
            },
            key: panel.key,
            awaiting: None,
            flushed: None,
        };
        Ok(Self {
            live: Some(Live {
                case,
                next: Step::AgentHello,
                agent,
                panel: Some(panel),
                carrier,
            }),
            report: Report::default(),
        })
    }
}
