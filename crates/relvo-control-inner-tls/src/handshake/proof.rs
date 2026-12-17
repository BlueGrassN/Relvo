//! Four identity-only records on the actual completed inner TLS pair. It
//! cannot export a stream, signer, handshake binding or reusable identity.

mod binding;

use std::num::NonZeroU16;

use relvo_control_identity_material::{Digest, NodeId};
use relvo_crypto::ed25519::{SigningKey, VerifyingKey, sign, verify};
use relvo_public_identity_wire::{IdentityRecord, TranscriptBytes, check_challenge_distance};
use ring::rand::{SecureRandom, SystemRandom};

use super::{
    Failure,
    memory::{Flight, Pump, Queue, budget},
};
use crate::verify::{AgentVerifier, PanelVerifier};
use binding::{Endpoint, application_key, hash};

struct Challenges {
    na: [u8; 32],
    np: [u8; 32],
    ta: u64,
    tp: u64,
}

struct Hello {
    na: [u8; 32],
    ta: u64,
    node: NodeId,
}

struct AwaitAgent {
    transcript: TranscriptBytes,
    p: [u8; 64],
    agent_time: u64,
    node_key: VerifyingKey,
}

struct AwaitPanel {
    transcript: TranscriptBytes,
    p: [u8; 64],
    a: [u8; 64],
    panel_time: u64,
    panel_key: VerifyingKey,
}

// This metadata never leaves the local fixture. Nothing can use it to
// reach the TLS endpoints, application keys or any business component.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Side {
    Agent,
    Panel,
}

#[derive(Debug, Eq, PartialEq)]
struct Observation {
    case: &'static str,
    side: Side,
    transcript_hash: Digest,
}

#[derive(Default)]
struct Report {
    agent: Option<Observation>,
    panel: Option<Observation>,
    panel_final_failure: Option<Failure>,
    signed: [usize; 3],
    flushed: [usize; 4],
}

struct Agent<'a> {
    end: Endpoint<AgentVerifier>,
    key: &'a SigningKey,
    hello: Option<Hello>,
    awaiting: Option<AwaitPanel>,
}

struct Panel<'a> {
    end: Endpoint<PanelVerifier>,
    key: &'a SigningKey,
    awaiting: Option<AwaitAgent>,
    // Set only after the final application record AND local alert reach and
    // flush into the carrier. This says nothing about remote consumption.
    flushed: Option<(Digest, u64)>,
}

fn nonce() -> Result<[u8; 32], Failure> {
    let mut value = [0; 32];
    SystemRandom::new()
        .fill(&mut value)
        .map_err(|_| Failure::Random)?;
    if value == [0; 32] {
        return Err(Failure::Random);
    }
    Ok(value)
}

fn in_skew(peer: u64, local: u64) -> Result<(), Failure> {
    check_challenge_distance(peer, local).map_err(|_| Failure::Clock)
}

impl Agent<'_> {
    fn hello(&mut self) -> Result<IdentityRecord, Failure> {
        let checked = self.end.recheck()?;
        let na = nonce()?;
        let ta = checked.seconds;
        let node = checked.policy.node;
        self.hello = Some(Hello { na, ta, node });
        Ok(IdentityRecord::AgentHello { na, ta, node })
    }

    fn prove(
        &mut self,
        inbound: &mut Queue,
        report: &mut Report,
    ) -> Result<IdentityRecord, Failure> {
        let incoming = self.end.receive(inbound, Flight::Record)?;
        let IdentityRecord::PanelProof { np, tp, p } = incoming else {
            return Err(Failure::Order);
        };
        let hello = self.hello.take().ok_or(Failure::Order)?;
        let checked = self.end.recheck()?;
        in_skew(tp, checked.seconds)?;
        let leaves = checked.leaf_facts()?;
        let panel_key = application_key(&checked.policy.view.panel_key)?;
        let challenges = Challenges {
            na: hello.na,
            np,
            ta: hello.ta,
            tp,
        };
        let transcript = leaves.encode(&self.end, hello.node, &challenges)?;
        let input = transcript
            .panel_proof_input()
            .map_err(|_| Failure::Format)?;
        verify(&panel_key, input.as_bytes(), &p).map_err(|_| Failure::Proof)?;

        // The proof was verified on this connection and against this endpoint's
        // own transcript. Check the TLS-node/application key binding and
        // current admission again immediately before using the signing key.
        leaves.require_node_key(self.key)?;
        let input = transcript
            .agent_proof_input(&p)
            .map_err(|_| Failure::Format)?;
        in_skew(tp, self.end.recheck()?.seconds)?;
        budget(self.end.deadline)?;
        let a = sign(self.key, input.as_bytes());
        report.signed[1] += 1;
        self.awaiting = Some(AwaitPanel {
            transcript,
            p,
            a,
            panel_time: tp,
            panel_key,
        });
        Ok(IdentityRecord::NodeProof { a })
    }

    fn confirm(&mut self, inbound: &mut Queue, case: &'static str) -> Result<Observation, Failure> {
        // The final-flight parser must see an authenticated close_notify and
        // drain all plaintext through its exact record boundary.
        let incoming = self.end.receive(inbound, Flight::Final)?;
        let IdentityRecord::IdentityResult { r } = incoming else {
            return Err(Failure::Order);
        };
        let awaiting = self.awaiting.take().ok_or(Failure::Order)?;
        let input = awaiting
            .transcript
            .identity_result_input(&awaiting.p, &awaiting.a)
            .map_err(|_| Failure::Format)?;
        verify(&awaiting.panel_key, input.as_bytes(), &r).map_err(|_| Failure::Proof)?;
        let transcript_hash = hash(awaiting.transcript.as_bytes());
        in_skew(awaiting.panel_time, self.end.recheck()?.seconds)?;
        budget(self.end.deadline)?;
        Ok(Observation {
            case,
            side: Side::Agent,
            transcript_hash,
        })
    }
}

impl Panel<'_> {
    fn prove(
        &mut self,
        inbound: &mut Queue,
        report: &mut Report,
    ) -> Result<IdentityRecord, Failure> {
        let incoming = self.end.receive(inbound, Flight::Record)?;
        let IdentityRecord::AgentHello { na, ta, node } = incoming else {
            return Err(Failure::Order);
        };
        let checked = self.end.recheck()?;
        in_skew(ta, checked.seconds)?;
        let leaves = checked.leaf_facts()?;
        let registration = checked.registration(&leaves)?;
        if node != registration.node
            || self.key.verifying_key().to_bytes() != checked.policy.view.panel_key
        {
            return Err(Failure::Material);
        }
        let node_key = application_key(&registration.key)?;
        let np = nonce()?;
        let tp = checked.seconds;
        let challenges = Challenges { na, np, ta, tp };
        let transcript = leaves.encode(&self.end, registration.node, &challenges)?;
        let input = transcript
            .panel_proof_input()
            .map_err(|_| Failure::Format)?;
        in_skew(ta, self.end.recheck()?.seconds)?;
        budget(self.end.deadline)?;
        let p = sign(self.key, input.as_bytes());
        report.signed[0] += 1;
        self.awaiting = Some(AwaitAgent {
            transcript,
            p,
            agent_time: ta,
            node_key,
        });
        Ok(IdentityRecord::PanelProof { np, tp, p })
    }

    fn result(&mut self, carrier: &mut Pump, report: &mut Report) -> Result<(), Failure> {
        let incoming = self.end.receive(&mut carrier.to_panel, Flight::Final)?;
        let IdentityRecord::NodeProof { a } = incoming else {
            return Err(Failure::Order);
        };
        let awaiting = self.awaiting.take().ok_or(Failure::Order)?;
        let input = awaiting
            .transcript
            .agent_proof_input(&awaiting.p)
            .map_err(|_| Failure::Format)?;
        verify(&awaiting.node_key, input.as_bytes(), &a).map_err(|_| Failure::Proof)?;

        let input = awaiting
            .transcript
            .identity_result_input(&awaiting.p, &a)
            .map_err(|_| Failure::Format)?;
        in_skew(awaiting.agent_time, self.end.recheck()?.seconds)?;
        budget(self.end.deadline)?;
        let r = sign(self.key, input.as_bytes());
        report.signed[2] += 1;
        self.end.send(
            &mut carrier.to_agent,
            &IdentityRecord::IdentityResult { r },
            Flight::Final,
        )?;
        report.flushed[3] += 1;
        self.flushed = Some((hash(awaiting.transcript.as_bytes()), awaiting.agent_time));
        Ok(())
    }

    fn confirm(&mut self, case: &'static str) -> Result<Observation, Failure> {
        let (transcript_hash, agent_time) = self.flushed.take().ok_or(Failure::Order)?;
        in_skew(agent_time, self.end.recheck()?.seconds)?;
        budget(self.end.deadline)?;
        Ok(Observation {
            case,
            side: Side::Panel,
            transcript_hash,
        })
    }
}

#[derive(Clone, Copy)]
enum Step {
    AgentHello,
    PanelProof,
    AgentProof,
    PanelResult,
    PanelObserve,
    AgentObserve,
}

#[derive(Debug, Eq, PartialEq)]
enum Progress {
    Pending,
    Ended,
}

struct Local<'a> {
    port: NonZeroU16,
    key: &'a SigningKey,
}

struct Live<'a> {
    case: &'static str,
    next: Step,
    agent: Agent<'a>,
    panel: Option<Panel<'a>>,
    carrier: Pump,
}

struct Exchange<'a> {
    live: Option<Live<'a>>,
    report: Report,
}

impl Exchange<'_> {
    fn advance(&mut self) -> Result<Progress, Failure> {
        // Fatal errors and normal completion both consume the exchange.
        // Neither can take back an already recorded local observation.
        let mut live = self.live.take().ok_or(Failure::Order)?;
        match live.next {
            Step::AgentHello => {
                let record = live.agent.hello()?;
                live.agent
                    .end
                    .send(&mut live.carrier.to_panel, &record, Flight::Record)?;
                self.report.flushed[0] += 1;
                live.next = Step::PanelProof;
            }
            Step::PanelProof => {
                let panel = live.panel.as_mut().ok_or(Failure::Order)?;
                let record = panel.prove(&mut live.carrier.to_panel, &mut self.report)?;
                panel
                    .end
                    .send(&mut live.carrier.to_agent, &record, Flight::Record)?;
                self.report.flushed[1] += 1;
                live.next = Step::AgentProof;
            }
            Step::AgentProof => {
                let record = live
                    .agent
                    .prove(&mut live.carrier.to_agent, &mut self.report)?;
                live.agent
                    .end
                    .send(&mut live.carrier.to_panel, &record, Flight::Final)?;
                self.report.flushed[2] += 1;
                live.next = Step::PanelResult;
            }
            Step::PanelResult => {
                live.panel
                    .as_mut()
                    .ok_or(Failure::Order)?
                    .result(&mut live.carrier, &mut self.report)?;
                live.next = Step::PanelObserve;
            }
            Step::PanelObserve => {
                // The carrier already has the full, flushed flight. Drop the
                // Panel endpoint here regardless of its final local result.
                // Its private check cannot retract or grant Agent's observation.
                let mut panel = live.panel.take().ok_or(Failure::Order)?;
                match panel.confirm(live.case) {
                    Ok(observation) => self.report.panel = Some(observation),
                    Err(failure) => self.report.panel_final_failure = Some(failure),
                }
                live.next = Step::AgentObserve;
            }
            Step::AgentObserve => {
                self.report.agent =
                    Some(live.agent.confirm(&mut live.carrier.to_agent, live.case)?);
                return Ok(Progress::Ended);
            }
        }
        self.live = Some(live);
        Ok(Progress::Pending)
    }
}

#[cfg(test)]
#[path = "../../tests/inner_tls/proof.rs"]
mod tests;
