//! A certificate handover is a pull operation. An authenticated nudge
//! merely schedules a poll. Only a signed reply to our own current poll
//! can mutate the trust store, and only after a durable write do we report it.
use super::{State, now_unix};
use crate::conn::make_envelope;
use crate::enroll::renew;
use relvo_crypto::ed25519;
use relvo_proto::v1::{CaRotation, control_envelope::Payload};
use sha2::{Digest, Sha256};

impl State {
    pub(super) fn poll_rotation_on_sync(&mut self) {
        if self.rotation_request.is_none() {
            self.poll_rotation();
        }
    }

    pub(super) fn poll_rotation(&mut self) {
        if !self.link.is_connected() || self.cert_inflight.is_some() {
            return;
        }
        let epoch = self.resume.cluster_epoch();
        if epoch.is_empty() {
            return;
        }
        let (leaf, trust) = self.identity.credentials();
        let report = CaRotation {
            node_id: self.identity.node_id_string(),
            cluster_epoch: epoch,
            trust_sha256: Sha256::digest(trust.as_bytes()).to_vec(),
            leaf_der: leaf.certificate_der().to_vec(),
            ..Default::default()
        };
        let message = make_envelope(Payload::CaRotation(report), "", "", now_unix());
        let id = message.msg_id.clone();
        if self.late_sink.try_send(message) {
            self.rotation_request = Some(id);
        }
    }

    pub(super) fn on_rotation(&mut self, reply_to: &str, change: &CaRotation) {
        if reply_to.is_empty() && change == &CaRotation::default() {
            self.poll_rotation();
            return;
        }
        if self.rotation_request.as_deref() != Some(reply_to)
            || change.request_id != reply_to
            || change.cluster_epoch != self.resume.cluster_epoch()
            || change.node_id != self.identity.node_id_string()
            || !change.leaf_der.is_empty()
            || change.trust_sha256
                != Sha256::digest(self.identity.ca_bundle_pem().as_bytes()).to_vec()
            || change.ca_bundle_pem.len() > 64 * 1024
            || !self.link.is_connected()
        {
            return;
        }
        let Some(key) = *self
            .adopted_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        else {
            return;
        };
        let Ok(signature) = change.panel_signature.as_slice().try_into() else {
            return;
        };
        if ed25519::verify(&key, &change.signed_bytes(), signature).is_err() {
            tracing::warn!("unsigned CA handover rejected");
            return;
        }
        self.rotation_request = None;
        let result = match &change.renewal {
            Some(next) if next.ca_bundle_pem == change.ca_bundle_pem => {
                renew::apply_response(&self.identity, next, &self.agent_config, &self.base_dir)
            }
            Some(_) => return,
            None => renew::apply_trust(
                &self.identity,
                &change.ca_bundle_pem,
                &self.agent_config,
                &self.base_dir,
            ),
        };
        match result {
            Ok(()) => {
                tracing::info!("CA handover installed, confirming current identity");
                self.poll_rotation();
            }
            Err(error) => tracing::warn!(%error, "CA handover rejected; keeping previous identity"),
        }
    }
}
