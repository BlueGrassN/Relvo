use std::num::NonZeroU16;

use crate::{FormatError, INNER_SERVICE_NAME, SUBPROTOCOL, check_challenge};

/// The 32 bytes used for C, not a certificate, TLS handle or authenticity
/// claim. The future adapter must obtain them after the current complete
/// inner TLS handshake using RFC 9266's label and an explicitly empty context.
pub struct InnerExporterMaterial([u8; 32]);

impl InnerExporterMaterial {
    pub const LABEL: &'static [u8] = b"EXPORTER-Channel-Binding";
    pub const CONTEXT: &'static [u8] = b"";

    #[must_use]
    pub const fn from_unverified_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Inputs to encoding T. None of the fingerprints, challenges, times, claims
/// or exporter bytes are authenticated by this type. A later endpoint must
/// independently derive them from its own trusted material and completed
/// inner TLS connection; no peer record contains these trust bindings.
pub struct TranscriptMaterial<'a> {
    /// Only the numeric port varies in the contract's canonical public URL.
    pub public_port: NonZeroU16,
    pub epoch: &'a str,
    /// SHA-256 of the preset Panel application's raw Ed25519 public key.
    pub panel_id: [u8; 32],
    pub node: [u8; 16],
    pub issuer: [u8; 32],
    pub service_leaf: [u8; 32],
    pub service_spki: [u8; 32],
    pub node_leaf: [u8; 32],
    pub node_spki: [u8; 32],
    pub node_serial: [u8; 20],
    pub crl_version: u64,
    /// SHA-256 of the precise 64-byte CRL signature, not of its encoding.
    pub crl_sig_hash: [u8; 32],
    pub na: [u8; 32],
    pub np: [u8; 32],
    pub ta: u64,
    pub tp: u64,
    /// Material only. In a later endpoint this must come from the authenticated
    /// inner connection, never from the outer connection or a peer record.
    pub inner_exporter: InnerExporterMaterial,
}

/// Canonically encoded T. Contains the raw exporter and challenges; do not log.
pub struct TranscriptBytes(Vec<u8>);

/// Domain-separated unsigned bytes. No private key, signature or verifier.
pub struct SigningInput(Vec<u8>);

fn length_prefix(out: &mut Vec<u8>, value: &[u8]) -> Result<(), FormatError> {
    let len = u16::try_from(value.len()).map_err(|_| FormatError::Length)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

impl TranscriptMaterial<'_> {
    /// Checks only fixed-format constraints and pairwise challenge inequality.
    /// Does not check the source, age, eligibility or revocation of any input.
    pub fn encode(&self) -> Result<TranscriptBytes, FormatError> {
        if !(1..=64).contains(&self.epoch.len())
            || !self
                .epoch
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || self.node == [0; 16]
            || !(1..=0x7f).contains(&self.node_serial[0])
            || self.crl_version == 0
            || self.na == self.np
        {
            return Err(FormatError::InvalidValue);
        }
        check_challenge(&self.na, self.ta)?;
        check_challenge(&self.np, self.tp)?;

        let endpoint = format!(
            "wss://control.relvo.invalid:{}/control/public",
            self.public_port
        );
        let mut out = Vec::new();
        for part in [SUBPROTOCOL, "agent", "panel", &endpoint, INNER_SERVICE_NAME] {
            length_prefix(&mut out, part.as_bytes())?;
        }
        out.extend_from_slice(&self.panel_id);
        length_prefix(&mut out, self.epoch.as_bytes())?;
        out.extend_from_slice(&self.node);
        for digest in [
            &self.issuer,
            &self.service_leaf,
            &self.service_spki,
            &self.node_leaf,
            &self.node_spki,
        ] {
            out.extend_from_slice(digest);
        }
        out.extend_from_slice(&self.node_serial);
        out.extend_from_slice(&self.crl_version.to_be_bytes());
        for digest in [&self.crl_sig_hash, &self.na, &self.np] {
            out.extend_from_slice(digest);
        }
        out.extend_from_slice(&self.ta.to_be_bytes());
        out.extend_from_slice(&self.tp.to_be_bytes());
        out.extend_from_slice(&self.inner_exporter.0);
        Ok(TranscriptBytes(out))
    }
}

impl TranscriptBytes {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// L(D + "/panel-proof") || T
    pub fn panel_proof_input(&self) -> Result<SigningInput, FormatError> {
        self.with_domain("/panel-proof", &[])
    }

    /// L(D + "/agent-proof") || T || p. The supplied p remains unverified.
    pub fn agent_proof_input(&self, panel_proof: &[u8; 64]) -> Result<SigningInput, FormatError> {
        self.with_domain("/agent-proof", &[panel_proof])
    }

    /// L(D + "/identity-only") || T || p || a. Construction has no authority.
    pub fn identity_result_input(
        &self,
        panel_proof: &[u8; 64],
        node_proof: &[u8; 64],
    ) -> Result<SigningInput, FormatError> {
        self.with_domain("/identity-only", &[panel_proof, node_proof])
    }

    fn with_domain(
        &self,
        suffix: &'static str,
        tail: &[&[u8; 64]],
    ) -> Result<SigningInput, FormatError> {
        let domain = format!("{SUBPROTOCOL}{suffix}");
        let mut out = Vec::with_capacity(2 + domain.len() + self.0.len() + 64 * tail.len());
        length_prefix(&mut out, domain.as_bytes())?;
        out.extend_from_slice(&self.0);
        for field in tail {
            out.extend_from_slice(*field);
        }
        Ok(SigningInput(out))
    }
}

impl SigningInput {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
