use std::sync::Arc;

use relvo_crypto::{pinning::verify_spki_pin, provisioned::verify_assigned_node_der};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use uuid::Uuid;

use super::Pin;

/// All endpoint-specific checks that must also partition client session tickets.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(super) struct PeerChecks {
    pub(super) expected_node: Option<Uuid>,
    pub(super) pin: Option<Pin>,
}

#[derive(Debug)]
pub(super) struct PeerVerifier {
    pub(super) base: Arc<dyn ServerCertVerifier>,
    pub(super) checks: PeerChecks,
}

impl ServerCertVerifier for PeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verified = self.base.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if let Some(pin) = &self.checks.pin {
            verify_spki_pin(end_entity.as_ref(), pin)
                .map_err(|error| Error::General(error.to_string()))?;
        }
        if let Some(node) = self.checks.expected_node {
            verify_assigned_node_der(end_entity.as_ref(), *node.as_bytes())
                .map_err(|error| Error::General(error.to_string()))?;
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.base.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.base.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.base.supported_verify_schemes()
    }
}

/// Extract the authenticated node identity from a peer certificate chain: the
/// first leaf SAN dNSName of the form `<32 hex>.node.relvo.internal` (the name
/// Relvo issuers assign to a node, see `node_dns_name`). Returns `None` when
/// the chain or leaf is missing, malformed, or carries no such SAN. This is
/// best-effort identity reporting only; it never relaxes certificate, pin, or
/// assignment verification performed by the handshake.
pub(crate) fn peer_node_id_from_chain(chain: Option<&[CertificateDer<'_>]>) -> Option<Uuid> {
    let leaf = chain?.first()?;
    peer_node_id_from_leaf(leaf.as_ref())
}

pub(crate) fn peer_node_id_from_leaf(der: &[u8]) -> Option<Uuid> {
    let (tag, certificate, _) = read_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = read_tlv(certificate)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    while !rest.is_empty() {
        let (tag, content, tail) = read_tlv(rest)?;
        rest = tail;
        if tag == 0xA3 {
            let (tag, extensions, _) = read_tlv(content)?;
            if tag != 0x30 {
                return None;
            }
            return san_node_id(extensions);
        }
    }
    None
}

fn san_node_id(extensions: &[u8]) -> Option<Uuid> {
    let mut rest = extensions;
    while !rest.is_empty() {
        let (tag, extension, tail) = read_tlv(rest)?;
        rest = tail;
        if tag != 0x30 {
            continue;
        }
        let (tag, oid, mut fields) = read_tlv(extension)?;
        // OID 2.5.29.17 (subjectAltName), encoded as 55 1D 11.
        if tag != 0x06 || oid != [0x55, 0x1D, 0x11] {
            continue;
        }
        while !fields.is_empty() {
            let (tag, value, tail) = read_tlv(fields)?;
            fields = tail;
            if tag == 0x04 {
                let (tag, names, _) = read_tlv(value)?;
                if tag != 0x30 {
                    return None;
                }
                return first_node_dns(names);
            }
        }
        return None;
    }
    None
}

fn first_node_dns(names: &[u8]) -> Option<Uuid> {
    let mut rest = names;
    while !rest.is_empty() {
        let (tag, content, tail) = read_tlv(rest)?;
        rest = tail;
        // Context-specific [2] primitive: dNSName IA5String.
        if tag == 0x82
            && let Ok(name) = std::str::from_utf8(content)
            && let Some(node) = node_id_from_dns(name)
        {
            return Some(node);
        }
    }
    None
}

fn node_id_from_dns(name: &str) -> Option<Uuid> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let hex = name.strip_suffix(".node.relvo.internal")?;
    let hex = hex.as_bytes();
    if hex.len() != 32 {
        return None;
    }
    let mut node = [0_u8; 16];
    for (index, byte) in node.iter_mut().enumerate() {
        let high = hex_value(*hex.get(index * 2)?)?;
        let low = hex_value(*hex.get(index * 2 + 1)?)?;
        *byte = (high << 4) | low;
    }
    Some(Uuid::from_bytes(node))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Read one DER TLV element, returning `(tag, content, rest)`. Only
/// single-byte tags occur on the certificate path walked above; anything
/// else (including indefinite or oversized lengths) fails closed to `None`.
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, rest) = input.split_first()?;
    if tag & 0x1F == 0x1F {
        return None;
    }
    let (length_byte, rest) = rest.split_first()?;
    let (length, rest) = if length_byte & 0x80 == 0 {
        (usize::from(*length_byte), rest)
    } else {
        let count = usize::from(length_byte & 0x7F);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut length = 0_usize;
        for byte in rest.get(..count)? {
            length = (length << 8) | usize::from(*byte);
        }
        (length, rest.get(count..)?)
    };
    let content = rest.get(..length)?;
    Some((*tag, content, rest.get(length..)?))
}

/// Assignment checks for a *completed*, mutually authenticated private TLS
/// handshake. The caller must already have checked the CA, CRL, validity,
/// handshake signatures and server name. These checks do not establish trust
/// in an arbitrary certificate supplied outside that handshake.
#[derive(Clone, Copy, Default)]
pub struct AssignedPeer(PeerChecks);

impl AssignedPeer {
    /// Capture endpoint restrictions without retaining credentials or metadata.
    pub fn for_endpoint(target: &crate::TunnelEndpoint) -> Result<Self, crate::TransportError> {
        if target.auth_credential.is_some() || target.via_endpoint.is_some() {
            return Err(crate::TransportError::Auth(
                "private certificate transport requires a direct certificate-only endpoint".into(),
            ));
        }
        Ok(Self(PeerChecks {
            expected_node: target.server_name.as_deref().and_then(node_id_from_dns),
            pin: super::parse_pin(target)?,
        }))
    }

    /// Restrict subsequent connections in one logical session to the same
    /// assigned node while retaining the original endpoint pin.
    pub fn bind(self, node: Uuid) -> Result<Self, crate::TransportError> {
        if node.is_nil()
            || self
                .0
                .expected_node
                .is_some_and(|expected| expected != node)
        {
            return Err(crate::TransportError::Auth(
                "peer node assignment mismatch".into(),
            ));
        }
        Ok(Self(PeerChecks {
            expected_node: Some(node),
            ..self.0
        }))
    }

    /// Require agreement between the node SAN, the unique leaf subject
    /// assignment and any expected endpoint node. A DNS alias cannot confer
    /// another node's authority.
    pub fn verify(
        self,
        authenticated_chain: Option<&[CertificateDer<'_>]>,
    ) -> Result<Uuid, crate::TransportError> {
        let leaf = authenticated_chain
            .and_then(|chain| chain.first())
            .ok_or_else(|| crate::TransportError::Auth("missing peer certificate".into()))?;
        let node = peer_node_id_from_leaf(leaf).ok_or_else(|| {
            crate::TransportError::Auth("peer certificate lacks a node SAN".into())
        })?;
        self.bind(node)?;
        verify_assigned_node_der(leaf, *node.as_bytes())
            .map_err(|_| crate::TransportError::Auth("invalid peer node assignment".into()))?;
        if let Some(pin) = self.0.pin {
            verify_spki_pin(leaf, &pin)
                .map_err(|_| crate::TransportError::Auth("peer certificate pin mismatch".into()))?;
        }
        Ok(node)
    }
}
