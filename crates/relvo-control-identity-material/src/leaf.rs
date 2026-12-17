use std::{sync::Arc, time::Duration};

use ed25519_dalek::pkcs8::{
    DecodePublicKey,
    spki::der::{Decode, asn1::BitStringRef},
};
use relvo_crypto::{
    ca::{certificate_validity_unix, node_dns_name},
    ed25519::VerifyingKey,
    pinning::spki_sha256,
    provisioned::verify_assigned_node_der,
};
use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use x509_parser::{
    oid_registry::{
        OID_SIG_ED25519, OID_X509_EXT_BASIC_CONSTRAINTS, OID_X509_EXT_EXTENDED_KEY_USAGE,
        OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_ALT_NAME, Oid,
    },
    prelude::{
        BasicConstraints, FromDer, GeneralName, SubjectAlternativeName, X509Certificate,
        parse_x509_certificate,
    },
};

use super::{
    CandidateLeaves, Digest, MaterialError, NodeId, PublicKey, SERVICE_NAME, Serial, Window,
    full_hash, is_stage_b_serial,
};

pub(super) struct Issuer {
    server: Arc<WebPkiServerVerifier>,
    client: Arc<dyn ClientCertVerifier>,
    anchor_validity: Window,
}

impl Issuer {
    pub(super) fn new(der: &[u8], pinned: Digest) -> Result<Self, MaterialError> {
        if full_hash(der) != pinned {
            return Err(MaterialError::Anchor);
        }
        let anchor = parse(der).map_err(|_| MaterialError::Anchor)?;
        let ca = constraints(&anchor).map_err(|_| MaterialError::Anchor)?;
        let usage = key_usage(&anchor).map_err(|_| MaterialError::Anchor)?;
        if !ca.is_some_and(|bc| bc.ca)
            || anchor.issuer().as_raw() != anchor.subject().as_raw()
            || usage.is_some_and(|bits| !bits.bits().nth(5).unwrap_or(false))
        {
            return Err(MaterialError::Anchor);
        }
        let anchor_validity = validity(&anchor);
        if !anchor_validity.is_ordered() {
            return Err(MaterialError::Anchor);
        }

        // Trust only this pre-provisioned DER; there is no system store or
        // alternative anchor even if the same issuer name/key appears elsewhere.
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(der))
            .map_err(|_| MaterialError::Anchor)?;
        let roots = Arc::new(roots);
        #[expect(deprecated, reason = "Relvo uses the ring provider exclusively")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server =
            WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
                .build()
                .map_err(|_| MaterialError::Anchor)?;
        let client = WebPkiClientVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|_| MaterialError::Anchor)?;
        Ok(Self {
            server,
            client,
            anchor_validity,
        })
    }

    pub(super) fn check<'a>(
        &self,
        leaves: CandidateLeaves<'a>,
        now: i64,
        panel_key: PublicKey,
    ) -> Result<CheckedLeaves<'a>, MaterialError> {
        let ([service], [node]) = (leaves.service, leaves.node) else {
            return Err(MaterialError::ChainShape);
        };
        if !self.anchor_validity.contains(now) {
            return Err(MaterialError::Window);
        }
        let now_secs = u64::try_from(now).map_err(|_| MaterialError::Clock)?;
        let at = UnixTime::since_unix_epoch(Duration::from_secs(now_secs));
        let name =
            ServerName::try_from(SERVICE_NAME).map_err(|_| MaterialError::CertificateRole)?;
        self.server
            .verify_server_cert(service, &[], &name, &[], at)
            .map_err(|_| MaterialError::Chain)?;
        self.client
            .verify_client_cert(node, &[], at)
            .map_err(|_| MaterialError::Chain)?;

        let service = Leaf::new(service, now)?;
        let node = Leaf::new(node, now)?;
        service.require_service()?;
        let node_key = node.require_client()?;
        if service.spki_hash == node.spki_hash
            || service
                .ed25519
                .is_some_and(|key| key == panel_key || key == node_key)
        {
            return Err(MaterialError::CertificateRole);
        }
        Ok(CheckedLeaves { service, node })
    }
}

pub(super) struct CheckedLeaves<'a> {
    pub(super) service: Leaf<'a>,
    pub(super) node: Leaf<'a>,
}

pub(super) struct Leaf<'a> {
    cert: X509Certificate<'a>,
    der: &'a [u8],
    pub(super) der_hash: Digest,
    pub(super) spki_hash: Digest,
    pub(super) serial: Serial,
    pub(super) validity: Window,
    pub(super) ed25519: Option<PublicKey>,
}

impl<'a> Leaf<'a> {
    fn new(certificate: &'a CertificateDer<'a>, now: i64) -> Result<Self, MaterialError> {
        let der = certificate.as_ref();
        let cert = parse(der)?;
        let serial: Serial = cert
            .raw_serial()
            .try_into()
            .map_err(|_| MaterialError::CertificateRole)?;
        if !is_stage_b_serial(&serial)
            || constraints(&cert)?.is_some_and(|bc| bc.ca || bc.path_len_constraint.is_some())
            || key_usage(&cert)?.is_none_or(|bits| {
                !bits.bits().next().unwrap_or(false) || bits.bits().nth(5).unwrap_or(false)
            })
        {
            return Err(MaterialError::CertificateRole);
        }
        let (from, until) =
            certificate_validity_unix(certificate).map_err(|_| MaterialError::Certificate)?;
        let validity = Window { from, until };
        if !validity.contains(now) {
            return Err(MaterialError::Window);
        }
        let ed25519 = if cert.public_key().algorithm.algorithm == OID_SIG_ED25519 {
            let key = VerifyingKey::from_public_key_der(cert.public_key().raw)
                .map_err(|_| MaterialError::CertificateRole)?;
            if key.is_weak() {
                return Err(MaterialError::CertificateRole);
            }
            Some(key.to_bytes())
        } else {
            None
        };
        let spki_hash = spki_sha256(der).map_err(|_| MaterialError::Certificate)?;
        Ok(Self {
            cert,
            der,
            der_hash: full_hash(der),
            spki_hash,
            serial,
            validity,
            ed25519,
        })
    }

    fn require_service(&self) -> Result<(), MaterialError> {
        // Exact DER encoding of SEQUENCE { id-kp-serverAuth }; the general
        // X.509 EKU decoder folds repeat OIDs and so cannot establish "only".
        const SERVER_AUTH_ONLY: &[u8] = b"\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01";
        let eku = extension(&self.cert, &OID_X509_EXT_EXTENDED_KEY_USAGE)?;
        let names = sans(&self.cert)?;
        if eku != Some(SERVER_AUTH_ONLY)
            || !matches!(
                names.general_names.as_slice(),
                [GeneralName::DNSName(SERVICE_NAME)]
            )
        {
            return Err(MaterialError::CertificateRole);
        }
        Ok(())
    }

    fn require_client(&self) -> Result<PublicKey, MaterialError> {
        // The node certificate also terminates authenticated data-plane
        // tunnels. Require exactly the two EKUs emitted by the node CA.
        // An EKU sequence carries a set of purposes. Order is immaterial.
        const SERVER_CLIENT: &[u8] = b"\x30\x14\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02";
        const CLIENT_SERVER: &[u8] = b"\x30\x14\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01";
        let eku = extension(&self.cert, &OID_X509_EXT_EXTENDED_KEY_USAGE)?;
        if !matches!(eku, Some(SERVER_CLIENT | CLIENT_SERVER)) {
            return Err(MaterialError::CertificateRole);
        }
        self.ed25519.ok_or(MaterialError::CertificateRole)
    }

    pub(super) fn require_node_assignment(&self, node: NodeId) -> Result<(), MaterialError> {
        verify_assigned_node_der(self.der, node).map_err(|_| MaterialError::CertificateRole)?;
        let assigned_name = node_dns_name(node);
        if !sans(&self.cert)?
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::DNSName(dns) if *dns == assigned_name.as_str()))
        {
            return Err(MaterialError::CertificateRole);
        }
        Ok(())
    }
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, MaterialError> {
    let (remaining, cert) = parse_x509_certificate(der).map_err(|_| MaterialError::Certificate)?;
    if !remaining.is_empty()
        || cert.extensions_map().is_err()
        || cert
            .extensions()
            .iter()
            .any(|ext| ext.parsed_extension().error().is_some())
    {
        return Err(MaterialError::Certificate);
    }
    Ok(cert)
}

fn validity(cert: &X509Certificate<'_>) -> Window {
    Window {
        from: cert.validity().not_before.timestamp(),
        until: cert.validity().not_after.timestamp(),
    }
}

fn extension<'a>(
    cert: &X509Certificate<'a>,
    oid: &Oid<'_>,
) -> Result<Option<&'a [u8]>, MaterialError> {
    cert.get_extension_unique(oid)
        .map(|ext| ext.map(|ext| ext.value))
        .map_err(|_| MaterialError::Certificate)
}

fn constraints(cert: &X509Certificate<'_>) -> Result<Option<BasicConstraints>, MaterialError> {
    extension(cert, &OID_X509_EXT_BASIC_CONSTRAINTS)?
        .map(|der| {
            let (remaining, value) =
                BasicConstraints::from_der(der).map_err(|_| MaterialError::Certificate)?;
            if !remaining.is_empty() {
                return Err(MaterialError::Certificate);
            }
            Ok(value)
        })
        .transpose()
}

fn key_usage<'a>(cert: &X509Certificate<'a>) -> Result<Option<BitStringRef<'a>>, MaterialError> {
    extension(cert, &OID_X509_EXT_KEY_USAGE)?
        .map(|der| {
            let bits = BitStringRef::from_der(der).map_err(|_| MaterialError::Certificate)?;
            // DER named bit lists cannot carry trailing zero bits.
            if !(1..=9).contains(&bits.bit_len())
                || bits.raw_bytes().last().map(|b| b.trailing_zeros())
                    != Some(bits.unused_bits().into())
            {
                return Err(MaterialError::Certificate);
            }
            Ok(bits)
        })
        .transpose()
}

fn sans<'a>(cert: &X509Certificate<'a>) -> Result<SubjectAlternativeName<'a>, MaterialError> {
    let der =
        extension(cert, &OID_X509_EXT_SUBJECT_ALT_NAME)?.ok_or(MaterialError::CertificateRole)?;
    let (remaining, san) =
        SubjectAlternativeName::from_der(der).map_err(|_| MaterialError::Certificate)?;
    if !remaining.is_empty() {
        return Err(MaterialError::Certificate);
    }
    Ok(san)
}
