//! The rustls verification callbacks. Each instance is constructed for one
//! connection only. Resolving the single local credential proves neither
//! transmission nor possession. Only the normal TLS 1.3 verifier produces a
//! signature-verification token; rustls itself verifies Finished afterward.

use std::{
    fmt,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use relvo_control_identity_material::{LocalClock, SERVICE_NAME};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    SignatureAlgorithm, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::{CertifiedKey, Signer, SigningKey},
    time_provider::TimeProvider,
};

use crate::{
    handshake::Clock,
    material::{AgentPolicy, PanelPolicy},
};

fn reject() -> Error {
    Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}

fn single_root(der: &CertificateDer<'_>) -> Result<Arc<RootCertStore>, Error> {
    let mut store = RootCertStore::empty();
    store.add(der.clone())?;
    Ok(Arc::new(store))
}

#[derive(Default)]
struct Attempt {
    clock: Mutex<LocalClock>,
    signed_peer: OnceLock<CertificateDer<'static>>,
}

pub(super) struct AgentVerifier {
    standard: Arc<WebPkiServerVerifier>,
    material: AgentPolicy,
    selected_node: CertificateDer<'static>,
    attempt: Attempt,
    client_flight_used: AtomicBool,
}

impl fmt::Debug for AgentVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentVerifier")
    }
}

impl AgentVerifier {
    pub fn new(
        material: AgentPolicy,
        selected_node: CertificateDer<'static>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, Error> {
        let standard = WebPkiServerVerifier::builder_with_provider(
            single_root(&material.view.root)?,
            provider,
        )
        .build()
        .map_err(|_| reject())?;
        Ok(Self {
            standard,
            material,
            selected_node,
            attempt: Attempt::default(),
            client_flight_used: AtomicBool::new(false),
        })
    }

    // Only locally frozen public material, never a signer. Used by the
    // paired completion check and the later same-crate transcript builder.
    pub fn frozen_inputs(&self) -> (&AgentPolicy, &CertificateDer<'static>) {
        (&self.material, &self.selected_node)
    }

    fn before_client_signature(&self, clock: &Clock) -> Result<(), Error> {
        // Unlike resolver/algorithm selection, this is the actual TLS signing
        // point after rustls verified the server Finished. A delayed final
        // fragment must not release the client flight after local expiry.
        if self.client_flight_used.swap(true, Ordering::AcqRel) {
            return Err(reject());
        }
        let service = self.attempt.signed_peer.get().ok_or_else(reject)?;
        self.check_actual(
            std::slice::from_ref(service),
            clock.current_time().ok_or_else(reject)?,
        )
    }

    pub fn check_actual(&self, service: &[CertificateDer<'_>], now: UnixTime) -> Result<(), Error> {
        let mut clock = self.attempt.clock.lock().map_err(|_| reject())?;
        self.material
            .check(&self.selected_node, service, &mut clock, now)
            .map_err(|_| reject())
    }

    pub fn checked_signature(&self) -> bool {
        self.attempt.signed_peer.get().is_some()
    }
}

impl ServerCertVerifier for AgentVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty()
            || !matches!(server_name, ServerName::DnsName(name) if name.as_ref() == SERVICE_NAME)
        {
            return Err(reject());
        }
        let standard =
            self.standard
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        // rustls 0.23 TLS 1.3 calls this before accepting peer CertificateVerify
        // and Finished, hence before *emitting* its own client-auth flight.
        self.check_actual(std::slice::from_ref(end_entity), now)?;
        Ok(standard)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let proof = self.standard.verify_tls13_signature(message, cert, dss)?;
        self.attempt
            .signed_peer
            .set(cert.clone().into_owned())
            .map_err(|_| reject())?;
        Ok(proof)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(reject())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

pub(super) struct PanelVerifier {
    standard: Arc<dyn ClientCertVerifier>,
    material: PanelPolicy,
    selected_service: CertificateDer<'static>,
    attempt: Attempt,
}

impl fmt::Debug for PanelVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PanelVerifier")
    }
}

impl PanelVerifier {
    pub fn new(
        material: PanelPolicy,
        selected_service: CertificateDer<'static>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, Error> {
        let standard = WebPkiClientVerifier::builder_with_provider(
            single_root(&material.view.root)?,
            provider,
        )
        .build()
        .map_err(|_| reject())?;
        Ok(Self {
            standard,
            material,
            selected_service,
            attempt: Attempt::default(),
        })
    }

    pub fn frozen_inputs(&self) -> (&PanelPolicy, &CertificateDer<'static>) {
        (&self.material, &self.selected_service)
    }

    pub fn check_actual(&self, node: &[CertificateDer<'_>], now: UnixTime) -> Result<(), Error> {
        let mut clock = self.attempt.clock.lock().map_err(|_| reject())?;
        self.material
            .check(&self.selected_service, node, &mut clock, now)
            .map_err(|_| reject())
    }

    pub fn checked_signature(&self) -> bool {
        self.attempt.signed_peer.get().is_some()
    }
}

impl ClientCertVerifier for PanelVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.standard.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(reject());
        }
        let standard = self
            .standard
            .verify_client_cert(end_entity, intermediates, now)?;
        self.check_actual(std::slice::from_ref(end_entity), now)?;
        Ok(standard)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let proof = self.standard.verify_tls13_signature(message, cert, dss)?;
        self.attempt
            .signed_peer
            .set(cert.clone().into_owned())
            .map_err(|_| reject())?;
        Ok(proof)
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(reject())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

// This private key wrapper is installed only in the rustls client resolver.
// Selection is allowed early. The underlying ring operation is reached at
// most once, only for the TLS 1.3 client CertificateVerify context, after
// actual server authentication and another current, exact-leaf material check.
pub(super) fn guard_node_flight(
    original: &CertifiedKey,
    verifier: Arc<AgentVerifier>,
    clock: Arc<Clock>,
) -> Arc<CertifiedKey> {
    let mut selected = original.clone();
    selected.key = Arc::new(NodeKey {
        original: original.key.clone(),
        verifier,
        clock,
    });
    Arc::new(selected)
}

struct NodeKey {
    original: Arc<dyn SigningKey>,
    verifier: Arc<AgentVerifier>,
    clock: Arc<Clock>,
}

struct NodeSigner {
    original: Box<dyn Signer>,
    verifier: Arc<AgentVerifier>,
    clock: Arc<Clock>,
}

impl fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InnerNodeKey")
    }
}
impl fmt::Debug for NodeSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InnerNodeSigner")
    }
}

impl SigningKey for NodeKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(NodeSigner {
            original: self.original.choose_scheme(offered)?,
            verifier: self.verifier.clone(),
            clock: self.clock.clone(),
        }))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        self.original.algorithm()
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.original.public_key()
    }
}

impl Signer for NodeSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // rustls supplies its own real transcript. Only restrict the permitted
        // purpose/shape here; do not construct or substitute that transcript.
        if !message
            .strip_prefix(&[0x20; 64])
            .and_then(|s| s.strip_prefix(b"TLS 1.3, client CertificateVerify\0"))
            .is_some_and(|h| matches!(h.len(), 32 | 48))
        {
            return Err(reject());
        }
        self.verifier.before_client_signature(&self.clock)?;
        self.original.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.original.scheme()
    }
}
