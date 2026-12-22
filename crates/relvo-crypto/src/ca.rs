mod control;
pub use control::verify_control_node;

use std::sync::atomic::{AtomicBool, Ordering};
use std::{net::IpAddr, sync::Arc};

use chrono::{DateTime, Duration, Utc};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData, SanType, SerialNumber,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::{Resumption, WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    server::{NoServerSessionStorage, WebPkiClientVerifier, danger::ClientCertVerifier},
};
use x509_parser::time::ASN1Time;
use zeroize::Zeroizing;

use crate::{
    CryptoError,
    crl::{CrlVerifier, GraceState, PeerVerifier},
    ed25519::VerifyingKey,
    parse_certificate, provisioned, random_bytes,
};

pub struct RootCa {
    certificate: CertificateDer<'static>,
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl RootCa {
    pub fn generate(common_name: &str, now: DateTime<Utc>) -> Result<Self, CryptoError> {
        let params = certificate_params(common_name, now, Duration::days(3650), true)?;
        let key = KeyPair::generate_for(&PKCS_ED25519).map_err(tls)?;
        let cert = params.self_signed(&key).map_err(tls)?;
        let pem = cert.pem();
        Ok(Self {
            certificate: cert.into(),
            pem,
            issuer: Issuer::new(params, key),
        })
    }

    /// Reloads a Relvo-generated root from its certificate and unwrapped PKCS#8 key.
    pub fn from_pem(pem: &str, private_key_der: &[u8]) -> Result<Self, CryptoError> {
        let certificate = single_certificate(pem)?;
        let cert = parse_certificate(certificate.as_ref())?;
        let key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(private_key_der),
            &PKCS_ED25519,
        )
        .map_err(tls)?;
        let constraints = cert.basic_constraints().map_err(tls)?;
        let usage = cert.key_usage().map_err(tls)?;
        let name = cert
            .subject()
            .iter_common_name()
            .next()
            .ok_or_else(|| tls("CA is missing its common name"))?
            .as_str()
            .map_err(tls)?;
        if cert.subject().iter_attributes().nth(1).is_some()
            || cert.issuer() != cert.subject()
            || !constraints.is_some_and(|bc| bc.value.ca && bc.value.path_len_constraint == Some(0))
            || !usage.is_some_and(|ku| ku.value.key_cert_sign() && ku.value.crl_sign())
            || cert.public_key().raw != key.subject_public_key_info()
        {
            return Err(tls("certificate and key do not form a Relvo root CA"));
        }
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key.der_bytes())
            .verify(cert.tbs_certificate.as_ref(), &cert.signature_value.data)
            .map_err(|_| CryptoError::InvalidSignature)?;
        let mut params = ca_profile();
        params.distinguished_name.push(DnType::CommonName, name);
        let issuer = Issuer::new(params, key);
        Ok(Self {
            certificate,
            pem: pem.to_owned(),
            issuer,
        })
    }

    #[must_use]
    pub fn certificate_der(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    #[must_use]
    pub fn certificate_pem(&self) -> String {
        self.pem.clone()
    }

    #[must_use]
    pub fn private_key_der(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.issuer.key().serialize_der())
    }

    pub fn issue_node(
        &self,
        node_id: [u8; 16],
        dns: &[&str],
        ips: &[IpAddr],
        now: DateTime<Utc>,
    ) -> Result<NodeCertificate, CryptoError> {
        let key = KeyPair::generate_for(&PKCS_ED25519).map_err(tls)?;
        let cert = self.sign_node(node_id, dns, ips, now, &key)?;
        Ok(NodeCertificate {
            certificate: cert.into(),
            private_key: Zeroizing::new(key.serialize_der()),
        })
    }

    /// Issues a leaf for an authenticated enrollment key. Names come from trusted
    /// configuration and the assigned node ID.
    pub fn issue_node_for_key(
        &self,
        node_id: [u8; 16],
        dns: &[&str],
        ips: &[IpAddr],
        now: DateTime<Utc>,
        key: &VerifyingKey,
    ) -> Result<Certificate, CryptoError> {
        if key.is_weak() {
            return Err(CryptoError::InvalidKey("weak Ed25519 node key".into()));
        }
        self.sign_node(node_id, dns, ips, now, &NodePublicKey(key))
    }

    fn sign_node(
        &self,
        node_id: [u8; 16],
        dns: &[&str],
        ips: &[IpAddr],
        now: DateTime<Utc>,
        key: &impl PublicKeyData,
    ) -> Result<Certificate, CryptoError> {
        let name = node_dns_name(node_id);
        let mut params = certificate_params(&name, now, Duration::days(30), false)?;
        params.subject_alt_names = std::iter::once(name.as_str())
            .chain(dns.iter().copied())
            .map(|name| Ok(SanType::DnsName(name.try_into().map_err(tls)?)))
            .collect::<Result<Vec<_>, CryptoError>>()?;
        params
            .subject_alt_names
            .extend(ips.iter().copied().map(SanType::IpAddress));
        params.signed_by(key, &self.issuer).map_err(tls)
    }
}

struct NodePublicKey<'a>(&'a VerifyingKey);

impl PublicKeyData for NodePublicKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ED25519
    }
}

pub struct NodeCertificate {
    certificate: CertificateDer<'static>,
    private_key: Zeroizing<Vec<u8>>,
}

impl NodeCertificate {
    pub fn from_pem(certificate_pem: &str, private_key_der: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            certificate: single_certificate(certificate_pem)?,
            private_key: Zeroizing::new(private_key_der.to_vec()),
        })
    }

    #[must_use]
    pub fn certificate_der(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    fn credentials(&self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (
            vec![self.certificate.clone()],
            PrivatePkcs8KeyDer::from(self.private_key.to_vec()).into(),
        )
    }
}

#[must_use]
pub fn node_dns_name(node_id: [u8; 16]) -> String {
    format!("{}.node.relvo.internal", hex::encode(node_id))
}

fn ca_profile() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

fn certificate_params(
    common_name: &str,
    now: DateTime<Utc>,
    lifetime: Duration,
    root: bool,
) -> Result<CertificateParams, CryptoError> {
    let mut params = if root {
        ca_profile()
    } else {
        CertificateParams::default()
    };
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.not_before = ASN1Time::from_timestamp(now.timestamp() - 300)
        .map_err(tls)?
        .to_datetime();
    params.not_after = ASN1Time::from_timestamp(now.timestamp() + lifetime.num_seconds())
        .map_err(tls)?
        .to_datetime();
    let mut serial = random_bytes::<20>().map_err(|_| tls("system randomness unavailable"))?;
    serial[0] = (serial[0] & 0x7f) | 0x40;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    if !root {
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
    }
    Ok(params)
}

fn single_certificate(pem: &str) -> Result<CertificateDer<'static>, CryptoError> {
    let mut certs = CertificateDer::pem_slice_iter(pem.as_bytes());
    let cert = certs
        .next()
        .ok_or_else(|| tls("missing PEM certificate"))?
        .map_err(tls)?;
    if certs.next().is_some() {
        return Err(tls("expected one PEM certificate"));
    }
    Ok(cert)
}

#[must_use]
pub fn dual_ca_bundle(active: &RootCa, retiring: Option<&RootCa>) -> String {
    let mut pem = active.certificate_pem();
    if let Some(retiring) = retiring {
        pem.push('\n');
        pem.push_str(&retiring.pem);
    }
    pem
}

/// Lenient PEM root store kept for callers outside [`MtlsPeerPolicy`], which
/// uses the strict [`provisioned::ca_roots`] parser instead.
pub fn root_store(private_ca_pem: &str) -> Result<RootCertStore, CryptoError> {
    let mut store = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(private_ca_pem.as_bytes()) {
        store.add(certificate.map_err(tls)?).map_err(tls)?;
    }
    if store.is_empty() {
        return Err(tls("missing trusted private CA"));
    }
    Ok(store)
}

/// Certificate expiry (`not_after`) as unix seconds. Pair with
/// [`crate::crl::certificate_serial_hex`] to cache the two facts a
/// node identity needs for silent-renewal scheduling without
/// re-parsing the DER on every check.
pub fn certificate_expiry_unix(certificate: &CertificateDer<'_>) -> Result<i64, CryptoError> {
    Ok(certificate_validity_unix(certificate)?.1)
}

/// Actual leaf validity window, in Unix seconds (not estimates from issuance time).
pub fn certificate_validity_unix(
    certificate: &CertificateDer<'_>,
) -> Result<(i64, i64), CryptoError> {
    let cert = parse_certificate(certificate.as_ref())?;
    let validity = cert.validity();
    Ok((
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    ))
}

/// True when the certificate's remaining validity at `now` is below
/// `threshold` (the panel renews at 29 days remaining: certs live
/// 30 days, so a 24h check silently renews a cert older than ~24h).
pub fn needs_renewal(
    certificate: &CertificateDer<'_>,
    now: DateTime<Utc>,
    threshold: Duration,
) -> Result<bool, CryptoError> {
    let remaining = certificate_expiry_unix(certificate)? - now.timestamp();
    Ok(remaining < threshold.num_seconds())
}

/// Connection state for exactly one enrolled identity. Explicitly attached
/// policies share the offline deadline, never the bootstrap exemption.
#[derive(Debug)]
pub struct MtlsConnectivity(Arc<GraceState>);

impl Default for MtlsConnectivity {
    fn default() -> Self {
        Self(Arc::new(GraceState::new()))
    }
}

impl MtlsConnectivity {
    /// Every policy starts with strict revocation checks, including when no
    /// signed CRL has been installed yet. Only the control dialer may opt out.
    #[must_use]
    pub fn policy(&self, crl: Arc<CrlVerifier>) -> MtlsPeerPolicy {
        MtlsPeerPolicy {
            crl,
            grace: Arc::clone(&self.0),
            allow_unseeded_crl: Arc::new(AtomicBool::new(false)),
            unseeded_hook: std::sync::Mutex::new(Arc::new(|| {}) as Arc<dyn Fn() + Send + Sync>),
        }
    }

    /// Applied immediately on link transitions, before queuing notifications.
    pub fn set_connected(&self, online: bool, cap: Option<u64>, leaf_expiry: i64) {
        self.0.observe(online, cap, leaf_expiry);
    }
}

/// Shared policy for mTLS endpoints. Only provisioning-authenticated Relvo
/// private CA roots belong in the PEM bundle passed to these builders.
pub struct MtlsPeerPolicy {
    crl: Arc<CrlVerifier>,
    grace: Arc<GraceState>,
    /// Control-plane-only unseeded-CRL exemption flag (default
    /// `false`, fail-closed). Shared into every `PeerVerifier`
    /// this policy mints, so toggling it takes effect live.
    allow_unseeded_crl: Arc<AtomicBool>,
    /// Hook invoked on each exempted handshake; crypto is
    /// tracing-free, so the agent installs its warn-once hook.
    /// Default is a no-op.
    unseeded_hook: std::sync::Mutex<Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for MtlsPeerPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtlsPeerPolicy")
            .field("crl", &self.crl)
            .field("grace", &self.grace)
            .field(
                "allow_unseeded_crl",
                &self.allow_unseeded_crl.load(Ordering::SeqCst),
            )
            .finish_non_exhaustive()
    }
}

impl Clone for MtlsPeerPolicy {
    fn clone(&self) -> Self {
        Self {
            crl: Arc::clone(&self.crl),
            grace: Arc::clone(&self.grace),
            allow_unseeded_crl: Arc::clone(&self.allow_unseeded_crl),
            unseeded_hook: std::sync::Mutex::new(Arc::clone(
                &self
                    .unseeded_hook
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )),
        }
    }
}

impl MtlsPeerPolicy {
    pub fn new(crl: Arc<CrlVerifier>) -> Self {
        MtlsConnectivity::default().policy(crl)
    }

    /// Bounded control-plane unseeded-CRL exemption (opt-in, default
    /// off / fail-closed). When enabled, a handshake whose CRL stage
    /// fails ONLY because no snapshot is installed yet passes that
    /// stage instead of failing closed.
    ///
    /// Security tradeoff (deliberate): on a truly fresh agent the
    /// control dial previously deadlocked — the wire `CrlUpdate`
    /// that would seed the verifier cannot arrive before the first
    /// `wss://` handshake succeeds. The exemption breaks that cycle
    /// for the control plane only, and only while NO snapshot is
    /// installed: the first successfully verified wire CRL installs
    /// one and the exemption can never fire again on this policy.
    /// Every other stage is unchanged — webpki chain/expiry/name/
    /// signature checks still run, and the control dialer's SPKI
    /// pin is still required on top. Revocation is never exempted
    /// once a snapshot exists (a revoked cert still fails).
    ///
    /// Tunnel/factory policies must NEVER enable this (they fail
    /// closed on an unseeded verifier); only the supervisor's
    /// control-dialer policy may. Callers enabling it should also
    /// install a warning hook via
    /// [`Self::set_unseeded_exemption_hook`].
    pub fn set_allow_unseeded_crl(&self, allow: bool) {
        self.allow_unseeded_crl.store(allow, Ordering::SeqCst);
    }

    /// Install the hook invoked on every handshake exempted by
    /// [`Self::set_allow_unseeded_crl`]. Crypto is tracing-free, so
    /// the agent supplies a warn-once closure (`AtomicBool` swap +
    /// `tracing::warn`); the default hook is a no-op.
    pub fn set_unseeded_exemption_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .unseeded_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    /// Record control-plane connectivity for the bounded offline grace.
    ///
    /// Signature is unchanged. Semantics: `connected=true` clears any grace.
    /// `connected=false` with `Some(secs)` grants grace until
    /// `disconnected_at + secs` (the disconnect instant is recorded once, on
    /// the transition, and repeated offline calls do not extend it);
    /// `connected=false` with `None` grants no grace at all. Within the
    /// window, expired *direct* certificates and stale CRL snapshots are
    /// tolerated, but revocation, chain, name and signature checks still
    /// fail closed. After the deadline every check is strict again.
    ///
    /// Canonical `max_offline_secs` semantics (agent-wide): `None` in
    /// operator config means forwarding continues indefinitely AND
    /// mTLS grace runs until the local certificate's expiry — it does
    /// NOT mean "no grace". Callers must therefore translate `None`
    /// to `Some(effective)` via
    /// [`crate::crl::effective_offline_grace_secs`] before calling
    /// this primitive; `None` here is only the low-level "no grace"
    /// value. `Some(cap)` in operator config caps both forwarding
    /// enforcement and this grace window.
    pub fn set_control_plane_state(&self, connected: bool, max_offline_secs: Option<u64>) {
        self.grace.set(connected, max_offline_secs);
    }

    pub fn server_config(
        &self,
        private_ca_pem: &str,
        identity: &NodeCertificate,
    ) -> Result<ServerConfig, CryptoError> {
        self.server_config_with_verifier(private_ca_pem, identity)
            .map(|(config, _)| config)
    }

    /// Returns a full-handshake config and its client certificate verifier.
    pub fn server_config_with_verifier(
        &self,
        private_ca_pem: &str,
        identity: &NodeCertificate,
    ) -> Result<(ServerConfig, Arc<dyn ClientCertVerifier>), CryptoError> {
        let provider = ring_provider();
        let roots = Arc::new(provisioned::ca_roots(private_ca_pem)?);
        let webpki = WebPkiClientVerifier::builder_with_provider(roots, Arc::clone(&provider))
            .build()
            .map_err(tls)?;
        let verifier: Arc<dyn ClientCertVerifier> = self.peer_verifier(webpki);
        let (certs, key) = identity.credentials();
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls)?
            .with_client_cert_verifier(Arc::clone(&verifier))
            .with_single_cert(certs, key)
            .map_err(tls)?;
        // Every new handshake must consult the live CRL and grace policy.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok((config, verifier))
    }

    pub fn client_config(
        &self,
        private_ca_pem: &str,
        identity: &NodeCertificate,
    ) -> Result<ClientConfig, CryptoError> {
        self.client_config_with_verifier(private_ca_pem, identity)
            .map(|(config, _)| config)
    }

    /// Returns a full-handshake config and its server certificate verifier.
    pub fn client_config_with_verifier(
        &self,
        private_ca_pem: &str,
        identity: &NodeCertificate,
    ) -> Result<(ClientConfig, Arc<dyn ServerCertVerifier>), CryptoError> {
        let provider = ring_provider();
        let roots = Arc::new(provisioned::ca_roots(private_ca_pem)?);
        let webpki = WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
            .build()
            .map_err(tls)?;
        let verifier: Arc<dyn ServerCertVerifier> = self.peer_verifier(webpki);
        let (certs, key) = identity.credentials();
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier))
            .with_client_auth_cert(certs, key)
            .map_err(tls)?;
        config.resumption = Resumption::disabled();
        Ok((config, verifier))
    }

    fn peer_verifier<T: ?Sized>(&self, webpki: Arc<T>) -> Arc<PeerVerifier<T>> {
        Arc::new(PeerVerifier {
            webpki,
            crl: Arc::clone(&self.crl),
            grace: Arc::clone(&self.grace),
            allow_unseeded_crl: Arc::clone(&self.allow_unseeded_crl),
            unseeded_hook: Arc::clone(
                &self
                    .unseeded_hook
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            ),
        })
    }
}

fn ring_provider() -> Arc<CryptoProvider> {
    #[expect(deprecated, reason = "Relvo uses the ring provider exclusively")]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

fn tls(error: impl std::fmt::Display) -> CryptoError {
    CryptoError::Tls(error.to_string())
}
