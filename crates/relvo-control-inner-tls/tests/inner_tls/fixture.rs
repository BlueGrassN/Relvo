use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose as Eku, IsCa, Issuer,
    KeyPair, KeyUsagePurpose as Ku, PKCS_ED25519, SerialNumber, date_time_ymd,
};
use relvo_control_identity_material::{
    Baseline, EligibilityRow, IssuanceRow, LeafRole, LeafRow, RegistrationRow, SERVICE_NAME, Window,
};
use relvo_crypto::{
    ca::{certificate_validity_unix, node_dns_name},
    crl::{MAX_CRL_AGE_SECS, verify_wire_crl},
    ed25519::{SigningKey as AppKey, VerifyingKey, generate_keypair, private_key_to_pem, sign},
    pinning::spki_sha256,
};
use ring::digest::{SHA256, digest};
use rustls::{
    Error, SignatureAlgorithm, SignatureScheme,
    pki_types::{CertificateDer, SubjectPublicKeyInfoDer},
    pki_types::{PrivatePkcs8KeyDer, pem::PemObject},
    sign::{CertifiedKey, Signer, SigningKey},
};

use zeroize::Zeroizing;

use super::{ClockSource, Credential, GroupPlan, Pair, Prepared, Role};
use crate::material::{AgentPolicy, CrlObject, NodeDirectory, PanelPolicy, View};

pub(super) const NOW: i64 = 1_768_003_200; // 2026-01-10 UTC, independent of the runner's date.
const EPOCH: &str = "inner-tls-fixture";
const V: u64 = 7;
const NODE: [u8; 16] = [0x19; 16];
const SERVICE: [u8; 20] = [0x15; 20];
pub(super) const L1: [u8; 20] = [0x2a; 20];
pub(super) const L2: [u8; 20] = [0x3b; 20];
const WINDOW: Window = Window {
    from: 1_767_225_600,
    until: 1_772_323_200,
};

#[derive(Clone, Copy)]
pub(super) enum Revoked {
    None,
    Service,
    FirstNode,
    SecondNode,
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    digest(&SHA256, bytes).as_ref().try_into().unwrap()
}

fn params(name: &str, serial: &[u8], eku: Vec<Eku>, san: bool) -> CertificateParams {
    let mut p = CertificateParams::new(if san { vec![name.to_owned()] } else { vec![] }).unwrap();
    p.distinguished_name.push(DnType::CommonName, name);
    p.serial_number = Some(SerialNumber::from_slice(serial));
    p.not_before = date_time_ymd(2026, 1, 1);
    p.not_after = date_time_ymd(2026, 3, 1);
    p.key_usages = vec![Ku::DigitalSignature];
    p.extended_key_usages = eku;
    p
}

fn crl(panel: &AppKey, revoked: Revoked) -> CrlObject {
    let serials = match revoked {
        Revoked::None => vec![],
        Revoked::Service => vec!["15".repeat(20)],
        Revoked::FirstNode => vec!["2a".repeat(20)],
        Revoked::SecondNode => vec!["3b".repeat(20)],
    };
    // Frozen CRL wire payload, signed once by the local fixture authority
    // before either connection is assembled. No trust is learned on the wire.
    let mut input = b"relvo-v1|crl|inner-tls-fixture|".to_vec();
    input.extend_from_slice(&V.to_be_bytes());
    input.extend_from_slice(&NOW.to_be_bytes());
    for serial in &serials {
        input.push(b'|');
        input.extend_from_slice(serial.as_bytes());
    }
    CrlObject {
        epoch: EPOCH,
        version: V,
        issued_at: NOW,
        serials,
        signature: sign(panel, &input),
    }
}

// Observe an actual TLS client CertificateVerify signing invocation, not a
// resolver/algorithm-selection call. Always delegate the real operation to
// the original ring key. This probe is fixture-only and never exposed.
struct CountKey(Arc<dyn SigningKey>, Arc<AtomicUsize>);
struct CountSigner(Box<dyn Signer>, Arc<AtomicUsize>);

impl fmt::Debug for CountKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CountKey")
    }
}
impl fmt::Debug for CountSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CountSigner")
    }
}
impl SigningKey for CountKey {
    fn choose_scheme(&self, list: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(CountSigner(
            self.0.choose_scheme(list)?,
            self.1.clone(),
        )))
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}
impl Signer for CountSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.sign(message)
    }
    fn scheme(&self) -> SignatureScheme {
        self.0.scheme()
    }
}

fn counted(credential: &Credential, calls: &Arc<AtomicUsize>) -> Credential {
    let original = &credential.0;
    let key = CertifiedKey::new(
        original.cert.clone(),
        Arc::new(CountKey(original.key.clone(), calls.clone())),
    );
    key.keys_match().unwrap();
    Credential(Arc::new(key))
}

pub(super) struct Fixture {
    pub agent: Role<AgentPolicy>,
    pub panel: Role<PanelPolicy>,
    pub agent_time: Arc<AtomicI64>,
    pub panel_time: Arc<AtomicI64>,
    pub sign_calls: Arc<AtomicUsize>,
    pub node_app: AppKey,
    pub panel_app: AppKey,
    pub second_node: Credential,
    pub other_crl: CrlObject,
    other_baseline: Baseline<'static>,
}

fn records(
    baseline: Baseline<'static>,
    service: &CertificateDer<'_>,
    first: &CertificateDer<'_>,
    second: &CertificateDer<'_>,
    node_public: [u8; 32],
) -> (Vec<LeafRow>, NodeDirectory) {
    let inventory = vec![
        LeafRow {
            serial: SERVICE,
            role: LeafRole::Service,
            der_hash: hash(service),
        },
        LeafRow {
            serial: L1,
            role: LeafRole::Node,
            der_hash: hash(first),
        },
        LeafRow {
            serial: L2,
            role: LeafRole::Node,
            der_hash: hash(second),
        },
    ];
    let issuance = |serial, der: &CertificateDer<'_>| IssuanceRow {
        serial,
        node: NODE,
        der_hash: hash(der),
        spki_hash: spki_sha256(der).unwrap(),
        validity: WINDOW,
    };
    let directory = NodeDirectory {
        binding: baseline,
        issuances: vec![issuance(L1, first), issuance(L2, second)],
        registrations: vec![RegistrationRow {
            node: NODE,
            key: node_public,
        }],
        eligibility: vec![EligibilityRow {
            node: NODE,
            key: node_public,
            allow_public_control_identity: true,
            disabled: false,
            validity: WINDOW,
        }],
    };
    (inventory, directory)
}

impl Fixture {
    pub fn new(revoked: Revoked) -> Self {
        // Every fixture receives fresh in-memory keys. No system roots, files,
        // production CA, external identity, fixed private seed or key logger.
        let mut root_params = params("Synthetic B3a inner root", &[0x61; 20], vec![], false);
        root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        root_params.key_usages = vec![Ku::KeyCertSign, Ku::CrlSign];
        let root_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root: CertificateDer<'static> = root_params.self_signed(&root_key).unwrap().into();
        let issuer = Issuer::new(root_params, root_key);
        let service_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let node_app = generate_keypair().unwrap();
        let node_pem = private_key_to_pem(&node_app).unwrap();
        let node_der =
            Zeroizing::new(PrivatePkcs8KeyDer::from_pem_slice(node_pem.as_bytes()).unwrap());
        let node_key = Zeroizing::new(
            KeyPair::from_pkcs8_der_and_sign_algo(&node_der, &PKCS_ED25519).unwrap(),
        );
        let panel_app = generate_keypair().unwrap();
        let mut service_params = params(SERVICE_NAME, &SERVICE, vec![Eku::ServerAuth], true);
        // Only this leaf can expire between the two boundary observations.
        service_params.not_after = date_time_ymd(2026, 1, 11);
        let service: CertificateDer<'static> = service_params
            .signed_by(&service_key, &issuer)
            .unwrap()
            .into();
        let issue_node = |serial| -> CertificateDer<'static> {
            params(
                &node_dns_name(NODE),
                serial,
                vec![Eku::ClientAuth, Eku::ServerAuth],
                true,
            )
            .signed_by(&*node_key, &issuer)
            .unwrap()
            .into()
        };
        let first = issue_node(&L1);
        let second = issue_node(&L2);

        let panel_key = panel_app.verifying_key().to_bytes();
        let other_crl = crl(&panel_app, Revoked::SecondNode);
        let crl = crl(&panel_app, revoked);
        let baseline = Baseline {
            panel_id: hash(&panel_key),
            epoch: EPOCH,
            issuer_der_hash: hash(&root),
            version: V,
            crl_signature_hash: hash(&crl.signature),
            window: WINDOW,
        };
        // Fixed up front by the fixture authority, separately from which CRL
        // slot will be read by either endpoint during a particular test.
        let other_baseline = Baseline {
            crl_signature_hash: hash(&other_crl.signature),
            ..baseline
        };
        let node_public = node_key.public_key_raw().try_into().unwrap();
        let (inventory, directory) = records(baseline, &service, &first, &second, node_public);
        let view = View {
            baseline,
            root,
            panel_key,
            leaf_binding: baseline,
            inventory,
            crl,
        };
        let agent_time = Arc::new(AtomicI64::new(NOW));
        let panel_time = Arc::new(AtomicI64::new(NOW));
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let pin = spki_sha256(&service).unwrap();
        let second_node = counted(
            &Credential::new(second, node_key.serialized_der()).unwrap(),
            &sign_calls,
        );
        let agent = Role {
            policy: AgentPolicy {
                view: Arc::new(view.clone()),
                node: NODE,
                pin,
            },
            credential: counted(
                &Credential::new(first, node_key.serialized_der()).unwrap(),
                &sign_calls,
            ),
            clock: ClockSource::Fixture(agent_time.clone()),
        };
        let panel = Role {
            policy: PanelPolicy {
                view: Arc::new(view),
                directory: Arc::new(directory),
            },
            credential: Credential::new(service, service_key.serialized_der()).unwrap(),
            clock: ClockSource::Fixture(panel_time.clone()),
        };
        Self {
            agent,
            panel,
            agent_time,
            panel_time,
            sign_calls,
            node_app,
            panel_app,
            second_node,
            other_crl,
            other_baseline,
        }
    }

    pub fn assert_alternate_only_revokes_unused_node(&self) {
        let view = &self.agent.policy.view;
        let alternate = &self.other_crl;
        let key = VerifyingKey::from_bytes(&view.panel_key).unwrap();
        assert_eq!(alternate.epoch, view.crl.epoch);
        assert_eq!(alternate.version, view.crl.version);
        assert_eq!(alternate.issued_at, view.crl.issued_at);
        assert!((alternate.issued_at..alternate.issued_at + MAX_CRL_AGE_SECS).contains(&NOW));
        assert_eq!(alternate.serials, ["3b".repeat(20)]);
        let node = self.agent.credential.leaf().unwrap();
        let service = self.panel.credential.leaf().unwrap();
        assert!(
            view.inventory
                .iter()
                .any(|r| r.serial == L1 && r.der_hash == hash(&node))
        );
        assert!(
            view.inventory
                .iter()
                .any(|r| r.serial == SERVICE && r.der_hash == hash(&service))
        );
        assert!(view.inventory.iter().any(|r| r.serial == L2));
        assert_ne!(
            self.other_baseline.crl_signature_hash,
            view.baseline.crl_signature_hash
        );
        assert!(
            verify_wire_crl(
                alternate.epoch,
                alternate.version,
                alternate.issued_at,
                &alternate.serials,
                &alternate.signature,
                &key
            )
            .is_ok()
        );
    }

    pub fn provision_alternate_baseline_before_connection(&mut self) {
        for slot in [&mut self.agent.policy.view, &mut self.panel.policy.view] {
            let view = Arc::make_mut(slot);
            view.baseline = self.other_baseline;
            view.leaf_binding = self.other_baseline;
            view.crl = self.other_crl.clone();
        }
        Arc::make_mut(&mut self.panel.policy.directory).binding = self.other_baseline;
    }

    pub fn isolated_service_boundary(&self) -> i64 {
        let service = self.panel.credential.leaf().unwrap();
        let (not_before, boundary) = certificate_validity_unix(&service).unwrap();
        assert!(not_before < boundary - 1);
        let still_current = |w: Window| (w.from..w.until).contains(&boundary);
        let other_leaf_valid = |leaf: &CertificateDer<'_>| {
            let (from, until) = certificate_validity_unix(leaf).unwrap();
            assert!(still_current(Window { from, until }));
        };
        other_leaf_valid(&self.agent.credential.leaf().unwrap());
        other_leaf_valid(&self.second_node.leaf().unwrap());
        for view in [&self.agent.policy.view, &self.panel.policy.view] {
            other_leaf_valid(&view.root);
            assert!(still_current(view.baseline.window));
            assert!(still_current(view.leaf_binding.window));
            assert_eq!(view.crl.serials, [] as [String; 0]);
            assert!(
                (view.crl.issued_at..view.crl.issued_at + MAX_CRL_AGE_SECS).contains(&boundary)
            );
        }
        let dir = &self.panel.policy.directory;
        assert!(still_current(dir.binding.window));
        assert!(dir.issuances.iter().all(|row| still_current(row.validity)));
        assert!(dir.eligibility.iter().all(|row| !row.disabled
            && row.allow_public_control_identity
            && still_current(row.validity)));
        boundary
    }

    pub fn prepared(&self, plan: GroupPlan) -> Prepared {
        Prepared::new(&self.agent, &self.panel, plan).unwrap()
    }

    pub fn pair(&self) -> Pair {
        self.prepared(GroupPlan::Default).start().unwrap()
    }

    pub fn signs(&self) -> usize {
        self.sign_calls.load(Ordering::Relaxed)
    }
}
