use ed25519_dalek::pkcs8::EncodePrivateKey;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ED25519, SerialNumber, date_time_ymd,
};
use relvo_control_identity_material::{
    AgentMaterial, Baseline, CandidateLeaves, EligibilityRow, IssuanceRow, LeafRole, LeafRow,
    LocalClock, LocalInputs, LocalTrust, MaterialError as Error, PanelMaterial, PanelRecords,
    RegistrationRow, SERVICE_NAME, SignedCrl, Window,
};
use relvo_crypto::{
    ca::node_dns_name,
    crl::verify_wire_crl,
    ed25519::{SigningKey, sign},
    pinning::spki_sha256,
};
use ring::digest::{SHA256, digest};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

const EPOCH: &str = "epoch-fixture-b";
const VERSION: u64 = 7;
const NODE_ID: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x46, 0x07, 0x88, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const SERVICE_SERIAL: [u8; 20] = [0x15; 20];
const L1_SERIAL: [u8; 20] = [0x2a; 20];
const L2_SERIAL: [u8; 20] = [0x3b; 20];
const NOW: i64 = 1_768_003_200; // 2026-01-10 00:00:00Z
const LEAF_WINDOW: Window = Window {
    from: 1_767_225_600,
    until: 1_772_323_200,
};
const VIEW_WINDOW: Window = Window {
    from: LEAF_WINDOW.from,
    until: LEAF_WINDOW.until + 10,
};

fn hash(bytes: &[u8]) -> [u8; 32] {
    digest(&SHA256, bytes).as_ref().try_into().unwrap()
}

fn key_pair(seed: u8) -> KeyPair {
    let key = SigningKey::from_bytes(&[seed; 32]).to_pkcs8_der().unwrap();
    let der = PrivatePkcs8KeyDer::from(key.as_bytes());
    KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_ED25519).unwrap()
}

fn params(
    name: &str,
    sans: &[&str],
    serial: &[u8],
    eku: Vec<ExtendedKeyUsagePurpose>,
) -> CertificateParams {
    let mut params = CertificateParams::new(
        sans.iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.serial_number = Some(SerialNumber::from_slice(serial));
    params.not_before = date_time_ymd(2026, 1, 1);
    params.not_after = date_time_ymd(2026, 3, 1);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = eku;
    params
}

fn node_params() -> CertificateParams {
    let name = node_dns_name(NODE_ID);
    params(
        &name,
        &[&name],
        &L1_SERIAL,
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    )
}

struct Crl {
    serials: Vec<String>,
    signature: [u8; 64],
    issued_at: i64,
}

impl Crl {
    fn new(panel: &SigningKey, issued_at: i64, serials: Vec<String>) -> Self {
        // Independent literal of the frozen CRL payload; no fixture calls the
        // production CRL encoder/verifier to manufacture its expected object.
        let mut body = b"relvo-v1|crl|epoch-fixture-b|".to_vec();
        body.extend(VERSION.to_be_bytes());
        body.extend(issued_at.to_be_bytes());
        for serial in &serials {
            body.push(b'|');
            body.extend(serial.as_bytes());
        }
        Self {
            serials,
            signature: sign(panel, &body),
            issued_at,
        }
    }

    fn input(&self) -> SignedCrl<'_> {
        SignedCrl {
            epoch: EPOCH,
            version: VERSION,
            issued_at: self.issued_at,
            serials: &self.serials,
            signature: &self.signature,
        }
    }
}

struct Fixture {
    root: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    panel: SigningKey,
    service: [CertificateDer<'static>; 1],
    l1: [CertificateDer<'static>; 1],
    l2: [CertificateDer<'static>; 1],
    leaves: [LeafRow; 3],
    issuances: [IssuanceRow; 2],
    registrations: [RegistrationRow; 1],
    eligibility: [EligibilityRow; 1],
}

impl Fixture {
    fn new(root_key_seed: u8, root_serial: u8) -> Self {
        let mut ca = params("Synthetic inner I", &[], &[root_serial; 20], vec![]);
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca.not_after = date_time_ymd(2026, 4, 1);
        let root_key = key_pair(root_key_seed);
        let root = ca.self_signed(&root_key).unwrap().into();
        let issuer = Issuer::new(ca, root_key);

        let service = params(
            SERVICE_NAME,
            &[SERVICE_NAME],
            &SERVICE_SERIAL,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        );
        let service: [CertificateDer<'static>; 1] =
            [service.signed_by(&key_pair(3), &issuer).unwrap().into()];
        let mut node = node_params();
        let node_key = key_pair(4);
        let l1: [CertificateDer<'static>; 1] = [node.signed_by(&node_key, &issuer).unwrap().into()];
        node.serial_number = Some(SerialNumber::from_slice(&L2_SERIAL));
        let l2: [CertificateDer<'static>; 1] = [node.signed_by(&node_key, &issuer).unwrap().into()];
        let panel = SigningKey::from_bytes(&[2; 32]);

        let issuance = |serial, der: &CertificateDer<'_>| IssuanceRow {
            serial,
            node: NODE_ID,
            der_hash: hash(der),
            spki_hash: spki_sha256(der).unwrap(),
            validity: LEAF_WINDOW,
        };
        let issuances = [issuance(L1_SERIAL, &l1[0]), issuance(L2_SERIAL, &l2[0])];
        let leaves = [
            LeafRow {
                serial: SERVICE_SERIAL,
                role: LeafRole::Service,
                der_hash: hash(&service[0]),
            },
            LeafRow {
                serial: L1_SERIAL,
                role: LeafRole::Node,
                der_hash: issuances[0].der_hash,
            },
            LeafRow {
                serial: L2_SERIAL,
                role: LeafRole::Node,
                der_hash: issuances[1].der_hash,
            },
        ];
        let key = SigningKey::from_bytes(&[4; 32]).verifying_key().to_bytes();
        let registrations = [RegistrationRow { node: NODE_ID, key }];
        let eligibility = [EligibilityRow {
            node: NODE_ID,
            key,
            allow_public_control_identity: true,
            disabled: false,
            validity: VIEW_WINDOW,
        }];
        Self {
            root,
            issuer,
            panel,
            service,
            l1,
            l2,
            leaves,
            issuances,
            registrations,
            eligibility,
        }
    }

    fn baseline(&self, crl: &Crl) -> Baseline<'static> {
        Baseline {
            panel_id: hash(self.panel.verifying_key().as_bytes()),
            epoch: EPOCH,
            issuer_der_hash: hash(&self.root),
            version: VERSION,
            crl_signature_hash: hash(&crl.signature),
            window: VIEW_WINDOW,
        }
    }

    fn inputs<'a>(&'a self, crl: &'a Crl, baseline: Baseline<'a>) -> LocalInputs<'a> {
        LocalInputs {
            trust: LocalTrust {
                baseline,
                issuer_der: &self.root,
                panel_key: self.panel.verifying_key().to_bytes(),
            },
            crl: crl.input(),
            leaf_binding: baseline,
            leaves: &self.leaves,
        }
    }

    fn records<'a>(&'a self, binding: Baseline<'a>) -> PanelRecords<'a> {
        PanelRecords {
            binding,
            issuances: &self.issuances,
            registrations: &self.registrations,
            eligibility: &self.eligibility,
        }
    }

    fn candidate<'a>(&'a self, node: &'a [CertificateDer<'a>]) -> CandidateLeaves<'a> {
        CandidateLeaves {
            service: &self.service,
            node,
        }
    }

    fn pin(&self) -> [u8; 32] {
        spki_sha256(&self.service[0]).unwrap()
    }
}

fn agent_at(agent: &AgentMaterial<'_>, leaves: CandidateLeaves<'_>, now: i64) -> Result<(), Error> {
    agent.check(leaves, &mut LocalClock::default(), Some(now))
}

fn panel_at(panel: &PanelMaterial<'_>, leaves: CandidateLeaves<'_>, now: i64) -> Result<(), Error> {
    panel.check(leaves, &mut LocalClock::default(), Some(now))
}

#[test]
fn exact_leaf_revocation_is_not_revocation_of_the_uuid() {
    let f = Fixture::new(1, 71);
    let crl = Crl::new(&f.panel, NOW, vec![hex::encode(L1_SERIAL)]);
    let pinned = f.baseline(&crl);
    let agent = AgentMaterial::new(&f.inputs(&crl, pinned), NODE_ID, f.pin()).unwrap();
    let panel = PanelMaterial::new(&f.inputs(&crl, pinned), f.records(pinned)).unwrap();
    for (chain, expected) in [(&f.l1, Err(Error::Revoked)), (&f.l2, Ok(()))] {
        let leaves = f.candidate(chain);
        assert_eq!(agent_at(&agent, leaves, NOW), expected);
        assert_eq!(panel_at(&panel, leaves, NOW), expected);
    }

    let unrevoked_crl = Crl::new(&f.panel, NOW, vec![]);
    let pinned = f.baseline(&unrevoked_crl);
    let input = f.inputs(&unrevoked_crl, pinned);
    let records = PanelRecords {
        issuances: &f.issuances[1..],
        ..f.records(pinned)
    };
    let panel = PanelMaterial::new(&input, records).unwrap();
    assert_eq!(
        panel_at(&panel, f.candidate(&f.l1), NOW),
        Err(Error::Issuance)
    );
    assert_eq!(panel_at(&panel, f.candidate(&f.l2), NOW), Ok(()));
}

#[test]
fn independent_anchor_binds_one_root_and_one_signed_crl_object() {
    let f = Fixture::new(1, 71);
    let expected = Crl::new(&f.panel, NOW, vec![]);
    let alternative = Crl::new(&f.panel, NOW, vec![hex::encode(L1_SERIAL)]);
    assert!(
        verify_wire_crl(
            EPOCH,
            VERSION,
            NOW,
            &alternative.serials,
            &alternative.signature,
            &f.panel.verifying_key()
        )
        .is_ok()
    );
    let pinned = f.baseline(&expected);
    let good_inputs = f.inputs(&expected, pinned);

    let wrong_object = LocalInputs {
        crl: alternative.input(),
        ..good_inputs
    };
    assert_eq!(
        AgentMaterial::new(&wrong_object, NODE_ID, f.pin()).err(),
        Some(Error::RevocationObject)
    );
    assert_eq!(
        PanelMaterial::new(&wrong_object, f.records(pinned)).err(),
        Some(Error::RevocationObject)
    );

    for replacement in [Fixture::new(6, 71), Fixture::new(1, 72)] {
        // The replacement's roots and leaves really are a valid alternate
        // view. In the second case even the issuer subject and key match.
        let replacement_pin = replacement.baseline(&expected);
        let other = replacement.inputs(&expected, replacement_pin);
        let panel = PanelMaterial::new(&other, replacement.records(replacement_pin)).unwrap();
        assert_eq!(
            panel_at(&panel, replacement.candidate(&replacement.l1), NOW),
            Ok(())
        );
        let wrong_anchor = replacement.inputs(&expected, pinned);
        assert_eq!(
            AgentMaterial::new(&wrong_anchor, NODE_ID, replacement.pin()).err(),
            Some(Error::Anchor)
        );
        assert_eq!(
            PanelMaterial::new(&wrong_anchor, replacement.records(pinned)).err(),
            Some(Error::Anchor)
        );
    }

    let missing = LocalInputs {
        trust: LocalTrust {
            issuer_der: &[],
            ..good_inputs.trust
        },
        ..good_inputs
    };
    assert_eq!(
        AgentMaterial::new(&missing, NODE_ID, f.pin()).err(),
        Some(Error::Anchor)
    );
    let wrong_key = LocalInputs {
        trust: LocalTrust {
            panel_key: SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes(),
            ..good_inputs.trust
        },
        ..good_inputs
    };
    assert_eq!(
        PanelMaterial::new(&wrong_key, f.records(pinned)).err(),
        Some(Error::Anchor)
    );
}

#[test]
fn empty_crl_is_verified_and_both_leaves_are_revocable() {
    let f = Fixture::new(1, 71);
    let mut invalid = Crl::new(&f.panel, NOW, vec![]);
    invalid.signature[0] ^= 1;
    let pinned = f.baseline(&invalid);
    let agent = AgentMaterial::new(&f.inputs(&invalid, pinned), NODE_ID, f.pin()).unwrap();
    assert_eq!(
        agent_at(&agent, f.candidate(&f.l1), NOW),
        Err(Error::RevocationSignature)
    );

    let revoked_service = Crl::new(&f.panel, NOW, vec![hex::encode(SERVICE_SERIAL)]);
    let pinned = f.baseline(&revoked_service);
    let agent = AgentMaterial::new(&f.inputs(&revoked_service, pinned), NODE_ID, f.pin()).unwrap();
    assert_eq!(
        agent_at(&agent, f.candidate(&f.l1), NOW),
        Err(Error::Revoked)
    );

    let valid_serial = hex::encode(L1_SERIAL);
    for serials in [
        vec![hex::encode([0x52; 20])],
        vec![valid_serial.clone(), valid_serial.clone()],
        vec![valid_serial.to_uppercase()],
        vec![valid_serial[2..].to_owned()],
    ] {
        let crl = Crl::new(&f.panel, NOW, serials);
        assert_eq!(
            AgentMaterial::new(&f.inputs(&crl, f.baseline(&crl)), NODE_ID, f.pin()).err(),
            Some(Error::RevocationObject)
        );
    }

    let crl = Crl::new(&f.panel, NOW, vec![]);
    let input = f.inputs(&crl, f.baseline(&crl));
    for bad in [
        SignedCrl {
            epoch: "other-epoch",
            ..input.crl
        },
        SignedCrl {
            version: VERSION + 1,
            ..input.crl
        },
    ] {
        assert_eq!(
            AgentMaterial::new(&LocalInputs { crl: bad, ..input }, NODE_ID, f.pin()).err(),
            Some(Error::RevocationObject)
        );
    }
}

#[test]
fn actual_der_and_role_must_match_not_just_name_key_or_serial() {
    let f = Fixture::new(1, 71);
    let crl = Crl::new(&f.panel, NOW, vec![]);
    let input = f.inputs(&crl, f.baseline(&crl));
    let agent = AgentMaterial::new(&input, NODE_ID, f.pin()).unwrap();
    let check = |leaves: CandidateLeaves<'_>| agent_at(&agent, leaves, NOW);

    let distinct_issuer = Fixture::new(6, 71);
    assert_eq!(check(f.candidate(&distinct_issuer.l1)), Err(Error::Chain));
    let extra = [f.l1[0].clone(), f.root.clone()];
    assert_eq!(check(f.candidate(&extra)), Err(Error::ChainShape));
    let wrong_pin = AgentMaterial::new(&input, NODE_ID, [0xfe; 32]).unwrap();
    assert_eq!(
        agent_at(&wrong_pin, f.candidate(&f.l1), NOW),
        Err(Error::ServicePin)
    );

    let mut variant = node_params();
    variant.not_after = date_time_ymd(2026, 2, 20);
    let changed: [CertificateDer<'static>; 1] =
        [variant.signed_by(&key_pair(4), &f.issuer).unwrap().into()];
    assert_eq!(spki_sha256(&changed[0]).unwrap(), f.issuances[0].spki_hash);
    assert_eq!(check(f.candidate(&changed)), Err(Error::LeafInventory));
    variant.serial_number = Some(SerialNumber::from_slice(&[0x2a; 19]));
    let short: [CertificateDer<'static>; 1] =
        [variant.signed_by(&key_pair(4), &f.issuer).unwrap().into()];
    assert_eq!(check(f.candidate(&short)), Err(Error::CertificateRole));

    let wrong_role = params(
        SERVICE_NAME,
        &[SERVICE_NAME],
        &SERVICE_SERIAL,
        vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    );
    let wrong_role: [CertificateDer<'static>; 1] = [wrong_role
        .signed_by(&key_pair(3), &f.issuer)
        .unwrap()
        .into()];
    assert_eq!(
        check(CandidateLeaves {
            service: &wrong_role,
            node: &f.l1
        }),
        Err(Error::CertificateRole)
    );

    let wrong_assignment = AgentMaterial::new(&input, [0x55; 16], f.pin()).unwrap();
    assert_eq!(
        agent_at(&wrong_assignment, f.candidate(&f.l1), NOW),
        Err(Error::CertificateRole)
    );
}

#[test]
fn ambiguous_inventory_issuance_registration_and_eligibility_fail_closed() {
    let f = Fixture::new(1, 71);
    let crl = Crl::new(&f.panel, NOW, vec![]);
    let binding = f.baseline(&crl);
    let input = f.inputs(&crl, binding);
    let colliding = [
        f.leaves[0],
        LeafRow {
            serial: SERVICE_SERIAL,
            ..f.leaves[1]
        },
    ];
    assert_eq!(
        AgentMaterial::new(
            &LocalInputs {
                leaves: &colliding,
                ..input
            },
            NODE_ID,
            f.pin()
        )
        .err(),
        Some(Error::LeafInventory)
    );

    let record = f.records(binding);
    let duplicates = [f.issuances[0]; 2];
    assert_eq!(
        PanelMaterial::new(
            &input,
            PanelRecords {
                issuances: &duplicates,
                ..record
            }
        )
        .err(),
        Some(Error::Issuance)
    );
    let duplicate_registrations = [f.registrations[0]; 2];
    assert_eq!(
        PanelMaterial::new(
            &input,
            PanelRecords {
                registrations: &duplicate_registrations,
                ..record
            }
        )
        .err(),
        Some(Error::Registration)
    );
    let duplicate_eligibility = [f.eligibility[0]; 2];
    assert_eq!(
        PanelMaterial::new(
            &input,
            PanelRecords {
                eligibility: &duplicate_eligibility,
                ..record
            }
        )
        .err(),
        Some(Error::Eligibility)
    );
    let different_binding = Baseline {
        epoch: "other-epoch",
        ..binding
    };
    assert_eq!(
        PanelMaterial::new(&input, f.records(different_binding)).err(),
        Some(Error::View)
    );

    let weak = [RegistrationRow {
        key: [0; 32],
        ..f.registrations[0]
    }];
    assert_eq!(
        PanelMaterial::new(
            &input,
            PanelRecords {
                registrations: &weak,
                ..record
            }
        )
        .err(),
        Some(Error::Registration)
    );
}

#[test]
fn exact_issuance_registration_and_eligibility_are_checked() {
    let f = Fixture::new(1, 71);
    let crl = Crl::new(&f.panel, NOW, vec![]);
    let binding = f.baseline(&crl);
    let input = f.inputs(&crl, binding);
    let record = f.records(binding);
    let other_key = SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes();
    let different_key = [RegistrationRow {
        key: other_key,
        ..f.registrations[0]
    }];
    let different_pin = [IssuanceRow {
        spki_hash: [0x61; 32],
        ..f.issuances[0]
    }];
    let different_window = [IssuanceRow {
        validity: Window {
            from: LEAF_WINDOW.from + 1,
            ..LEAF_WINDOW
        },
        ..f.issuances[0]
    }];
    let disabled = [EligibilityRow {
        disabled: true,
        ..f.eligibility[0]
    }];
    let no_allow = [EligibilityRow {
        allow_public_control_identity: false,
        ..f.eligibility[0]
    }];
    let wrong_key = [EligibilityRow {
        key: other_key,
        ..f.eligibility[0]
    }];

    for (records, expected) in [
        (
            PanelRecords {
                registrations: &different_key,
                ..record
            },
            Error::Registration,
        ),
        (
            PanelRecords {
                issuances: &different_pin,
                ..record
            },
            Error::Issuance,
        ),
        (
            PanelRecords {
                issuances: &different_window,
                ..record
            },
            Error::Issuance,
        ),
        (
            PanelRecords {
                eligibility: &disabled,
                ..record
            },
            Error::Eligibility,
        ),
        (
            PanelRecords {
                eligibility: &no_allow,
                ..record
            },
            Error::Eligibility,
        ),
        (
            PanelRecords {
                eligibility: &wrong_key,
                ..record
            },
            Error::Eligibility,
        ),
        (
            PanelRecords {
                eligibility: &[],
                ..record
            },
            Error::Eligibility,
        ),
    ] {
        let panel = PanelMaterial::new(&input, records).unwrap();
        assert_eq!(panel_at(&panel, f.candidate(&f.l1), NOW), Err(expected));
    }
}

#[test]
fn each_time_boundary_is_local_and_exclusive_at_the_end() {
    let f = Fixture::new(1, 71);
    let crl = Crl::new(&f.panel, NOW, vec![]);
    let binding = f.baseline(&crl);
    let agent = AgentMaterial::new(&f.inputs(&crl, binding), NODE_ID, f.pin()).unwrap();
    let leaves = f.candidate(&f.l1);
    assert_eq!(agent_at(&agent, leaves, NOW - 1), Err(Error::Window));
    assert_eq!(agent_at(&agent, leaves, NOW), Ok(()));
    assert_eq!(agent_at(&agent, leaves, NOW + 604_799), Ok(()));
    assert_eq!(agent_at(&agent, leaves, NOW + 604_800), Err(Error::Window));

    let mut clock = LocalClock::default();
    assert_eq!(agent.check(leaves, &mut clock, Some(NOW + 1)), Ok(()));
    assert_eq!(
        agent.check(leaves, &mut clock, Some(NOW)),
        Err(Error::Clock)
    );
    assert_eq!(
        agent.check(leaves, &mut clock, Some(NOW + 2)),
        Err(Error::Clock)
    );
    assert_eq!(
        agent.check(leaves, &mut LocalClock::default(), None),
        Err(Error::Clock)
    );

    let cutoff = Baseline {
        window: Window {
            from: NOW,
            until: NOW + 1,
        },
        ..binding
    };
    let agent = AgentMaterial::new(&f.inputs(&crl, cutoff), NODE_ID, f.pin()).unwrap();
    assert_eq!(agent_at(&agent, leaves, NOW), Ok(()));
    assert_eq!(agent_at(&agent, leaves, NOW + 1), Err(Error::Window));

    let ends = [EligibilityRow {
        validity: Window {
            from: NOW,
            until: NOW + 1,
        },
        ..f.eligibility[0]
    }];
    let panel = PanelMaterial::new(
        &f.inputs(&crl, binding),
        PanelRecords {
            eligibility: &ends,
            ..f.records(binding)
        },
    )
    .unwrap();
    assert_eq!(panel_at(&panel, leaves, NOW), Ok(()));
    assert_eq!(panel_at(&panel, leaves, NOW + 1), Err(Error::Eligibility));

    let near_cert_end = Crl::new(&f.panel, LEAF_WINDOW.until - 1, vec![]);
    let agent = AgentMaterial::new(
        &f.inputs(&near_cert_end, f.baseline(&near_cert_end)),
        NODE_ID,
        f.pin(),
    )
    .unwrap();
    assert_eq!(agent_at(&agent, leaves, LEAF_WINDOW.until - 1), Ok(()));
    assert_eq!(
        agent_at(&agent, leaves, LEAF_WINDOW.until),
        Err(Error::Window)
    );

    let overflow = Crl::new(&f.panel, i64::MAX, vec![]);
    assert_eq!(
        AgentMaterial::new(
            &f.inputs(&overflow, f.baseline(&overflow)),
            NODE_ID,
            f.pin()
        )
        .err(),
        Some(Error::Clock)
    );
}
