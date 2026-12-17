use std::num::NonZeroU16;

use relvo_public_identity_wire::{InnerExporterMaterial, TranscriptMaterial};
use sha2::{Digest, Sha256};

fn material(epoch: &str) -> TranscriptMaterial<'_> {
    TranscriptMaterial {
        public_port: NonZeroU16::new(45123).unwrap(),
        epoch,
        panel_id: [0x11; 32],
        node: [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x46, 0x07, 0x88, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ],
        issuer: [0x22; 32],
        service_leaf: [0x33; 32],
        service_spki: [0x44; 32],
        node_leaf: [0x55; 32],
        node_spki: [0x66; 32],
        node_serial: [0x77; 20],
        crl_version: 7,
        crl_sig_hash: [0x88; 32],
        na: [0x99; 32],
        np: [0xaa; 32],
        ta: 1_700_000_000,
        tp: 1_700_000_001,
        inner_exporter: InnerExporterMaterial::from_unverified_bytes([0xbb; 32]),
    }
}

fn check_vector(input: &[u8], length: usize, expected: [u8; 32]) {
    assert_eq!(input.len(), length);
    let actual: [u8; 32] = Sha256::digest(input).into();
    assert_eq!(actual, expected);
}

#[test]
fn frozen_contract_vectors_and_two_explicit_synthetic_tails() {
    assert_eq!(InnerExporterMaterial::LABEL, b"EXPORTER-Channel-Binding");
    assert_eq!(InnerExporterMaterial::CONTEXT, b"");
    let transcript = material("epoch-fixture-b").encode().unwrap();
    check_vector(
        transcript.as_bytes(),
        524,
        [
            0x93, 0x29, 0x69, 0x39, 0xaa, 0xa1, 0xfe, 0x33, 0xec, 0x2f, 0x60, 0x10, 0x0b, 0x95,
            0xa6, 0xb4, 0xc5, 0x78, 0xf5, 0xda, 0x79, 0x2d, 0x85, 0x81, 0x66, 0x20, 0x28, 0x03,
            0x6b, 0x50, 0x8d, 0x23,
        ],
    );
    check_vector(
        transcript.panel_proof_input().unwrap().as_bytes(),
        570,
        [
            0x2b, 0x76, 0x55, 0x6e, 0x7a, 0x6f, 0xc2, 0xfd, 0x1d, 0xab, 0x88, 0xf4, 0x4e, 0x83,
            0x8c, 0x46, 0xbf, 0x92, 0x2d, 0x34, 0x71, 0x0d, 0x22, 0x07, 0x5d, 0x37, 0xf1, 0x93,
            0x9d, 0x06, 0x2e, 0x75,
        ],
    );
    // Deliberately NOT signatures. These two additional vectors check only the
    // domain and concatenation of p, then p || a; they are not handshake evidence.
    let p = [0xcc; 64];
    let a = [0xdd; 64];
    check_vector(
        transcript.agent_proof_input(&p).unwrap().as_bytes(),
        634,
        [
            0x84, 0xcc, 0x23, 0xb5, 0x1f, 0xe6, 0x61, 0x73, 0xb9, 0xb1, 0xf8, 0xec, 0x69, 0x48,
            0xf2, 0xd3, 0xae, 0x2d, 0x90, 0xc1, 0xc1, 0x5d, 0xd9, 0xdb, 0xe1, 0xa8, 0x67, 0x85,
            0x68, 0xf4, 0x1d, 0xc4,
        ],
    );
    check_vector(
        transcript.identity_result_input(&p, &a).unwrap().as_bytes(),
        700,
        [
            0x2c, 0xd8, 0x2c, 0x08, 0x79, 0x00, 0x46, 0xd9, 0x4c, 0xfc, 0x2c, 0x49, 0x0c, 0xff,
            0x91, 0xc1, 0x50, 0x92, 0x5e, 0x42, 0x5f, 0xaf, 0xc3, 0x8b, 0xdb, 0xc9, 0x99, 0x49,
            0x2d, 0xdb, 0x5d, 0xc3,
        ],
    );
}

#[test]
fn exact_prefixed_domains_and_unsigned_tail_order() {
    let transcript = material("epoch-fixture-b").encode().unwrap();
    let p = [0xcc; 64];
    let a = [0xdd; 64];
    for (input, domain, tail) in [
        (
            transcript.panel_proof_input().unwrap(),
            "relvo.control.public.v1.identity/panel-proof",
            Vec::new(),
        ),
        (
            transcript.agent_proof_input(&p).unwrap(),
            "relvo.control.public.v1.identity/agent-proof",
            p.to_vec(),
        ),
        (
            transcript.identity_result_input(&p, &a).unwrap(),
            "relvo.control.public.v1.identity/identity-only",
            [p, a].concat(),
        ),
    ] {
        let expected = [
            &u16::try_from(domain.len()).unwrap().to_be_bytes()[..],
            domain.as_bytes(),
            transcript.as_bytes(),
            &tail,
        ]
        .concat();
        assert_eq!(input.as_bytes(), expected.as_slice());
    }
}

#[test]
fn epoch_serial_node_version_and_two_challenge_fields_are_strict() {
    let too_long = "a".repeat(65);
    for epoch in ["", "_", "á", "a\0b", &too_long] {
        assert!(material(epoch).encode().is_err());
    }
    for epoch in ["Z", "x-0", &"A".repeat(64)] {
        assert!(material(epoch).encode().is_ok());
    }
    let mut data = material("f");
    for first in [0, 0x80, 0xff] {
        data.node_serial[0] = first;
        assert!(data.encode().is_err());
    }
    for first in [1, 0x7f] {
        data.node_serial[0] = first;
        assert!(data.encode().is_ok());
    }
    let mut data = material("f");
    data.node = [0; 16];
    assert!(data.encode().is_err());
    let mut data = material("f");
    data.crl_version = 0;
    assert!(data.encode().is_err());
    let mut data = material("f");
    data.np = data.na;
    assert!(data.encode().is_err());
    let mut data = material("f");
    data.na = [0; 32];
    assert!(data.encode().is_err());
    let mut data = material("f");
    data.tp = 0;
    assert!(data.encode().is_err());
    let mut data = material("f");
    data.ta = i64::MAX.unsigned_abs() + 1;
    assert!(data.encode().is_err());
}

#[test]
fn local_numeric_port_controls_the_only_canonical_endpoint_text() {
    let mut data = material("f");
    for number in [1, 100, u16::MAX] {
        data.public_port = NonZeroU16::new(number).unwrap();
        let bytes = data.encode().unwrap();
        let endpoint = format!("wss://control.relvo.invalid:{number}/control/public");
        let prefixed = [
            &u16::try_from(endpoint.len()).unwrap().to_be_bytes()[..],
            endpoint.as_bytes(),
        ]
        .concat();
        assert_eq!(
            bytes
                .as_bytes()
                .windows(prefixed.len())
                .filter(|w| *w == prefixed.as_slice())
                .count(),
            1
        );
    }
}
