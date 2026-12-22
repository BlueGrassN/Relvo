use std::{
    io::Cursor,
    sync::{Arc, Barrier},
    thread,
};

use chrono::{Duration, Utc};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use relvo_crypto::{
    CryptoError, aead,
    ca::{MtlsPeerPolicy, NodeCertificate, RootCa, needs_renewal, node_dns_name},
    cdn_token,
    crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex, verify_wire_crl},
    ed25519::{self, NonceCache},
    password, pinning,
};
use rustls::{
    CertificateError, ClientConnection, Error as TlsError, ServerConnection, pki_types::ServerName,
};
use x509_parser::prelude::{FromDer, X509Certificate};

const NODE: [u8; 16] = [0x23; 16];
const PEER: [u8; 16] = [0x45; 16];
const NOW: i64 = 1_800_000_000;
const CHALLENGE_EPOCH: &str = "epoch-1";

#[test]
fn test_ed25519_window_and_replay() {
    let key = ed25519::generate_keypair().unwrap();
    let public = key.verifying_key();
    let other = ed25519::generate_keypair().unwrap();
    let node = "23232323232323232323232323232323";
    let nonce = [9; 32];
    let cache = NonceCache::new(2);
    for skew in [-65, 65] {
        let ts = NOW + skew;
        let sig = ed25519::sign_challenge(&key, node, &nonce, ts, CHALLENGE_EPOCH);
        assert!(matches!(
            ed25519::verify_challenge(
                &public,
                node,
                &nonce,
                ts,
                CHALLENGE_EPOCH,
                &sig,
                NOW,
                &cache
            ),
            Err(CryptoError::ClockSkewExceeded)
        ));
    }

    let ts = NOW + 60;
    let foreign = ed25519::sign_challenge(&other, node, &nonce, ts, CHALLENGE_EPOCH);
    assert!(matches!(
        ed25519::verify_challenge(
            &public,
            node,
            &nonce,
            ts,
            CHALLENGE_EPOCH,
            &foreign,
            NOW,
            &cache
        ),
        Err(CryptoError::InvalidSignature)
    ));
    let valid = ed25519::sign_challenge(&key, node, &nonce, ts, CHALLENGE_EPOCH);
    ed25519::verify_challenge(
        &public,
        node,
        &nonce,
        ts,
        CHALLENGE_EPOCH,
        &valid,
        NOW,
        &cache,
    )
    .unwrap();
    assert!(matches!(
        ed25519::verify_challenge(
            &public,
            node,
            &nonce,
            ts,
            CHALLENGE_EPOCH,
            &valid,
            ts + 60,
            &cache
        ),
        Err(CryptoError::ReplayedNonce)
    ));
    let new = ed25519::sign_challenge(&key, node, &nonce, ts + 121, CHALLENGE_EPOCH);
    ed25519::verify_challenge(
        &public,
        node,
        &nonce,
        ts + 121,
        CHALLENGE_EPOCH,
        &new,
        ts + 121,
        &cache,
    )
    .unwrap();
}

#[test]
fn test_challenge_epoch_binding_and_empty_epoch_rejected() {
    let key = ed25519::generate_keypair().unwrap();
    let public = key.verifying_key();
    let node = "node-a";
    let nonce = [3; 32];
    let cache = NonceCache::new(16);
    // Signed for epoch-1, verified against epoch-2: mismatch class.
    let sig = ed25519::sign_challenge(&key, node, &nonce, NOW, "epoch-1");
    assert!(matches!(
        ed25519::verify_challenge(&public, node, &nonce, NOW, "epoch-2", &sig, NOW, &cache),
        Err(CryptoError::InvalidSignature)
    ));
    // Empty epoch never verifies, even with a signature made over
    // the empty-epoch payload.
    let empty_sig = ed25519::sign_challenge(&key, node, &nonce, NOW, "");
    assert!(matches!(
        ed25519::verify_challenge(&public, node, &nonce, NOW, "", &empty_sig, NOW, &cache),
        Err(CryptoError::InvalidSignature)
    ));
    // Correct epoch verifies (fresh nonce so replay state is clean).
    let sig2 = ed25519::sign_challenge(&key, node, &[4; 32], NOW, "epoch-1");
    ed25519::verify_challenge(&public, node, &[4; 32], NOW, "epoch-1", &sig2, NOW, &cache).unwrap();
}

#[test]
fn test_ed25519_key_serialization() {
    let key = ed25519::generate_keypair().unwrap();
    let pem = ed25519::private_key_to_pem(&key).unwrap();
    let hex = ed25519::private_key_to_hex(&key);
    let base64 = ed25519::private_key_to_base64(&key);
    for loaded in [
        ed25519::private_key_from_pem(&pem).unwrap(),
        ed25519::private_key_from_hex(&hex).unwrap(),
        ed25519::private_key_from_base64(&base64).unwrap(),
    ] {
        assert_eq!(key.verifying_key(), loaded.verifying_key());
    }
    let public = key.verifying_key();
    let public_pem = ed25519::public_key_to_pem(&public).unwrap();
    let public_hex = ed25519::public_key_to_hex(&public);
    let public_base64 = ed25519::public_key_to_base64(&public);
    assert_eq!(ed25519::public_key_from_pem(&public_pem).unwrap(), public);
    assert_eq!(ed25519::public_key_from_hex(&public_hex).unwrap(), public);
    assert_eq!(
        ed25519::public_key_from_base64(&public_base64).unwrap(),
        public
    );
    assert!(ed25519::private_key_from_hex("00").is_err());
    assert!(ed25519::public_key_from_base64("+").is_err());
}

fn handshake(
    roots: &str,
    server: &NodeCertificate,
    client: &NodeCertificate,
    server_name: String,
    policy: &MtlsPeerPolicy,
) -> Result<(), TlsError> {
    let mut server = ServerConnection::new(Arc::new(policy.server_config(roots, server).unwrap()))?;
    let mut client = ClientConnection::new(
        Arc::new(policy.client_config(roots, client).unwrap()),
        ServerName::try_from(server_name).unwrap(),
    )?;
    for _ in 0..8 {
        let mut outbound = Vec::new();
        client.write_tls(&mut outbound).unwrap();
        if !outbound.is_empty() {
            server.read_tls(&mut Cursor::new(outbound)).unwrap();
            server.process_new_packets()?;
        }
        let mut outbound = Vec::new();
        server.write_tls(&mut outbound).unwrap();
        if !outbound.is_empty() {
            client.read_tls(&mut Cursor::new(outbound)).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("mTLS handshake did not finish");
}

#[test]
fn test_ca_leaf_30d_and_dual_ca_rotation() {
    let now = Utc::now();
    let ca1 = RootCa::generate("Old Relvo CA", now).unwrap();
    let ca2 = RootCa::generate("New Relvo CA", now).unwrap();
    let server1 = ca1
        .issue_node(
            NODE,
            &["extra.example"],
            &["192.0.2.10".parse().unwrap()],
            now,
        )
        .unwrap();
    let node_key = ed25519::generate_keypair().unwrap();
    let cert = ca2
        .issue_node_for_key(NODE, &[], &[], now, &node_key.verifying_key())
        .unwrap();
    let key_der = node_key.to_pkcs8_der().unwrap();
    let server2 = NodeCertificate::from_pem(&cert.pem(), key_der.as_bytes()).unwrap();
    let client = ca1.issue_node(PEER, &[], &[], now).unwrap();
    let (_, parsed) = X509Certificate::from_der(server1.certificate_der().as_ref()).unwrap();
    assert_eq!(
        parsed.validity().not_before.timestamp(),
        (now - Duration::minutes(5)).timestamp()
    );
    assert_eq!(
        parsed.validity().not_after.timestamp(),
        (now + Duration::days(30)).timestamp()
    );
    let name = node_dns_name(NODE);
    let common_name = parsed.subject().iter_common_name().next().unwrap();
    assert_eq!(common_name.as_str().unwrap(), name);
    let renew = |at| needs_renewal(server1.certificate_der(), at, Duration::days(1)).unwrap();
    assert!(!renew(now));
    assert!(renew(now + Duration::days(30)));

    let restored = RootCa::from_pem(&ca2.certificate_pem(), &ca2.private_key_der()).unwrap();
    let restored_leaf = restored.issue_node(NODE, &[], &[], now).unwrap();
    let roots = relvo_crypto::ca::dual_ca_bundle(&ca2, Some(&ca1));
    let panel = ed25519::generate_keypair().unwrap();
    let policy = MtlsPeerPolicy::new(Arc::new(bootstrapped_crl(&panel)));
    for server in [&server1, &server2, &restored_leaf] {
        handshake(&roots, server, &client, name.clone(), &policy).unwrap();
    }
    handshake(&roots, &server1, &client, "extra.example".into(), &policy).unwrap();
    handshake(&roots, &server1, &client, "192.0.2.10".into(), &policy).unwrap();
    assert!(handshake(&ca1.certificate_pem(), &server2, &client, name, &policy).is_err());
}

fn bootstrapped_crl(panel: &ed25519::SigningKey) -> CrlVerifier {
    let verifier = CrlVerifier::new(panel.verifying_key());
    verifier
        .update(&CrlSnapshot::sign(panel, 0, Utc::now().timestamp(), &[]).unwrap())
        .unwrap();
    verifier
}

fn crl_now() -> i64 {
    Utc::now().timestamp()
}

#[test]
fn test_signed_crl_revocation() {
    let now = Utc::now();
    let root = RootCa::generate("Relvo CA", now).unwrap();
    let leaf = root.issue_node(NODE, &[], &[], now).unwrap();
    let other = root.issue_node(PEER, &[], &[], now).unwrap();
    let serial = certificate_serial_hex(leaf.certificate_der().as_ref()).unwrap();
    let panel = ed25519::generate_keypair().unwrap();
    let roots = root.certificate_pem();
    let node = node_dns_name(NODE);
    let peer = node_dns_name(PEER);
    let verifier = Arc::new(CrlVerifier::new(panel.verifying_key()));
    let policy = MtlsPeerPolicy::new(Arc::clone(&verifier));
    let connect = || handshake(&roots, &leaf, &other, node.clone(), &policy);
    assert!(matches!(
        connect(),
        Err(TlsError::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure
        ))
    ));
    let bootstrap = CrlSnapshot::sign(&panel, 0, crl_now(), &[]).unwrap();
    let mut tampered = bootstrap.clone();
    tampered.signature[0] ^= 1;
    assert!(matches!(
        verifier.update(&tampered),
        Err(CryptoError::InvalidSignature)
    ));
    assert!(connect().is_err());
    verifier.update(&bootstrap).unwrap();
    connect().unwrap();

    let snapshot = CrlSnapshot::sign(&panel, 1, crl_now(), std::slice::from_ref(&serial)).unwrap();
    let restored = CrlVerifier::new(panel.verifying_key());
    restored.update(&snapshot).unwrap();
    assert!(matches!(
        restored.check_certificate(leaf.certificate_der().as_ref()),
        Err(CryptoError::CertificateRevoked(s)) if s == serial
    ));
    restored
        .check_certificate(other.certificate_der().as_ref())
        .unwrap();
    assert!(restored.update(&bootstrap).is_err());
    let policy = MtlsPeerPolicy::new(Arc::new(restored));
    for (server, client, name) in [(&leaf, &other, node), (&other, &leaf, peer)] {
        assert!(matches!(
            handshake(&roots, server, client, name, &policy),
            Err(TlsError::InvalidCertificate(CertificateError::Revoked))
        ));
    }
}

#[test]
fn test_ca_offline_grace_preserves_security_checks() {
    let now = Utc::now();
    let issued = now - Duration::days(31);
    let root = RootCa::generate("Relvo CA", issued).unwrap();
    let outsider = RootCa::generate("Untrusted CA", issued).unwrap();
    let expired = root.issue_node(NODE, &[], &[], issued).unwrap();
    let foreign = outsider.issue_node(NODE, &[], &[], issued).unwrap();
    let future = root
        .issue_node(NODE, &[], &[], now + Duration::days(1))
        .unwrap();
    let client = root.issue_node(PEER, &[], &[], now).unwrap();
    let panel = ed25519::generate_keypair().unwrap();
    let verifier = Arc::new(bootstrapped_crl(&panel));
    let policy = MtlsPeerPolicy::new(Arc::clone(&verifier));
    let roots = root.certificate_pem();
    let name = node_dns_name(NODE);
    let peer = node_dns_name(PEER);

    assert!(handshake(&roots, &expired, &client, name.clone(), &policy).is_err());
    // Some(secs) opens a bounded grace window starting at disconnect.
    policy.set_control_plane_state(false, Some(3600));
    handshake(&roots, &expired, &client, name.clone(), &policy).unwrap();
    handshake(&roots, &client, &expired, peer, &policy).unwrap();
    // Reconnecting clears the grace immediately.
    policy.set_control_plane_state(true, None);
    assert!(handshake(&roots, &expired, &client, name.clone(), &policy).is_err());
    // None means no grace at all, and a zero-length window admits nothing.
    policy.set_control_plane_state(false, None);
    assert!(handshake(&roots, &expired, &client, name.clone(), &policy).is_err());
    policy.set_control_plane_state(false, Some(0));
    assert!(handshake(&roots, &expired, &client, name.clone(), &policy).is_err());
    policy.set_control_plane_state(false, Some(3600));
    assert!(handshake(&roots, &foreign, &client, name.clone(), &policy).is_err());
    assert!(handshake(&roots, &future, &client, name.clone(), &policy).is_err());
    assert!(handshake(&roots, &expired, &client, "wrong.example".into(), &policy).is_err());

    let serial = certificate_serial_hex(expired.certificate_der().as_ref()).unwrap();
    verifier
        .update(&CrlSnapshot::sign(&panel, 2, crl_now(), &[serial]).unwrap())
        .unwrap();
    assert!(matches!(
        handshake(&roots, &expired, &client, name, &policy),
        Err(TlsError::InvalidCertificate(CertificateError::Revoked))
    ));
}

#[test]
fn test_aead_backup_roundtrip_and_tamper() {
    let passphrase = b"correct horse battery staple";
    let metadata = b"cluster-epoch=12";
    let plain = b"root CA key and database archive";
    let bundle = aead::encrypt_backup(passphrase, metadata, plain).unwrap();
    assert!(bundle.starts_with(b"RVBK1"));
    assert_ne!(
        bundle,
        aead::encrypt_backup(passphrase, metadata, plain).unwrap()
    );
    assert_eq!(
        &*aead::decrypt_backup(passphrase, metadata, &bundle).unwrap(),
        plain
    );
    assert!(matches!(
        aead::decrypt_backup(b"wrong", metadata, &bundle),
        Err(CryptoError::AeadFailed)
    ));
    let mut altered_aad = *metadata;
    altered_aad[0] ^= 1;
    assert!(aead::decrypt_backup(passphrase, &altered_aad, &bundle).is_err());
    for index in [0, 5, 21, bundle.len() - 1] {
        let mut tampered = bundle.clone();
        tampered[index] ^= 1;
        assert!(aead::decrypt_backup(passphrase, metadata, &tampered).is_err());
    }
    assert!(aead::decrypt_backup(passphrase, metadata, &bundle[..20]).is_err());

    let master = [17; 32];
    let one_byte_over = vec![0; 16_385];
    assert!(aead::encrypt_ca_key(&master, metadata, &one_byte_over).is_err());
    // CA entry points require Ed25519 PKCS#8, not arbitrary plaintext.
    assert!(aead::encrypt_ca_key(&master, metadata, plain).is_err());
    let ca_key = ed25519::generate_keypair().unwrap();
    let pkcs8 = ca_key.to_pkcs8_der().unwrap();
    let pkcs8 = pkcs8.as_bytes();
    let sealed = aead::encrypt_ca_key(&master, metadata, pkcs8).unwrap();
    let backup = aead::rewrap_ca_key(&master, passphrase, metadata, &sealed).unwrap();
    // The CA passphrase backup uses its own magic, distinct from generic RVBK1.
    assert!(backup.starts_with(b"RVCA1"));
    assert!(!backup.starts_with(b"RVBK1"));
    assert!(aead::decrypt_backup(passphrase, metadata, &backup).is_err());
    let new_master = [31; 32];
    let restored = aead::restore_ca_key(&new_master, passphrase, metadata, &backup).unwrap();
    assert_eq!(
        &*aead::decrypt_ca_key(&new_master, metadata, &restored).unwrap(),
        pkcs8
    );
    assert!(aead::decrypt_ca_key(&master, metadata, &restored).is_err());
    // The CA entry point rejects a generic backup even with valid PKCS#8 inside;
    // the generic entry point can still recover such a legacy bundle.
    let generic = aead::encrypt_backup(passphrase, metadata, pkcs8).unwrap();
    assert!(generic.starts_with(b"RVBK1"));
    assert!(aead::restore_ca_key(&new_master, passphrase, metadata, &generic).is_err());
    let recovered = aead::decrypt_backup(passphrase, metadata, &generic).unwrap();
    assert_eq!(&*recovered, pkcs8);
    let resealed = aead::encrypt_ca_key(&new_master, metadata, &recovered).unwrap();
    assert_eq!(
        &*aead::decrypt_ca_key(&new_master, metadata, &resealed).unwrap(),
        pkcs8
    );
    // Swapping a generic bundle's magic to the CA magic still fails: the
    // magic is bound into the AEAD header/AAD, not trusted on its own.
    let mut forged = generic.clone();
    forged[..5].copy_from_slice(b"RVCA1");
    assert!(aead::restore_ca_key(&new_master, passphrase, metadata, &forged).is_err());
}

#[test]
fn test_spki_pin_and_cdn_token_and_argon2() {
    let now = Utc::now();
    let ca = RootCa::generate("Relvo CA", now).unwrap();
    let leaf = ca.issue_node(NODE, &[], &[], now).unwrap();
    let pin = pinning::spki_sha256(leaf.certificate_der().as_ref()).unwrap();
    let ca_pin = pinning::spki_sha256(ca.certificate_der().as_ref()).unwrap();
    pinning::verify_spki_pin(leaf.certificate_der().as_ref(), &pin).unwrap();
    pinning::verify_spki_pin(ca.certificate_der().as_ref(), &ca_pin).unwrap();
    assert!(matches!(
        pinning::verify_spki_pin(leaf.certificate_der().as_ref(), &ca_pin),
        Err(CryptoError::PinMismatch)
    ));

    let key = ed25519::generate_keypair().unwrap();
    let wrong = ed25519::generate_keypair().unwrap();
    let cache = NonceCache::new(1);
    let audience = "cdn.example.test";
    let bogus = cdn_token::mint(&wrong, NODE, NOW, &[6; 16], audience).unwrap();
    let unknown = cdn_token::mint(&key, PEER, NOW, &[6; 16], audience).unwrap();
    let token = cdn_token::mint(&key, NODE, NOW, &[6; 16], audience).unwrap();
    let public = key.verifying_key();
    let lookup = |id| (id == NODE).then_some(public);
    assert!(matches!(
        cdn_token::verify(&bogus, NOW, audience, &cache, lookup),
        Err(CryptoError::InvalidSignature)
    ));
    assert!(cdn_token::verify(&unknown, NOW, audience, &cache, lookup).is_err());
    // Audience binding: the same token fails for any other audience, while
    // case and a trailing dot normalize to the same audience.
    assert!(matches!(
        cdn_token::verify(&token, NOW, "other.example.test", &cache, lookup),
        Err(CryptoError::InvalidSignature)
    ));
    assert_eq!(
        cdn_token::verify(&token, NOW, "CDN.Example.Test.", &cache, lookup).unwrap(),
        NODE
    );
    let tampered = token.replacen(&NOW.to_string(), &(NOW + 1).to_string(), 1);
    assert!(matches!(
        cdn_token::verify(&tampered, NOW, audience, &cache, lookup),
        Err(CryptoError::InvalidSignature)
    ));
    assert!(cdn_token::verify(&(token.clone() + ".extra"), NOW, audience, &cache, lookup).is_err());
    assert!(matches!(
        cdn_token::verify(&token, NOW - 61, audience, &cache, lookup),
        Err(CryptoError::ClockSkewExceeded)
    ));
    assert!(matches!(
        cdn_token::verify(&token, NOW, audience, &cache, lookup),
        Err(CryptoError::ReplayedNonce)
    ));
    let fresh = cdn_token::mint(&key, NODE, NOW + 1, &[7; 16], audience).unwrap();
    assert!(cdn_token::verify(&fresh, NOW + 1, audience, &cache, lookup).is_err());
    assert!(matches!(
        cdn_token::verify(&token, NOW + 1, audience, &cache, lookup),
        Err(CryptoError::ReplayedNonce)
    ));
    let later = cdn_token::mint(&key, NODE, NOW + 61, &[7; 16], audience).unwrap();
    cdn_token::verify(&later, NOW + 61, audience, &cache, lookup).unwrap();

    // Nonce bounds are enforced on mint and before nonce decoding on verify,
    // with the signature-length check taking precedence.
    assert!(cdn_token::mint(&key, NODE, NOW, &[6; 15], audience).is_err());
    assert!(cdn_token::mint(&key, NODE, NOW, &[6; 65], audience).is_err());
    assert!(cdn_token::mint(&key, NODE, NOW, &[6; 64], audience).is_ok());
    assert!(cdn_token::mint(&key, NODE, NOW, &[6; 16], "bad|audience").is_err());
    let node_hex = hex::encode(NODE);
    let huge_nonce = format!("{node_hex}.{NOW}.{}.short", "aa".repeat(65));
    assert!(matches!(
        cdn_token::verify(&huge_nonce, NOW, audience, &cache, lookup),
        Err(CryptoError::MalformedToken(reason)) if reason.contains("signature")
    ));
    let huge_nonce = format!("{node_hex}.{NOW}.{}.{}", "aa".repeat(65), "A".repeat(86));
    assert!(matches!(
        cdn_token::verify(&huge_nonce, NOW, audience, &cache, lookup),
        Err(CryptoError::MalformedToken(reason)) if reason.contains("nonce")
    ));

    let hash = password::hash_password(b"test password").unwrap();
    assert!(hash.starts_with("$argon2id$v=19$"));
    assert_ne!(hash, password::hash_password(b"test password").unwrap());
    assert!(password::verify_password(b"test password", &hash).unwrap());
    assert!(!password::verify_password(b"wrong password", &hash).unwrap());
    let missing_digest = hash.rsplit_once('$').unwrap().0;
    assert!(password::verify_password(b"test password", missing_digest).is_err());
    let oversized = vec![b'a'; password::MAX_PASSWORD_LEN + 1];
    assert!(matches!(
        password::hash_password(&oversized),
        Err(CryptoError::PasswordHash(reason)) if reason.contains("maximum length")
    ));
    assert!(matches!(
        password::verify_password(&oversized, &hash),
        Err(CryptoError::PasswordHash(reason)) if reason.contains("maximum length")
    ));
}

#[test]
fn test_cdn_nonce_admission_is_atomic() {
    let key = ed25519::generate_keypair().unwrap();
    let public = key.verifying_key();
    let token = cdn_token::mint(&key, NODE, NOW, &[41; 16], "cdn.example.test").unwrap();
    let cache = NonceCache::new(8);
    let start = Barrier::new(8);
    thread::scope(|scope| {
        let attempts: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    cdn_token::verify(&token, NOW, "cdn.example.test", &cache, |id| {
                        (id == NODE).then_some(public)
                    })
                })
            })
            .collect();
        let mut accepted = 0;
        for attempt in attempts {
            match attempt.join().unwrap() {
                Ok(id) => {
                    assert_eq!(id, NODE);
                    accepted += 1;
                }
                Err(error) => assert!(matches!(error, CryptoError::ReplayedNonce)),
            }
        }
        assert_eq!(accepted, 1);
    });
}

#[test]
fn test_cdn_token_path_binding_and_authority_normalization() {
    // normalize_authority is the single shared authority canonicalizer:
    // lowercase, de-dot the host part only (even before a port), and leave
    // bracketed/bare IPv6 literals lowercased but otherwise intact.
    assert_eq!(
        cdn_token::normalize_authority("CDN.Example.Test."),
        "cdn.example.test"
    );
    assert_eq!(
        cdn_token::normalize_authority("Example.COM.:9443"),
        "example.com:9443"
    );
    assert_eq!(
        cdn_token::normalize_authority("  example.com.:9443 "),
        "example.com:9443"
    );
    assert_eq!(
        cdn_token::normalize_authority("[FE80::ABCD]:9443"),
        "[fe80::abcd]:9443"
    );
    assert_eq!(cdn_token::normalize_authority("[::1]"), "[::1]");
    assert_eq!(cdn_token::normalize_authority("::1"), "::1");

    let key = ed25519::generate_keypair().unwrap();
    let public = key.verifying_key();
    let lookup = |id| (id == NODE).then_some(public);
    let cache = NonceCache::new(16);

    // Same host, different path: tokens must not cross-verify.
    let token_a = cdn_token::mint(&key, NODE, NOW, &[1; 16], "cdn.example.test:9443|/a").unwrap();
    assert!(matches!(
        cdn_token::verify(&token_a, NOW, "cdn.example.test:9443|/b", &cache, lookup),
        Err(CryptoError::InvalidSignature)
    ));
    // The bare authority (no path) is a different audience than authority|path.
    assert!(matches!(
        cdn_token::verify(&token_a, NOW, "cdn.example.test:9443", &cache, lookup),
        Err(CryptoError::InvalidSignature)
    ));
    // Paths are case-sensitive.
    assert!(matches!(
        cdn_token::verify(&token_a, NOW, "cdn.example.test:9443|/A", &cache, lookup),
        Err(CryptoError::InvalidSignature)
    ));
    // Case and a trailing dot in the host normalize to the same audience.
    assert_eq!(
        cdn_token::verify(&token_a, NOW, "CDN.Example.Test.:9443|/a", &cache, lookup).unwrap(),
        NODE
    );
    // Replaying the consumed token on its own path is still rejected.
    assert!(matches!(
        cdn_token::verify(&token_a, NOW, "cdn.example.test:9443|/a", &cache, lookup),
        Err(CryptoError::ReplayedNonce)
    ));

    // A token minted for /b verifies on /b but not on /a (mutual exclusion).
    let token_b = cdn_token::mint(&key, NODE, NOW, &[2; 16], "cdn.example.test:9443|/b").unwrap();
    assert!(matches!(
        cdn_token::verify(&token_b, NOW, "cdn.example.test:9443|/a", &cache, lookup),
        Err(CryptoError::InvalidSignature)
    ));
    assert_eq!(
        cdn_token::verify(&token_b, NOW, "cdn.example.test:9443|/b", &cache, lookup).unwrap(),
        NODE
    );

    // Mint-side normalization: trailing-dot/case variants mint the same
    // audience the canonical verify side expects.
    let dotted = cdn_token::mint(&key, NODE, NOW, &[3; 16], "CDN.Example.Test.:9443|/a").unwrap();
    assert_eq!(
        cdn_token::verify(&dotted, NOW, "cdn.example.test:9443|/a", &cache, lookup).unwrap(),
        NODE
    );

    // IPv6 literal authorities are lowercased, never de-dotted, and still
    // bind the path.
    let v6 = cdn_token::mint(&key, NODE, NOW, &[4; 16], "[FE80::1]:9443|/a").unwrap();
    assert!(matches!(
        cdn_token::verify(&v6, NOW, "[fe80::1]:9443|/b", &cache, lookup),
        Err(CryptoError::InvalidSignature)
    ));
    assert_eq!(
        cdn_token::verify(&v6, NOW, "[fe80::1]:9443|/a", &cache, lookup).unwrap(),
        NODE
    );

    // Malformed audiences fail closed on both mint and verify.
    for bad in [
        "cdn.example.test|relative",
        "cdn.example.test|/a|b",
        "cdn.example.test|",
        "|/a",
        "cdn.example.test/a",
        "cdn.example.test|/a b",
        "...|/a",
        "...:9443|/a",
    ] {
        assert!(
            cdn_token::mint(&key, NODE, NOW, &[9; 16], bad).is_err(),
            "{bad}"
        );
        assert!(
            cdn_token::verify(&token_b, NOW, bad, &cache, lookup).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn test_challenge_payload_has_domain_prefix() {
    let payload = ed25519::challenge_payload("node-a", &[1; 32], NOW, CHALLENGE_EPOCH);
    assert!(payload.starts_with(b"relvo-challenge-v2|node-a"));
    // Hand-built exact v2 layout: prefix ‖ node ‖ nonce ‖ ts:be ‖
    // epoch_len:u32be ‖ epoch.
    let mut expected = b"relvo-challenge-v2|node-a".to_vec();
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&NOW.to_be_bytes());
    expected.extend_from_slice(
        &u32::try_from(CHALLENGE_EPOCH.len())
            .expect("epoch len fits u32")
            .to_be_bytes(),
    );
    expected.extend_from_slice(CHALLENGE_EPOCH.as_bytes());
    assert_eq!(payload, expected);
}

#[test]
fn test_nonce_cache_per_node_quota_isolates_nodes() {
    let key = ed25519::generate_keypair().unwrap();
    let public = key.verifying_key();
    let cache = NonceCache::new_with_per_node_limit(100, 2);
    let nonce = |seed: u8| {
        let mut bytes = [0; 32];
        bytes[0] = seed;
        bytes
    };
    for seed in [1, 2] {
        let n = nonce(seed);
        let sig = ed25519::sign_challenge(&key, "node-a", &n, NOW, CHALLENGE_EPOCH);
        ed25519::verify_challenge(
            &public,
            "node-a",
            &n,
            NOW,
            CHALLENGE_EPOCH,
            &sig,
            NOW,
            &cache,
        )
        .unwrap();
    }
    // Node-a is at its quota: a fresh nonce still fails closed...
    let n = nonce(3);
    let sig = ed25519::sign_challenge(&key, "node-a", &n, NOW, CHALLENGE_EPOCH);
    assert!(matches!(
        ed25519::verify_challenge(
            &public,
            "node-a",
            &n,
            NOW,
            CHALLENGE_EPOCH,
            &sig,
            NOW,
            &cache
        ),
        Err(CryptoError::ReplayedNonce)
    ));
    // ...while node-b keeps its own quota.
    let sig = ed25519::sign_challenge(&key, "node-b", &n, NOW, CHALLENGE_EPOCH);
    ed25519::verify_challenge(
        &public,
        "node-b",
        &n,
        NOW,
        CHALLENGE_EPOCH,
        &sig,
        NOW,
        &cache,
    )
    .unwrap();
    // After expiry the per-node counter is decremented and node-a fits again.
    let later = NOW + 121;
    let n = nonce(4);
    let sig = ed25519::sign_challenge(&key, "node-a", &n, later, CHALLENGE_EPOCH);
    ed25519::verify_challenge(
        &public,
        "node-a",
        &n,
        later,
        CHALLENGE_EPOCH,
        &sig,
        later,
        &cache,
    )
    .unwrap();
}

#[test]
fn test_nonce_cache_default_per_node_limit_scales_with_capacity() {
    let key = ed25519::generate_keypair().unwrap();
    let public = key.verifying_key();
    // capacity 4096 -> default per-node limit 64.
    let cache = NonceCache::new(4096);
    let nonce = |seed: u32| {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&seed.to_be_bytes());
        bytes
    };
    for seed in 0..64u32 {
        let n = nonce(seed);
        let sig = ed25519::sign_challenge(&key, "node-a", &n, NOW, CHALLENGE_EPOCH);
        ed25519::verify_challenge(
            &public,
            "node-a",
            &n,
            NOW,
            CHALLENGE_EPOCH,
            &sig,
            NOW,
            &cache,
        )
        .unwrap();
    }
    let n = nonce(64);
    let sig = ed25519::sign_challenge(&key, "node-a", &n, NOW, CHALLENGE_EPOCH);
    assert!(matches!(
        ed25519::verify_challenge(
            &public,
            "node-a",
            &n,
            NOW,
            CHALLENGE_EPOCH,
            &sig,
            NOW,
            &cache
        ),
        Err(CryptoError::ReplayedNonce)
    ));
}

#[test]
fn test_crl_issued_at_monotonic_limit_and_freshness() {
    let panel = ed25519::generate_keypair().unwrap();
    let verifier = CrlVerifier::new(panel.verifying_key());
    let issued = crl_now();
    verifier
        .update(&CrlSnapshot::sign(&panel, 1, issued, &[]).unwrap())
        .unwrap();
    // issued_at regression is rejected even with a higher version.
    let regressed = CrlSnapshot::sign(&panel, 2, issued - 1, &[]).unwrap();
    assert!(matches!(
        verifier.update(&regressed),
        Err(CryptoError::Tls(reason)) if reason.contains("issued_at")
    ));
    // Equal issued_at with a higher version is allowed (monotonic non-decreasing).
    verifier
        .update(&CrlSnapshot::sign(&panel, 2, issued, &[]).unwrap())
        .unwrap();
    // More than MAX_REVOKED_SERIALS entries are rejected at sign and update time.
    let too_many = vec!["aa".to_string(); 16_385];
    assert!(CrlSnapshot::sign(&panel, 3, issued, &too_many).is_err());
    let mut oversized = CrlSnapshot::sign(&panel, 3, issued, &[]).unwrap();
    oversized.revoked_serials = too_many;
    assert!(verifier.update(&oversized).is_err());

    // Freshness: a snapshot whose next_update has passed is stale at check time.
    let now = Utc::now();
    let root = RootCa::generate("Relvo CA", now).unwrap();
    let leaf = root.issue_node(NODE, &[], &[], now).unwrap();
    let stale_issued = issued - 8 * 24 * 60 * 60;
    let stale = CrlVerifier::new(panel.verifying_key());
    stale
        .update(&CrlSnapshot::sign(&panel, 1, stale_issued, &[]).unwrap())
        .unwrap();
    assert!(matches!(
        stale.check_certificate_at(leaf.certificate_der().as_ref(), issued),
        Err(CryptoError::Tls(reason)) if reason.contains("stale")
    ));
    assert!(matches!(
        stale.check_chain(&[leaf.certificate_der().as_ref()], issued),
        Err(CryptoError::Tls(reason)) if reason.contains("stale")
    ));
}

#[test]
fn test_crl_same_version_refresh_relaxation() {
    let panel = ed25519::generate_keypair().unwrap();
    let verifier = CrlVerifier::new(panel.verifying_key());
    let issued = crl_now();
    let v1 = CrlSnapshot::sign(&panel, 1, issued, &["aa".to_string()]).unwrap();
    verifier.update(&v1).unwrap();
    // Exact duplicate is idempotent.
    verifier.update(&v1).unwrap();
    // Same version, strictly newer issued_at: accepted refresh.
    let refresh = CrlSnapshot::sign(&panel, 1, issued + 10, &["bb".to_string()]).unwrap();
    verifier.update(&refresh).unwrap();
    // Same version, issued_at not advancing (different content): rejected.
    let same_issued = CrlSnapshot::sign(&panel, 1, issued + 10, &["cc".to_string()]).unwrap();
    assert!(verifier.update(&same_issued).is_err());
    // Same version, older issued_at: rejected.
    let older = CrlSnapshot::sign(&panel, 1, issued + 5, &[]).unwrap();
    assert!(verifier.update(&older).is_err());
    // Lower version with newer issued_at: rejected.
    let lower = CrlSnapshot::sign(&panel, 0, issued + 20, &[]).unwrap();
    assert!(verifier.update(&lower).is_err());
    // The refreshed snapshot is the installed one (exact duplicate of
    // the refresh is again idempotent).
    verifier.update(&refresh).unwrap();
}

/// Hand-built wire signature following the panel-core formula in
/// `services/ca/crl.rs` verbatim (independent of the implementation's
/// `wire_crl_payload` helper, so a byte drift on either side fails).
fn wire_sign(
    panel: &ed25519::SigningKey,
    epoch: &str,
    version: u64,
    issued_at: i64,
    serials: &[String],
) -> Vec<u8> {
    let mut payload = b"relvo-v1|crl|".to_vec();
    payload.extend_from_slice(epoch.as_bytes());
    payload.push(b'|');
    payload.extend_from_slice(&version.to_be_bytes());
    payload.extend_from_slice(&issued_at.to_be_bytes());
    for serial in serials {
        payload.push(b'|');
        payload.extend_from_slice(serial.as_bytes());
    }
    ed25519::sign(panel, &payload).to_vec()
}

#[test]
fn test_wire_crl_verify_and_update() {
    let panel = ed25519::generate_keypair().unwrap();
    let public = panel.verifying_key();
    let issued = crl_now();
    let serials = vec!["aa".to_string(), "bb".to_string()];
    let sig = wire_sign(&panel, "epoch-1", 3, issued, &serials);
    verify_wire_crl("epoch-1", 3, issued, &serials, &sig, &public).unwrap();
    // Wrong epoch / tampered version / tampered serial all fail.
    assert!(verify_wire_crl("epoch-2", 3, issued, &serials, &sig, &public).is_err());
    assert!(verify_wire_crl("", 3, issued, &serials, &sig, &public).is_err());
    assert!(verify_wire_crl("epoch-1", 4, issued, &serials, &sig, &public).is_err());
    let tampered = vec!["aa".to_string(), "bc".to_string()];
    assert!(verify_wire_crl("epoch-1", 3, issued, &tampered, &sig, &public).is_err());
    // Non-canonical wire forms reject even with a signature over the
    // canonical payload: unsorted, duplicated, uppercase.
    let unsorted = vec!["bb".to_string(), "aa".to_string()];
    assert!(verify_wire_crl("epoch-1", 3, issued, &unsorted, &sig, &public).is_err());
    let dup = vec!["aa".to_string(), "aa".to_string()];
    assert!(verify_wire_crl("epoch-1", 3, issued, &dup, &sig, &public).is_err());
    let upper = vec!["AA".to_string()];
    let upper_sig = wire_sign(&panel, "epoch-1", 3, issued, &upper);
    assert!(verify_wire_crl("epoch-1", 3, issued, &upper, &upper_sig, &public).is_err());
    // Short signature rejects.
    assert!(verify_wire_crl("epoch-1", 3, issued, &serials, &sig[..10], &public).is_err());

    // update_wire installs through the shared monotonic machine:
    // applied version returned, same-version refresh accepted, stale
    // same-version redelivery rejected, exact duplicate idempotent.
    let verifier = CrlVerifier::new(public);
    assert_eq!(
        verifier
            .update_wire("epoch-1", 3, issued, &serials, &sig, &public)
            .unwrap(),
        3
    );
    assert_eq!(
        verifier
            .update_wire("epoch-1", 3, issued, &serials, &sig, &public)
            .unwrap(),
        3
    );
    let refresh_serials = vec!["cc".to_string()];
    let refresh_sig = wire_sign(&panel, "epoch-1", 3, issued + 10, &refresh_serials);
    assert_eq!(
        verifier
            .update_wire(
                "epoch-1",
                3,
                issued + 10,
                &refresh_serials,
                &refresh_sig,
                &public
            )
            .unwrap(),
        3
    );
    let stale_sig = wire_sign(&panel, "epoch-1", 3, issued + 5, &refresh_serials);
    assert!(
        verifier
            .update_wire(
                "epoch-1",
                3,
                issued + 5,
                &refresh_serials,
                &stale_sig,
                &public
            )
            .is_err()
    );
}

#[test]
fn test_crl_check_chain_rejects_revoked_intermediate() {
    let now = Utc::now();
    let root = RootCa::generate("Relvo CA", now).unwrap();
    let leaf = root.issue_node(NODE, &[], &[], now).unwrap();
    let root_serial = certificate_serial_hex(root.certificate_der().as_ref()).unwrap();
    let panel = ed25519::generate_keypair().unwrap();
    let verifier = CrlVerifier::new(panel.verifying_key());
    verifier
        .update(
            &CrlSnapshot::sign(&panel, 1, crl_now(), std::slice::from_ref(&root_serial)).unwrap(),
        )
        .unwrap();
    // The leaf itself is clean...
    verifier
        .check_certificate_at(leaf.certificate_der().as_ref(), crl_now())
        .unwrap();
    // ...but a chain containing the revoked intermediate CA is rejected.
    assert!(matches!(
        verifier.check_chain(
            &[
                leaf.certificate_der().as_ref(),
                root.certificate_der().as_ref()
            ],
            crl_now()
        ),
        Err(CryptoError::CertificateRevoked(serial)) if serial == root_serial
    ));
}

#[test]
fn test_mtls_policy_uses_strict_ca_roots() {
    let now = Utc::now();
    let root = RootCa::generate("Relvo CA", now).unwrap();
    let leaf = root.issue_node(NODE, &[], &[], now).unwrap();
    let panel = ed25519::generate_keypair().unwrap();
    let policy = MtlsPeerPolicy::new(Arc::new(bootstrapped_crl(&panel)));
    // A non-CA leaf bundle is rejected by the strict provisioned parser.
    let key = ed25519::generate_keypair().unwrap();
    let cert = root
        .issue_node_for_key(PEER, &[], &[], now, &key.verifying_key())
        .unwrap();
    assert!(policy.client_config(&cert.pem(), &leaf).is_err());
    assert!(policy.server_config(&cert.pem(), &leaf).is_err());
    // A bundle with a private-key block mixed in is rejected too.
    let poisoned = format!(
        "{}\n-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----",
        root.certificate_pem()
    );
    assert!(policy.client_config(&poisoned, &leaf).is_err());
    // The genuine CA bundle still builds.
    assert!(policy.client_config(&root.certificate_pem(), &leaf).is_ok());
}

/// Canonical grace translation: `None` (operator config) means
/// grace until cert expiry — NOT no-grace — clamped at 0;
/// `Some(cap)` is verbatim. (audit-cert doc-behavior subset)
#[test]
fn test_effective_offline_grace_canonical_semantics() {
    use relvo_crypto::crl::effective_offline_grace_secs;
    let disconnected = 1_700_000_000;
    let expires = disconnected + 1000;
    assert_eq!(
        effective_offline_grace_secs(None, expires, disconnected),
        1000
    );
    assert_eq!(
        effective_offline_grace_secs(None, disconnected - 1, disconnected),
        0
    );
    assert_eq!(effective_offline_grace_secs(None, 0, disconnected), 0);
    assert_eq!(
        effective_offline_grace_secs(Some(30), expires, disconnected),
        30
    );
    assert_eq!(
        effective_offline_grace_secs(Some(0), expires, disconnected),
        0
    );
}

/// `certificate_expiry_unix` agrees with `needs_renewal`: a cert
/// issued at `now` (30d life) is not due at a 1-day threshold and
/// reports expiry ≈ now + 30d.
#[test]
fn test_certificate_expiry_unix_matches_lifetime() {
    let now = Utc::now();
    let root = RootCa::generate("Relvo CA", now).unwrap();
    let leaf = root.issue_node(NODE, &[], &[], now).unwrap();
    let expiry = relvo_crypto::ca::certificate_expiry_unix(leaf.certificate_der()).unwrap();
    let remaining = expiry - now.timestamp();
    assert!(
        (29 * 86_400..=30 * 86_400).contains(&remaining),
        "expiry ~30d after issuance, got {remaining}"
    );
    assert!(!needs_renewal(leaf.certificate_der(), now, Duration::days(1)).unwrap());
    assert!(needs_renewal(leaf.certificate_der(), now, Duration::days(31)).unwrap());
}

#[test]
fn enrolled_transports_share_deadlines_but_never_bootstrap_exemptions() {
    use relvo_crypto::ca::MtlsConnectivity;

    let now = Utc::now();
    let earlier = now - Duration::days(31);
    let root = RootCa::generate("test issuer", earlier).unwrap();
    let old = root.issue_node(NODE, &[], &[], earlier).unwrap();
    let valid = root.issue_node(NODE, &[], &[], now).unwrap();
    let client = root.issue_node(PEER, &[], &[], now).unwrap();
    let panel = ed25519::generate_keypair().unwrap();
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    let local = MtlsConnectivity::default();
    let control = local.policy(crl.clone());
    control.set_allow_unseeded_crl(true);
    let data = local.policy(crl.clone());
    let unrelated = MtlsPeerPolicy::new(crl.clone());
    let connect = |leaf, policy| {
        handshake(
            &root.certificate_pem(),
            leaf,
            &client,
            node_dns_name(NODE),
            policy,
        )
    };

    connect(&valid, &control).unwrap();
    assert!(connect(&valid, &data).is_err());
    crl.update(&CrlSnapshot::sign(&panel, 0, crl_now(), &[]).unwrap())
        .unwrap();
    let expiry = now.timestamp() + 600;
    local.set_connected(false, None, expiry);
    connect(&old, &data).unwrap();
    let next = local.policy(crl.clone());
    connect(&old, &next).unwrap();
    assert!(connect(&old, &unrelated).is_err());
    local.set_connected(true, None, expiry);
    for policy in [&control, &data, &next] {
        assert!(connect(&old, policy).is_err());
        connect(&valid, policy).unwrap();
    }
    local.set_connected(false, Some(0), expiry);
    local.set_connected(false, Some(600), expiry);
    assert!(connect(&old, &data).is_err());
    local.set_connected(true, None, expiry);
    local.set_connected(false, None, crl_now() - 1);
    assert!(connect(&old, &data).is_err());
    local.set_connected(true, None, expiry);
    local.set_connected(false, None, expiry);
    let serial = certificate_serial_hex(valid.certificate_der().as_ref()).unwrap();
    crl.update(&CrlSnapshot::sign(&panel, 1, crl_now(), &[serial]).unwrap())
        .unwrap();
    assert!(matches!(
        connect(&valid, &data),
        Err(TlsError::InvalidCertificate(CertificateError::Revoked))
    ));
}
