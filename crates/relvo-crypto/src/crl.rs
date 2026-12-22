use std::{
    collections::BTreeSet,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};

use crate::{
    CryptoError,
    ed25519::{self, CLOCK_SKEW_SECONDS, SigningKey, VerifyingKey},
    parse_certificate,
};

const SERIAL_BYTES: usize = 20;
type Serial = [u8; SERIAL_BYTES];

/// Maximum number of revoked serials accepted in one snapshot. Larger
/// snapshots are rejected in [`CrlSnapshot::sign`] and [`CrlVerifier::update`].
pub const MAX_REVOKED_SERIALS: usize = 16384;
// One DER sign byte plus the unsigned serial, hex encoded.
const MAX_SERIAL_HEX: usize = 2 * (SERIAL_BYTES + 1);
/// Maximum age of a CRL snapshot and maximum `next_update - issued_at` window.
/// A snapshot older than this is stale even if its `next_update` is far ahead.
pub const MAX_CRL_AGE_SECS: i64 = 7 * 24 * 60 * 60;

/// The fields map directly to the control-plane `CrlUpdate` message.
#[derive(Clone, Debug)]
pub struct CrlSnapshot {
    pub crl_version: u64,
    pub issued_at: i64,
    /// End of the validity window (Unix seconds). Checks at `now > next_update`
    /// treat the snapshot as stale, subject to the offline-grace policy below.
    pub next_update: i64,
    pub revoked_serials: Vec<String>,
    pub signature: [u8; 64],
}

impl CrlSnapshot {
    /// Sign a snapshot whose validity window ends `MAX_CRL_AGE_SECS` after issuance.
    pub fn sign(
        panel_key: &SigningKey,
        crl_version: u64,
        issued_at: i64,
        revoked_serials: &[String],
    ) -> Result<Self, CryptoError> {
        Self::sign_with_next_update(
            panel_key,
            crl_version,
            issued_at,
            issued_at.saturating_add(MAX_CRL_AGE_SECS),
            revoked_serials,
        )
    }

    /// Sign a snapshot with an explicit `next_update`. The window
    /// `next_update - issued_at` must be positive and at most
    /// [`MAX_CRL_AGE_SECS`]; at most [`MAX_REVOKED_SERIALS`] serials are accepted.
    pub fn sign_with_next_update(
        panel_key: &SigningKey,
        crl_version: u64,
        issued_at: i64,
        next_update: i64,
        revoked_serials: &[String],
    ) -> Result<Self, CryptoError> {
        check_freshness_window(issued_at, next_update)?;
        let serials = serial_set(revoked_serials)?;
        Ok(Self {
            crl_version,
            issued_at,
            next_update,
            revoked_serials: serials.iter().map(serial_hex).collect(),
            signature: ed25519::sign(
                panel_key,
                &payload(crl_version, issued_at, next_update, &serials),
            ),
        })
    }
}

fn check_freshness_window(issued_at: i64, next_update: i64) -> Result<(), CryptoError> {
    let window = next_update
        .checked_sub(issued_at)
        .ok_or_else(|| CryptoError::Tls("CRL next_update precedes issued_at".into()))?;
    if window <= 0 {
        return Err(CryptoError::Tls(
            "CRL next_update must be after issued_at".into(),
        ));
    }
    if window > MAX_CRL_AGE_SECS {
        return Err(CryptoError::Tls(
            "CRL validity window exceeds the maximum CRL age".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct VerifiedSnapshot {
    version: u64,
    issued_at: i64,
    next_update: i64,
    serials: BTreeSet<Serial>,
}

/// In-memory revocation state pinned to the enrolled Panel key.
///
/// On startup the caller must install the last persisted signed snapshot via
/// [`Self::update`], or obtain one from the Panel before authorizing peers.
/// A fresh deployment starts with a signed empty snapshot. Peer checks fail
/// until a signed snapshot has been verified and installed.
///
/// Freshness: a snapshot is stale when `now > next_update` or when
/// `now - issued_at > MAX_CRL_AGE_SECS`, and not yet valid when it is dated
/// more than the clock-skew allowance in the future. Online handshake checks
/// reject stale snapshots. During a bounded control-plane outage the MTLS
/// offline grace (see `GraceState`) tolerates a stale snapshot until its
/// deadline, but revocation itself is never tolerated: a revoked certificate
/// in the chain fails closed in both modes.
#[derive(Debug)]
pub struct CrlVerifier {
    panel_key: RwLock<VerifyingKey>,
    snapshot: RwLock<Option<VerifiedSnapshot>>,
}

/// Error type returned by the wire-CRL verification entry points.
/// Aliased to [`CryptoError`] so `verify_wire_crl`/`update_wire` share
/// the crate-wide error taxonomy instead of a parallel one.
pub type CrlError = CryptoError;
impl CrlVerifier {
    #[must_use]
    pub fn new(panel_key: VerifyingKey) -> Self {
        Self {
            panel_key: RwLock::new(panel_key),
            snapshot: RwLock::new(None),
        }
    }

    /// Current pinned panel verifying key (snapshot-form `update` path).
    #[must_use]
    pub fn panel_key(&self) -> VerifyingKey {
        *self
            .panel_key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Rotate the pinned panel key (panel-key adoption after a verified
    /// `AuthResult`). A poisoned lock recovers the inner value rather
    /// than failing closed on key rotation; the swap itself is atomic.
    pub fn set_panel_key(&self, key: VerifyingKey) {
        *self
            .panel_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
    }

    /// Installed snapshot version, or 0 while unseeded.
    #[must_use]
    pub fn current_version(&self) -> u64 {
        self.snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |snapshot| snapshot.version)
    }

    /// True only when no snapshot has been installed yet (a poisoned
    /// lock is NOT unseeded: it stays fail-closed).
    pub(crate) fn is_unseeded(&self) -> bool {
        matches!(self.snapshot.read(), Ok(snapshot) if snapshot.is_none())
    }

    /// Install a crypto-form snapshot after verifying its signature
    /// under the currently pinned panel key.
    ///
    /// Monotonicity (audit P0-4 relaxation): an exact duplicate is an
    /// idempotent `Ok`; a same-version snapshot with a strictly newer
    /// `issued_at` is an accepted refresh (the panel re-issues the
    /// current version with a later `next_update`/serial set); any
    /// lower version, or same version with `issued_at` not advancing,
    /// is rejected. Higher versions must not regress `issued_at`.
    pub fn update(&self, snapshot: &CrlSnapshot) -> Result<(), CryptoError> {
        if snapshot.revoked_serials.len() > MAX_REVOKED_SERIALS {
            return Err(CryptoError::Tls(format!(
                "CRL revoked serials exceed the maximum of {MAX_REVOKED_SERIALS}"
            )));
        }
        check_freshness_window(snapshot.issued_at, snapshot.next_update)?;
        let next = VerifiedSnapshot {
            version: snapshot.crl_version,
            issued_at: snapshot.issued_at,
            next_update: snapshot.next_update,
            serials: serial_set(&snapshot.revoked_serials)?,
        };
        let key = self.panel_key();
        ed25519::verify(
            &key,
            &payload(
                next.version,
                next.issued_at,
                next.next_update,
                &next.serials,
            ),
            &snapshot.signature,
        )?;
        self.install(next)
    }

    /// Verify a wire-form (`CrlUpdate`) epoch-bound signature via
    /// [`verify_wire_crl`], then install it with a derived
    /// `next_update = issued_at + MAX_CRL_AGE_SECS` through the same
    /// monotonic state machine as [`Self::update`] (no re-verification
    /// of the distinct crypto-form payload: the wire signature is the
    /// authority for this path). Returns the applied version.
    pub fn update_wire(
        &self,
        epoch: &str,
        version: u64,
        issued_at: i64,
        serials: &[String],
        signature: &[u8],
        key: &VerifyingKey,
    ) -> Result<u64, CrlError> {
        verify_wire_crl(epoch, version, issued_at, serials, signature, key)?;
        let next_update = issued_at.saturating_add(MAX_CRL_AGE_SECS);
        check_freshness_window(issued_at, next_update)?;
        let next = VerifiedSnapshot {
            version,
            issued_at,
            next_update,
            serials: serial_set(serials)?,
        };
        self.install(next)?;
        Ok(version)
    }

    /// Shared monotonic install for both snapshot forms. Callers must
    /// already have verified the relevant signature over `next`.
    fn install(&self, next: VerifiedSnapshot) -> Result<(), CryptoError> {
        let mut current = self.snapshot.write().map_err(|_| crl_unavailable())?;
        if let Some(previous) = current.as_ref() {
            if previous == &next {
                return Ok(());
            }
            if next.version < previous.version {
                return Err(CryptoError::Tls("CRL version must increase".into()));
            }
            if next.version == previous.version && next.issued_at <= previous.issued_at {
                return Err(CryptoError::Tls(
                    "CRL same-version issued_at must increase".into(),
                ));
            }
            if next.issued_at < previous.issued_at {
                return Err(CryptoError::Tls("CRL issued_at must not regress".into()));
            }
        }
        *current = Some(next);
        Ok(())
    }

    /// Wall-clock convenience forwarding to [`Self::check_chain`] with a single
    /// certificate. Prefer [`Self::check_chain`] / [`Self::check_certificate_at`]
    /// where the handshake time or a test clock is available.
    pub fn check_certificate(&self, leaf_der: &[u8]) -> Result<(), CryptoError> {
        self.check_certificate_at(leaf_der, wall_now_secs())
    }

    /// Freshness and revocation check for one certificate at `now` (Unix seconds).
    pub fn check_certificate_at(&self, leaf_der: &[u8], now: i64) -> Result<(), CryptoError> {
        self.check_chain(&[leaf_der], now)
    }

    /// Freshness and revocation check for a whole presented chain (leaf first,
    /// then intermediates) at `now`. Every certificate must be unrevoked;
    /// this catches a revoked intermediate CA, not only a revoked leaf.
    pub fn check_chain(&self, chain: &[&[u8]], now: i64) -> Result<(), CryptoError> {
        self.check_chain_with_grace(chain, now, 0)
    }

    pub(crate) fn check_chain_with_grace(
        &self,
        chain: &[&[u8]],
        now: i64,
        grace_deadline: u64,
    ) -> Result<(), CryptoError> {
        if chain.is_empty() {
            return Err(CryptoError::Tls("CRL check requires a certificate".into()));
        }
        let snapshot = self.snapshot.read().map_err(|_| crl_unavailable())?;
        let current = snapshot.as_ref().ok_or_else(crl_unavailable)?;
        for certificate in chain {
            let serial = certificate_serial(certificate)?;
            if current.serials.contains(&serial) {
                return Err(CryptoError::CertificateRevoked(serial_hex(&serial)));
            }
        }
        check_snapshot_freshness(current, now, grace_deadline)
    }
}

/// Canonical wire-CRL payload, replicated byte-exact from
/// `relvo-panel-core` `services/ca/crl.rs::epoch_bound_payload`:
/// `b"relvo-v1|crl|" ‖ epoch ‖ b"|" ‖ version:u64be ‖ issued:i64be ‖
/// (b"|" ‖ serial_hex_ascii)*` over the sorted serial set.
/// Callers must pass `serials` already in canonical (strictly
/// ascending) order — [`verify_wire_crl`] enforces that before use.
#[must_use]
pub fn wire_crl_payload(epoch: &str, version: u64, issued_at: i64, serials: &[String]) -> Vec<u8> {
    let mut payload = b"relvo-v1|crl|".to_vec();
    payload.extend_from_slice(epoch.as_bytes());
    payload.push(b'|');
    payload.extend_from_slice(&version.to_be_bytes());
    payload.extend_from_slice(&issued_at.to_be_bytes());
    for serial in serials {
        payload.push(b'|');
        payload.extend_from_slice(serial.as_bytes());
    }
    payload
}

/// Verify a wire-form CRL (proto `CrlUpdate` fields) against the
/// caller's trusted epoch and panel key. Byte-exact replica of the
/// panel-core verifier plus the canonical-sort requirement:
/// empty epoch, malformed/oversized signature, any non-canonical
/// (empty, odd-length, non-lowercase-hex) serial, and any serial
/// list that is not strictly ascending (sorted, de-duplicated) are
/// all rejected before the epoch-bound signature is checked.
pub fn verify_wire_crl(
    epoch: &str,
    version: u64,
    issued_at: i64,
    serials: &[String],
    signature: &[u8],
    key: &VerifyingKey,
) -> Result<(), CrlError> {
    if epoch.is_empty() || epoch.len() > 256 {
        return Err(CryptoError::Tls("CRL epoch mismatch".into()));
    }
    if serials.len() > MAX_REVOKED_SERIALS {
        return Err(CryptoError::Tls(format!(
            "CRL revoked serials exceed the maximum of {MAX_REVOKED_SERIALS}"
        )));
    }
    let mut previous: Option<&String> = None;
    for serial in serials {
        if serial.is_empty()
            || serial.len() > MAX_SERIAL_HEX
            || !serial.len().is_multiple_of(2)
            || !serial
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(CryptoError::Tls("non-canonical CRL serial".into()));
        }
        if previous.is_some_and(|prev| serial.as_str() <= prev.as_str()) {
            return Err(CryptoError::Tls(
                "CRL serials must be in canonical sorted order".into(),
            ));
        }
        previous = Some(serial);
    }
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    ed25519::verify(
        key,
        &wire_crl_payload(epoch, version, issued_at, serials),
        &signature,
    )
}

fn check_snapshot_freshness(
    snapshot: &VerifiedSnapshot,
    now: i64,
    grace_deadline: u64,
) -> Result<(), CryptoError> {
    if now.saturating_add(CLOCK_SKEW_SECONDS) < snapshot.issued_at {
        return Err(CryptoError::Tls(
            "CRL snapshot issued_at is in the future".into(),
        ));
    }
    let stale = now > snapshot.next_update
        || now
            .checked_sub(snapshot.issued_at)
            .is_none_or(|age| age > MAX_CRL_AGE_SECS);
    if stale {
        let grace_valid = grace_deadline > 0
            && i64::try_from(grace_deadline).is_ok_and(|deadline| now < deadline);
        if !grace_valid {
            return Err(CryptoError::Tls("CRL snapshot is stale".into()));
        }
    }
    Ok(())
}

fn wall_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn wall_now_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Bounded offline-grace deadline shared with the TLS peer verifier.
///
/// `set(false, Some(secs))` records the disconnect instant on the
/// connected-to-disconnected transition and fixes the deadline at
/// `disconnected_at + secs`; repeated disconnected calls do not extend it.
/// `set(false, None)` and `set(true, _)` clear the deadline (no grace).
/// The deadline is exclusive: handshakes at or after it get no grace.
///
/// Canonical translation: operator-config `max_offline_secs == None`
/// must NOT reach this primitive as `None` (= no grace). Callers on
/// the disconnect transition translate it with
/// [`effective_offline_grace_secs`] to "until local cert expiry";
/// `Some(cap)` passes through verbatim.
#[derive(Debug)]
pub(crate) struct GraceState {
    connected: AtomicBool,
    disconnected_at: AtomicU64,
    deadline: AtomicU64,
}

/// Canonical offline-grace translation (agent-wide semantics).
///
/// - `Some(cap)` → `cap` verbatim (caps grace; forwarding
///   enforcement for the same cap lives in the agent supervisor).
/// - `None` → seconds from `disconnected_at_unix` until
///   `cert_expires_at_unix`, clamped at 0: forwarding is indefinite
///   and mTLS grace runs until the local certificate expires
///   (an already-expired/unknown cert, `expires <= disconnected`,
///   yields 0 = no grace).
///
/// Call exactly once, on the connected→disconnected transition,
/// and reuse the result for repeated offline updates so the grace
/// deadline stays anchored at the original disconnect instant.
#[must_use]
pub fn effective_offline_grace_secs(
    max_offline_secs: Option<u64>,
    cert_expires_at_unix: i64,
    disconnected_at_unix: i64,
) -> u64 {
    match max_offline_secs {
        Some(cap) => cap,
        None => u64::try_from(
            cert_expires_at_unix
                .saturating_sub(disconnected_at_unix)
                .max(0),
        )
        .unwrap_or(0),
    }
}

impl GraceState {
    pub(crate) fn new() -> Self {
        Self {
            connected: AtomicBool::new(true),
            disconnected_at: AtomicU64::new(0),
            deadline: AtomicU64::new(0),
        }
    }

    pub(crate) fn observe(&self, online: bool, cap: Option<u64>, expiry: i64) {
        if !online && !self.connected.load(Ordering::Acquire) {
            return;
        }
        let now = wall_now_u64();
        let grace =
            effective_offline_grace_secs(cap, expiry, i64::try_from(now).unwrap_or(i64::MAX));
        self.set_at(online, Some(grace), now);
    }

    pub(crate) fn set(&self, connected: bool, max_offline_secs: Option<u64>) {
        self.set_at(connected, max_offline_secs, wall_now_u64());
    }

    fn set_at(&self, connected: bool, max_offline_secs: Option<u64>, now: u64) {
        if connected {
            self.connected.store(true, Ordering::Release);
            self.disconnected_at.store(0, Ordering::Release);
            self.deadline.store(0, Ordering::Release);
        } else {
            if self.connected.swap(false, Ordering::AcqRel) {
                self.disconnected_at.store(now, Ordering::Release);
            }
            let started = self.disconnected_at.load(Ordering::Acquire);
            let started = if started == 0 { now } else { started };
            self.deadline.store(
                max_offline_secs.map_or(0, |secs| started.saturating_add(secs)),
                Ordering::Release,
            );
        }
    }

    pub(crate) fn active_at(&self, now: u64) -> bool {
        let deadline = self.deadline.load(Ordering::Acquire);
        deadline > 0 && now < deadline && !self.connected.load(Ordering::Acquire)
    }

    pub(crate) fn deadline(&self) -> u64 {
        self.deadline.load(Ordering::Acquire)
    }
}

pub fn certificate_serial_hex(leaf_der: &[u8]) -> Result<String, CryptoError> {
    certificate_serial(leaf_der).map(|serial| serial_hex(&serial))
}

fn certificate_serial(leaf_der: &[u8]) -> Result<Serial, CryptoError> {
    let cert = parse_certificate(leaf_der)?;
    let raw = cert.raw_serial();
    if raw.first().is_none_or(|byte| byte & 0x80 != 0) {
        return Err(CryptoError::Tls(
            "certificate serial must be a positive integer".into(),
        ));
    }
    normalize_serial(raw)
}

fn normalize_serial(raw: &[u8]) -> Result<Serial, CryptoError> {
    let significant = raw
        .iter()
        .position(|byte| *byte != 0)
        .ok_or_else(|| CryptoError::Tls("certificate serial must be nonzero".into()))?;
    let raw = &raw[significant..];
    let mut serial = [0; SERIAL_BYTES];
    let start = SERIAL_BYTES
        .checked_sub(raw.len())
        .ok_or_else(|| CryptoError::Tls("certificate serial is too long".into()))?;
    serial[start..].copy_from_slice(raw);
    Ok(serial)
}

fn serial_hex(serial: &Serial) -> String {
    let start = serial
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(SERIAL_BYTES - 1);
    hex::encode(&serial[start..])
}

fn serial_set(values: &[String]) -> Result<BTreeSet<Serial>, CryptoError> {
    if values.len() > MAX_REVOKED_SERIALS {
        return Err(CryptoError::Tls(format!(
            "CRL revoked serials exceed the maximum of {MAX_REVOKED_SERIALS}"
        )));
    }
    values
        .iter()
        .map(|encoded| {
            let invalid = || CryptoError::Tls("invalid hex certificate serial".into());
            if encoded.len() > MAX_SERIAL_HEX {
                return Err(invalid());
            }
            let raw = hex::decode(encoded).map_err(|_| invalid())?;
            normalize_serial(&raw)
        })
        .collect()
}

// Domain, big-endian version, issuance time and next-update time, then sorted,
// unique, fixed-width unsigned serials. The suffix length determines the count.
// v2 binds next_update into the signature; v1 snapshots no longer verify.
fn payload(version: u64, issued_at: i64, next_update: i64, serials: &BTreeSet<Serial>) -> Vec<u8> {
    let mut bytes = b"relvo-crl-v2\0".to_vec();
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.extend_from_slice(&issued_at.to_be_bytes());
    bytes.extend_from_slice(&next_update.to_be_bytes());
    for serial in serials {
        bytes.extend_from_slice(serial);
    }
    bytes
}

fn crl_unavailable() -> CryptoError {
    CryptoError::Tls("CRL state unavailable".into())
}

pub(crate) struct PeerVerifier<T: ?Sized> {
    pub(crate) webpki: Arc<T>,
    pub(crate) crl: Arc<CrlVerifier>,
    pub(crate) grace: Arc<GraceState>,
    /// Bounded unseeded-CRL exemption for the control plane only
    /// (see `MtlsPeerPolicy::set_allow_unseeded_crl`); shared with
    /// the policy so toggling it after construction takes effect.
    pub(crate) allow_unseeded_crl: Arc<AtomicBool>,
    /// Invoked on every exempted handshake (crypto stays
    /// tracing-free; the agent installs a warn-once hook).
    pub(crate) unseeded_hook: Arc<dyn Fn() + Send + Sync>,
}

impl<T: ?Sized> std::fmt::Debug for PeerVerifier<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerVerifier")
            .field("crl", &self.crl)
            .field("grace", &self.grace)
            .field(
                "allow_unseeded_crl",
                &self.allow_unseeded_crl.load(Ordering::SeqCst),
            )
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for PeerVerifier<WebPkiServerVerifier> {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.verify_peer(leaf, intermediates, now, |at| {
            self.webpki
                .verify_server_cert(leaf, intermediates, name, ocsp, at)
        })
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.webpki.verify_tls12_signature(msg, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.webpki.verify_tls13_signature(msg, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

impl ClientCertVerifier for PeerVerifier<dyn ClientCertVerifier> {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.webpki.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.verify_peer(leaf, intermediates, now, |at| {
            self.webpki.verify_client_cert(leaf, intermediates, at)
        })
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.webpki.verify_tls12_signature(msg, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.webpki.verify_tls13_signature(msg, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

impl<WebPki: ?Sized> PeerVerifier<WebPki> {
    fn verify_peer<T>(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
        verify: impl Fn(UnixTime) -> Result<T, TlsError>,
    ) -> Result<T, TlsError> {
        let direct = intermediates.is_empty();
        let checked = match verify(now) {
            Err(
                error @ TlsError::InvalidCertificate(
                    CertificateError::Expired | CertificateError::ExpiredContext { .. },
                ),
            ) if direct && self.grace.active_at(now.as_secs()) => {
                let cert =
                    parse_certificate(leaf.as_ref()).map_err(|_| CertificateError::BadEncoding)?;
                let expiry = u64::try_from(cert.validity().not_after.timestamp())
                    .map_err(|_| error.clone())?;
                if now.as_secs() <= expiry {
                    return Err(error);
                }
                verify(UnixTime::since_unix_epoch(Duration::from_secs(expiry)))?
            }
            result => result?,
        };
        // Revocation and freshness cover the leaf and every intermediate.
        // A stale snapshot is tolerated only inside the bounded offline
        // grace window; a revoked certificate always fails closed.
        let mut chain: Vec<&[u8]> = Vec::with_capacity(intermediates.len() + 1);
        chain.push(leaf.as_ref());
        chain.extend(intermediates.iter().map(AsRef::as_ref));
        let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        match self
            .crl
            .check_chain_with_grace(&chain, now_secs, self.grace.deadline())
        {
            Ok(()) => Ok(checked),
            // Bounded control-plane exemption: ONLY while no CRL
            // snapshot is installed at all, and ONLY on policies the
            // owner explicitly opted in. The webpki stage above
            // (chain, expiry, name, signature — and the dialer's
            // SPKI pin on top of it) is unchanged; the first
            // successfully installed wire CRL makes the snapshot
            // `Some` and this exemption can never fire again.
            Err(_) if self.allow_unseeded_crl.load(Ordering::SeqCst) && self.crl.is_unseeded() => {
                (self.unseeded_hook)();
                Ok(checked)
            }
            Err(error) => Err(TlsError::InvalidCertificate(match error {
                CryptoError::CertificateRevoked(_) => CertificateError::Revoked,
                _ => CertificateError::ApplicationVerificationFailure,
            })),
        }
    }
}
