//! Atomic snapshot store with monotonic guards and async persistence seam.
//!
//! [`SnapshotStore`] holds the current generation behind an `RwLock` only
//! for pointer swaps: [`SnapshotStore::current`] clones the `Arc` and drops
//! the lock immediately, so no lock is ever held across `.await` and
//! in-flight policy borrows keep their (immutable) generation alive after
//! a swap.
//!
//! Persistence (documented design; the spec only requires "persisted
//! async after ACK"): the store directory holds `snapshot.wal`, a framed
//! append-only log of the *verified wire messages* in acceptance order —
//! `u32be(len) || kind_byte || prost_payload || sha256(kind||payload)[..16]`
//! with kind `1 = FullSnapshot`, `2 = SignedDeltaBatch`. A full snapshot
//! rewrites the file atomically (temp + rename + dir fsync); a delta
//! appends one frame (file fsync). [`SnapshotStore::load_persisted`]
//! replays the log re-verifying hash+signature+required-extensions
//! one frame at a time, skipping freshness on previously accepted messages.
//! Only another panel-signed full snapshot can replace the delta chain.
//! A torn append after a verified prefix can be truncated. A complete
//! damaged signed frame fails closed without publishing a partial state.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::{FullSnapshot, SignedDeltaBatch};
use thiserror::Error;

use super::state::{self, AppliedSnapshot, Snapshot, SnapshotApplyError};
use super::verify::{self, SnapshotVerifyError, VerifyOptions};

mod wal;

#[derive(Debug, Error)]
pub enum SnapshotStoreError {
    #[error("snapshot verification failed: {0}")]
    Verify(#[from] SnapshotVerifyError),
    #[error("snapshot apply failed: {0}")]
    Apply(#[from] SnapshotApplyError),
    #[error("persisted snapshot corrupted: {0}")]
    CorruptPersisted(&'static str),
    #[error("snapshot persistence io error: {0}")]
    Io(#[from] io::Error),
}

/// A same-version full replay can also repair a missing durable prefix.
#[derive(Clone)]
pub enum PersistRequest {
    Full(FullSnapshot),
    Delta(SignedDeltaBatch),
    None,
}

// The wire messages can include tunnel credentials.
impl fmt::Debug for PersistRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full(_) => "Full([REDACTED])",
            Self::Delta(_) => "Delta([REDACTED])",
            Self::None => "None",
        })
    }
}

#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub generation: Arc<Snapshot>,
    pub changed: bool,
    pub persist: PersistRequest,
}

/// Retire epochs at acceptance, before any asynchronous disk write. Late
/// full snapshots and queued writes must agree on the active epoch.
#[derive(Default)]
struct Current {
    generation: Option<Arc<Snapshot>>,
    retired: HashSet<String>,
}

/// Only the durable tail of the active log can be a delta base.
#[derive(Default)]
struct PersistGuard {
    epoch: Option<String>,
    version: u64,
    hash: Vec<u8>,
    len: u64,
}

pub struct SnapshotStore {
    current: RwLock<Current>,
    verify_key: RwLock<VerifyingKey>,
    options: VerifyOptions,
    persist_path: Option<PathBuf>,
    persist_gate: Mutex<()>,
    persist_guard: Mutex<PersistGuard>,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "summary-only debug avoids locking/content"
)]
impl std::fmt::Debug for SnapshotStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SnapshotStore")
            .field("has_generation", &self.current().is_some())
            .field("persist_path", &self.persist_path)
            .finish()
    }
}

impl SnapshotStore {
    #[must_use]
    pub fn new(verify_key: VerifyingKey, options: VerifyOptions) -> Self {
        Self {
            current: RwLock::default(),
            verify_key: RwLock::new(verify_key),
            options,
            persist_path: None,
            persist_gate: Mutex::new(()),
            persist_guard: Mutex::new(PersistGuard::default()),
        }
    }

    #[must_use]
    pub fn with_persist_path(
        verify_key: VerifyingKey,
        options: VerifyOptions,
        persist_path: PathBuf,
    ) -> Self {
        Self {
            current: RwLock::default(),
            verify_key: RwLock::new(verify_key),
            options,
            persist_path: Some(persist_path),
            persist_gate: Mutex::new(()),
            persist_guard: Mutex::new(PersistGuard::default()),
        }
    }

    #[must_use]
    pub fn persist_path(&self) -> Option<&Path> {
        self.persist_path.as_deref()
    }

    /// Current panel verifying key used for snapshot/delta signatures.
    /// Behind a lock so a verified panel-key adoption (`AuthResult` /
    /// runtime `set_panel_verify_key`) rotates verification atomically
    /// instead of pinning the enrollment-time key for process life.
    #[must_use]
    pub fn verify_key(&self) -> VerifyingKey {
        *self
            .verify_key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Rotate the panel verifying key. Poisoned-lock recovery mirrors
    /// [`Self::verify_key`]: rotation must not fail closed on poison.
    pub fn set_verify_key(&self, key: VerifyingKey) {
        *self
            .verify_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
    }

    /// Clone of the current generation handle; the lock is released
    /// before returning (never held across `.await` by callers).
    #[must_use]
    pub fn current(&self) -> Option<Arc<Snapshot>> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
            .clone()
    }

    pub(crate) fn is_durable(&self, generation: &Snapshot) -> bool {
        let guard = self
            .persist_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.epoch.as_ref() != Some(&generation.cluster_epoch)
            || guard.version != generation.config_version
            || guard.hash != generation.snapshot_hash
        {
            return false;
        }
        let expected_len = guard.len;
        drop(guard);
        self.persist_path.as_ref().is_some_and(|path| {
            path.metadata()
                .is_ok_and(|meta| meta.is_file() && meta.len() == expected_len)
        })
    }

    /// Verify + apply a full snapshot, swapping the generation atomically.
    pub fn apply_full(
        &self,
        full: &FullSnapshot,
        now_unix: i64,
    ) -> Result<ApplyOutcome, SnapshotStoreError> {
        if self.persist_path.is_some() {
            wal::frame_length(full)?;
        }
        let key = self.verify_key();
        let verified = verify::verify_full(full, &key, &self.options, now_unix)?;
        let mut guard = self
            .current
            .write()
            .map_err(|_| SnapshotStoreError::CorruptPersisted("store lock poisoned"))?;
        if guard.retired.contains(&full.cluster_epoch) {
            return Err(SnapshotApplyError::RetiredEpoch.into());
        }
        let applied: AppliedSnapshot =
            state::apply_full(guard.generation.as_deref(), full, verified)?;
        // A signed replay can restore a missing or damaged log even when
        // the in-memory hash still matches. Keep disk I/O off this path.
        let persist = if applied.changed || self.persist_path.is_some() {
            PersistRequest::Full(full.clone())
        } else {
            PersistRequest::None
        };
        let generation = applied.generation.clone();
        let refresh = guard
            .generation
            .as_ref()
            .is_none_or(|old| old.snapshot_hash != verified);
        if (applied.changed || refresh)
            && let Some(old) = guard.generation.replace(applied.generation)
            && old.cluster_epoch != full.cluster_epoch
        {
            guard.retired.insert(old.cluster_epoch.clone());
        }
        Ok(ApplyOutcome {
            generation,
            changed: applied.changed,
            persist,
        })
    }

    /// Verify + apply a delta batch, swapping the generation atomically.
    pub fn apply_delta(
        &self,
        batch: &SignedDeltaBatch,
        now_unix: i64,
    ) -> Result<ApplyOutcome, SnapshotStoreError> {
        if self.persist_path.is_some() {
            wal::frame_length(batch)?;
        }
        let key = self.verify_key();
        let verified = verify::verify_delta(batch, &key, &self.options, now_unix)?;
        let mut guard = self
            .current
            .write()
            .map_err(|_| SnapshotStoreError::CorruptPersisted("store lock poisoned"))?;
        let Some(current) = guard.generation.as_deref() else {
            return Err(SnapshotStoreError::Apply(
                SnapshotApplyError::NeedFullSnapshot,
            ));
        };
        let applied = state::apply_delta(current, batch, verified)?;
        let persist = if applied.changed {
            PersistRequest::Delta(batch.clone())
        } else {
            PersistRequest::None
        };
        let generation = applied.generation.clone();
        if applied.changed {
            guard.generation = Some(applied.generation);
        }
        Ok(ApplyOutcome {
            generation,
            changed: applied.changed,
            persist,
        })
    }

    /// Synchronously persist one verified message (the runtime calls this
    /// from a blocking task after acknowledgement; see `PersistRequest`).
    pub fn persist(&self, request: &PersistRequest) -> Result<(), SnapshotStoreError> {
        let Some(path) = &self.persist_path else {
            return Ok(());
        };
        let (epoch, version, hash) = match request {
            PersistRequest::Full(full) => (
                &full.cluster_epoch,
                full.config_version,
                &full.snapshot_hash,
            ),
            PersistRequest::Delta(batch) => (
                &batch.cluster_epoch,
                batch.target_version,
                &batch.snapshot_hash,
            ),
            PersistRequest::None => return Ok(()),
        };
        // Serialize the generation check and disk write. A late request
        // must never regress the signed prefix.
        let _gate = self
            .persist_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expected_len = {
            // The store's current accepted generation is authoritative:
            // a request from any other epoch is pre-rotation stale.
            if self
                .current()
                .is_some_and(|current| current.cluster_epoch != *epoch)
            {
                return Ok(());
            }
            let guard = self
                .persist_guard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let persisted = (guard.epoch.as_ref() == Some(epoch)).then_some(guard.version);
            // Full checkpoints may replace an existing log at the same
            // version. A replayed delta must never extend that checkpoint.
            if persisted.is_some_and(|last| {
                version < last || (version == last && matches!(request, PersistRequest::Delta(_)))
            }) {
                return Ok(());
            }
            // A failed earlier write must not turn later successful appends
            // into a chain that can never replay from its durable base.
            if let PersistRequest::Delta(batch) = request {
                let current = persisted.ok_or(SnapshotApplyError::NeedFullSnapshot)?;
                if batch.base_version != current {
                    return Err(SnapshotApplyError::VersionGap {
                        base: batch.base_version,
                        current,
                    }
                    .into());
                }
            }
            guard.len
        };
        let written = match request {
            PersistRequest::None => return Ok(()),
            PersistRequest::Full(full) => wal::replace(path, full)?,
            PersistRequest::Delta(batch) => wal::append(path, batch, expected_len)?,
        };
        let mut guard = self
            .persist_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.version = version;
        guard.epoch = Some(epoch.clone());
        guard.hash.clone_from(hash);
        guard.len = written;
        Ok(())
    }

    /// Replay `snapshot.wal` (if any) into the store. Fails closed: any
    /// corrupt complete frame or rejected message leaves the store empty.
    pub fn load_persisted(&self) -> Result<Option<Arc<Snapshot>>, SnapshotStoreError> {
        let Some(path) = &self.persist_path else {
            return Ok(None);
        };
        let _gate = self
            .persist_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut options = self.options.clone();
        options.check_freshness = false;
        let Some((loaded, verified_len)) = wal::replay(path, &self.verify_key(), &options)? else {
            return Ok(None);
        };
        let mut guard = self
            .current
            .write()
            .map_err(|_| SnapshotStoreError::CorruptPersisted("store lock poisoned"))?;
        guard.generation = Some(Arc::clone(&loaded));
        // Seed the durable base so replayed deltas are skipped after restart.
        self.seed_persist_guard(&loaded, verified_len);
        Ok(Some(loaded))
    }

    fn seed_persist_guard(&self, loaded: &Snapshot, verified_len: u64) {
        let mut pguard = self
            .persist_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pguard.version = loaded.config_version;
        pguard.epoch = Some(loaded.cluster_epoch.clone());
        pguard.hash = loaded.snapshot_hash.to_vec();
        pguard.len = verified_len;
    }
}
