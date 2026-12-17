//! Snapshot WAL framing and durability. Every delta depends on the previous
//! version, so a local size threshold cannot discard the front of this log.
//! Bound individual frames and replay memory, preserving the full signed chain.
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read as _, Write as _};
use std::path::Path;
use std::sync::Arc;

use relvo_crypto::{Zeroizing, ed25519::VerifyingKey};
use relvo_proto::Message;
use relvo_proto::v1::{FullSnapshot, SignedDeltaBatch};
use sha2::{Digest, Sha256};

use super::SnapshotStoreError::{self as Error, CorruptPersisted};
use super::{Snapshot, SnapshotApplyError, VerifyOptions, state, verify};

const FULL: u8 = 1;
const DELTA: u8 = 2;
const HASH_LEN: usize = 16;
const MAX_FRAME_LEN: u32 = 64 * 1024 * 1024;

pub(super) fn frame_length(message: &impl Message) -> Result<u32, Error> {
    // The length on disk includes the kind byte. Reject an unpersistable
    // update before swapping generations or acknowledging it.
    u32::try_from(message.encoded_len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .filter(|n| *n <= MAX_FRAME_LEN)
        .ok_or(CorruptPersisted("frame length out of bounds"))
}

fn encode(kind: u8, message: &impl Message) -> Result<Zeroizing<Vec<u8>>, Error> {
    let len = frame_length(message)?;
    let body_len = usize::try_from(len).map_err(|_| CorruptPersisted("frame length"))?;
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + body_len + HASH_LEN));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.push(kind);
    message.encode(&mut *frame).map_err(io::Error::other)?;
    let digest = Sha256::digest(&frame[4..]);
    frame.extend_from_slice(&digest[..HASH_LEN]);
    Ok(frame)
}

fn apply_frame(
    body: &[u8],
    prior: Option<&Snapshot>,
    key: &VerifyingKey,
    options: &VerifyOptions,
) -> Result<Arc<Snapshot>, Error> {
    match body.split_first() {
        Some((&FULL, payload)) => {
            let full =
                FullSnapshot::decode(payload).map_err(|_| CorruptPersisted("full frame decode"))?;
            let verified = verify::verify_full(&full, key, options, 0)?;
            Ok(state::apply_full(prior, &full, verified)?.generation)
        }
        Some((&DELTA, payload)) => {
            let current = prior.ok_or(SnapshotApplyError::NeedFullSnapshot)?;
            let delta = SignedDeltaBatch::decode(payload)
                .map_err(|_| CorruptPersisted("delta frame decode"))?;
            let verified = verify::verify_delta(&delta, key, options, 0)?;
            Ok(state::apply_delta(current, &delta, verified)?.generation)
        }
        _ => Err(CorruptPersisted("unknown frame kind")),
    }
}

pub(super) fn replay(
    path: &Path,
    key: &VerifyingKey,
    options: &VerifyOptions,
) -> Result<Option<(Arc<Snapshot>, u64)>, Error> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let total = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut verified = 0_u64;
    let mut generation = None;
    while total - verified >= 4 {
        let mut header = [0; 4];
        reader.read_exact(&mut header)?;
        let len = u32::from_be_bytes(header);
        if len == 0 || len > MAX_FRAME_LEN {
            return Err(CorruptPersisted("frame length out of bounds"));
        }
        let size = 4 + u64::from(len) + HASH_LEN as u64;
        if size > total - verified {
            // The length header isn't covered by the digest. A complete
            // final body with a damaged header must survive for recovery.
            check_torn_tail(&mut reader, total - verified - 4)?;
            break;
        }
        let len = usize::try_from(len).map_err(|_| CorruptPersisted("frame length"))?;
        let mut body = Zeroizing::new(vec![0; len]);
        reader.read_exact(&mut body)?;
        let mut claimed = [0_u8; HASH_LEN];
        reader.read_exact(&mut claimed)?;
        let digest = Sha256::digest(&body);
        if digest[..HASH_LEN] != claimed {
            // Retain the existing torn-sector recovery for an entirely
            // zero-filled final write, never for a damaged signed frame.
            if size == total - verified && claimed == [0; HASH_LEN] && body.iter().all(|b| *b == 0)
            {
                break;
            }
            return Err(CorruptPersisted("frame hash mismatch"));
        }
        generation = Some(apply_frame(&body, generation.as_deref(), key, options)?);
        verified += size;
    }
    if verified < total {
        truncate_torn_tail(path, reader.get_ref(), total, verified)?;
    }
    Ok(generation.map(|snapshot| (snapshot, verified)))
}

fn check_torn_tail(reader: &mut impl io::Read, available: u64) -> Result<(), Error> {
    let len = usize::try_from(available).map_err(|_| CorruptPersisted("frame length"))?;
    // A declared length that runs past EOF limits this suffix to one frame.
    // Detect a damaged length on an otherwise complete frame, even if more
    // deltas follow it. Hash incrementally up to each plausible boundary.
    let mut tail = Zeroizing::new(vec![0; len]);
    reader.read_exact(&mut tail)?;
    let mut hash = Sha256::new();
    let mut hashed = 0;
    for (end, checksum) in tail.windows(HASH_LEN).enumerate().skip(1) {
        let following = &tail[end + HASH_LEN..];
        if let [a, b, c, d, kind, ..] = following
            && (!matches!(*kind, FULL | DELTA)
                || !(1..=MAX_FRAME_LEN).contains(&u32::from_be_bytes([*a, *b, *c, *d])))
        {
            continue;
        }
        hash.update(&tail[hashed..end]);
        hashed = end;
        if &hash.clone().finalize()[..HASH_LEN] == checksum {
            return Err(CorruptPersisted("damaged frame length"));
        }
    }
    Ok(())
}

fn truncate_torn_tail(path: &Path, source: &File, total: u64, verified: u64) -> Result<(), Error> {
    // Atomic replacement means an incomplete first full is never a torn
    // append. Leave it intact, just like any invalid signature.
    if verified == 0 {
        return Err(CorruptPersisted("incomplete initial full snapshot"));
    }
    let file = OpenOptions::new().write(true).open(path)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let prior = source.metadata()?;
        if (meta.dev(), meta.ino()) != (prior.dev(), prior.ino()) {
            return Err(CorruptPersisted("snapshot log replaced during recovery"));
        }
    }
    if meta.len() != total || source.metadata()?.len() != total {
        return Err(CorruptPersisted("snapshot log changed during recovery"));
    }
    file.set_len(verified)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn append(
    path: &Path,
    batch: &SignedDeltaBatch,
    expected_len: u64,
) -> Result<u64, Error> {
    let frame = encode(DELTA, batch)?;
    // Never create a delta-only log if the base file disappeared.
    let mut file = OpenOptions::new().append(true).open(path)?;
    let pre_len = file.metadata()?.len();
    // Rollback after a failed write can itself fail. Never append a retry
    // beyond a torn frame or to a truncated prefix.
    if pre_len == 0 || pre_len != expected_len {
        return Err(SnapshotApplyError::NeedFullSnapshot.into());
    }
    crate::wal::format::append_frame_rollback(&mut file, pre_len, &frame)?;
    Ok(pre_len + frame.len() as u64)
}

pub(super) fn replace(path: &Path, full: &FullSnapshot) -> Result<u64, Error> {
    let frame = encode(FULL, full)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let temp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(&temp)?;
    let publish = file
        .write_all(&frame)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temp, path));
    if let Err(err) = publish {
        if let Err(cleanup) = fs::remove_file(&temp) {
            tracing::warn!(%cleanup, "failed to remove unpublished snapshot log");
        }
        return Err(err.into());
    }
    File::open(parent)?.sync_all()?;
    Ok(frame.len() as u64)
}
