//! A durable, monotonically increasing upper bound on consumed payload bytes.
//! No grant traffic is written against a new range until both fsyncs succeed.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Range;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tokio::sync::Mutex;
use tokio::task::{JoinHandle, spawn_blocking};
use uuid::Uuid;

use super::GrantBudget;

const MAGIC: &[u8; 8] = b"RVUSAGE1";
const RECORD_BYTES: usize = 56;
const MAX_BLOCK: u64 = 1024 * 1024;

pub(super) struct Checkpoint {
    path: PathBuf,
    // A cancelled connection leaves the in-flight reservation here for the
    // next waiter. A single busy grant can never grow a queue of disk jobs.
    pending: Mutex<Option<JoinHandle<io::Result<Range<u64>>>>>,
}

impl Checkpoint {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            pending: Mutex::new(None),
        }
    }

    pub(super) async fn ensure_capacity(&self, id: Uuid, budget: &GrantBudget) -> io::Result<()> {
        let mut pending = self.pending.lock().await;
        let floor = {
            let ledger = budget.ledger()?;
            if !ledger.available.is_empty() || ledger.available.end == budget.max_bytes_total {
                return Ok(());
            }
            ledger.available.end
        };
        let job = pending.get_or_insert_with(|| {
            let path = self.path.clone();
            let max = budget.max_bytes_total;
            let rate = budget.rate_bps;
            spawn_blocking(move || reserve(&path, id, max, rate, floor))
        });
        let reserved = job.await;
        *pending = None;
        budget.ledger()?.available = reserved.map_err(io::Error::other)??;
        Ok(())
    }
}

fn reserve(path: &Path, id: Uuid, max: u64, rate: u64, floor: u64) -> io::Result<Range<u64>> {
    let parent = path.parent().ok_or_else(invalid)?;
    #[cfg(unix)]
    let created = fs::DirBuilder::new().mode(0o700).create(parent);
    #[cfg(not(unix))]
    let created = fs::create_dir(parent);
    match created {
        Ok(()) => {
            if let Some(ancestor) = parent.parent() {
                File::open(ancestor)?.sync_all()?;
            }
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = parent.symlink_metadata()?;
    if !metadata.is_dir() {
        return Err(invalid());
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(invalid());
    }
    // The directory is stable across atomic file replacements. Cooperating
    // processes or overlapping generations must always reserve disjoint ranges.
    let dir = File::open(parent)?;
    dir.lock()?;
    let start = read(path, id, max, rate)?;
    if start < floor || start > max {
        return Err(invalid());
    }
    let end = start
        .saturating_add(max.div_ceil(128).min(MAX_BLOCK))
        .min(max);
    if end > start {
        publish(path, &record(id, max, rate, end))?;
        dir.sync_all()?;
    }
    Ok(start..end)
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid grant usage checkpoint")
}

fn record(id: Uuid, max: u64, rate: u64, end: u64) -> [u8; RECORD_BYTES] {
    let mut bytes = [0; RECORD_BYTES];
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8..24].copy_from_slice(id.as_bytes());
    bytes[24..32].copy_from_slice(&max.to_be_bytes());
    bytes[32..40].copy_from_slice(&rate.to_be_bytes());
    bytes[40..48].copy_from_slice(&end.to_be_bytes());
    bytes[48..].copy_from_slice(&(!end).to_be_bytes());
    bytes
}

fn read(path: &Path, id: Uuid, max: u64, rate: u64) -> io::Result<u64> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid());
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let mut bytes = Vec::with_capacity(RECORD_BYTES + 1);
    file.take(RECORD_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() != RECORD_BYTES {
        return Err(invalid());
    }
    let end = u64::from_be_bytes(bytes[40..48].try_into().map_err(|_| invalid())?);
    if bytes != record(id, max, rate, end) {
        return Err(invalid());
    }
    Ok(end)
}

fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temp = path.with_file_name(format!(".{}.tmp", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temp)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temp, path));
    if result.is_err()
        && let Err(error) = fs::remove_file(&temp)
    {
        tracing::warn!(%error, "removing failed grant checkpoint");
    }
    result
}
