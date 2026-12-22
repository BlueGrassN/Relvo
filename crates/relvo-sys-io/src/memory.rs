//! Resource defaults for forwarding binaries. Selection uses host RAM and
//! visible memory limits so the choice does not fluctuate with system load.

#[cfg(target_os = "linux")]
mod linux;

use std::{num::NonZeroUsize, sync::OnceLock};

static PROFILE: OnceLock<MemoryProfile> = OnceLock::new();

/// A consistent memory budget is selected once before starting the executor.
#[must_use]
pub fn activate(force_low: bool) -> MemoryProfile {
    *PROFILE.get_or_init(|| {
        let profile = MemoryProfile::detect(force_low);
        #[cfg(target_os = "linux")]
        if profile == MemoryProfile::Low {
            // A kernel or sandbox that disallows this hint can still run
            // with the reduced application buffers and worker count.
            let _ = linux::prefer_small_pages();
        }
        profile
    })
}

#[must_use]
pub fn current() -> MemoryProfile {
    PROFILE.get().copied().unwrap_or(MemoryProfile::Standard)
}

#[must_use]
pub fn copy_buffer_bytes() -> usize {
    match current() {
        MemoryProfile::Low => 8 * 1024,
        MemoryProfile::Standard => 32 * 1024,
    }
}

/// Agent startup chooses a small executor on memory-limited hosts.
pub fn runtime(force_low: bool) -> std::io::Result<tokio::runtime::Runtime> {
    let mut builder = match activate(force_low) {
        MemoryProfile::Low => tokio::runtime::Builder::new_current_thread(),
        MemoryProfile::Standard => tokio::runtime::Builder::new_multi_thread(),
    };
    builder.enable_all().build()
}

#[must_use]
pub fn agent_pipes() -> crate::PipePool {
    match current() {
        MemoryProfile::Low => {
            let budget = MemoryProfile::Low.budget();
            crate::PipePool::new(budget.pipe_pairs, budget.pipe_bytes)
        }
        MemoryProfile::Standard => crate::PipePool::new(2048, 64 * 1024),
    }
}

/// Effective memory above this many bytes selects the standard budget.
const STANDARD_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryProfile {
    Low,
    Standard,
}

/// Hints for the pipe pool and native socket buffers, not an RSS guarantee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryBudget {
    pub pipe_pairs: usize,
    pub pipe_bytes: usize,
    /// `None` leaves the operating system's buffer settings alone.
    pub socket_buffer_bytes: Option<usize>,
    /// Number of UDP listener queues (`SO_REUSEPORT` workers).
    pub udp_workers: NonZeroUsize,
}

impl MemoryProfile {
    /// An explicit low-memory request wins without consulting the host. If total
    /// RAM cannot be determined, prefer the smaller budget rather than guessing.
    /// On Linux each visible cgroup v2 `memory.max` on the process's
    /// path caps the host total, including limits set on a parent slice.
    #[must_use]
    pub fn detect(force_low: bool) -> Self {
        if force_low {
            return Self::Low;
        }
        #[cfg(target_os = "linux")]
        if let Some(profile) = linux::profile() {
            return profile;
        }
        Self::Low
    }

    /// Linux `/proc/meminfo` labels quantities in KiB as `kB`.
    /// A missing, ambiguous, or malformed `MemTotal` selects the smaller budget.
    #[must_use]
    pub fn from_meminfo(report: &str) -> Self {
        Self::from_bytes(meminfo_total_bytes(report))
    }

    fn from_bytes(total: Option<u64>) -> Self {
        match total {
            Some(bytes) if bytes > STANDARD_MEMORY_BYTES => Self::Standard,
            _ => Self::Low,
        }
    }

    /// Combines `/proc/meminfo` with cgroup v2 `memory.max` content, taking the
    /// smaller of the host total and the finite cgroup limit. The literal
    /// `max` means unlimited, so the host total applies. A malformed limit
    /// (empty, signed, non-numeric, or overflowing) selects the smaller budget
    /// rather than trusting data we could not parse.
    #[must_use]
    pub fn from_meminfo_and_cgroup_memory_max(report: &str, memory_max: &str) -> Self {
        Self::from_bytes(meminfo_total_bytes(report).and_then(|n| cap_bytes(n, memory_max)))
    }

    #[must_use]
    pub const fn budget(self) -> MemoryBudget {
        match self {
            Self::Low => MemoryBudget {
                pipe_pairs: 4,
                pipe_bytes: 64 * 1024,
                socket_buffer_bytes: Some(32 * 1024),
                udp_workers: NonZeroUsize::MIN,
            },
            Self::Standard => MemoryBudget {
                // Raised from 32; the FD limit is raised at startup and the
                // pool leases pipes on demand, so a larger cache costs no
                // descriptors while connections are idle. `pipe_bytes` is
                // unchanged.
                pipe_pairs: 256,
                pipe_bytes: 256 * 1024,
                socket_buffer_bytes: None,
                udp_workers: match NonZeroUsize::new(4) {
                    Some(workers) => workers,
                    None => NonZeroUsize::MIN,
                },
            },
        }
    }
}

/// Strictly parses the single `MemTotal` line, returning its size in bytes
/// (saturating on overflow). Any deviation yields `None`.
fn meminfo_total_bytes(report: &str) -> Option<u64> {
    let mut totals = report.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == "MemTotal").then_some(value)
    });
    let (Some(total), None) = (totals.next(), totals.next()) else {
        return None;
    };
    let mut fields = total.split_ascii_whitespace();
    let (Some(count), Some("kB"), None) = (fields.next(), fields.next(), fields.next()) else {
        return None;
    };
    if !count.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let kib = count.parse::<u64>().ok()?;
    Some(kib.saturating_mul(1024))
}

fn cap_bytes(total: u64, memory_max: &str) -> Option<u64> {
    let limit = memory_max.trim();
    if limit == "max" {
        Some(total)
    } else if limit.bytes().all(|b| b.is_ascii_digit()) {
        Some(total.min(limit.parse().ok()?))
    } else {
        None
    }
}
