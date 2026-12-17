//! Resource defaults for the standalone binary. Selection uses total host RAM,
//! not currently free RAM, so the choice does not fluctuate with system load.

use std::num::NonZeroUsize;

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
    /// On Linux the cgroup v2 `memory.max` limit, when present, caps the host
    /// total: a container limited well below the host size must not pick the
    /// standard budget.
    #[must_use]
    pub fn detect(force_low: bool) -> Self {
        if force_low {
            return Self::Low;
        }
        #[cfg(target_os = "linux")]
        if let Some(profile) = linux_profile() {
            return profile;
        }
        Self::Low
    }

    /// Linux `/proc/meminfo` labels quantities in KiB as `kB`.
    /// A missing, ambiguous, or malformed `MemTotal` selects the smaller budget.
    #[must_use]
    pub fn from_meminfo(report: &str) -> Self {
        match meminfo_total_bytes(report) {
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
        let Some(total) = meminfo_total_bytes(report) else {
            return Self::Low;
        };
        let limit = memory_max.trim();
        let effective = if limit == "max" {
            total
        } else if !limit.is_empty() && limit.bytes().all(|b| b.is_ascii_digit()) {
            match limit.parse::<u64>() {
                Ok(bytes) => total.min(bytes),
                Err(_) => return Self::Low,
            }
        } else {
            return Self::Low;
        };
        if effective > STANDARD_MEMORY_BYTES {
            Self::Standard
        } else {
            Self::Low
        }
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

#[cfg(target_os = "linux")]
enum CgroupMemoryMax {
    Missing,
    Present(String),
    Unreadable,
}

#[cfg(target_os = "linux")]
fn linux_profile() -> Option<MemoryProfile> {
    use std::io::Read;

    // Read one extra byte so a truncated report is never treated as complete.
    let mut input = std::fs::File::open("/proc/meminfo")
        .ok()?
        .take(64 * 1024 + 1);
    let mut report = String::new();
    input.read_to_string(&mut report).ok()?;
    if input.limit() == 0 {
        return None;
    }
    Some(match linux_cgroup_memory_max() {
        CgroupMemoryMax::Missing => MemoryProfile::from_meminfo(&report),
        CgroupMemoryMax::Present(limit) => {
            MemoryProfile::from_meminfo_and_cgroup_memory_max(&report, &limit)
        }
        CgroupMemoryMax::Unreadable => MemoryProfile::Low,
    })
}

#[cfg(target_os = "linux")]
fn linux_cgroup_memory_max() -> CgroupMemoryMax {
    use std::io::{ErrorKind, Read};

    let file = match std::fs::File::open("/sys/fs/cgroup/memory.max") {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return CgroupMemoryMax::Missing,
        Err(_) => return CgroupMemoryMax::Unreadable,
    };
    // Valid contents are `max` or at most 20 decimal digits plus a newline;
    // one extra byte detects content too long to be a well-formed limit.
    let mut limited = file.take(64 + 1);
    let mut text = String::new();
    match limited.read_to_string(&mut text) {
        Ok(_) if limited.limit() != 0 => CgroupMemoryMax::Present(text),
        _ => CgroupMemoryMax::Unreadable,
    }
}
