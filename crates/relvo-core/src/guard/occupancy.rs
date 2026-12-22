//! Live permit counts, independent of source policy and generation-local limits.
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use super::{GuardConfig, GuardError};
use crate::traits::ConnPermit;

/// Hard bound on distinct source IPs tracked at once by the per-IP table.
pub const MAX_TRACKED_IPS: u32 = 65_536;

const PER_IP_SHARDS: usize = 32;

fn lock_shard(map: &Mutex<HashMap<IpAddr, u32>>) -> MutexGuard<'_, HashMap<IpAddr, u32>> {
    match map.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn shard_index(ip: &IpAddr) -> usize {
    // Deterministic FNV-1a over the address bytes (DefaultHasher is not
    // stable across instances), so acquire and drop pick the same shard.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |byte: u8| {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    match ip {
        IpAddr::V4(v4) => {
            mix(4);
            for byte in v4.octets() {
                mix(byte);
            }
        }
        IpAddr::V6(v6) => {
            mix(6);
            for byte in v6.octets() {
                mix(byte);
            }
        }
    }
    (usize::try_from((hash ^ (hash >> 32)) & 0xffff_ffff).unwrap_or(0)) & (PER_IP_SHARDS - 1)
}

/// Bounded sharded per-IP counters: `PER_IP_SHARDS` maps under independent
/// locks, plus an atomically reserved count of tracked IPs capped at
/// `MAX_TRACKED_IPS` so memory cannot grow with unbounded distinct sources.
#[derive(Debug, Default)]
struct PerIpTable {
    shards: [Mutex<HashMap<IpAddr, u32>>; PER_IP_SHARDS],
    tracked: AtomicU32,
}

/// The global and per-source counts for a single admission domain.
/// Every permit owns the entire ledger until it actually closes.
#[derive(Debug, Default)]
pub struct GuardOccupancy {
    active: AtomicU32,
    per_ip: PerIpTable,
}

impl GuardOccupancy {
    pub(super) fn acquire(
        self: &Arc<Self>,
        ip: IpAddr,
        config: GuardConfig,
    ) -> Result<GuardPermit, GuardError> {
        let shard = shard_index(&ip);
        let global_limit = config.max_concurrent.map_or(u32::MAX, NonZeroU32::get);
        let mut map = lock_shard(&self.per_ip.shards[shard]);
        let current = map.get(&ip).copied().unwrap_or(0);
        if current
            >= config
                .max_concurrent_per_ip
                .map_or(u32::MAX, NonZeroU32::get)
        {
            return Err(GuardError::ConnectionLimitReached);
        }
        if current == 0 {
            self.per_ip
                .tracked
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |tracked| {
                    (tracked < MAX_TRACKED_IPS).then(|| tracked + 1)
                })
                .map_err(|_| GuardError::ConnectionLimitReached)?;
        }
        *map.entry(ip).or_insert(0) += 1;
        if self
            .active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                (active < global_limit).then(|| active + 1)
            })
            .is_err()
        {
            // Roll the per-IP increment (and any table reservation) back.
            if current == 0 {
                map.remove(&ip);
                self.per_ip.tracked.fetch_sub(1, Ordering::Relaxed);
            } else if let Some(count) = map.get_mut(&ip) {
                *count = current;
            }
            return Err(GuardError::ConnectionLimitReached);
        }
        drop(map);
        Ok(GuardPermit {
            occupancy: self.clone(),
            client_ip: ip,
            extra: None,
            shard,
        })
    }

    #[must_use]
    pub(super) fn active_connections(&self) -> u32 {
        self.active.load(Ordering::Relaxed)
    }

    #[must_use]
    pub(super) fn active_connections_for_ip(&self, ip: IpAddr) -> u32 {
        let ip = ip.to_canonical();
        lock_shard(&self.per_ip.shards[shard_index(&ip)])
            .get(&ip)
            .copied()
            .unwrap_or(0)
    }

    #[must_use]
    pub(super) fn tracked_ips(&self) -> u32 {
        self.per_ip.tracked.load(Ordering::Relaxed)
    }
}

/// Releases one global and one per-IP connection slot when dropped.
#[must_use = "hold the permit for the life of the connection or UDP session"]
pub struct GuardPermit {
    pub(super) extra: Option<Box<dyn ConnPermit>>,
    occupancy: Arc<GuardOccupancy>,
    client_ip: IpAddr,
    shard: usize,
}

impl std::fmt::Debug for GuardPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardPermit").finish_non_exhaustive()
    }
}

impl ConnPermit for GuardPermit {
    fn termination(&self) -> Option<tokio_util::sync::CancellationToken> {
        self.extra.as_ref()?.termination()
    }

    fn reply_observer(&self) -> Option<Box<dyn Fn() + Send + Sync>> {
        self.extra.as_ref()?.reply_observer()
    }

    fn on_datagram(&self) {
        if let Some(extra) = &self.extra {
            extra.on_datagram();
        }
    }
}

impl Drop for GuardPermit {
    fn drop(&mut self) {
        {
            let mut map = lock_shard(&self.occupancy.per_ip.shards[self.shard]);
            match map.get(&self.client_ip).copied().unwrap_or(0) {
                0 => {}
                1 => {
                    map.remove(&self.client_ip);
                    self.occupancy
                        .per_ip
                        .tracked
                        .fetch_sub(1, Ordering::Relaxed);
                }
                count => {
                    if let Some(stored) = map.get_mut(&self.client_ip) {
                        *stored = count - 1;
                    }
                }
            }
        }
        self.occupancy.active.fetch_sub(1, Ordering::Relaxed);
    }
}
