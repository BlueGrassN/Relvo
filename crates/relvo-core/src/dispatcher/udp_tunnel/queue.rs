//! Quotas for UDP ingress while a transport or the rule pacer is busy.
//! No payload storage is preallocated. A packet owns its credits until the
//! writer accepts it, including while a handshake or token wait is pending.
use crate::guard::{GuardError, GuardModule, GuardPermit, SourceIpPolicy};
use crate::tcp::{TcpModule, pacing::RateBuckets};
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

use super::{Handler, record};

// Cover a 500 packet/s initial burst for roughly half a second at 1 KiB.
// Count empty packets too. An idle association allocates no payload buffer.
pub(super) const PACKETS: usize = 256;
const KIB: u64 = 1024;
const ASSOCIATION: Limit = Limit(PACKETS as u64, 256 * KIB);
const IP: Limit = Limit(2048, 2 * 1024 * KIB);
const LISTENER: Limit = Limit(4096, 4 * 1024 * KIB);
const PROCESS: Limit = Limit(65536, 64 * 1024 * KIB);
pub(super) const MAX_WAIT: Duration = Duration::from_secs(2);

fn clients(total: u32, per_ip: u32) -> GuardModule {
    GuardModule::new(SourceIpPolicy::default(), NonZeroU32::new(total))
        .with_per_ip_limit(NonZeroU32::new(per_ip))
}

// Independent stream handshakes need their own ceiling. Once connected,
// a NAT can sustain more associations without monopolizing all dials.
// Packet and byte limits across both transports remain shared.
static MUX: LazyLock<GuardModule> = LazyLock::new(|| clients(4096, 64));
static STREAMS: LazyLock<GuardModule> = LazyLock::new(|| clients(4096, 512));
static PENDING: LazyLock<GuardModule> = LazyLock::new(|| clients(512, 64));
static GLOBAL: Counter = Counter(AtomicU64::new(0));
static SOURCES: LazyLock<Mutex<HashMap<IpAddr, Weak<Source>>>> = LazyLock::new(Mutex::default);

struct Source {
    ip: IpAddr,
    usage: Counter,
}

impl Source {
    // Only touched when the first packet opens an association and when
    // the final association for the address ends.
    fn get(ip: IpAddr) -> Arc<Self> {
        let mut sources = SOURCES.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(source) = sources.get(&ip).and_then(Weak::upgrade) {
            return source;
        }
        let source = Arc::new(Self {
            ip,
            usage: Counter::default(),
        });
        sources.insert(ip, Arc::downgrade(&source));
        source
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        let mut sources = SOURCES.lock().unwrap_or_else(PoisonError::into_inner);
        if sources
            .get(&self.ip)
            .is_some_and(|old| std::ptr::eq(old.as_ptr(), self))
        {
            sources.remove(&self.ip);
        }
    }
}

#[derive(Clone, Copy)]
struct Limit(u64, u64);

/// High word counts packets, low word counts bytes. Both fit in 32 bits
/// even during the attempted admission of a maximum-size datagram.
#[derive(Default)]
pub(super) struct Counter(AtomicU64);

impl Counter {
    fn claim(&self, amount: u64, limit: Limit) -> bool {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                let next = old + amount;
                (next >> 32 <= limit.0 && next & u64::from(u32::MAX) <= limit.1).then_some(next)
            })
            .is_ok()
    }

    fn release(&self, amount: u64) {
        self.0.fetch_sub(amount, Ordering::Relaxed);
    }
}

pub(super) struct Quota {
    flow: Counter,
    startup: Counter,
    source: Arc<Source>,
    listener: Arc<Counter>,
    _permit: GuardPermit,
}

impl Quota {
    pub(super) fn mux(ip: IpAddr, listener: &Arc<Counter>) -> Result<Arc<Self>, GuardError> {
        let ip = ip.to_canonical();
        Ok(Self::new(ip, listener, MUX.try_acquire_ip(ip)?))
    }

    pub(super) fn stream(
        ip: IpAddr,
        listener: &Arc<Counter>,
    ) -> Result<(Arc<Self>, GuardPermit), GuardError> {
        let ip = ip.to_canonical();
        let pending = PENDING.try_acquire_ip(ip)?;
        let quota = Self::new(ip, listener, STREAMS.try_acquire_ip(ip)?);
        Ok((quota, pending))
    }

    fn new(ip: IpAddr, listener: &Arc<Counter>, permit: GuardPermit) -> Arc<Self> {
        Arc::new(Self {
            flow: Counter::default(),
            startup: Counter::default(),
            source: Source::get(ip),
            listener: listener.clone(),
            _permit: permit,
        })
    }

    fn tiers(&self, startup: bool) -> [(&Counter, Limit); 4] {
        [
            (
                if startup { &self.startup } else { &self.flow },
                ASSOCIATION,
            ),
            (&self.source.usage, IP),
            (&self.listener, LISTENER),
            (&GLOBAL, PROCESS),
        ]
    }

    pub(super) fn first(self: &Arc<Self>, bytes: &[u8], idle: Duration) -> Option<Queued> {
        self.reserve(bytes, idle.min(TcpModule::UDP_DIAL_TIMEOUT), false)
    }

    pub(super) fn packet(self: &Arc<Self>, bytes: &[u8], idle: Duration) -> Option<Queued> {
        self.reserve(bytes, idle.min(MAX_WAIT), false)
    }

    // A lone client can temporarily use another 256 packets / 256 KiB
    // before READY. Spend those credits first for packets after OPEN so
    // ordinary capacity remains available when READY or a second client
    // ends borrowing. The combined ceiling is one quarter of the IP cap.
    pub(super) fn startup_packet(self: &Arc<Self>, bytes: &[u8], idle: Duration) -> Option<Queued> {
        self.reserve(bytes, idle.min(MAX_WAIT), true)
            .or_else(|| self.packet(bytes, idle))
    }

    fn reserve(self: &Arc<Self>, bytes: &[u8], wait: Duration, startup: bool) -> Option<Queued> {
        let amount = charge(bytes);
        let tiers = self.tiers(startup);
        for (i, &(counter, limit)) in tiers.iter().enumerate() {
            if !counter.claim(amount, limit) {
                for &(prior, _) in &tiers[..i] {
                    prior.release(amount);
                }
                return None;
            }
        }
        Some(Queued {
            data: bytes.into(),
            quota: self.clone(),
            deadline: Instant::now() + wait,
            startup,
        })
    }
}

fn charge(bytes: &[u8]) -> u64 {
    (1 << 32) + bytes.len() as u64
}

pub(super) struct Queued {
    data: Box<[u8]>,
    quota: Arc<Quota>,
    startup: bool,
    pub(super) deadline: Instant,
}

impl AsRef<[u8]> for Queued {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        for (counter, _) in self.quota.tiers(self.startup) {
            counter.release(charge(&self.data));
        }
    }
}

impl Queued {
    // Keep the association permit through close, even after the listener
    // has forgotten the id and the writer has drained the last datagram.
    pub(super) fn lease(&self) -> Arc<Quota> {
        self.quota.clone()
    }

    pub(super) async fn ready(&self, buckets: Option<&RateBuckets>) -> Result<(), &'static str> {
        if Instant::now() >= self.deadline {
            return Err("timeout");
        }
        if let Some(buckets) = buckets {
            let debit = buckets.upload.acquire(self.data.len());
            if timeout_at(self.deadline, debit).await.is_err() {
                return Err("throttled");
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Losses(AtomicU64);

impl Losses {
    pub(super) fn note(&self, handler: &Handler, reason: &'static str) {
        let count = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        if count == 1 || count.is_multiple_of(1024) {
            tracing::warn!(rule = %handler.tcp.config.rule_id, dropped = count, reason);
            record(&handler.log, reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_packets_and_bytes_are_limited_and_credit_returns_on_drop() {
        let usage = Arc::default();
        let ip = "192.0.2.56".parse().unwrap();
        let flow = Quota::mux(ip, &usage).unwrap();
        let retained: Vec<_> = (0..PACKETS)
            .map(|_| flow.packet(&[], MAX_WAIT).unwrap())
            .collect();
        assert!(flow.packet(&[], MAX_WAIT).is_none());
        drop(retained);
        let chunk = vec![42; 32 * 1024];
        let bytes: Vec<_> = (0..8)
            .map(|_| flow.packet(&chunk, MAX_WAIT).unwrap())
            .collect();
        assert!(flow.packet(b"x", MAX_WAIT).is_none());
        drop(bytes);
        assert_eq!(usage.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn mapped_sources_share_quota_and_cannot_exhaust_other_listeners() {
        let usage = Arc::default();
        let v4: IpAddr = "192.0.2.57".parse().unwrap();
        let mapped = "::ffff:192.0.2.57".parse().unwrap();
        let other = "192.0.2.58".parse().unwrap();
        let spare = "192.0.2.59".parse().unwrap();
        let mut retained = Vec::new();
        for ip in [v4, other] {
            for _ in 0..8 {
                let flow = Quota::mux(ip, &usage).unwrap();
                for _ in 0..PACKETS {
                    retained.push(flow.packet(&[], MAX_WAIT).unwrap());
                }
            }
            assert!(
                Quota::mux(mapped, &Arc::default())
                    .unwrap()
                    .packet(&[], MAX_WAIT)
                    .is_none()
            );
        }
        let flow = Quota::mux(spare, &usage).unwrap();
        assert!(flow.packet(&[], MAX_WAIT).is_none());
        assert!(
            Quota::mux(spare, &Arc::default())
                .unwrap()
                .packet(&[], MAX_WAIT)
                .is_some()
        );
        drop(retained);
        assert_eq!(usage.0.load(Ordering::Relaxed), 0);
        assert!(flow.packet(b"ok", MAX_WAIT).is_some());
    }

    #[test]
    fn stream_dial_and_association_limits_are_independent_of_mux() {
        let addr: IpAddr = "192.0.2.60".parse().unwrap();
        let mapped = "::ffff:192.0.2.60".parse().unwrap();
        let listener = Arc::default();
        let mux: Vec<_> = (0..64)
            .map(|_| Quota::mux(addr, &listener).unwrap())
            .collect();
        assert!(Quota::mux(mapped, &listener).is_err());
        let mut active = Vec::new();
        for _ in 0..8 {
            let mut pending = Vec::new();
            for _ in 0..64 {
                let (quota, permit) = Quota::stream(addr, &listener).unwrap();
                active.push(quota);
                pending.push(permit);
            }
            assert!(Quota::stream(mapped, &listener).is_err());
            drop(pending);
            assert_eq!(PENDING.active_connections_for_ip(addr), 0);
        }
        assert_eq!(STREAMS.active_connections_for_ip(addr), 512);
        assert!(Quota::stream(mapped, &listener).is_err());
        assert_eq!(PENDING.active_connections_for_ip(addr), 0);
        drop(active);
        drop(mux);
        assert_eq!(STREAMS.active_connections_for_ip(addr), 0);
        assert_eq!(MUX.active_connections_for_ip(addr), 0);
    }

    #[test]
    fn mux_ready_keeps_ordinary_capacity_while_open_is_still_held() {
        let ip = "192.0.2.62".parse().unwrap();
        let usage = Arc::default();
        let flow = Quota::mux(ip, &usage).unwrap();
        let payload = [1; 1200];
        let mut held = vec![flow.first(&payload, MAX_WAIT).unwrap()];
        assert!(!held[0].startup);
        held.extend((1..399).map(|_| flow.startup_packet(&payload, MAX_WAIT).unwrap()));

        // READY ends borrowing before a paced OPEN releases its credit.
        held.push(flow.packet(&payload, MAX_WAIT).expect("packet 400"));
        assert!(!held[399].startup);
        assert_eq!(held.iter().filter(|p| p.startup).count(), 218);
        held.extend((400..436).map(|_| flow.packet(&payload, MAX_WAIT).unwrap()));
        // Each tier fits 218 full payloads and 544 more bytes. Only the
        // remaining ordinary bytes are available after READY.
        assert!(flow.packet(&payload, MAX_WAIT).is_none());
        held.push(flow.packet(&[1; 544], MAX_WAIT).unwrap());
        assert!(flow.packet(&[1], MAX_WAIT).is_none());
        drop(held);
        assert_eq!(usage.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn startup_limits_are_bounded_and_share_credits_with_steady_traffic() {
        let ip = "192.0.2.61".parse().unwrap();
        let usage = Arc::default();
        let flow = Quota::mux(ip, &usage).unwrap();
        let open = flow.first(&[1; 1024], MAX_WAIT).unwrap();
        let borrowed = flow.startup_packet(&[1; 1024], MAX_WAIT).unwrap();
        assert!(!open.startup && borrowed.startup);
        let mut held: Vec<_> = (2..512)
            .map(|_| flow.startup_packet(&[1; 1024], MAX_WAIT).unwrap())
            .collect();
        assert!(flow.startup_packet(&[], MAX_WAIT).is_none());
        // A second client or READY disables borrowing. Draining a borrowed
        // packet alone cannot free ordinary capacity.
        drop(borrowed);
        assert!(flow.packet(&[], MAX_WAIT).is_none());
        drop(open);
        held.push(flow.packet(&[0; 1024], MAX_WAIT).unwrap());
        assert!(flow.packet(&[], MAX_WAIT).is_none());
        drop(held);
        let mut data = Vec::new();
        let chunk = vec![0; 32768];
        for _ in 0..4 {
            let other = Quota::mux(ip, &Arc::default()).unwrap();
            for _ in 0..16 {
                data.push(other.startup_packet(&chunk, MAX_WAIT).unwrap());
            }
            assert!(other.startup_packet(&[0], MAX_WAIT).is_none());
        }
        let (stream, _pending) = Quota::stream(ip, &usage).unwrap();
        assert!(stream.first(&[1], MAX_WAIT).is_none());
        drop(data);
        assert!(stream.first(&[1], MAX_WAIT).is_some());
        assert_eq!(usage.0.load(Ordering::Relaxed), 0);
    }
}
