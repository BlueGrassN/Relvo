//! Bounded `NodeMetrics` system collector (sysinfo + `/proc` supplement).
//!
//! Reads only: CPU/memory refresh, load average, NIC totals (all
//! interfaces except loopback by name), and `/proc/self/fd` +
//! `/proc/self/limits` for FD accounting. It never raises limits.
//! TCP and UDP gauges come from the agent's rule registry.
//! NIC bps is derived from successive total-counter deltas here;
//! the first sample (and any counter reset) reports 0 bps.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::sync::Mutex;
use std::time::Instant;

use relvo_proto::v1::NodeMetrics;
#[cfg(not(target_os = "linux"))]
use sysinfo::Networks;
use sysinfo::System;

#[cfg(target_os = "linux")]
mod linux;

#[derive(Default)]
struct Counters {
    devices: BTreeMap<Vec<u8>, (u64, u64)>,
    rx: u64,
    tx: u64,
}

impl Counters {
    fn observe(&mut self, name: &[u8], rx: u64, tx: u64) -> io::Result<()> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid interface counters");
        if name.is_empty() || self.devices.insert(name.to_vec(), (rx, tx)).is_some() {
            return Err(invalid());
        }
        self.rx = self.rx.checked_add(rx).ok_or_else(invalid)?;
        self.tx = self.tx.checked_add(tx).ok_or_else(invalid)?;
        Ok(())
    }

    fn continues(&self, prior: &Self) -> bool {
        self.devices.len() == prior.devices.len()
            && self.devices.iter().all(|(name, &(rx, tx))| {
                prior
                    .devices
                    .get(name)
                    .is_some_and(|&(old_rx, old_tx)| rx >= old_rx && tx >= old_tx)
            })
    }
}

#[derive(Default)]
struct NetworkHistory {
    last: Option<(Instant, Counters)>,
    epoch: u64,
}

pub struct SystemCollector {
    system: Mutex<Option<System>>,
    #[cfg(not(target_os = "linux"))]
    networks: Mutex<Option<Networks>>,
    previous_nic: Mutex<NetworkHistory>,
    agent_version: String,
    started: Instant,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "summary-only debug; sysinfo handles are not debug"
)]
impl fmt::Debug for SystemCollector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SystemCollector")
            .field("agent_version", &self.agent_version)
            .finish()
    }
}

impl SystemCollector {
    #[must_use]
    pub fn new(agent_version: impl Into<String>) -> Self {
        Self {
            // sysinfo 0.40 constructors are fallible; None degrades to
            // zero-filled samples instead of panicking.
            system: Mutex::new(System::new().ok()),
            #[cfg(not(target_os = "linux"))]
            networks: Mutex::new(Networks::new_with_refreshed_list().ok()),
            previous_nic: Mutex::default(),
            agent_version: agent_version.into(),
            started: Instant::now(),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn nic_totals(&self) -> io::Result<Counters> {
        let unavailable = || io::Error::other("network counters unavailable");
        let mut networks = self.networks.lock().map_err(|_| unavailable())?;
        let networks = networks.as_mut().ok_or_else(unavailable)?;
        networks.refresh(true);
        let mut counters = Counters::default();
        for (name, data) in &*networks {
            if name != "lo" {
                counters.observe(
                    name.as_bytes(),
                    data.total_received(),
                    data.total_transmitted(),
                )?;
            }
        }
        Ok(counters)
    }

    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "bps display math on monotonic counters"
    )]
    fn update_nic(&self, reading: io::Result<Counters>, sample: &mut NodeMetrics) {
        let Ok(mut history) = self.previous_nic.lock() else {
            return;
        };
        let current = match reading {
            Ok(current) => current,
            Err(error) => {
                // An invalid sample may itself be lost in transit. Fence
                // the next valid reading even if its totals grew meanwhile.
                history.last = None;
                tracing::warn!(%error, "network namespace counters unavailable");
                return;
            }
        };
        let now = Instant::now();
        if let Some((at, prior)) = &history.last
            && current.continues(prior)
        {
            let elapsed = now.duration_since(*at).as_secs_f64();
            if elapsed >= 0.1 {
                sample.nic_rx_bps = ((current.rx - prior.rx) as f64 / elapsed) as u64;
                sample.nic_tx_bps = ((current.tx - prior.tx) as f64 / elapsed) as u64;
            }
        } else {
            history.epoch = history.epoch.wrapping_add(1).max(1);
        }
        sample.interface_counters_valid = true;
        sample.interface_counter_epoch = history.epoch;
        sample.nic_rx_bytes_total = current.rx;
        sample.nic_tx_bytes_total = current.tx;
        history.last = Some((now, current));
    }

    /// Collect a sample when only a TCP count is available.
    #[must_use]
    pub fn collect(&self, node_id: &str, active_tcp_conns: u32, now_unix: i64) -> NodeMetrics {
        self.collect_with_sessions(node_id, active_tcp_conns, 0, now_unix)
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "load average display value"
    )]
    pub(crate) fn collect_with_sessions(
        &self,
        node_id: &str,
        active_tcp_conns: u32,
        active_udp_sessions: u32,
        now_unix: i64,
    ) -> NodeMetrics {
        // NIC accounting is independent of sysinfo CPU/memory availability.
        #[cfg(target_os = "linux")]
        let totals = linux::nic_totals();
        #[cfg(not(target_os = "linux"))]
        let totals = self.nic_totals();
        let mut sample = NodeMetrics {
            node_id: node_id.to_owned(),
            collected_at_unix: now_unix,
            agent_version: self.agent_version.clone(),
            uptime_secs: self.started.elapsed().as_secs(),
            active_tcp_conns,
            active_udp_sessions,
            ..Default::default()
        };
        self.update_nic(totals, &mut sample);
        let (cpu_pct, mem_used, mem_total, load_1m) = {
            let Ok(mut system) = self.system.lock() else {
                return sample;
            };
            let Some(system) = system.as_mut() else {
                return sample;
            };
            system.refresh_cpu_usage();
            system.refresh_memory();
            let load_1m = System::load_average().map_or(0.0, |load| load.one as f32);
            (
                system.global_cpu_usage(),
                system.used_memory(),
                system.total_memory(),
                load_1m,
            )
        };
        NodeMetrics {
            cpu_pct,
            mem_used_bytes: mem_used,
            mem_total_bytes: mem_total,
            load_1m,
            fd_used: fd_used(),
            fd_limit: fd_limit(),
            ..sample
        }
    }
}

fn fd_used() -> u64 {
    fs::read_dir("/proc/self/fd").map_or(0, |entries| {
        u64::try_from(entries.count()).unwrap_or(u64::MAX)
    })
}

fn fd_limit() -> u64 {
    const MAX_LIMITS: u64 = 64 * 1024;
    let mut limits = String::new();
    let result = fs::File::open("/proc/self/limits")
        .and_then(|file| file.take(MAX_LIMITS + 1).read_to_string(&mut limits));
    if !matches!(result, Ok(n) if n as u64 <= MAX_LIMITS) {
        return 0;
    }
    for line in limits.lines() {
        if line.starts_with("Max open files") {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            // Format: "Max open files  <soft>  <hard>  <units>".
            if let Some(soft) = tokens.get(3) {
                return soft.parse().unwrap_or(0);
            }
        }
    }
    0
}
