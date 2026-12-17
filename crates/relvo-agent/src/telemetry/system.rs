//! Bounded `NodeMetrics` system collector (sysinfo + `/proc` supplement).
//!
//! Reads only: CPU/memory refresh, load average, NIC totals (all
//! interfaces except loopback by name), and `/proc/self/fd` +
//! `/proc/self/limits` for FD accounting. It never raises limits.
//! TCP and UDP gauges come from the agent's rule registry.
//! NIC bps is derived from successive total-counter deltas here;
//! the first sample (and any counter reset) reports 0 bps.

use std::fmt;
use std::fs;
use std::io::Read;
use std::sync::Mutex;
use std::time::Instant;

use relvo_proto::v1::NodeMetrics;
#[cfg(not(target_os = "linux"))]
use sysinfo::Networks;
use sysinfo::System;

#[cfg(target_os = "linux")]
mod linux;

pub struct SystemCollector {
    system: Mutex<Option<System>>,
    #[cfg(not(target_os = "linux"))]
    networks: Mutex<Option<Networks>>,
    previous_nic: Mutex<Option<(Instant, u64, u64)>>,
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
            previous_nic: Mutex::new(None),
            agent_version: agent_version.into(),
            started: Instant::now(),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn nic_totals(&self) -> (u64, u64) {
        let Ok(mut networks) = self.networks.lock() else {
            return (0, 0);
        };
        let Some(networks) = networks.as_mut() else {
            return (0, 0);
        };
        networks.refresh(true);
        let mut rx: u64 = 0;
        let mut tx: u64 = 0;
        for (name, data) in &*networks {
            if name == "lo" {
                continue;
            }
            rx = rx.saturating_add(data.total_received());
            tx = tx.saturating_add(data.total_transmitted());
        }
        (rx, tx)
    }

    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "bps display math on monotonic counters"
    )]
    fn nic_bps(&self, rx_total: u64, tx_total: u64) -> (u64, u64) {
        let now = Instant::now();
        let Ok(mut previous) = self.previous_nic.lock() else {
            return (0, 0);
        };
        let result = match *previous {
            Some((at, prev_rx, prev_tx)) => {
                let elapsed = now.duration_since(at).as_secs_f64();
                if elapsed < 0.1 || rx_total < prev_rx || tx_total < prev_tx {
                    (0, 0)
                } else {
                    let rx_delta = (rx_total - prev_rx) as f64;
                    let tx_delta = (tx_total - prev_tx) as f64;
                    let to_bps = |delta: f64| -> u64 {
                        let bps = delta / elapsed;
                        if bps.is_finite() && bps >= 0.0 {
                            bps as u64
                        } else {
                            0
                        }
                    };
                    (to_bps(rx_delta), to_bps(tx_delta))
                }
            }
            None => (0, 0),
        };
        *previous = Some((now, rx_total, tx_total));
        result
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
        let totals = linux::nic_totals().map_err(|error| {
            tracing::warn!(%error, "network namespace counters unavailable");
        });
        #[cfg(not(target_os = "linux"))]
        let totals = Ok::<_, ()>(self.nic_totals());
        let mut sample = NodeMetrics {
            node_id: node_id.to_owned(),
            collected_at_unix: now_unix,
            agent_version: self.agent_version.clone(),
            uptime_secs: self.started.elapsed().as_secs(),
            active_tcp_conns,
            active_udp_sessions,
            ..Default::default()
        };
        if let Ok((rx, tx)) = totals {
            sample.nic_rx_bytes_total = rx;
            sample.nic_tx_bytes_total = tx;
            (sample.nic_rx_bps, sample.nic_tx_bps) = self.nic_bps(rx, tx);
        }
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
