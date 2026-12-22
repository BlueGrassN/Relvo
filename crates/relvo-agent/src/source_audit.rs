//! Explicitly enabled diagnostic of new ingress permits. The collection
//! window and the retention window are independent monotonic deadlines.
//! This module has no tracing, disk writer, or control-plane transport.
use crate::config::ConfigError;
use relvo_core::guard::SourceObserver;
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fmt, io,
    net::IpAddr,
    process::ExitCode,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;
use uuid::Uuid;

#[cfg(target_os = "linux")]
mod socket;

const LIMIT: usize = 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    rule_ids: Vec<Uuid>,
    ttl_secs: u16,
    capture_secs: u16,
}

impl Settings {
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if !cfg!(target_os = "linux")
            || !(1..=8).contains(&self.rule_ids.len())
            || !(1..=300).contains(&self.ttl_secs)
            || !(1..=3600).contains(&self.capture_secs)
            || self
                .rule_ids
                .iter()
                .enumerate()
                .any(|(i, id)| id.is_nil() || self.rule_ids[..i].contains(id))
        {
            return Err(ConfigError::InvalidField("source_audit"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Protocol {
    #[serde(rename = "tcp")]
    Tcp,
    #[serde(rename = "udp")]
    Udp,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    at_unix: i64,
    rule_id: Uuid,
    protocol: Protocol,
    src_ip: IpAddr,
}

pub(crate) struct SourceLog {
    rules: Vec<Uuid>,
    until: Instant,
    ttl: Duration,
    records: Mutex<VecDeque<(Instant, Record)>>,
}

impl fmt::Debug for SourceLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceLog").finish_non_exhaustive()
    }
}

impl SourceLog {
    pub(crate) fn includes(&self, id: Uuid) -> bool {
        self.rules.contains(&id) && Instant::now() < self.until
    }

    fn expire(&self, rows: &mut VecDeque<(Instant, Record)>, now: Instant) {
        while rows
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= self.ttl)
        {
            rows.pop_front();
        }
    }

    #[cfg(target_os = "linux")]
    fn snapshot(&self) -> Vec<Record> {
        let mut rows = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.expire(&mut rows, Instant::now());
        rows.iter().map(|(_, row)| *row).collect()
    }
}

impl SourceObserver for SourceLog {
    fn admitted(&self, rule_id: Uuid, ip: IpAddr, datagram: bool) {
        if !self.includes(rule_id) {
            return;
        }
        let mut rows = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if now >= self.until {
            return;
        }
        self.expire(&mut rows, now);
        if rows.len() == LIMIT {
            rows.pop_front();
        }
        rows.push_back((
            now,
            Record {
                at_unix: crate::conn::now_unix(),
                rule_id,
                src_ip: ip.to_canonical(),
                protocol: if datagram {
                    Protocol::Udp
                } else {
                    Protocol::Tcp
                },
            },
        ));
    }
}

pub(crate) fn start(node: Uuid, config: Option<&Settings>) -> io::Result<Option<Arc<SourceLog>>> {
    let Some(settings) = config else {
        return Ok(None);
    };
    settings.validate().map_err(io::Error::other)?;
    let log = Arc::new(SourceLog {
        rules: settings.rule_ids.clone(),
        until: Instant::now() + Duration::from_secs(settings.capture_secs.into()),
        ttl: Duration::from_secs(settings.ttl_secs.into()),
        records: Mutex::new(VecDeque::new()),
    });
    #[cfg(target_os = "linux")]
    socket::serve(node, Arc::downgrade(&log))?;
    #[cfg(not(target_os = "linux"))]
    let _ = node;
    Ok(Some(log))
}

/// A single local read. Neither binary enables an audit by running this command.
#[must_use]
pub fn command(args: &[String]) -> Option<ExitCode> {
    let [verb, raw] = args else { return None };
    if verb != "source-log" {
        return None;
    }
    let Some(node) = Uuid::parse_str(raw).ok().filter(|id| !id.is_nil()) else {
        return Some(ExitCode::from(2));
    };
    #[cfg(target_os = "linux")]
    if socket::print_snapshot(node).is_ok() {
        return Some(ExitCode::SUCCESS);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = node;
    eprintln!("Local source log unavailable. Check the running node, account and capture window.");
    Some(ExitCode::FAILURE)
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
