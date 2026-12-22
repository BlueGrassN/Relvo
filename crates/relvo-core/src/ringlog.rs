use std::collections::VecDeque;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{CoreError, dns::DnsError, guard::GuardError};
use relvo_transport::TransportError;

const MAX_ENTRIES: usize = 20;
const MAX_MESSAGE_BYTES: usize = 256;

/// The last 20 errors for one rule, in insertion order. Dropping the rule drops its log.
#[derive(Debug, Default)]
pub struct RuleErrorLog {
    entries: VecDeque<(i64, &'static str)>,
}

impl RuleErrorLog {
    /// Records a static diagnostic label of up to 256 UTF-8 bytes, evicting the oldest
    /// entry when full. Use a credential-free literal for each failure, e.g. `"bind failed"`.
    pub fn record(&mut self, message: &'static str) {
        if self.entries.len() == MAX_ENTRIES {
            self.entries.pop_front();
        }
        let end = message.floor_char_boundary(MAX_MESSAGE_BYTES);
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.entries.push_back((at, &message[..end]));
    }

    /// Iterates over the retained messages from oldest to newest.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &'static str> + '_ {
        self.entries.iter().map(|entry| entry.1)
    }

    /// Times are captured on failure, never inferred at polling time.
    pub fn timed_entries(&self) -> impl ExactSizeIterator<Item = (i64, &'static str)> + '_ {
        self.entries.iter().copied()
    }
}

/// Collapse errors at source. Never store the client, target or dynamic error text.
pub(crate) fn failure_label(error: &CoreError, fallback: &'static str) -> &'static str {
    match error {
        CoreError::Io(err) | CoreError::Transport(TransportError::Io(err)) => {
            io_label(err, fallback)
        }
        CoreError::Transport(TransportError::Timeout) => "timeout",
        CoreError::BlockedTarget(_) => "ssrf",
        CoreError::PolicyDenied(reason) if reason == "connection limit reached" => "limit",
        CoreError::PolicyDenied(_) => "policy",
        CoreError::InvalidGrant(_) => "authorization",
        CoreError::Transport(_) => "transport",
        CoreError::RouteNotFound(_) => "no_route",
        CoreError::Internal(_) => fallback,
    }
}

pub(crate) fn io_label(error: &io::Error, fallback: &'static str) -> &'static str {
    if let Some(source) = error.get_ref() {
        if source.is::<DnsError>() {
            return "dns";
        }
        if let Some(error) = source.downcast_ref::<CoreError>() {
            return failure_label(error, fallback);
        }
        if let Some(error) = source.downcast_ref::<GuardError>() {
            return match error {
                GuardError::ConnectionLimitReached => "limit",
                GuardError::BlockedAddress(_)
                | GuardError::Port25Blocked
                | GuardError::ZeroDestinationPort => "ssrf",
                _ => "policy",
            };
        }
    }
    match error.kind() {
        io::ErrorKind::ConnectionRefused => "refused",
        io::ErrorKind::AddrInUse => "address_in_use",
        io::ErrorKind::ConnectionReset => "reset",
        io::ErrorKind::ConnectionAborted => "aborted",
        io::ErrorKind::BrokenPipe => "broken_pipe",
        io::ErrorKind::TimedOut => "timeout",
        _ => fallback,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarding_reasons_do_not_include_dynamic_error_details() {
        for (error, expected) in [
            (
                CoreError::Io(io::Error::other(DnsError::NoAddresses)),
                "dns",
            ),
            (CoreError::Io(io::ErrorKind::TimedOut.into()), "timeout"),
            (
                CoreError::Io(io::ErrorKind::ConnectionRefused.into()),
                "refused",
            ),
            (
                CoreError::Io(io::ErrorKind::AddrInUse.into()),
                "address_in_use",
            ),
            (CoreError::BlockedTarget("sensitive".to_owned()), "ssrf"),
            (GuardError::ConnectionLimitReached.into(), "limit"),
            (CoreError::PolicyDenied("sensitive".to_owned()), "policy"),
            (CoreError::Internal("sensitive".to_owned()), "unknown"),
        ] {
            assert_eq!(failure_label(&error, "unknown"), expected);
        }
    }
}
