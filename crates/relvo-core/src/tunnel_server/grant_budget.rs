//! Shared byte and lease limits for verified, single-hop TCP grants.
mod checkpoint;
mod stream;

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use relvo_transport::frame::{FrameCmd, RvFrameHeader};
use tokio::sync::watch;
use uuid::Uuid;

use self::checkpoint::Checkpoint;
use self::stream::Ledger;
use super::{CoreError, TunnelServerModule, denied};
use crate::VerifiedPeerGrant;

pub(super) type Budgets = std::collections::HashMap<Uuid, Arc<GrantBudget>>;

#[derive(Clone, Copy)]
struct Deadline {
    unix: i64,
    generation: u64,
}

/// Aggregate budget shared by both directions of every stream using a grant.
/// Keep the same `Arc` across listener changes and lease renewals.
pub struct GrantBudget {
    max_bytes_total: u64,
    rate_bps: u64,
    expiry: watch::Sender<Deadline>,
    ledger: Mutex<Ledger>,
    checkpoint: Option<Checkpoint>,
}

impl GrantBudget {
    /// Both limits must be positive. The rate is in payload bytes per second.
    #[must_use]
    pub fn new(max_bytes_total: u64, rate_bps: u64, expires_at_unix: i64) -> Self {
        Self {
            max_bytes_total,
            rate_bps,
            expiry: watch::Sender::new(Deadline {
                unix: expires_at_unix,
                generation: 0,
            }),
            ledger: Mutex::new(Ledger::new(max_bytes_total)),
            checkpoint: None,
        }
    }

    /// Reserve bytes durably before forwarding. Use a private file dedicated to
    /// this grant. After a restart the unspent part of the last block is charged
    /// conservatively (up to 1 MiB, or 1/128 of a smaller quota rounded up).
    #[must_use]
    pub fn with_checkpoint(mut self, path: PathBuf) -> Self {
        self.ledger = Mutex::new(Ledger::new(0));
        self.checkpoint = Some(Checkpoint::new(path));
        self
    }

    /// Replace the authenticated lease deadline without resetting either limit.
    /// Every stream independently caps this deadline at its signed expiry.
    pub fn renew(&self, expires_at_unix: i64) {
        self.expiry.send_modify(|lease| {
            // A new lease after a gap must never revive a previous stream, even
            // if the timer task has yet to observe an intervening revocation.
            if remaining(lease.unix).is_none() || remaining(expires_at_unix).is_none() {
                lease.generation = lease.generation.wrapping_add(1);
            }
            lease.unix = expires_at_unix;
        });
    }

    fn ledger(&self) -> io::Result<MutexGuard<'_, Ledger>> {
        self.ledger
            .lock()
            .map_err(|_| io::Error::other("grant ledger poisoned"))
    }
}

pub(super) struct Lease {
    grant_id: Uuid,
    budget: Arc<GrantBudget>,
    signed_expiry: i64,
    generation: u64,
}

impl Lease {
    fn time_left(&self, deadline: Deadline) -> Option<Duration> {
        if self.generation != deadline.generation {
            return None;
        }
        remaining(deadline.unix.min(self.signed_expiry))
    }

    async fn expired(&self) {
        let mut updates = self.budget.expiry.subscribe();
        loop {
            let current = *updates.borrow_and_update();
            let Some(left) = self.time_left(current) else {
                return;
            };
            tokio::select! {
                // Recheck wall time periodically even if the clock jumps.
                () = tokio::time::sleep(left.min(Duration::from_secs(1))) => {}
                changed = updates.changed() => if changed.is_err() { return }
            }
        }
    }

    pub(super) async fn run(
        &self,
        flow: impl Future<Output = Result<(), CoreError>>,
    ) -> Result<(), CoreError> {
        tokio::select! {
            biased;
            () = self.expired() => Err(denied("peer grant lease expired")),
            result = flow => result,
        }
    }

    /// Also used before dialing so an exhausted grant cannot open new sockets.
    pub(super) async fn reserve(&self) -> io::Result<()> {
        if let Some(checkpoint) = &self.budget.checkpoint {
            checkpoint
                .ensure_capacity(self.grant_id, &self.budget)
                .await?;
        }
        if self.budget.ledger()?.available.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "grant byte quota exhausted",
            ));
        }
        Ok(())
    }
}

fn remaining(unix: i64) -> Option<Duration> {
    let expires = Duration::from_secs(u64::try_from(unix).ok()?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    expires.checked_sub(now).filter(|left| !left.is_zero())
}

impl TunnelServerModule {
    /// Require a matching budget for every verified grant on this server.
    #[must_use]
    pub fn with_grant_budgets(mut self, budgets: Budgets) -> Self {
        self.grant_budgets = Arc::new(budgets);
        self
    }

    pub(super) fn check_budget(
        &self,
        frame: &RvFrameHeader,
        verified: &VerifiedPeerGrant,
    ) -> Result<Lease, CoreError> {
        // The sender always starts with DEFAULT_HOP_TTL. Only the actual
        // hop list determines whether this leg can relay further.
        if frame.cmd != FrameCmd::TcpConnect || !frame.remaining_hops.is_empty() {
            return Err(denied("grant requires one-hop TCP egress"));
        }
        let budget = self
            .grant_budgets
            .get(&verified.grant_id)
            .ok_or_else(|| denied("missing grant budget"))?;
        if budget.max_bytes_total == 0
            || budget.rate_bps == 0
            || verified.max_speed_bps != Some(budget.rate_bps)
        {
            return Err(denied("invalid or inconsistent grant limits"));
        }
        let deadline = *budget.expiry.borrow();
        if remaining(deadline.unix.min(verified.expires_at_unix)).is_none() {
            return Err(denied("peer grant lease expired"));
        }
        Ok(Lease {
            signed_expiry: verified.expires_at_unix,
            grant_id: verified.grant_id,
            budget: budget.clone(),
            generation: deadline.generation,
        })
    }

    /// Verify the presented identity, scope and expiry before any dispatch.
    pub(super) async fn verify_presented_grant(
        &self,
        grant: &relvo_transport::frame::GrantAuth,
        rule_id: Uuid,
    ) -> Result<VerifiedPeerGrant, CoreError> {
        let Some(verifier) = self.grant_verifier() else {
            tracing::warn!(
                rule_id = %rule_id,
                "peer grant presented but no grant verifier configured; denying fail-closed"
            );
            return Err(denied(
                "peer grant presented but no grant verifier configured",
            ));
        };
        let grant_check = verifier
            .verify_grant(grant.grant_id, &grant.proof, rule_id)
            .await?;
        if grant_check.grant_id != grant.grant_id {
            return Err(denied("verified grant id does not match presented grant"));
        }
        if grant_check.subject_rule_id != Some(rule_id) {
            return Err(denied("verified grant is bound to a different rule"));
        }
        if remaining(grant_check.expires_at_unix).is_none() {
            return Err(denied("peer grant expired"));
        }
        Ok(grant_check)
    }
}

#[cfg(test)]
#[path = "../../tests/tunnel_server/grant_usage.rs"]
mod tests;
