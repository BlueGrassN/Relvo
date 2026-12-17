//! Silent certificate rotation + canonical offline-grace duties
//! for the supervisor loop (extracted from `supervisor.rs` for the
//! per-file line cap, mirroring `diag.rs`/`tunnel.rs`):
//!
//! - [`State::on_cert_tick`]: driven by the existing 60s compact
//!   ticker; when `enroll::renew::is_due` (29d threshold) and the
//!   link is up, sends one in-flight-bounded `CertRenewRequest`.
//! - [`State::on_cert_renew_response`]: validate→persist→swap via
//!   `enroll::renew::apply_response`; failures keep the old cert
//!   and back off 1h.
//! - [`State::apply_grace_state`]: canonical `max_offline_secs`
//!   translation for `MtlsPeerPolicy::set_control_plane_state`
//!   (`None` → grace until cert expiry, `Some(cap)` verbatim),
//!   computed once per disconnect and cached.
//! - [`State::enforce_offline_cap`]: `Some(cap)` exceeded →
//!   forced flush per sample tick + one warn per transition.
//!   Listeners are deliberately NOT torn down (forwarding from
//!   the last snapshot is the documented continuity behavior;
//!   the enforceable observables are the grace deadline and
//!   flush pressure).

use relvo_proto::v1::CertRenewResponse;
use tracing::{error, info, warn};

use super::{CERT_RENEW_INFLIGHT_TIMEOUT_SECS, State, now_unix};

impl State {
    /// Canonical grace translation on every connection-state
    /// event: connected clears grace; disconnected derives the
    /// effective grace once (at the disconnect instant) and
    /// reuses it for repeated offline events so the deadline
    /// stays anchored at the original disconnect.
    pub(super) fn apply_grace_state(&mut self, connected: bool, now: i64) {
        if connected {
            self.grace_secs_cached = None;
            self.offline_cap_warned = false;
            self.policy.set_control_plane_state(true, None);
        } else {
            let grace = self.grace_secs_cached.unwrap_or_else(|| {
                u64::try_from(
                    self.agent_config
                        .effective_grace_secs(self.identity.expires_at_unix(), now),
                )
                .unwrap_or(0)
            });
            self.grace_secs_cached = Some(grace);
            self.policy.set_control_plane_state(false, Some(grace));
        }
    }

    /// 60s-tick renewal check: bounded to one in-flight request
    /// (cleared on response/error or after the wait bound), only
    /// sent while connected, silent on the happy path.
    pub(super) fn on_cert_tick(&mut self) {
        let now = now_unix();
        if self.cert_inflight {
            if now.saturating_sub(self.cert_sent_at) <= CERT_RENEW_INFLIGHT_TIMEOUT_SECS {
                return;
            }
            self.cert_inflight = false;
            warn!("certificate renewal response timed out; clearing in-flight flag to retry");
        }
        if now < self.cert_retry_after || !self.link.is_connected() {
            return;
        }
        let envelope = crate::enroll::renew::renewal_envelope(
            &self.identity,
            std::time::SystemTime::now(),
            now,
        );
        if let Some(envelope) = envelope {
            self.late_sink.send(envelope);
            self.cert_inflight = true;
            self.cert_sent_at = now;
            info!(
                serial = %self.identity.serial_hex(),
                expires_at_unix = self.identity.expires_at_unix(),
                "silent certificate renewal requested"
            );
        }
    }

    /// Apply a panel renewal response: freed in-flight slot,
    /// validated swap on success (info with new serial/expiry),
    /// old cert retained + 1h backoff on failure (loud error).
    pub(super) fn on_cert_renew_response(&mut self, resp: &CertRenewResponse, now: i64) {
        self.cert_inflight = false;
        match crate::enroll::renew::apply_response(
            &self.identity,
            resp,
            &self.agent_config,
            &self.base_dir,
        ) {
            Ok(()) => {
                self.cert_retry_after = 0;
                info!(
                    serial = %self.identity.serial_hex(),
                    expires_at_unix = self.identity.expires_at_unix(),
                    "certificate silently renewed; live identity swapped"
                );
            }
            Err(error) => {
                self.cert_retry_after = now.saturating_add(3600);
                error!(error = %error, "certificate renewal rejected; retaining current certificate");
            }
        }
    }

    /// `Some(cap)` exceeded: force-flush (runtime decides) and
    /// warn once per transition. `None` config never exceeds.
    pub(super) async fn enforce_offline_cap(&mut self) {
        let now = now_unix();
        match self.runtime.flush_if_cap_exceeded(now).await {
            Ok(true) => {
                if !self.offline_cap_warned {
                    self.offline_cap_warned = true;
                    warn!(
                        cap_secs = ?self.max_offline_secs,
                        offline_secs = ?self.runtime.offline_secs(now),
                        "max_offline_secs exceeded; force-flushing per tick (listeners kept; grace deadline governs peer trust)"
                    );
                }
            }
            Ok(false) => self.offline_cap_warned = false,
            Err(error) => {
                error!(error = %error, "forced flush after max_offline_secs exceeded failed");
            }
        }
    }
}
