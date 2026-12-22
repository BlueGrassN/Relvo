//! Silent certificate rotation + canonical offline-grace duties
//! for the supervisor loop (extracted from `supervisor.rs` for the
//! per-file line cap, mirroring `diag.rs`/`tunnel.rs`):
//!
//! - [`State::on_cert_tick`]: driven by authenticated synchronization
//!   and the 60s compact ticker; when `enroll::renew::is_due` (29d threshold) and the
//!   link is up, sends one in-flight-bounded `CertRenewRequest`.
//! - [`State::on_cert_renew_response`]: validate→persist→swap via
//!   `enroll::renew::apply_response`; failures keep the old cert
//!   and back off 1h.
//! - The bridge updates this identity's mTLS deadline synchronously.
//!   It does not depend on draining the supervisor event queue.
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
    /// Renewal check: bounded to one in-flight request
    /// (cleared on response/error or after the wait bound), only
    /// sent while connected, silent on the happy path.
    pub(super) fn on_cert_tick(&mut self) {
        let now = now_unix();
        if self.cert_inflight.is_some() {
            if now.saturating_sub(self.cert_sent_at) <= CERT_RENEW_INFLIGHT_TIMEOUT_SECS {
                return;
            }
            self.cert_inflight = None;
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
            let request = envelope.msg_id.clone();
            if !self.late_sink.try_send(envelope) {
                warn!("certificate renewal request could not be queued");
                return;
            }
            self.cert_inflight = Some(request);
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
        self.cert_inflight = None;
        match crate::enroll::renew::apply_response(
            &self.identity,
            resp,
            &self.agent_config,
            &self.base_dir,
        ) {
            Ok(()) => {
                self.cert_retry_after = 0;
                self.poll_rotation();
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
