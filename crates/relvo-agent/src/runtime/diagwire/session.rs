//! One reservation covers both send and receive roles. A receiver advertises
//! readiness only once its permit is installed. Loss of the control link,
//! expiry and generation changes revoke pending and active transfers alike.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

use relvo_core::{
    CoreError, RouteDecision, metrics::RuleMetrics, tunnel_server::diagnostic::AcceptedDiag,
};
use relvo_proto::v1::{DiagOperation, DiagThroughputPermit};
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;

use super::{DiagState, denied};

pub(super) const BUSY: &str = "diag_busy";
pub(super) const INVALID: &str = "diag_unauthorized";

pub(super) struct Measurement {
    pub permit: DiagThroughputPermit,
    pub route: RouteDecision,
    pub next: Option<RouteDecision>,
    pub metrics: Arc<RuleMetrics>,
    pub peer: Uuid,
    pub deadline: Instant,
    pub listener: Option<std::net::SocketAddr>,
}

struct Active {
    job: Arc<Measurement>,
    remaining: u32,
    outstanding: u32,
    window: Arc<relvo_diag::throughput::Window>,
    revoke: watch::Sender<()>,
}

impl Active {
    fn take(&mut self, probes: &Arc<Probes>) -> Lease {
        self.remaining -= 1;
        self.outstanding += 1;
        Lease {
            job: self.job.clone(),
            window: self.window.clone(),
            probes: probes.clone(),
            revoke: self.revoke.subscribe(),
        }
    }
}

#[derive(Default)]
struct Registry {
    session: Option<Uuid>,
    active: Option<Active>,
    listener: Option<watch::Sender<()>>,
    // Retain consumed nonces until their signed expiry, including after
    // failures or a snapshot rotation. Never evict a live nonce.
    used: HashMap<String, (Uuid, i64)>,
    last_time: i64,
}

#[derive(Default)]
pub(crate) struct Probes(Mutex<Registry>);

pub(crate) struct Connection<'a>(&'a Probes);

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        *self.0.inner() = Registry::default();
    }
}

impl Probes {
    fn inner(&self) -> MutexGuard<'_, Registry> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn guard(&self) -> Connection<'_> {
        Connection(self)
    }

    pub(crate) fn begin(&self) -> Uuid {
        let id = Uuid::new_v4();
        *self.inner() = Registry {
            session: Some(id),
            ..Registry::default()
        };
        id
    }

    pub(crate) fn session(&self) -> Option<Uuid> {
        self.inner().session
    }

    pub(crate) fn invalidate(&self) {
        let mut inner = self.inner();
        inner.active = None;
        inner.listener = None;
    }

    pub(super) fn claim_listener(
        &self,
        p: &DiagThroughputPermit,
        peer: Uuid,
    ) -> Result<watch::Receiver<()>, &'static str> {
        let mut inner = self.inner();
        let now = crate::conn::now_unix();
        if inner
            .session
            .is_none_or(|id| id.as_bytes() != p.session_id.as_slice())
            || now < inner.last_time
            || now >= p.expires_at_unix
        {
            return Err(INVALID);
        }
        inner.last_time = now;
        inner.used.retain(|_, (_, expires)| *expires > now);
        if inner.used.contains_key(&p.probe_id)
            || inner.used.len() >= 128
            || inner.active.is_some()
            || inner.listener.as_ref().is_some_and(|tx| !tx.is_closed())
        {
            return Err(INVALID);
        }
        inner
            .used
            .insert(p.probe_id.clone(), (peer, p.expires_at_unix));
        let (tx, rx) = watch::channel(());
        inner.listener = Some(tx);
        Ok(rx)
    }

    pub(super) fn reserve(
        self: &Arc<Self>,
        job: Measurement,
        state: &DiagState,
    ) -> Result<Option<Lease>, &'static str> {
        let mut inner = self.inner();
        let p = &job.permit;
        let now = crate::conn::now_unix();
        if inner
            .session
            .is_none_or(|id| id.as_bytes() != p.session_id.as_slice())
            || now < inner.last_time
            || now >= p.expires_at_unix
            || Instant::now() >= job.deadline
        {
            return Err(INVALID);
        }
        inner.last_time = now;
        inner.used.retain(|_, (_, expires)| *expires > now);
        if inner.used.contains_key(&p.probe_id) {
            return Err(INVALID);
        }
        if inner.used.len() >= 128
            || inner.listener.as_ref().is_some_and(|tx| !tx.is_closed())
            || inner
                .used
                .values()
                .filter(|(peer, _)| *peer == job.peer)
                .count()
                >= 8
            || inner
                .active
                .as_ref()
                .is_some_and(|a| a.job.deadline > Instant::now())
        {
            return Err(BUSY);
        }
        let window =
            relvo_diag::throughput::Window::new(p, state.gate().clone()).map_err(|_| INVALID)?;
        state.admit_peer(job.peer).map_err(|error| {
            tracing::debug!(%error, "measurement principal cooling down");
            BUSY
        })?;
        inner
            .used
            .insert(p.probe_id.clone(), (job.peer, p.expires_at_unix));
        let sender = p.operation() == DiagOperation::Start;
        let deadline = job.deadline;
        let remaining = if sender { 1 } else { p.streams };
        let active = inner.active.insert(Active {
            job: Arc::new(job),
            remaining,
            outstanding: 0,
            window: Arc::new(window),
            revoke: watch::channel(()).0,
        });
        let mut revoked = active.revoke.subscribe();
        let probes = Arc::downgrade(self);
        // This task exits on successful completion as well as cancellation.
        tokio::spawn(async move {
            if tokio::time::timeout_at(deadline, revoked.changed())
                .await
                .is_err()
                && let Some(probes) = probes.upgrade()
            {
                let mut inner = probes.inner();
                if inner
                    .active
                    .as_ref()
                    .is_some_and(|a| a.job.deadline <= Instant::now())
                {
                    inner.active = None;
                }
            }
        });
        Ok(sender.then(|| active.take(self)))
    }

    pub(super) fn incoming(
        self: &Arc<Self>,
        diag: &AcceptedDiag<'_>,
        generation: &[u8; 32],
    ) -> Result<Lease, CoreError> {
        let mut inner = self.inner();
        let active = inner
            .active
            .as_mut()
            .ok_or_else(|| denied("no diagnostic authorization"))?;
        let job = &active.job;
        let p = &job.permit;
        if active.remaining == 0
            || p.operation() != DiagOperation::Prepare
            || generation != p.snapshot_hash.as_slice()
            || Instant::now() >= job.deadline
            || crate::conn::now_unix() >= p.expires_at_unix
            || diag.peer_node_id() != Some(job.peer)
            || diag.header().rule_id != job.route.rule_id
            || diag.header().grant.is_some()
            || diag.header().flags != 0
            || diag.endpoint() != p.endpoint
            || diag.scheme() != p.scheme
        {
            return Err(denied("diagnostic authorization mismatch"));
        }
        Ok(active.take(self))
    }
}

pub(super) struct Lease {
    pub job: Arc<Measurement>,
    pub window: Arc<relvo_diag::throughput::Window>,
    probes: Arc<Probes>,
    revoke: watch::Receiver<()>,
}

impl Lease {
    pub(super) async fn run<T>(
        &self,
        task: impl Future<Output = Result<T, CoreError>>,
    ) -> Result<T, CoreError> {
        let mut revoke = self.revoke.clone();
        tokio::select! {
            biased;
            _ = revoke.changed() => Err(denied("diagnostic authorization revoked")),
            result = tokio::time::timeout_at(self.job.deadline,task) =>
                result.map_err(|_| denied("diagnostic authorization expired"))?,
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut inner = self.probes.inner();
        if let Some(active) = inner
            .active
            .as_mut()
            .filter(|active| Arc::ptr_eq(&active.job, &self.job))
        {
            active.outstanding -= 1;
            if active.outstanding == 0 && active.remaining == 0 {
                inner.active = None;
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/diag_wire/session.rs"]
mod tests;
