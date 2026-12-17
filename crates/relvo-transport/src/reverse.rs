//! Single-use, authenticated return connections. Only the owner of a parked
//! stream can transfer it. A caller never receives a reusable session factory.
use crate::{BoxedStream, TunnelSession};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, Semaphore, oneshot};
use uuid::Uuid;

pub type Connection = (BoxedStream, Arc<dyn TunnelSession>);
pub struct Request {
    pub rule: Uuid,
    pub reply: oneshot::Sender<Connection>,
}

#[derive(Default)]
struct Peer {
    ready: Notify,
    slots: Mutex<Vec<oneshot::Sender<Request>>>,
}

const MAX_PARKED: usize = 256;

struct Directory {
    peers: Mutex<HashMap<Uuid, std::sync::Weak<Peer>>>,
    parked: Semaphore,
}

impl Default for Directory {
    fn default() -> Self {
        Self {
            peers: Mutex::default(),
            parked: Semaphore::new(MAX_PARKED),
        }
    }
}

/// This directory belongs to a single runtime (never global across identities).
#[derive(Default, Clone)]
pub struct ReversePool(Arc<Directory>);

impl ReversePool {
    fn peer(&self, id: Uuid) -> Arc<Peer> {
        let mut peers = self
            .0
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(peer) = peers.get(&id).and_then(std::sync::Weak::upgrade) {
            return peer;
        }
        if peers.len() >= 256 {
            peers.retain(|_, p| p.strong_count() != 0);
        }
        let peer = Arc::new(Peer::default());
        peers.insert(id, Arc::downgrade(&peer));
        peer
    }

    /// The accepting handler cancels this future on EOF or epoch change.
    pub async fn offer(&self, id: Uuid) -> Option<Request> {
        // Never queue excess sockets waiting for space. Cancellation and handoff
        // both return the idle permit, independently of ordinary tunnel limits.
        let _permit = self.0.parked.try_acquire().ok()?;
        let peer = self.peer(id);
        let (tx, rx) = oneshot::channel();
        {
            let mut slots = peer
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.retain(|s| !s.is_closed());
            if slots.len() >= 8 {
                return None;
            }
            slots.push(tx);
        }
        peer.ready.notify_one();
        rx.await.ok()
    }

    /// The ingress dial timeout bounds queueing. Retry a lost slot only
    /// before sending a frame, never after user data can be forwarded.
    pub async fn take(&self, id: Uuid, rule: Uuid) -> Connection {
        let peer = self.peer(id);
        loop {
            let notified = peer.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let slot = peer
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop();
            if let Some(slot) = slot {
                let (reply, rx) = oneshot::channel();
                if slot.send(Request { rule, reply }).is_ok()
                    && let Ok(connection) = rx.await
                {
                    return connection;
                }
            } else {
                notified.await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::task::Poll;

    #[tokio::test]
    async fn idle_budget_is_shared_and_returned_on_cancellation_and_handoff() {
        let pool = ReversePool::default();
        let other = pool.clone();
        let mut offers = Vec::new();
        for id in 1..=MAX_PARKED {
            let mut offer = Box::pin(pool.offer(Uuid::from_u128(id as u128)));
            poll_fn(|cx| {
                assert!(offer.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            offers.push(offer);
        }
        let extra = Uuid::from_u128(MAX_PARKED as u128 + 1);
        tokio::select! {
            biased;
            result = other.offer(extra) => assert!(result.is_none()),
            () = std::future::ready(()) => panic!("full pool must reject without waiting"),
        }
        offers.pop();
        assert_eq!(other.0.parked.available_permits(), 1);

        let rule = Uuid::new_v4();
        let mut take = Box::pin(other.take(Uuid::from_u128(1), rule));
        poll_fn(|cx| {
            assert!(take.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let request = offers.swap_remove(0).await.unwrap();
        assert_eq!(request.rule, rule);
        assert_eq!(other.0.parked.available_permits(), 2);
        drop(offers);
        assert_eq!(other.0.parked.available_permits(), MAX_PARKED);
    }
}
