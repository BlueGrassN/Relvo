//! Preserve control stream order. While one write is pending, collect
//! consecutive reports for the next write without waiting for a batch.

use std::collections::{HashSet, VecDeque};

use prost::Message as _;
use relvo_proto::v1::{ControlEnvelope, control_envelope::Payload};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::Hub;
use crate::hub::pending::PortReport;

// The first write only drains the existing channel. Later writes have
// nine parameters per row, below SQLite's 999-parameter minimum.
const FIRST: usize = 32;
const AHEAD: usize = 96;
const MAX_BYTES: usize = 256 * 1024;

pub(in crate::hub) struct Message {
    pub(in crate::hub) envelope: ControlEnvelope,
    pub(super) confirmation: Option<PortReport>,
    pub(super) validated: Option<super::Validated>,
}

impl Message {
    pub(in crate::hub) fn capture(
        hub: &Hub,
        node: Uuid,
        outbound: &mpsc::Sender<ControlEnvelope>,
        envelope: ControlEnvelope,
    ) -> Self {
        // Snapshot any matching waiter immediately on dequeue. A report
        // queued during a write must never satisfy a future allocation.
        let (validated, confirmation) = match &envelope.payload {
            Some(Payload::RouteStatusReport(report)) => {
                let checked = super::validate(node, report);
                let confirmation = checked
                    .ok()
                    .and_then(|(id, _)| hub.port_report(node, id, outbound, report));
                (Some(checked), confirmation)
            }
            _ => (None, None),
        };
        Self {
            envelope,
            confirmation,
            validated,
        }
    }
}

#[derive(Default)]
pub(in crate::hub) struct Buffer(VecDeque<Message>);

#[derive(Default)]
struct Window {
    version: Option<i64>,
    routes: HashSet<Uuid>,
    bytes: usize,
}

impl Window {
    fn accepts(&mut self, message: &Message) -> bool {
        let Some(Ok((route, version))) = message.validated else {
            return false;
        };
        let bytes = self.bytes.saturating_add(message.envelope.encoded_len());
        if bytes > MAX_BYTES
            || self.version.is_some_and(|previous| version != previous)
            || !self.routes.insert(route)
        {
            return false;
        }
        self.version = Some(version);
        self.bytes = bytes;
        true
    }
}

impl Buffer {
    pub(in crate::hub) async fn recv(
        &mut self,
        inbound: &mut mpsc::Receiver<ControlEnvelope>,
        capture: impl FnOnce(ControlEnvelope) -> Message,
    ) -> Option<Message> {
        match self.0.pop_front() {
            Some(next) => Some(next),
            None => inbound.recv().await.map(capture),
        }
    }

    pub(in crate::hub) async fn handle(
        &mut self,
        hub: &Hub,
        node: Uuid,
        outbound: &mpsc::Sender<ControlEnvelope>,
        first: Message,
        inbound: &mut mpsc::Receiver<ControlEnvelope>,
    ) -> bool {
        let capture = |item| Message::capture(hub, node, outbound, item);
        let cap = hub.limits.inbound_per_node.clamp(1, FIRST);
        let mut window = Window::default();
        if !window.accepts(&first) {
            return super::persist(hub, node, outbound, &mut [first]).await;
        }
        let limit = if self.0.is_empty() { cap } else { AHEAD };
        let mut batch = vec![first];
        while batch.len() < limit && window.bytes < MAX_BYTES {
            let Some(next) = self
                .0
                .pop_front()
                .or_else(|| inbound.try_recv().ok().map(capture))
            else {
                break;
            };
            if !window.accepts(&next) {
                self.0.push_front(next);
                break;
            }
            batch.push(next);
        }
        let write = super::persist(hub, node, outbound, &mut batch);
        if cap < FIRST || !self.0.is_empty() {
            return write.await;
        }
        self.during_write(write, inbound, window.version, capture)
            .await
    }

    async fn during_write(
        &mut self,
        write: impl Future<Output = bool>,
        inbound: &mut mpsc::Receiver<ControlEnvelope>,
        version: Option<i64>,
        capture: impl Fn(ControlEnvelope) -> Message,
    ) -> bool {
        let mut window = Window {
            version,
            ..Window::default()
        };
        tokio::pin!(write);
        while self.0.len() < AHEAD && window.bytes < MAX_BYTES {
            tokio::select! {
                biased;
                done = &mut write => return done,
                next = inbound.recv() => {
                    let Some(next) = next else {break};
                    let next = capture(next);
                    let more = window.accepts(&next);
                    self.0.push_back(next);
                    if !more {break}
                }
            }
        }
        write.await
    }
}

#[cfg(test)]
mod tests;
