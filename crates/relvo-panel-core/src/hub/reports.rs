//! Optional acknowledgements from the authenticated control channel. The
//! embedding receives only the matching signed recipient rule. It must not
//! derive authority from a rule ID or any other field supplied by the sender.
use super::Hub;
use async_trait::async_trait;
use relvo_proto::v1::{ControlEnvelope, RuleSpec};
use tokio::sync::mpsc;
use uuid::Uuid;

#[async_trait]
pub trait RuleReports: Send + Sync {
    fn topic(&self) -> &'static str;
    fn route_id(&self, payload: &[u8]) -> Option<Uuid>;
    async fn receive(&self, source: Uuid, message: Uuid, payload: &[u8], signed: &RuleSpec);
}

impl Hub {
    pub fn install_rule_reports(
        &self,
        receiver: std::sync::Arc<dyn RuleReports>,
    ) -> Result<(), &'static str> {
        self.rule_reports
            .set(receiver)
            .map_err(|_| "rule report receiver already installed")
    }

    pub(super) async fn receive_report(
        &self,
        node: Uuid,
        channel: &mpsc::Sender<ControlEnvelope>,
        envelope: &ControlEnvelope,
    ) -> Option<bool> {
        let receiver = self.rule_reports.get()?;
        let data = envelope.pro_extensions.get(receiver.topic())?;
        if envelope.payload.is_some()
            || data.is_empty()
            || data.len() > 4096
            || envelope.pro_extensions.len() != 1
            || !envelope.reply_to.is_empty()
            || !envelope.correlation_id.is_empty()
            || super::now_unix().abs_diff(envelope.sent_at_unix) > 120
        {
            return Some(true);
        }
        let Ok(message) = envelope.msg_id.parse::<Uuid>() else {
            return Some(true);
        };
        if message.is_nil() || message.to_string() != envelope.msg_id {
            return Some(true);
        }
        let Some(route) = receiver.route_id(data) else {
            return Some(true);
        };
        let lock = self.push_lock(node);
        let _held = lock.lock().await;
        if !self.slot(node).is_some_and(|slot| {
            slot.tx.same_channel(channel) && slot.resumed.get().is_some() && !slot.tx.is_closed()
        }) {
            return Some(false);
        }
        let route = route.to_string();
        let signed = self.sent.get(&node).and_then(|s| {
            s.snapshot
                .rules
                .iter()
                .find(|r| r.rule_id == route)
                .cloned()
        });
        if let Some(rule) = signed {
            receiver.receive(node, message, data, &rule).await;
        }
        Some(true)
    }
}
