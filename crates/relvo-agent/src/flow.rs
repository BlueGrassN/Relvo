//! A guard extension supplies its own wire format and shared live policy.
//! It is installed before replaying signed snapshots. No capability is
//! advertised until an actual implementation has been registered.
use relvo_core::guard::FlowPolicy;
use relvo_proto::v1::ControlEnvelope;
use std::sync::Arc;
use uuid::Uuid;

pub type RequestSender = dyn Fn(Uuid, Vec<u8>) -> bool + Send + Sync;

pub trait FlowClient: Send + Sync {
    fn listener(
        &self,
        _rule: &relvo_proto::v1::RuleSpec,
    ) -> Result<Arc<dyn relvo_core::guard::ListenerAdapter>, String> {
        Err("unsupported listener".into())
    }
    fn capability(&self) -> &'static str;
    fn connect(&self, sender: Arc<RequestSender>);
    fn receive(&self, request_id: Uuid, response: &[u8]);
    fn policy(&self, rule_id: Uuid, binding: &[u8]) -> Result<Arc<dyn FlowPolicy>, String>;
}

pub(crate) fn dispatch(client: &dyn FlowClient, envelope: &ControlEnvelope) -> bool {
    if envelope.pro_extensions.len() == 1
        && let Some(data) = envelope.pro_extensions.get(client.capability())
        && let Ok(id) = Uuid::parse_str(&envelope.reply_to)
        && data.len() <= relvo_proto::MAX_CONTROL_FRAME_BYTES.saturating_sub(1024)
    {
        client.receive(id, data);
        return true;
    }
    false
}
