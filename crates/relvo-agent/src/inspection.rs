//! Optional signed per-ingress checks. A provider is registered before
//! snapshot replay and receives responses only on the authenticated channel.
use crate::flow::RequestSender;
use relvo_core::guard::Inspector;
use relvo_proto::v1::{ControlEnvelope, Protocol};
use std::sync::Arc;
use uuid::Uuid;

pub trait InspectionClient: Send + Sync {
    fn capability(&self) -> &'static str;
    fn connect(&self, sender: Arc<RequestSender>);
    fn receive(&self, request_id: Uuid, response: &[u8]);
    fn policy(
        &self,
        rule_id: Uuid,
        protocol: Protocol,
        binding: &[u8],
    ) -> Result<Arc<dyn Inspector>, String>;
}

pub(crate) fn dispatch(client: &dyn InspectionClient, envelope: &ControlEnvelope) -> bool {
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
