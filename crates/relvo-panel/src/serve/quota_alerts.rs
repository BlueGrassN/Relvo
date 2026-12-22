//! The hub needs every evaluation of the current quota gate. Only the
//! outbound subscriber suppresses repeated deliveries, in memory.
use std::collections::HashMap;

use relvo_panel_core::dto::OverLimitAction;
use relvo_panel_core::security::notify::DeliveredChannels;
use relvo_panel_core::security::notify_config::{AlertConfig, SmtpConfig};
use relvo_panel_core::traits::PanelEvent;
use serde::Deserialize;
use uuid::Uuid;

const MAX_NODES: usize = 4096;

#[derive(Deserialize, PartialEq, Clone, Copy)]
struct Crossing {
    node_id: Uuid,
    period_end_unix: i64,
    action: OverLimitAction,
    monthly_traffic_limit_bytes: u64,
}

#[derive(Default)]
pub(super) struct QuotaAlerts {
    nodes: HashMap<Uuid, (Crossing, DeliveredChannels)>,
    next_prune: i64,
    chat: Option<String>,
    webhook: Option<String>,
    smtp: Option<SmtpConfig>,
}

impl QuotaAlerts {
    pub(super) fn restore(&mut self, event: &PanelEvent) {
        if let Some(id) = event.payload["node_id"]
            .as_str()
            .and_then(|id| id.parse::<Uuid>().ok())
        {
            self.nodes.remove(&id);
        }
    }

    // A change on one channel leaves deliveries to the other two intact.
    fn update_destinations(&mut self, config: &AlertConfig) {
        let chat = config.tg_chat_id.as_ref().filter(|_| config.tg_enabled);
        let webhook = config
            .webhook_url
            .as_ref()
            .filter(|_| config.webhook_enabled);
        let smtp = config.smtp.as_ref().filter(|_| config.smtp_enabled);
        let reset_chat = self.chat.as_ref() != chat;
        let reset_webhook = self.webhook.as_ref() != webhook;
        let reset_smtp = self.smtp.as_ref() != smtp;
        if reset_chat || reset_webhook || reset_smtp {
            self.chat = chat.cloned();
            self.webhook = webhook.cloned();
            self.smtp = smtp.cloned();
            for (_, delivered) in self.nodes.values_mut() {
                delivered.telegram &= !reset_chat;
                delivered.webhook &= !reset_webhook;
                delivered.smtp &= !reset_smtp;
            }
        }
    }

    pub(super) fn delivery(
        &mut self,
        event: &PanelEvent,
        config: &AlertConfig,
    ) -> Option<&mut DeliveredChannels> {
        if !matches!(
            event.event_type.as_str(),
            "node_quota_alert" | "node_quota_no_new" | "node_quota_fused"
        ) {
            return None;
        }
        let crossing: Crossing = Crossing::deserialize(&event.payload).ok()?;
        let now = event.occurred_at_unix;
        if crossing.period_end_unix <= now {
            return None;
        }
        self.update_destinations(config);
        if self.nodes.len() >= MAX_NODES && !self.nodes.contains_key(&crossing.node_id) {
            if now >= self.next_prune {
                self.nodes.retain(|_, (key, _)| key.period_end_unix > now);
                self.next_prune = now.saturating_add(60);
            }
            // For untracked nodes prefer a possible repeat to a missed alert.
            if self.nodes.len() >= MAX_NODES {
                return None;
            }
        }
        let entry = self
            .nodes
            .entry(crossing.node_id)
            .or_insert_with(|| (crossing, DeliveredChannels::default()));
        if entry.0 != crossing {
            *entry = (crossing, DeliveredChannels::default());
        }
        Some(&mut entry.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(node: u128) -> PanelEvent {
        PanelEvent {
            event_type: "node_quota_alert".to_owned(),
            event_id: Uuid::new_v4(),
            actor_id: None,
            occurred_at_unix: 100,
            payload: serde_json::json!({
                "node_id": Uuid::from_u128(node),
                "action": "alert",
                "period_end_unix": 200,
                "counted_quota_bytes": "101",
                "monthly_traffic_limit_bytes": 100
            }),
        }
    }

    #[test]
    fn reset_on_restoration_policy_and_billing_period_changes() {
        let mut quotas = QuotaAlerts::default();
        let mut event = alert(1);
        let config = AlertConfig::default();
        let mut delivered = |event: &PanelEvent| {
            let sent = quotas.delivery(event, &config).unwrap();
            std::mem::replace(&mut sent.webhook, true)
        };
        assert!(!delivered(&event));
        assert!(!delivered(&alert(2)));
        event.payload["counted_quota_bytes"] = "105".into();
        assert!(delivered(&event));
        event.payload["monthly_traffic_limit_bytes"] = 90.into();
        assert!(!delivered(&event));
        event.payload["action"] = "no_new".into();
        event.event_type = "node_quota_no_new".into();
        assert!(!delivered(&event));
        assert!(delivered(&event));
        event.payload["period_end_unix"] = 300.into();
        event.occurred_at_unix = 200;
        assert!(!delivered(&event));
        assert!(delivered(&event));
        let mut restored = event.clone();
        restored.event_type = "node_quota_restored".into();
        quotas.restore(&restored);
        assert!(!quotas.delivery(&event, &config).unwrap().webhook);
    }

    #[test]
    fn destination_changes_reset_only_the_affected_channel() {
        let mut quotas = QuotaAlerts::default();
        let event = alert(1);
        let mut config = AlertConfig {
            tg_enabled: true,
            tg_chat_id: Some("1".into()),
            webhook_enabled: true,
            webhook_url: Some("https://example.invalid/a".into()),
            ..AlertConfig::default()
        };
        let sent = quotas.delivery(&event, &config).unwrap();
        sent.webhook = true;
        sent.telegram = true;
        config.webhook_url = Some("https://example.invalid/b".into());
        let sent = quotas.delivery(&event, &config).unwrap();
        assert!(!sent.webhook && sent.telegram);
        sent.webhook = true;
        config.tg_enabled = false;
        let sent = quotas.delivery(&event, &config).unwrap();
        assert!(sent.webhook && !sent.telegram);
    }

    #[test]
    fn missing_period_and_capacity_never_suppress_delivery() {
        let mut quotas = QuotaAlerts::default();
        let mut next = alert(0);
        let config = AlertConfig::default();
        next.payload["period_end_unix"] = serde_json::Value::Null;
        assert!(quotas.delivery(&next, &config).is_none());
        for id in 1..=MAX_NODES {
            quotas
                .delivery(&alert(id as u128), &config)
                .unwrap()
                .webhook = true;
        }
        next.payload["period_end_unix"] = 300.into();
        assert!(quotas.delivery(&next, &config).is_none());
        assert!(quotas.delivery(&alert(1), &config).unwrap().webhook);
        assert_eq!(quotas.nodes.len(), MAX_NODES);
        next.occurred_at_unix = 200;
        assert!(!quotas.delivery(&next, &config).unwrap().webhook);
        assert_eq!(quotas.nodes.len(), 1);
    }
}
