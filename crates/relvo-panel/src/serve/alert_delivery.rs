//! Network dispatch is decoupled from the event bus. Rows and per-channel
//! checkpoints survive restart; HTTP receivers may observe a duplicate when
//! they accepted a request but the process died before checkpointing it.
use std::time::Duration;

use relvo_crypto::Zeroizing;
use relvo_panel_core::error::ApiError;
use relvo_panel_core::security::notify::outbox::{self, SMTP, TELEGRAM, WEBHOOK};
use relvo_panel_core::security::notify::{DeliveredChannels, Notifier};
use relvo_panel_core::security::notify_config::AlertConfig;
use relvo_panel_core::security::settings::SecuritySettingsService;
use sea_orm::DatabaseConnection;

use super::quota_alerts::QuotaAlerts;

const ALL: i32 = TELEGRAM | WEBHOOK | SMTP;

pub(super) async fn run<F>(
    db: &DatabaseConnection,
    make_notifier: &F,
    tg_bot_token: Option<Zeroizing<String>>,
    webhook_secret: Option<Zeroizing<String>>,
) where
    F: Fn(AlertConfig) -> Result<Notifier, ApiError> + Sync,
{
    let settings_service = SecuritySettingsService::new(db.clone());
    let mut quotas = QuotaAlerts::default();
    let mut prune_at = 0;
    loop {
        let now = chrono::Utc::now().timestamp();
        if now >= prune_at {
            if outbox::prune(db, now).await.is_err() {
                tracing::warn!("operator alert outbox cleanup failed");
            }
            prune_at = now.saturating_add(60);
        }
        match outbox::next(db, now).await {
            Ok(Some(row)) => {
                let result = dispatch(
                    db,
                    &settings_service,
                    &row,
                    &mut quotas,
                    make_notifier,
                    tg_bot_token.clone(),
                    webhook_secret.clone(),
                )
                .await;
                if result.is_err() {
                    tracing::warn!("operator alert outbox checkpoint failed; will retry");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            Ok(None) => tokio::time::sleep(Duration::from_millis(200)).await,
            Err(_) => {
                tracing::warn!("operator alert outbox read failed; will retry");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

async fn delay(db: &DatabaseConnection, row: &outbox::Model) -> Result<(), ApiError> {
    outbox::retry(db, row, now()).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch<F>(
    db: &DatabaseConnection,
    settings_service: &SecuritySettingsService,
    row: &outbox::Model,
    quotas: &mut QuotaAlerts,
    make_notifier: &F,
    tg_bot_token: Option<Zeroizing<String>>,
    webhook_secret: Option<Zeroizing<String>>,
) -> Result<(), ApiError>
where
    F: Fn(AlertConfig) -> Result<Notifier, ApiError> + Sync,
{
    let Ok(stored) = serde_json::from_str::<outbox::Stored>(&row.body) else {
        // Retain a damaged row with backoff and a visible diagnostic instead
        // of silently dropping it or blocking unrelated due rows.
        tracing::error!("operator alert outbox row invalid");
        return delay(db, row).await;
    };
    let Some(alert) = stored.alert else {
        if let Some(event) = stored.quota {
            quotas.restore(&event);
        }
        outbox::complete(db, row.id, now()).await?;
        return Ok(());
    };
    let Ok(settings) = settings_service.get().await else {
        tracing::warn!("operator alert settings unavailable; retained for retry");
        return delay(db, row).await;
    };
    let config = AlertConfig::from_settings(&settings, tg_bot_token, webhook_secret);
    let mut single = DeliveredChannels::default();
    let delivered = stored
        .quota
        .as_ref()
        .and_then(|event| quotas.delivery(event, &config))
        .unwrap_or(&mut single);
    let mut mask = row.delivered;
    if !config.tg_enabled || delivered.telegram {
        mask |= TELEGRAM;
    }
    if !config.webhook_enabled || delivered.webhook {
        mask |= WEBHOOK;
    }
    if !config.smtp_enabled || delivered.smtp {
        mask |= SMTP;
    }
    if mask != row.delivered {
        outbox::mark(db, row.id, mask).await?;
    }
    if mask == ALL {
        outbox::complete(db, row.id, now()).await?;
        return Ok(());
    }
    let Ok(notifier) = make_notifier(config) else {
        tracing::warn!(
            event_type = %alert.event_type,
            "operator alert configuration invalid; retained for retry"
        );
        return delay(db, row).await;
    };

    if mask & TELEGRAM == 0 {
        match notifier.send_telegram(&alert).await {
            Ok(()) => {
                mask |= TELEGRAM;
                outbox::mark(db, row.id, mask).await?;
                delivered.telegram = true;
            }
            Err(_) => {
                tracing::warn!(event_type = %alert.event_type, "telegram alert delivery failed; retained for retry");
            }
        }
    }
    if mask & WEBHOOK == 0 {
        match notifier.send_webhook_with_id(&alert, Some(row.id)).await {
            Ok(()) => {
                mask |= WEBHOOK;
                outbox::mark(db, row.id, mask).await?;
                delivered.webhook = true;
            }
            Err(_) => {
                tracing::warn!(event_type = %alert.event_type, "webhook alert delivery failed; retained for retry");
            }
        }
    }
    if mask & SMTP == 0 {
        // SMTP acceptance is not idempotent. Commit the submission intent
        // before network I/O and never replay an ambiguous submission.
        mask |= SMTP;
        outbox::mark(db, row.id, mask).await?;
        match notifier.send_smtp(&alert).await {
            Ok(()) => delivered.smtp = true,
            Err(_) => {
                tracing::warn!(event_type = %alert.event_type, "SMTP alert submission failed or ambiguous; not replayed");
            }
        }
    }

    if mask == ALL {
        outbox::complete(db, row.id, now()).await?;
        Ok(())
    } else {
        delay(db, row).await
    }
}
