//! Test exactly one saved operator alert channel. Only fixed messages leave
//! the server. Never return target addresses, credentials or provider errors.
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, Method};
use axum::{Extension, Json};
use chrono::{TimeDelta, Utc};
use relvo_crypto::Zeroizing;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::validate_csrf;
use crate::dto::ApiResponse;
use crate::error::{ApiError, ErrorCode};
use crate::routes::auth::AuthSubjectExtractor;
use crate::security::{
    AlertConfig, AlertEvent, Notifier,
    admin::require_security_admin,
    audit::{
        ACTION_ALERT_TEST_FINISHED, ACTION_ALERT_TEST_REQUESTED, AuditService, OUTCOME_FAILURE,
        OUTCOME_SUCCESS,
    },
    entities::security_event,
    settings::{SecuritySettings, SecuritySettingsService},
};
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource};

const COOLDOWN_SECONDS: i64 = 30;

/// Process secrets, separate from the saved settings and request payload.
pub struct AlertRuntime {
    tg_token: Option<Zeroizing<String>>,
    webhook_secret: Option<Zeroizing<String>>,
    #[cfg(test)]
    allow_loopback_http: bool,
}

impl AlertRuntime {
    #[must_use]
    pub fn new(
        tg_token: Option<Zeroizing<String>>,
        webhook_secret: Option<Zeroizing<String>>,
    ) -> Self {
        Self {
            tg_token,
            webhook_secret,
            #[cfg(test)]
            allow_loopback_http: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertChannel {
    Telegram,
    Webhook,
    Smtp,
}

impl AlertChannel {
    fn label(self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::Webhook => "webhook",
            Self::Smtp => "smtp",
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TestAlertRequest {
    pub channel: AlertChannel,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertTestStatus {
    /// The HTTP endpoint or SMTP relay accepted the request.
    Accepted,
    Disabled,
    /// Incomplete settings or missing process secrets.
    Unavailable,
    Failed,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TestAlertResult {
    pub channel: AlertChannel,
    pub status: AlertTestStatus,
    pub audit_id: Uuid,
}

pub(super) async fn send(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Extension(runtime): Extension<Arc<AlertRuntime>>,
    headers: HeaderMap,
    Json(TestAlertRequest { channel }): Json<TestAlertRequest>,
) -> Result<Json<ApiResponse<TestAlertResult>>, ApiError> {
    validate_csrf(&state, &Method::POST, &headers).await?;
    require_security_admin(&state.authorizer, &subject, None).await?;
    state
        .authorizer
        .authorize(&subject, AuthAction::Update, AuthResource::System, None)
        .await?;
    let actor = subject.user_id;
    let (settings, audit_id) = reserve(&state.db, actor, channel).await?;

    // An HTTP disconnect must not cancel the outcome audit once reserved.
    let result = tokio::spawn(async move {
        let status = probe(&runtime, &settings, channel).await;
        let outcome = if status == AlertTestStatus::Accepted {
            OUTCOME_SUCCESS
        } else {
            OUTCOME_FAILURE
        };
        AuditService::new(state.db)
            .record(
                Some(actor),
                ACTION_ALERT_TEST_FINISHED,
                None,
                Some(channel.label().to_owned()),
                None,
                outcome,
                Some(serde_json::json!({"request_id": audit_id, "status": status})),
            )
            .await?;
        Ok::<_, ApiError>(TestAlertResult {
            channel,
            status,
            audit_id,
        })
    })
    .await
    .map_err(|_| ApiError::internal("alert test interrupted"))??;
    Ok(Json(ApiResponse::new(result)))
}

// Shared by all users and panel instances. The singleton settings row
// serializes this read and append, including when no prior event exists.
async fn reserve(
    db: &DatabaseConnection,
    actor: Uuid,
    channel: AlertChannel,
) -> Result<(SecuritySettings, Uuid), ApiError> {
    let (tx, settings) = SecuritySettingsService::new(db.clone()).locked().await?;
    let previous = security_event::Entity::find()
        .filter(security_event::Column::Action.eq(ACTION_ALERT_TEST_REQUESTED))
        .filter(security_event::Column::TargetLabel.eq(channel.label()))
        .filter(
            security_event::Column::CreatedAt.gt(Utc::now() - TimeDelta::seconds(COOLDOWN_SECONDS)),
        )
        .one(&tx)
        .await?;
    if previous.is_some() {
        return Err(ApiError::new(ErrorCode::RateLimited, "alert test cooldown"));
    }
    let audit_id = AuditService::record_in(
        &tx,
        Some(actor),
        ACTION_ALERT_TEST_REQUESTED,
        None,
        Some(channel.label().to_owned()),
        None,
        OUTCOME_SUCCESS,
        None,
    )
    .await?;
    tx.commit().await?;
    Ok((settings, audit_id))
}

async fn probe(
    runtime: &AlertRuntime,
    settings: &SecuritySettings,
    channel: AlertChannel,
) -> AlertTestStatus {
    let mut config = AlertConfig::from_settings(
        settings,
        runtime.tg_token.clone(),
        runtime.webhook_secret.clone(),
    );
    config.tg_enabled &= channel == AlertChannel::Telegram;
    config.webhook_enabled &= channel == AlertChannel::Webhook;
    config.smtp_enabled &= channel == AlertChannel::Smtp;
    if !(config.tg_enabled || config.webhook_enabled || config.smtp_enabled) {
        return AlertTestStatus::Disabled;
    }
    #[cfg(test)]
    {
        config.allow_loopback_http = runtime.allow_loopback_http;
    }
    let Ok(notifier) = Notifier::new(config) else {
        return AlertTestStatus::Unavailable;
    };
    let event = AlertEvent {
        event_type: "alert.test".to_owned(),
        title: "Relvo alert test".to_owned(),
        message: "Notification channel test".to_owned(),
        occurred_at_unix: Utc::now().timestamp(),
    };
    if notifier.dispatch(&event).await.is_clean() {
        AlertTestStatus::Accepted
    } else {
        AlertTestStatus::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::post};
    use serde_json::Value;

    #[tokio::test]
    #[expect(deprecated, reason = "install the same ring provider as the panel")]
    async fn test_uses_one_saved_endpoint_and_a_fixed_message() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let app = Router::new()
            .route(
                "/receive",
                post(async move |headers: HeaderMap, Json(body): Json<Value>| {
                    tx.send((headers, body)).await.unwrap();
                    axum::http::StatusCode::NO_CONTENT
                }),
            )
            .route(
                "/botfixture/sendMessage",
                post(async || axum::http::StatusCode::FORBIDDEN),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let settings = SecuritySettings {
            alert_webhook_enabled: true,
            alert_webhook_url: Some(format!("{base}/receive")),
            alert_tg_enabled: true,
            alert_tg_chat_id: Some("room".to_owned()),
            alert_tg_api_base: Some(base),
            ..Default::default()
        };
        let mut runtime = AlertRuntime::new(
            Some(Zeroizing::new("fixture".to_owned())),
            Some(Zeroizing::new("secret".to_owned())),
        );
        assert_eq!(
            probe(&runtime, &settings, AlertChannel::Webhook).await,
            AlertTestStatus::Unavailable
        );
        runtime.allow_loopback_http = true;
        assert_eq!(
            probe(&runtime, &settings, AlertChannel::Webhook).await,
            AlertTestStatus::Accepted
        );
        let (headers, body) = rx.try_recv().unwrap();
        assert_eq!(headers["authorization"], "Bearer secret");
        assert_eq!(body["event_type"], "alert.test");
        assert_eq!(body["message"], "Notification channel test");
        assert!(!body.to_string().contains("room"));
        assert_eq!(
            probe(&runtime, &settings, AlertChannel::Telegram).await,
            AlertTestStatus::Failed
        );
        assert!(rx.try_recv().is_err());
        server.abort();
    }
}
