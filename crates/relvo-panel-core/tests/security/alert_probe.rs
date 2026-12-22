use std::sync::Arc;

use axum::Extension;
use axum::http::StatusCode;
use relvo_panel_core::routes::sessions::alerts::AlertRuntime;
use relvo_panel_core::security::audit::{ACTION_ALERT_TEST_FINISHED, ACTION_ALERT_TEST_REQUESTED};
use relvo_panel_core::security::entities::security_event;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::json;

use super::{
    RegistrationMode, RegistrationService, SecuritySettingsPatch, SecuritySettingsService, Utc,
    body_json, bootstrap_admin, fixture, ip, login, send,
};

const PATH: &str = "/auth/alerts/test";

fn app(router: axum::Router) -> axum::Router {
    router.layer(Extension(Arc::new(AlertRuntime::new(
        None,
        Some(relvo_crypto::Zeroizing::new(
            "process-credential".to_owned(),
        )),
    ))))
}

#[tokio::test]
async fn requires_current_admin_csrf_and_fixed_payload() {
    let fx = fixture().await;
    let token = "a".repeat(48);
    let admin = bootstrap_admin(&fx, "admin@example.invalid", &token).await;
    let app = app(fx.app);
    let (session, csrf, _) = login(app.clone(), "admin@example.invalid", &token).await;
    SecuritySettingsService::new(fx.db.clone())
        .update(
            &admin,
            None,
            &SecuritySettingsPatch {
                registration_mode: Some(RegistrationMode::Open),
                ..Default::default()
            },
        )
        .await
        .expect("registration");
    let password = "member-password-long-enough";
    RegistrationService::new(fx.db.clone())
        .register(
            "member@example.invalid",
            &relvo_crypto::Zeroizing::new(password.to_owned()),
            None,
            ip("127.0.0.1"),
            Utc::now(),
        )
        .await
        .expect("member");
    let (member, member_csrf, _) = login(app.clone(), "member@example.invalid", password).await;
    for (cookie, proof, status) in [
        (None, None, StatusCode::UNAUTHORIZED),
        (Some(&session), None, StatusCode::FORBIDDEN),
        (Some(&session), Some(&member_csrf), StatusCode::FORBIDDEN),
        (Some(&member), Some(&member_csrf), StatusCode::FORBIDDEN),
    ] {
        let result = send(
            app.clone(),
            "POST",
            PATH,
            cookie.map(String::as_str),
            proof.map(String::as_str),
            Some(json!({"channel":"webhook"})),
        )
        .await;
        assert_eq!(result.status(), status);
    }
    for payload in [
        json!({"channel":"unknown"}),
        json!({"channel":"webhook", "url":"https://example.invalid"}),
        json!({"channel":"telegram", "message":"arbitrary content"}),
    ] {
        let result = send(
            app.clone(),
            "POST",
            PATH,
            Some(&session),
            Some(&csrf),
            Some(payload),
        )
        .await;
        assert_eq!(result.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert!(
        security_event::Entity::find()
            .filter(security_event::Column::Action.eq(ACTION_ALERT_TEST_REQUESTED))
            .one(&fx.db)
            .await
            .expect("audit")
            .is_none()
    );
}

#[tokio::test]
async fn reservations_are_atomic_per_channel_and_survive_router_rebuild() {
    let fx = fixture().await;
    let token = "a".repeat(48);
    let admin = bootstrap_admin(&fx, "admin@example.invalid", &token).await;
    let router = app(fx.app);
    let (session, csrf, _) = login(router.clone(), "admin@example.invalid", &token).await;
    SecuritySettingsService::new(fx.db.clone())
        .update(
            &admin,
            None,
            &SecuritySettingsPatch {
                alert_tg_enabled: Some(true),
                alert_tg_chat_id: Some(Some("private-chat".to_owned())),
                ..Default::default()
            },
        )
        .await
        .expect("settings");
    let post = |app, channel| {
        send(
            app,
            "POST",
            PATH,
            Some(&session),
            Some(&csrf),
            Some(json!({"channel":channel})),
        )
    };
    let (a, b) = tokio::join!(
        post(router.clone(), "telegram"),
        post(router.clone(), "telegram")
    );
    let (ok, rejected) = if a.status() == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(rejected.status(), StatusCode::TOO_MANY_REQUESTS);
    let data = body_json(ok).await;
    assert_eq!(data["data"]["status"], "unavailable");
    let rebuilt = app(relvo_panel_core::routes::sessions::router().with_state(fx.state));
    assert_eq!(
        post(rebuilt, "telegram").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    let disabled = post(router, "smtp").await;
    assert_eq!(body_json(disabled).await["data"]["status"], "disabled");
    let events = security_event::Entity::find()
        .filter(
            security_event::Column::Action
                .is_in([ACTION_ALERT_TEST_REQUESTED, ACTION_ALERT_TEST_FINISHED]),
        )
        .all(&fx.db)
        .await
        .expect("audit");
    assert_eq!(events.len(), 4);
    assert!(
        events
            .iter()
            .all(|event| event.actor_user_id == Some(admin.user_id))
    );
    let finished = events
        .iter()
        .find(|event| {
            event.action == ACTION_ALERT_TEST_FINISHED
                && event.target_label.as_deref() == Some("telegram")
        })
        .expect("outcome");
    assert_eq!(finished.outcome, "failure");
    let details: serde_json::Value =
        serde_json::from_str(finished.detail_json.as_deref().expect("detail")).expect("json");
    assert_eq!(
        details,
        json!({"request_id":data["data"]["audit_id"], "status":"unavailable"})
    );
    let dump = format!("{data} {events:?}");
    for secret in ["private-chat", "process-credential", &session, &csrf] {
        assert!(!dump.contains(secret));
    }
}

#[tokio::test]
async fn all_admins_share_one_cooldown_and_can_retry_after_expiry() {
    use super::user_entity;
    use sea_orm::{ActiveModelTrait, Set};

    let fx = fixture().await;
    let token = "a".repeat(48);
    let admin = bootstrap_admin(&fx, "admin@example.invalid", &token).await;
    let router = app(fx.app);
    let (session, csrf, _) = login(router.clone(), "admin@example.invalid", &token).await;
    let mut other = admin.clone();
    other.user_id = uuid::Uuid::new_v4();
    user_entity::ActiveModel {
        id: Set(other.user_id),
        email: Set("second@example.invalid".to_owned()),
        password_hash: Set(
            relvo_crypto::password::hash_password(uuid::Uuid::new_v4().as_bytes()).expect("hash"),
        ),
        role: Set(other.role.clone()),
        tg_chat_id: Set(String::new()),
        ..Default::default()
    }
    .insert(&fx.db)
    .await
    .expect("second admin");
    let second = fx
        .state
        .session_store
        .as_ref()
        .expect("session store")
        .create(&other)
        .await
        .expect("admin session");
    let payload = || Some(json!({"channel":"webhook"}));
    let first = send(
        router.clone(),
        "POST",
        PATH,
        Some(&session),
        Some(&csrf),
        payload(),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let repeat = || {
        send(
            router.clone(),
            "POST",
            PATH,
            Some(&second.session_token),
            Some(&second.csrf_token),
            payload(),
        )
    };
    assert_eq!(repeat().await.status(), StatusCode::TOO_MANY_REQUESTS);
    let mut reservation: security_event::ActiveModel = security_event::Entity::find()
        .filter(security_event::Column::Action.eq(ACTION_ALERT_TEST_REQUESTED))
        .one(&fx.db)
        .await
        .expect("audit")
        .expect("reservation")
        .into();
    reservation.created_at = Set(Utc::now() - chrono::Duration::seconds(31));
    reservation.update(&fx.db).await.expect("age reservation");
    assert_eq!(repeat().await.status(), StatusCode::OK);
}
