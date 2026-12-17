//! Registration writes, deferred lockout and audit on the default HTTP route.
use relvo_panel_core::entity::{workspace, workspace_member};
use relvo_panel_core::security::audit::{
    ACTION_INVITE_CONSUMED, ACTION_REGISTRATION_FAILED, ACTION_REGISTRATION_SUCCEEDED,
};
use relvo_panel_core::security::entities::invite_code;
use sea_orm::PaginatorTrait;

use super::*;

const MEMBER: &str = "new-member@example.test";

#[tokio::test]
async fn failed_invite_consume_and_success_audits_release_every_registration_write() {
    let fx = fixture().await;
    let admin = bootstrap_admin(&fx, "admin@example.test", &Uuid::new_v4().to_string()).await;
    SecuritySettingsService::new(fx.db.clone())
        .update(
            &admin,
            None,
            &SecuritySettingsPatch {
                registration_mode: Some(RegistrationMode::InviteOnly),
                ..Default::default()
            },
        )
        .await
        .expect("invite mode");
    let invite = InviteService::with_authorizer(fx.db.clone(), Some(fx.state.authorizer.clone()))
        .create(&admin, None)
        .await
        .expect("invite");
    let password = relvo_crypto::Zeroizing::new(Uuid::new_v4().to_string());
    let register = || {
        send(
            fx.app.clone(),
            "POST",
            "/auth/register",
            None,
            None,
            Some(serde_json::json!({
                "email": MEMBER,
                "password": password.as_str(),
                "invite_code": invite.code.as_str(),
            })),
        )
    };
    let audit = AuditService::new(fx.db.clone());
    for (index, (trigger, expected)) in [
        // Model a consume miss after the invite passed its pre-hash lookup.
        (
            "UPDATE ON invite_code BEGIN SELECT RAISE(IGNORE); END",
            StatusCode::BAD_REQUEST,
        ),
        (
            "INSERT ON security_event WHEN NEW.action='invite.consumed'
          BEGIN SELECT RAISE(ABORT, 'audit insert failed'); END",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            "INSERT ON security_event WHEN NEW.action='registration.succeeded'
          BEGIN SELECT RAISE(ABORT, 'audit insert failed'); END",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        fx.db
            .execute_unprepared(&format!("CREATE TRIGGER deny_write BEFORE {trigger}"))
            .await
            .expect("write fault");
        let response = register().await;
        assert_eq!(response.status(), expected);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        let body = body_json(response).await.to_string();
        assert!(!body.contains("audit insert failed"));
        assert!(!body.contains(invite.code.as_str()) && !body.contains(password.as_str()));
        assert_rolled_back(&fx, invite.id, index).await;
        fx.db
            .execute_unprepared("DROP TRIGGER deny_write")
            .await
            .expect("restore");
    }
    let success = register().await;
    assert_eq!(success.status(), StatusCode::CREATED);
    assert!(!success.headers().contains_key(header::SET_COOKIE));
    let account = body_json(success).await;
    for action in [ACTION_INVITE_CONSUMED, ACTION_REGISTRATION_SUCCEEDED] {
        let events = audit.query(Some(action), 10, 0).await.expect("events");
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].target_user_id.expect("member").to_string(),
            account["data"]["user_id"]
        );
    }
    let dir = fx.dir.clone();
    drop(fx);
    std::fs::remove_dir_all(dir).expect("fixture cleanup");
}

async fn assert_rolled_back(fx: &Fixture, invite_id: Uuid, index: usize) {
    let audit = AuditService::new(fx.db.clone());
    let lockout = LoginLockoutService::new(fx.db.clone());
    assert_eq!(
        user_entity::Entity::find()
            .count(&fx.db)
            .await
            .expect("users"),
        1
    );
    assert_eq!(
        workspace::Entity::find()
            .count(&fx.db)
            .await
            .expect("workspaces"),
        1
    );
    assert_eq!(
        workspace_member::Entity::find()
            .count(&fx.db)
            .await
            .expect("members"),
        1
    );
    let row = invite_code::Entity::find_by_id(invite_id)
        .one(&fx.db)
        .await
        .expect("lookup")
        .expect("invite");
    assert!(row.used_by.is_none() && row.used_at.is_none());
    for action in [ACTION_INVITE_CONSUMED, ACTION_REGISTRATION_SUCCEEDED] {
        let events = audit.query(Some(action), 10, 0).await.expect("events");
        assert_eq!(events.len(), 0);
    }
    let failures = audit
        .query(Some(ACTION_REGISTRATION_FAILED), 10, 0)
        .await
        .expect("events");
    assert_eq!(failures.len(), index + 1);
    // Only the consume miss counts as a failed guess. Neither audit
    // insertion failure should raise the user's lockout counters.
    for (kind, key) in [(KIND_ACCOUNT, MEMBER), (KIND_IP, "127.0.0.1")] {
        let count = lockout
            .state(kind, key)
            .await
            .expect("lookup")
            .expect("lockout");
        assert_eq!(count.failure_count, 1);
    }
}
