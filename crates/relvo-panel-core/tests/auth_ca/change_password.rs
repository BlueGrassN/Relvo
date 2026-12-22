use super::*;
use axum::response::Response;
use relvo_panel_core::entity::user;
use sea_orm::{ActiveModelTrait, ConnectionTrait, EntityTrait, Set};
use serde_json::json;

const EMAIL: &str = "member@example.test";
const OLD: &str = "fixture-password-initial";
const NEW: &str = "fixture-password-updated";

struct Browser {
    token: String,
    csrf: String,
}

async fn seed(f: &Fixture, email: &str) -> Uuid {
    let id = Uuid::new_v4();
    user::ActiveModel {
        id: Set(id),
        email: Set(email.into()),
        password_hash: Set(relvo_crypto::password::hash_password(OLD.as_bytes()).unwrap()),
        role: Set("user".to_owned()),
        tg_chat_id: Set(String::new()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(&f.state.db)
    .await
    .unwrap();
    id
}

async fn browser(f: &Fixture, email: &str) -> Browser {
    let response = login_req(f.app.clone(), email, OLD).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies = set_cookies(&response);
    Browser {
        token: cookie_value(&cookies, SESSION_COOKIE_NAME),
        csrf: cookie_value(&cookies, CSRF_COOKIE_NAME),
    }
}

fn request(browser: &Browser, body: &Value) -> Request<Body> {
    Request::post("/auth/change-password")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "https://localhost")
        .header(
            header::COOKIE,
            format!("{SESSION_COOKIE_NAME}={}", browser.token),
        )
        .header(CSRF_HEADER_NAME, &browser.csrf)
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn passwords(current: &str, new: &str) -> Value {
    json!({"current_password":current,"new_password":new})
}

async fn send(f: &Fixture, req: Request<Body>) -> Response {
    f.app.clone().oneshot(req).await.unwrap()
}

async fn failed(response: Response, status: StatusCode) -> Value {
    assert_eq!(response.status(), status);
    assert_eq!(set_cookies(&response).len(), 0);
    let body = body_json(response).await;
    let text = body.to_string();
    for secret in [OLD, NEW, "malformed-secret", "$argon2", "db-test-message"] {
        assert!(!text.contains(secret));
    }
    body
}

async fn cleanup(f: Fixture) {
    f.state.db.close().await.unwrap();
    std::fs::remove_dir_all(f.dir).unwrap();
}

#[tokio::test]
async fn changes_only_the_current_account_and_closes_every_session_and_stream() {
    let f = fixture().await;
    seed(&f, EMAIL).await;
    seed(&f, "other@example.test").await;
    let first = browser(&f, EMAIL).await;
    let second = browser(&f, EMAIL).await;
    let other = browser(&f, "other@example.test").await;
    let store = f.state.session_store.as_ref().unwrap();
    let mut live = store.open_live(&second.token).await.unwrap();
    let response = send(&f, request(&first, &passwords(OLD, NEW))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies = set_cookies(&response);
    assert_eq!(cookies.len(), 2);
    for name in [SESSION_COOKIE_NAME, CSRF_COOKIE_NAME] {
        assert_eq!(cookie_value(&cookies, name).len(), 0);
    }
    assert!(cookies.iter().all(|c| c.contains("Max-Age=0")));
    assert_eq!(body_json(response).await, json!({"data":{"changed":true}}));
    tokio::time::timeout(std::time::Duration::from_secs(1), live.changed())
        .await
        .unwrap();
    assert!(!live.refresh().await);
    for client in [&first, &second] {
        assert!(store.get_subject(&client.token).await.unwrap().is_none());
    }
    assert!(store.get_subject(&other.token).await.unwrap().is_some());
    assert_eq!(
        login_req(f.app.clone(), EMAIL, OLD).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login_req(f.app.clone(), EMAIL, NEW).await.status(),
        StatusCode::OK
    );
    cleanup(f).await;
}

#[tokio::test]
async fn requires_cookie_origin_csrf_current_password_and_valid_new_password() {
    let f = fixture().await;
    seed(&f, EMAIL).await;
    let b = browser(&f, EMAIL).await;
    for (header, status) in [
        ("cookie", StatusCode::UNAUTHORIZED),
        ("origin", StatusCode::FORBIDDEN),
        (CSRF_HEADER_NAME, StatusCode::FORBIDDEN),
    ] {
        let mut req = request(&b, &passwords(OLD, NEW));
        req.headers_mut().remove(header);
        failed(send(&f, req).await, status).await;
    }
    let mut foreign = request(&b, &passwords(OLD, NEW));
    foreign
        .headers_mut()
        .insert(header::ORIGIN, "https://foreign.example".parse().unwrap());
    failed(send(&f, foreign).await, StatusCode::FORBIDDEN).await;
    let malformed = [
        json!({"current_password":OLD, "new_password":NEW, "malformed-secret":1}),
        json!({"current_password":OLD, "new_password":["malformed-secret"]}),
        json!({"current_password":OLD, "new_password":NEW, "user_id":Uuid::new_v4()}),
        json!({"new_password":NEW}),
    ];
    for body in malformed {
        failed(send(&f, request(&b, &body)).await, StatusCode::BAD_REQUEST).await;
    }
    for value in ["密".repeat(11), "密".repeat(342), OLD.to_owned()] {
        let response = send(&f, request(&b, &passwords(OLD, &value))).await;
        let error = failed(response, StatusCode::BAD_REQUEST).await;
        assert_eq!(error["details"]["reason_code"], "new_password_invalid");
    }
    let response = send(&f, request(&b, &passwords("malformed-secret", NEW))).await;
    let error = failed(response, StatusCode::BAD_REQUEST).await;
    assert_eq!(error["details"]["reason_code"], "current_password_invalid");
    let boundary = "密".repeat(12);
    assert_eq!(
        send(&f, request(&b, &passwords(OLD, &boundary)))
            .await
            .status(),
        StatusCode::OK
    );
    cleanup(f).await;
}

#[tokio::test]
async fn failure_to_revoke_sessions_rolls_back_credential_and_preserves_sessions() {
    let f = fixture().await;
    let id = seed(&f, EMAIL).await;
    let first = browser(&f, EMAIL).await;
    let second = browser(&f, EMAIL).await;
    let before = user::Entity::find_by_id(id)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    // Fail the second deletion after consuming the calling session.
    f.state
        .db
        .execute_unprepared(
            "CREATE TRIGGER fail_last_session BEFORE DELETE ON session
         WHEN (SELECT count(*) FROM session) = 1
         BEGIN SELECT RAISE(ABORT, 'db-test-message'); END",
        )
        .await
        .unwrap();
    let response = send(&f, request(&first, &passwords(OLD, NEW))).await;
    failed(response, StatusCode::INTERNAL_SERVER_ERROR).await;
    let after = user::Entity::find_by_id(id)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    let unchanged = before.password_hash == after.password_hash;
    assert!(
        unchanged,
        "a failed transaction must preserve the credential"
    );
    let store = f.state.session_store.as_ref().unwrap();
    for b in [&first, &second] {
        assert!(store.get_subject(&b.token).await.unwrap().is_some());
    }
    cleanup(f).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_changes_have_one_winner_and_no_stale_sessions() {
    let f = fixture().await;
    let id = seed(&f, EMAIL).await;
    let first = browser(&f, EMAIL).await;
    let second = browser(&f, EMAIL).await;
    let alternative = "other-fixture-password";
    let (a, b) = tokio::join!(
        send(&f, request(&first, &passwords(OLD, NEW))),
        send(&f, request(&second, &passwords(OLD, alternative)))
    );
    assert_ne!(a.status().is_success(), b.status().is_success());
    let (winner, loser, response) = if a.status().is_success() {
        (NEW, alternative, b)
    } else {
        (alternative, NEW, a)
    };
    assert!(response.status().is_client_error());
    let account = user::Entity::find_by_id(id)
        .one(&f.state.db)
        .await
        .unwrap()
        .unwrap();
    for value in [winner, loser, OLD] {
        assert_eq!(
            relvo_crypto::password::verify_password(value.as_bytes(), &account.password_hash)
                .unwrap(),
            value == winner
        );
    }
    for client in [&first, &second] {
        let store = f.state.session_store.as_ref().unwrap();
        assert!(store.get_subject(&client.token).await.unwrap().is_none());
    }
    cleanup(f).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bootstrap_admin_rotation_cannot_leave_a_concurrent_old_password_login_active() {
    let f = fixture().await;
    let initial = relvo_crypto::Zeroizing::new("initial-fixture-credential".repeat(2));
    let service = AuthService::from_state(&f.state).unwrap();
    service
        .bootstrap_admin_if_empty(EMAIL, Some(&initial))
        .await
        .unwrap();
    let login = login_req(f.app.clone(), EMAIL, &initial).await;
    let cookies = set_cookies(&login);
    let b = Browser {
        token: cookie_value(&cookies, SESSION_COOKIE_NAME),
        csrf: cookie_value(&cookies, CSRF_COOKIE_NAME),
    };
    let (change, old_login) = tokio::join!(
        send(&f, request(&b, &passwords(&initial, NEW))),
        login_req(f.app.clone(), EMAIL, &initial),
    );
    assert_eq!(change.status(), StatusCode::OK);
    if old_login.status() == StatusCode::OK {
        let token = cookie_value(&set_cookies(&old_login), SESSION_COOKIE_NAME);
        assert!(
            service
                .sessions()
                .get_subject(&token)
                .await
                .unwrap()
                .is_none()
        );
    } else {
        assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        service
            .revoke_all_for_user(
                user::Entity::find()
                    .one(&f.state.db)
                    .await
                    .unwrap()
                    .unwrap()
                    .id
            )
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        login_req(f.app.clone(), EMAIL, NEW).await.status(),
        StatusCode::OK
    );
    cleanup(f).await;
}

#[tokio::test]
async fn password_confirmation_uses_the_shared_account_limiter() {
    use relvo_panel_core::services::auth::limiter::MAX_FAILURES_PER_EMAIL;

    let f = fixture().await;
    seed(&f, EMAIL).await;
    let b = browser(&f, EMAIL).await;
    let limiter = f.state.login_limiter.as_ref().unwrap();
    let peer = std::net::Ipv4Addr::LOCALHOST.into();
    for _ in 0..MAX_FAILURES_PER_EMAIL {
        limiter.record(EMAIL, peer, false).await.unwrap();
    }
    let response = send(&f, request(&b, &passwords(OLD, NEW))).await;
    failed(response, StatusCode::TOO_MANY_REQUESTS).await;
    assert!(
        f.state
            .session_store
            .as_ref()
            .unwrap()
            .get_subject(&b.token)
            .await
            .unwrap()
            .is_some()
    );
    cleanup(f).await;
}
