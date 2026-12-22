//! Import preview is read-only and only examines an authorized ingress.
use super::*;
use axum::body::{Body, to_bytes};
use relvo_panel_core::{
    entity::user, routes::auth::csrf::SESSION_COOKIE_NAME, services::auth::SessionStore,
};
use tower::ServiceExt as _;

async fn preview(w: &World, group: Option<Uuid>, pin: Option<Uuid>, content: &Value) -> Value {
    let mut state = w.state.clone();
    let sessions = SessionStore::new(w.db.clone());
    let subject = AuthSubject {
        auth_method: "cookie-session".to_owned(),
        ..subject()
    };
    user::ActiveModel {
        id: Set(subject.user_id),
        email: Set(format!("{}@example.com", subject.user_id)),
        password_hash: Set("x".to_owned()),
        role: Set(subject.role.clone()),
        tg_chat_id: Set(String::new()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(&w.db)
    .await
    .expect("fixture user");
    let token = sessions
        .create(&subject)
        .await
        .expect("session")
        .session_token;
    state.session_store = Some(sessions);
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/import/preview")
        .header("cookie", format!("{SESSION_COOKIE_NAME}={token}"))
        .header("content-type", "application/json")
        .body(Body::from(json!({
            "format":"generic_json",
            "content":content.to_string(),
            "context":{"workspace_id":w.ws,"ingress_group_id":group,"pinned_ingress_node_id":pin},
        }).to_string()))
        .unwrap();
    let response = relvo_panel_core::routes::import_routes::router()
        .with_state(state)
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    // A complete preview returns accepted DTOs, display rows and row reports.
    let body = to_bytes(response.into_body(), 8 << 20).await.unwrap();
    serde_json::from_slice::<Value>(&body).unwrap()["data"].take()
}

fn row(port: u16) -> Value {
    json!({"listen_port":port, "target_host":"1.1.1.1", "target_port":443})
}

#[tokio::test]
async fn warns_on_exact_batch_limits_after_conflict_filtering() {
    const LIMIT: usize = 2 * 1024 * 1024;
    let w = setup(PolicySpec::default()).await;
    let mut rows: Vec<_> = (30000..31800).map(row).collect();
    rows[0] = row(18051);
    let count = rows.len();
    let mut source = Value::Array(rows);
    let size = |data: &Value| {
        serde_json::to_vec(&json!({"mode": "best_effort", "items": data["items"]}))
            .unwrap()
            .len()
    };
    let base = size(&preview(&w, None, None, &source).await);
    let prefix = "规则\"";
    let escaped = serde_json::to_vec(prefix).unwrap().len() - 2;
    // Compact atomic requests are exactly five bytes shorter than best_effort.
    for (over, expected) in [
        (0, None),
        (1, Some("best_effort_batch_too_large")),
        (5, Some("best_effort_batch_too_large")),
        (6, Some("batch_too_large")),
    ] {
        let padding = LIMIT + over - base - count * escaped;
        for (i, item) in source.as_array_mut().unwrap().iter_mut().enumerate() {
            let length = padding / count + usize::from(i < padding % count);
            item["name"] = Value::String(format!("{prefix}{}", "a".repeat(length)));
        }
        let data = preview(&w, None, None, &source).await;
        assert_eq!(size(&data), LIMIT + over);
        assert_eq!(data["report"]["accepted"], count);
        assert_eq!(data["report"]["rejected"], 0);
        assert_eq!(data["items"].as_array().unwrap().len(), count);
        assert_eq!(data["rows"][count - 1]["index"], count - 1);
        let issue = &data["report"]["warnings"][0];
        assert_eq!(issue["code"].as_str(), expected);
        if expected.is_some() {
            assert_eq!(issue["field"], "items");
            assert!(issue["message"].as_str().unwrap().contains("2 MiB"));
        }
    }
    // Only the first listener belongs to this group's port pool.
    let filtered = preview(&w, Some(w.group_in), None, &source).await;
    assert_eq!(filtered["report"]["accepted"], 1);
    assert!(filtered["report"]["warnings"].is_null());
    w.close().await;
}

#[tokio::test]
async fn checks_shared_pool_reservations_and_conflicts_without_writing() {
    let w = setup(PolicySpec::default()).await;
    let extra = Uuid::new_v4();
    seed_node(
        &w.db,
        extra,
        "extra",
        "18050-18150",
        "18060",
        "extra.example:9000",
    )
    .await;
    seed_member(&w.db, w.group_in, extra).await;
    node::ActiveModel {
        id: Set(extra),
        tunnel_endpoint: Set(json!({"mode":"auto_tls", "addr":"extra.example", "port":18061})),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let occupied = w
        .routes()
        .create(&make_req(w.ws, w.group_in, "18070"), None)
        .await
        .unwrap();
    let version = node_version(&w.db, extra).await;
    let data = preview(
        &w,
        Some(w.group_in),
        None,
        &json!([
            row(18049),
            row(0),
            row(18060),
            row(18061),
            row(18080),
            row(18070),
            row(18050)
        ]),
    )
    .await;
    assert_eq!(data["report"]["accepted"], 1, "{data}");
    assert_eq!(data["report"]["rejected"], 6);
    assert_eq!(data["items"][0]["listen_port_start"], 18050);
    for (index, reason) in [
        (0, "outside_port_pool"),
        (2, "reserved_port"),
        (3, "reserved_port"),
        (4, "reserved_port"),
        (5, "listen_conflict"),
    ] {
        let error = &data["rows"][index]["error"];
        assert_eq!(error, &data["report"]["items"][index]["error"]);
        assert_eq!(error["details"]["reason_code"], reason);
        assert_eq!(error["details"].as_object().unwrap().len(), 2);
        if index != 5 {
            assert_eq!(error["code"], "VALIDATION_FAILED");
            assert_eq!(error["details"]["field"], "listen_port_start");
        }
    }
    for hidden in [
        extra.to_string(),
        occupied.id.to_string(),
        "extra.example".into(),
        "18050-18150".into(),
    ] {
        assert!(!data.to_string().contains(&hidden));
    }
    assert_eq!(node_version(&w.db, extra).await, version);
    // Pinned imports use only the selected member's pool and reservations.
    let pinned = preview(
        &w,
        None,
        Some(w.node_in),
        &json!([row(18049), row(18061), row(18080)]),
    )
    .await;
    assert_eq!(pinned["report"]["accepted"], 2);
    assert_eq!(
        pinned["rows"][2]["error"]["details"]["reason_code"],
        "reserved_port"
    );
    w.routes()
        .create(&make_req(w.ws, w.group_in, "18050"), None)
        .await
        .expect("preview did not allocate");
    w.close().await;
}

#[tokio::test]
async fn duplicate_points_to_the_original_source_row_and_never_reserves_a_port() {
    let w = setup(PolicySpec::default()).await;
    let data = preview(
        &w,
        Some(w.group_in),
        None,
        &json!([row(0), row(18053), row(18053), row(18054), row(18053)]),
    )
    .await;
    assert_eq!(data["report"]["accepted"], 2);
    assert_eq!(data["items"][0]["metadata"]["source_index"], 1);
    assert_eq!(data["items"][1]["metadata"]["source_index"], 3);
    for i in [2, 4] {
        let error = &data["rows"][i]["error"];
        assert_eq!(error, &data["report"]["items"][i]["error"]);
        assert_eq!(error["details"]["reason_code"], "duplicate_item");
        assert_eq!(error["details"]["conflict_index"], "1");
    }
    w.routes()
        .create(&make_req(w.ws, w.group_in, "18053"), None)
        .await
        .expect("preview did not allocate");
    w.close().await;
}

fn assert_unchecked(data: &Value, i: usize) {
    let warnings = &data["rows"][i]["warnings"];
    assert_eq!(warnings, &data["report"]["items"][i]["warnings"]);
    assert_eq!(warnings[0]["code"], "placement_unchecked");
    assert_eq!(warnings[0]["field"], "ingress");
}

struct DenyDirectory;

#[async_trait]
impl PolicyAuthorizer for DenyDirectory {
    async fn authorize(
        &self,
        _: &AuthSubject,
        _: AuthAction,
        resource: AuthResource,
        _: Option<Uuid>,
    ) -> Result<(), ApiError> {
        if resource == AuthResource::NodeGroup {
            return Err(ApiError::forbidden("directory not available"));
        }
        Ok(())
    }
}

#[tokio::test]
async fn unavailable_placement_or_missing_permissions_only_parse_the_file() {
    let mut w = setup(PolicySpec::default()).await;
    let empty = Uuid::new_v4();
    seed_group(&w.db, empty, "empty", "ingress").await;
    w.routes()
        .create(&make_req(w.ws, w.group_in, "18070"), None)
        .await
        .unwrap();
    let content = json!([row(18080), row(19000), row(18070)]);
    for (group, pin) in [
        (None, None),
        (Some(empty), None),
        (Some(w.group_egress), Some(w.node_in)),
        (Some(w.group_hybrid), Some(w.node_in)),
    ] {
        let data = preview(&w, group, pin, &content).await;
        assert_eq!(data["report"]["accepted"], 3);
        for i in 0..3 {
            assert_unchecked(&data, i);
        }
    }
    w.state.authorizer = Arc::new(DenyDirectory);
    let denied = preview(&w, Some(w.group_in), None, &content).await;
    assert_eq!(denied["report"]["accepted"], 3);
    assert_unchecked(&denied, 0);
    w.state.authorizer = Arc::new(DenyAll);
    let denied = preview(&w, Some(w.group_in), None, &content).await;
    assert_eq!(denied["report"]["accepted"], 3);
    assert_unchecked(&denied, 0);
    w.state.authorizer = Arc::new(AllowAll);
    workspace::ActiveModel {
        id: Set(w.ws),
        status: Set("suspended".to_owned()),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let inactive = preview(&w, Some(w.group_in), None, &content).await;
    assert_eq!(inactive["report"]["accepted"], 3);
    assert_unchecked(&inactive, 0);
    w.close().await;

    let w = setup(PolicySpec {
        allowed_ingress: vec![Uuid::new_v4()],
        ..Default::default()
    })
    .await;
    let denied = preview(&w, Some(w.group_in), None, &content).await;
    assert_eq!(denied["report"]["accepted"], 3);
    assert_unchecked(&denied, 0);
    w.close().await;
}

#[tokio::test]
async fn policy_is_checked_per_protocol() {
    let w = setup(PolicySpec {
        allow_udp: false,
        ..Default::default()
    })
    .await;
    let mut udp = row(19001);
    udp["protocol"] = json!("udp");
    let data = preview(&w, Some(w.group_in), None, &json!([udp, row(18080)])).await;
    assert_eq!(data["rows"][0]["ok"], true, "{data}");
    assert_unchecked(&data, 0);
    assert_eq!(data["rows"][1]["warnings"], json!([]));
    assert_eq!(
        data["rows"][1]["error"]["details"]["reason_code"],
        "reserved_port"
    );
    w.close().await;
}
