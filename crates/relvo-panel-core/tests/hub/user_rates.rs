//! Exercise a real administrative update and verify delivery through the signed feed.
use super::*;
use axum::{Extension, body::Body, http::Request};
use relvo_panel_core::{
    entity::{user, workspace_member},
    routes::nodes,
};
use tower::ServiceExt;

pub(super) async fn check(
    state: &AppState,
    node_id: Uuid,
    workspace_id: Uuid,
    out: &mut mpsc::Receiver<ControlEnvelope>,
    verifier: &VerifyingKey,
) {
    let id = Uuid::new_v4();
    user::ActiveModel {
        id: Set(id),
        email: Set("owner@example.org".into()),
        password_hash: Set("disabled".into()),
        role: Set("user".into()),
        tg_chat_id: Set(String::new()),
        ..Default::default()
    }
    .insert(&state.db)
    .await
    .unwrap();
    workspace_member::ActiveModel {
        workspace_id: Set(workspace_id),
        user_id: Set(id),
    }
    .insert(&state.db)
    .await
    .unwrap();
    let app = nodes::router()
        .with_state(state.clone())
        .layer(Extension(AuthSubject {
            user_id: Uuid::new_v4(),
            role: "super_admin".to_owned(),
            tenant_id: None,
            scopes: Vec::new(),
            auth_method: "test".to_owned(),
        }));
    let url = format!("/api/v1/nodes/{node_id}/user-rates/{id}");
    for bits in [80_000, 0] {
        let body = json!({"upload_bps":bits,"download_bps":2*bits});
        let response = app
            .clone()
            .oneshot(
                Request::put(&url)
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let reply = app
            .clone()
            .oneshot(Request::get(&url).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(reply.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["data"], body);
        let check = |r: &mut RuleSpec| {
            assert_eq!(r.user_id, id.to_string());
            let rate = r.rate_limit.as_mut().unwrap();
            assert_eq!(rate.user_upload_bytes_per_sec, bits / 8);
            assert_eq!(rate.user_download_bytes_per_sec, bits / 4);
            rate.user_upload_bytes_per_sec += 1;
        };
        let (digest, changed, hash, signature) = match next_payload(out).await {
            Payload::SignedDeltaBatch(mut batch) => {
                let digest = delta_snapshot_hash(&batch);
                let Some(DeltaOp::Rule(r)) = &mut batch.ops[0].op else {
                    panic!("updated rule");
                };
                check(r);
                (
                    digest,
                    delta_snapshot_hash(&batch),
                    batch.snapshot_hash,
                    batch.panel_signature,
                )
            }
            Payload::FullSnapshot(mut full) => {
                let digest = full_snapshot_hash(&full);
                assert_eq!(full.rules.len(), 1);
                check(&mut full.rules[0]);
                (
                    digest,
                    full_snapshot_hash(&full),
                    full.snapshot_hash,
                    full.panel_signature,
                )
            }
            other => panic!("expected signed user update, got {other:?}"),
        };
        assert_eq!(digest.as_slice(), hash);
        verify_sig(verifier, &digest, &signature.try_into().unwrap()).unwrap();
        assert_ne!(digest, changed, "aggregate limits must be signed");
    }
}
