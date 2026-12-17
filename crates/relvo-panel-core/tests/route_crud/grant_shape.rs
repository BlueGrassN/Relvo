//! Route writes must reject unusable grants before persistence or publication.

use axum::body::to_bytes;
use axum::response::IntoResponse;
use relvo_panel_core::dto::SecretString;

use super::{
    ApiError, ErrorCode, PageQuery, PolicySpec, RouteUpdateRequest, Uuid, hop, make_req,
    node_version, setup,
};

const PROOF: &str = "dEaDbeEf";

async fn assert_rejected(err: ApiError, field: &str) {
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    assert!(err.params.contains_key(field));
    let bytes = to_bytes(err.into_response().into_body(), 4096)
        .await
        .expect("validation response");
    assert!(!std::str::from_utf8(&bytes).expect("JSON").contains(PROOF));
}

#[tokio::test]
async fn create_rejects_incomplete_pairs_and_invalid_hex_before_writing() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let grant_id = Some(Uuid::new_v4());
    let oversized = PROOF.repeat(64) + "00";
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    for (id, proof, field) in [
        (grant_id, None, "hops.proof"),
        (None, Some(PROOF), "hops.grant_id"),
        (grant_id, Some(""), "hops.proof"),
        (grant_id, Some(" \t\n"), "hops.proof"),
        (grant_id, Some("abc"), "hops.proof"),
        (grant_id, Some("abzz"), "hops.proof"),
        (grant_id, Some(oversized.as_str()), "hops.proof"),
    ] {
        req.hops[0].grant_id = id;
        req.hops[0].proof = proof.map(SecretString::new);
        let err = svc.create(&req, None).await.expect_err("invalid grant");
        assert_rejected(err, field).await;
    }
    let (_, total) = svc
        .list(Some(w.ws), &PageQuery::default())
        .await
        .expect("list");
    assert_eq!(total, 0);
    assert_eq!(node_version(&w.db, w.node_in).await, 0);
    w.close().await;
}

#[tokio::test]
async fn update_rejects_grant_outside_first_hop_even_with_forged_index() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.hops = vec![
        hop(0, w.node_relay, "relay.example:9001"),
        hop(1, w.node_egress, "egress.example:9002"),
    ];
    let created = svc.create(&req, None).await.expect("ungranted route");
    let version = node_version(&w.db, w.node_in).await;
    for (position, index) in [(1, 1), (1, 0), (0, 1)] {
        let mut hops = req.hops.clone();
        hops[position].hop_index = index;
        hops[position].grant_id = Some(Uuid::new_v4());
        hops[position].proof = Some(SecretString::new(PROOF));
        let patch = RouteUpdateRequest {
            hops: Some(hops),
            ..RouteUpdateRequest::default()
        };
        let err = svc
            .update(created.id, &patch, None)
            .await
            .expect_err("misplaced grant");
        assert_rejected(err, "hops.grant_id").await;
    }
    let stored = svc.get(created.id).await.expect("route");
    assert!(
        stored
            .hops
            .iter()
            .all(|h| h.grant_id.is_none() && h.proof.is_none())
    );
    assert_eq!(node_version(&w.db, w.node_in).await, version);
    w.close().await;
}

#[tokio::test]
async fn first_hop_proof_bounds_use_decoded_bytes_and_survive_storage() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    for (port, proof) in [("18100", "Af".to_owned()), ("18101", "fE ".repeat(256))] {
        let mut req = make_req(w.ws, w.group_in, port);
        let mut first = hop(0, w.node_relay, "relay.example:9001");
        let id = Uuid::new_v4();
        first.grant_id = Some(id);
        first.proof = Some(SecretString::new(&proof));
        req.hops = vec![first, hop(1, w.node_egress, "egress.example:9002")];
        let created = svc.create(&req, None).await.expect("valid pair");
        let stored = svc.get(created.id).await.expect("read back");
        assert_eq!(stored.hops[0].grant_id, Some(id));
        assert_eq!(stored.hops[0].proof.as_deref(), Some(proof.as_str()));
        let json = serde_json::to_value(&stored).expect("route JSON");
        assert!(json["hops"][0].get("proof").is_none());
    }
    w.close().await;
}
