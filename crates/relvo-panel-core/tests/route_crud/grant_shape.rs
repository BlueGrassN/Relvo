//! Route writes must reject unusable grants before persistence or publication.

use axum::body::to_bytes;
use axum::response::IntoResponse;
use relvo_panel_core::dto::SecretString;
use relvo_panel_core::{dto::NodeOrigin, services::route::peer};
use sea_orm::ActiveModelTrait as _;

use super::{
    ApiError, ErrorCode, PageQuery, PolicySpec, RouteUpdateRequest, Uuid, hop, make_req,
    node_version, setup,
};

const PROOF: &str = "dEaDbeEf";

#[tokio::test]
async fn ordinary_edits_cannot_strip_a_managed_credential_from_a_local_hop() {
    use relvo_panel_core::entity::route;
    use sea_orm::{EntityTrait, Set};
    use serde_json::json;

    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    let id = svc.create(&req, None).await.expect("local hop").id;
    let mut hops = route::Entity::find_by_id(id)
        .one(&w.db)
        .await
        .expect("query")
        .expect("stored route")
        .hops_json;
    let version = node_version(&w.db, w.node_in).await;
    let patch = RouteUpdateRequest {
        hops: Some(vec![]),
        ..Default::default()
    };
    for (grant, proof) in [
        (json!(Uuid::new_v4()), json!(PROOF)),
        (json!(Uuid::new_v4()), json!(null)),
        (json!(null), json!(PROOF)),
    ] {
        hops[0]["grant_id"] = grant;
        hops[0]["proof"] = proof;
        route::ActiveModel {
            id: Set(id),
            hops_json: Set(hops.clone()),
            metadata: Set(Some(json!({"remote":w.node_egress}))),
            external_ref: Set(Some("remote-assignment".to_owned())),
            remark: Set("managed".to_owned()),
            tags: Set(json!(["external"])),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .expect("local managed assignment");
        let hidden = svc.get(id).await.expect("opaque assignment");
        assert_eq!(json!(hidden)["management"], "managed");
        assert!(hidden.hops.is_empty() && hidden.targets.is_empty());
        assert!(hidden.metadata.is_none() && hidden.external_ref.is_none());
        assert!(hidden.tags.is_empty() && hidden.remark.is_empty());
        let error = svc.update(id, &patch, None).await.expect_err("managed");
        assert_eq!(error.code, ErrorCode::Conflict);
        let error = svc.delete(id, None).await.expect_err("managed");
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(node_version(&w.db, w.node_in).await, version);
    }
    w.close().await;
}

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
    for (position, index) in [(1, 1), (1, 0), (0, 1), (0, 0)] {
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
async fn only_managed_assignments_accept_grants_and_preserve_proof_bounds() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    for (port, proof) in [("18100", "Af".to_owned()), ("18101", "fE ".repeat(256))] {
        let mut req = make_req(w.ws, w.group_in, port);
        let mut first = hop(0, w.node_egress, "egress.example:9002");
        let id = Uuid::new_v4();
        first.grant_id = Some(id);
        first.proof = Some(SecretString::new(&proof));
        req.hops = vec![first];
        let err = svc.create(&req, None).await.expect_err("local assignment");
        assert_rejected(err, "hops.grant_id").await;
        req.hops[0].origin = NodeOrigin::Peer;
        let err = svc.create(&req, None).await.expect_err("ordinary CRUD");
        assert_rejected(err, "hops").await;
        req.pinned_ingress_node_id = Some(w.node_in);
        req.listen_port_start = port.parse().expect("port");
        req.listen_port_end = req.listen_port_start;
        let route_id = Uuid::new_v4();
        let created = peer::assignment_record(route_id, w.node_in, &req)
            .expect("valid assignment")
            .insert(&w.db)
            .await
            .expect("persist assignment");
        // A registered owner can still consume the original assignment.
        let stored = super::RouteService::response_for(&created).expect("stored assignment");
        assert_eq!(stored.hops[0].grant_id, Some(id));
        assert_eq!(stored.hops[0].proof.as_deref(), Some(proof.as_str()));
        let json = serde_json::to_value(&stored).expect("route JSON");
        assert!(json["hops"][0].get("proof").is_none());
        assert_eq!(json["hops"][0]["origin"], "peer");
        let public = svc.get(created.id).await.expect("read back");
        assert_eq!(public.config_revision, stored.config_revision);
        assert!(public.hops.is_empty() && public.targets.is_empty());
        let visible = serde_json::to_value(&public).expect("public view");
        assert_eq!(visible["management"], "managed");
        assert!(!visible.to_string().contains(&id.to_string()));
        assert!(!visible.to_string().contains("egress.example"));
        req.hops[0].proof = Some(SecretString::new("fe".repeat(257)));
        assert!(peer::assignment_record(route_id, w.node_in, &req).is_err());
        req.hops[0].proof = None;
        assert!(peer::assignment_record(route_id, w.node_in, &req).is_err());
    }
    w.close().await;
}
