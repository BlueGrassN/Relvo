//! Group edits and reporting deadlines must commit together.
use super::{replacements::placement, *};
use relvo_panel_core::{
    dto::{
        NodeGroupMemberDto, NodeGroupMembersRequest, NodeGroupUpdateRequest,
        enums::{NodeGroupMultiplierMode, NodeGroupRole},
        route::RouteUpdateRequest,
    },
    entity::retired_leg,
    services::node_group::NodeGroupService,
};

async fn group(groups: &NodeGroupService, role: NodeGroupRole, nodes: &[Uuid]) -> Uuid {
    let id = groups
        .create_group(
            serde_json::from_value(json!({
                "name":"alternate", "role":role, "billing_direction":"both_sum",
                "multiplier_mode":"ingress_only","multiplier_bps":10000
            }))
            .unwrap(),
        )
        .await
        .unwrap()
        .id;
    for &node_id in nodes {
        groups
            .add_member(
                id,
                NodeGroupMemberDto {
                    group_id: id,
                    node_id,
                    weight: 1,
                    priority: 0,
                    is_backup: false,
                },
            )
            .await
            .unwrap();
    }
    id
}

fn conflicts(err: &relvo_panel_core::ApiError, route: Uuid) {
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(err.params["route_id"], route.to_string());
}

#[tokio::test]
async fn review_member_update_must_not_leave_unbillable_route() {
    let f = placement().await;
    let groups = NodeGroupService::new(f.db.clone());
    let report = sample(f.node, 1, &[(f.route, "ingress")]);
    let before = node::Entity::find_by_id(id(21))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    conflicts(
        &groups.remove_member(f.group, id(21)).await.unwrap_err(),
        f.route,
    );
    let mut members = groups.list_members(f.group).await.unwrap();
    members.retain(|m| m.node_id != id(20));
    conflicts(
        &groups
            .replace_members(f.group, NodeGroupMembersRequest { members })
            .await
            .unwrap_err(),
        f.route,
    );
    conflicts(
        &groups
            .update_group(
                f.group,
                NodeGroupUpdateRequest {
                    multiplier_mode: Some(NodeGroupMultiplierMode::Sum),
                    multiplier_bps: Some(i32::MAX),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err(),
        f.route,
    );
    let after = node::Entity::find_by_id(id(21))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before.config_version, after.config_version);
    assert_eq!(groups.list_members(f.group).await.unwrap().len(), 6);
    assert_eq!(retired_leg::Entity::find().one(&f.db).await.unwrap(), None);
    f.svc.ingest_and_flush(f.node, report).await.unwrap();
    assert_eq!(route_used(&f.db, f.route).await, 40);
    remove(&f).await;
}

#[tokio::test]
async fn only_the_last_eligible_group_is_required_including_on_role_change_or_deletion() {
    let f = placement().await;
    let groups = NodeGroupService::new(f.db.clone());
    let exit = id(21);
    let alternate = group(&groups, NodeGroupRole::Egress, &[exit]).await;
    groups.remove_member(f.group, exit).await.unwrap();
    conflicts(
        &groups
            .update_group(
                alternate,
                NodeGroupUpdateRequest {
                    role: Some(NodeGroupRole::Relay),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err(),
        f.route,
    );
    conflicts(&groups.delete_group(alternate).await.unwrap_err(), f.route);
    assert_eq!(
        groups.get_group(alternate).await.unwrap().role,
        NodeGroupRole::Egress
    );
    let batch = sample(exit, 1, &[(id(8), "ingress"), (f.route, "egress")]);
    f.svc.ingest_and_flush(exit, batch).await.unwrap();
    remove(&f).await;
    groups.delete_group(alternate).await.unwrap();
}

#[tokio::test]
async fn replacing_members_archives_only_departed_unpinned_ingresses_and_keeps_cutoffs() {
    let f = placement().await;
    let groups = NodeGroupService::new(f.db.clone());
    let mut members = groups.list_members(f.group).await.unwrap();
    members.retain(|m| ![id(23), id(24)].contains(&m.node_id));
    groups
        .replace_members(f.group, NodeGroupMembersRequest { members })
        .await
        .unwrap();
    let rows = retired_leg::Entity::find().all(&f.db).await.unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.route_id, id(8));
        assert!(matches!(row.node_id.as_u128(), 23 | 24));
        assert_eq!(row.leg_role, "ingress");
    }
    let never_bound = sample(id(24), 1, &[(f.route, "ingress")]);
    assert_eq!(
        f.svc
            .ingest_and_flush(id(24), never_bound)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    let pending = sample(id(24), 1, &[(id(8), "ingress")]);
    f.svc.ingest_and_flush(id(24), pending).await.unwrap();
    exec(
        &f.db,
        "UPDATE retired_leg SET replaced_at=?",
        vec![tv(Utc::now().timestamp() - 3600)],
    )
    .await;
    groups.remove_member(f.group, id(22)).await.unwrap();
    let late = sample(id(23), 1, &[(id(8), "ingress")]);
    assert_eq!(
        f.svc
            .ingest_and_flush(id(23), late)
            .await
            .unwrap()
            .accepted_items,
        1
    );
    assert_quarantined(&f, id(23), 1, id(8)).await;
    assert_eq!(route_used(&f.db, id(8)).await, 40);
}

#[tokio::test]
async fn overlapping_group_move_retires_departures_and_preserves_the_previous_owner() {
    let f = fixture().await;
    let common = id(20);
    extra_node(&f, common).await;
    exec(
        &f.db,
        "UPDATE node SET port_pool_spec='', reserved_ports=''",
        vec![],
    )
    .await;
    exec(
        &f.db,
        "UPDATE route SET pinned_ingress_node_id=?, target_pool_json=?",
        vec![
            u(f.node),
            json!([{"host":"target.example","port":443}]).into(),
        ],
    )
    .await;
    let routes = RouteService::new(f.db.clone());
    let unpin: RouteUpdateRequest =
        serde_json::from_value(json!({"pinned_ingress_node_id": null})).unwrap();
    let updated = routes.update(f.route, &unpin, None).await.unwrap();
    assert_eq!(updated.pinned_ingress_node_id, None);
    assert_eq!(retired_leg::Entity::find().one(&f.db).await.unwrap(), None);
    let groups = NodeGroupService::new(f.db.clone());
    let new = group(&groups, NodeGroupRole::Ingress, &[common]).await;
    routes
        .update(
            f.route,
            &RouteUpdateRequest {
                ingress_group_id: Some(new),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let rows = retired_leg::Entity::find().all(&f.db).await.unwrap();
    assert_eq!(rows.len(), 2);
    let departed = rows.iter().find(|r| r.node_id == f.node).unwrap();
    assert_eq!(departed.leg_role, "ingress");
    assert_eq!(departed.group_id, Some(f.group));
    assert_eq!(departed.previous_groups, None);
    let overlap = rows.iter().find(|r| r.node_id == common).unwrap();
    assert_eq!(overlap.leg_role, "ingress");
    assert_eq!(overlap.group_id, Some(f.group));
    assert_eq!(
        overlap.previous_groups.as_ref().unwrap()["rejoined"],
        overlap.replaced_at.timestamp()
    );
    let current = sample(common, 1, &[(f.route, "ingress")]);
    f.svc.ingest_and_flush(common, current).await.unwrap();
    assert_eq!(counted(&f.db, common).await, 16);
}

#[tokio::test]
async fn failed_ingress_archive_rolls_back_group_change() {
    let f = fixture().await;
    exec(&f.db, "CREATE TRIGGER refuse_ingress BEFORE INSERT ON retired_leg BEGIN SELECT RAISE(ABORT, 'rollback'); END", vec![]).await;
    let groups = NodeGroupService::new(f.db.clone());
    assert!(groups.remove_member(f.group, f.node).await.is_err());
    assert_eq!(groups.list_members(f.group).await.unwrap().len(), 1);
    let version = node::Entity::find_by_id(f.node)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap()
        .config_version;
    assert_eq!(version, 0);
}
