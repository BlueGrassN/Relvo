//! Reference ownership and server-enforced grant write protection.
use super::*;
use relvo_panel_core::dto::envelope::PageQuery;
use relvo_panel_core::dto::quota::{QuotaGrantCreateRequest, QuotaPolicyUpdateRequest};
use relvo_panel_core::migration::connect;
use relvo_panel_core::services::quota::QuotaService;
use sea_orm::TransactionTrait;

#[tokio::test]
async fn workspace_references_and_read_only_grants_sqlite() {
    let db = connect("sqlite::memory:").await.unwrap();
    exercise(&db).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires an isolated test PostgreSQL schema"]
async fn workspace_references_and_read_only_grants_postgres() {
    periods::postgres(exercise).await;
}

async fn exercise(db: &DatabaseConnection) {
    Migrator::up(db, None).await.unwrap();
    for n in [0, 10] {
        seed_base(db, id(n + 1), id(n + 2), id(n + 3), id(n + 4), id(n + 5)).await;
    }
    let svc = QuotaService::new(db.clone());
    let request = |n: u128, name: &str| QuotaGrantCreateRequest {
        workspace_id: id(n + 1),
        policy_id: id(n + 2),
        total_bytes: 500,
        expires_at: None,
        external_ref: Some(name.into()),
        metadata: Some(serde_json::json!({"read_only":true,"max_rules":0})),
    };
    let left = svc.create_grant(&request(0, "same"), None).await.unwrap();
    let right = svc.create_grant(&request(10, "same"), None).await.unwrap();
    assert!(!left.read_only && !right.read_only);
    assert_ne!(left.id, right.id);
    assert_eq!(
        QuotaService::resolve_policy(db, id(1))
            .await
            .unwrap()
            .unwrap()
            .max_rules,
        10
    );
    assert_eq!(
        svc.create_grant(&request(0, "same"), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let other = svc.create_grant(&request(0, "other"), None).await.unwrap();
    change_references(db, left.id, right.id).await;
    exec(
        db,
        "UPDATE quota_grant SET read_only=TRUE WHERE id=$1",
        vec![u(left.id)],
    )
    .await;
    assert!(svc.get_grant(left.id).await.unwrap().read_only);
    assert_eq!(
        QuotaService::resolve_policy(db, id(1))
            .await
            .unwrap_err()
            .code,
        ErrorCode::QuotaExceeded
    );
    assert_eq!(
        svc.delete_grant(left.id, None).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    let patch: QuotaPolicyUpdateRequest =
        serde_json::from_value(serde_json::json!({"max_rules":15})).unwrap();
    assert_eq!(
        svc.update_policy(left.policy_id, &patch, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let (available, total) = svc.list_policies(&PageQuery::default()).await.unwrap();
    assert_eq!(total, 1);
    assert_eq!(available[0].id, right.policy_id);
    assert_eq!(
        svc.create_grant(&request(0, "new"), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    exec(
        db,
        "UPDATE quota_grant SET expires_at=$1 WHERE id=$2",
        vec![tv(PERIOD), u(left.id)],
    )
    .await;
    assert_eq!(
        QuotaService::resolve_policy(db, id(1))
            .await
            .unwrap()
            .unwrap()
            .grant_id,
        other.id
    );
    assert_eq!(
        QuotaService::resolve_policy(db, id(11))
            .await
            .unwrap()
            .unwrap()
            .grant_id,
        right.id
    );
}

async fn change_references(db: &DatabaseConnection, left: Uuid, right: Uuid) {
    let tx = db.begin().await.unwrap();
    for (grant, reference) in [(right, "other"), (left, "same")] {
        QuotaService::edit_grant_in(&tx, grant, Some(Some(reference.into())), None)
            .await
            .unwrap();
    }
    assert_eq!(
        QuotaService::edit_grant_in(&tx, left, Some(Some("other".into())), None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    tx.commit().await.unwrap();
    // A writer racing the service precheck is also bound by the database key.
    assert!(
        db.execute_raw(Statement::from_sql_and_values(
            db.get_database_backend(),
            "UPDATE quota_grant SET external_ref='other' WHERE id=$1",
            [u(left)],
        ))
        .await
        .is_err()
    );
    assert_eq!(
        QuotaService::new(db.clone())
            .get_grant(right)
            .await
            .unwrap()
            .external_ref,
        Some("other".into())
    );
}
