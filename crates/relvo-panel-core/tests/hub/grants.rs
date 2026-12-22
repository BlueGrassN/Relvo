//! Real SQLite projection and a transactional authority with controllable leases.

use super::*;
use relvo_panel_core::hub::seams::GrantSource;
use relvo_proto::SIGNED_GRANT_CAPABILITY;
use sea_orm::{DatabaseConnection, DatabaseTransaction};
use std::collections::BTreeMap;

#[derive(Default)]
struct Authority {
    leases: Mutex<BTreeMap<Uuid, Vec<u8>>>,
    calls: Mutex<Vec<(Uuid, BTreeSet<Uuid>)>>,
    unavailable: AtomicBool,
}

impl Authority {
    fn issue(&self, id: Uuid, bytes: Vec<u8>) {
        self.leases.lock().unwrap().insert(id, bytes);
    }

    fn revoke(&self, id: Uuid) {
        assert!(self.leases.lock().unwrap().remove(&id).is_some());
    }
}

#[async_trait]
impl GrantSource for Authority {
    async fn materialize(
        &self,
        txn: &DatabaseTransaction,
        epoch: &str,
        recipient: Uuid,
        rules: &[RuleSpec],
    ) -> Result<BTreeMap<Uuid, Vec<u8>>, ApiError> {
        assert_eq!(epoch, EPOCH);
        let mut ids = BTreeSet::new();
        for rule in rules {
            assert!(rule.pro_extensions.is_empty());
            assert_eq!(rule.version, 0);
            assert_eq!(rule.hops.len(), 1);
            assert!(rule.hops[0].grant_id.is_some());
            assert_eq!(rule.hops[0].proof.as_ref().unwrap().len(), 64);
            assert_eq!(
                rule.tunnel_assignment.as_ref().unwrap().recipient_node_id,
                recipient.to_string()
            );
            assert!(ids.insert(Uuid::parse_str(&rule.rule_id).unwrap()));
        }
        assert!(!ids.is_empty());
        self.calls.lock().unwrap().push((recipient, ids));
        if self.unavailable.load(Ordering::Relaxed) {
            // Test that a failed projection rolls back the entire transaction.
            node::Entity::update_many()
                .col_expr(
                    node::Column::Name,
                    sea_orm::sea_query::Expr::val("rolled-back"),
                )
                .filter(node::Column::Id.eq(recipient))
                .exec(txn)
                .await?;
            return Err(ApiError::internal("grant store unavailable"));
        }
        Ok(self.leases.lock().unwrap().clone())
    }
}

struct Fixture {
    db: DatabaseConnection,
    ingress: Uuid,
    egress: Uuid,
    receiver_key: SigningKey,
    tls: Uuid,
    wss: Uuid,
    direct: Uuid,
}

impl Fixture {
    async fn new() -> Self {
        let db = relvo_panel_core::migration::connect("sqlite::memory:")
            .await
            .unwrap();
        Migrator::up(&db, None).await.unwrap();
        let (ws, inng, ingress) = seed_ws_group_node(
            &db,
            &public_key_to_hex(&generate_keypair().unwrap().verifying_key()),
        )
        .await;
        let (egress, eg) = (Uuid::new_v4(), Uuid::new_v4());
        let receiver_key = generate_keypair().unwrap();
        group(&db, eg, "egress").await;
        seed_node_row(
            &db,
            egress,
            "receiver",
            &public_key_to_hex(&receiver_key.verifying_key()),
        )
        .await;
        add_to(&db, eg, egress).await;
        let service = RouteService::new(db.clone());
        let mut ids = Vec::new();
        for (port, scheme) in [(18104, "tls"), (18105, "wss"), (18106, "")] {
            let hops = if scheme.is_empty() {
                json!([])
            } else {
                json!([{"hop_index":0, "node_id":egress, "scheme":scheme, "endpoint":"exit.example:9242"}])
            };
            let request = serde_json::from_value(json!({
                "workspace_id":ws, "ingress_group_id":inng, "protocol":"tcp",
                "matcher_type":"port", "matcher_value":port.to_string(), "hops":hops,
                "targets":[{"host":"target.example","port":443}]
            }))
            .unwrap();
            // The local route and its authority-owned credential become
            // visible together. Ordinary route input never supplies a lease.
            let tx = relvo_panel_core::services::route::peer::begin(&db)
                .await
                .unwrap();
            let pending = service.create_in(&tx, &request).await.unwrap();
            let saved = pending.model();
            ids.push(saved.id);
            if !scheme.is_empty() {
                let mut hops = saved.hops_json.clone();
                hops[0]["grant_id"] = json!(Uuid::new_v4());
                hops[0]["proof"] = json!("a0".repeat(64));
                route::ActiveModel {
                    id: Set(saved.id),
                    hops_json: Set(hops),
                    ..Default::default()
                }
                .update(&tx)
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
            service.publish_operation(pending, None).await;
        }
        Self {
            db,
            ingress,
            egress,
            receiver_key,
            tls: ids[0],
            wss: ids[1],
            direct: ids[2],
        }
    }
}

#[tokio::test]
async fn grants_are_opt_in_batched_and_bound_to_the_recipient_and_generation() {
    let f = Fixture::new().await;
    let dbsrc = DbSnapshotSource::new(f.db.clone(), EPOCH);
    let unconfigured = dbsrc
        .project(f.egress, EPOCH, false)
        .await
        .unwrap()
        .snapshot;
    assert!(unconfigured.rules.is_empty() && unconfigured.egress_policies.is_empty());
    let authority = Arc::new(Authority::default());
    dbsrc.set_grant_source(authority.clone()).unwrap();
    assert!(
        dbsrc
            .set_grant_source(Arc::new(Authority::default()))
            .is_err()
    );
    authority.issue(f.tls, vec![5; 8192]);
    authority.issue(f.wss, vec![1; 8193]);
    authority.issue(f.direct, vec![3]);
    let preview = dbsrc.preview(f.ingress).await.unwrap();
    assert_eq!(preview.rules.len(), 1);
    assert_eq!(preview.rules[0].rule_id, f.direct.to_string());
    assert!(preview.rules[0].pro_extensions.is_empty());
    assert!(
        dbsrc
            .project(f.egress, "different-epoch", false)
            .await
            .is_err()
    );
    assert!(authority.calls.lock().unwrap().is_empty());
    let issued = dbsrc.project(f.egress, EPOCH, false).await.unwrap();
    assert!(issued.refresh_grants);
    let first = issued.snapshot;
    assert_eq!(first.rules.len(), 1);
    assert_eq!(first.egress_policies.len(), 1);
    assert_eq!(first.rules[0].rule_id, f.tls.to_string());
    assert_eq!(first.egress_policies[0].rule_id, first.rules[0].rule_id);
    assert_eq!(
        first.rules[0].pro_extensions[SIGNED_GRANT_CAPABILITY].len(),
        8192
    );
    assert_eq!(first.config_version, unconfigured.config_version + 1);
    let ingress = dbsrc
        .project(f.ingress, EPOCH, false)
        .await
        .unwrap()
        .snapshot;
    assert_eq!(ingress.rules.len(), 2);
    assert_eq!(ingress.egress_policies.len(), 1);
    assert_eq!(ingress.egress_policies[0].rule_id, f.direct.to_string());
    let ids = BTreeSet::from([f.tls, f.wss]);
    assert_eq!(
        *authority.calls.lock().unwrap(),
        vec![(f.egress, ids.clone()), (f.ingress, ids)]
    );

    authority.unavailable.store(true, Ordering::Relaxed);
    assert!(dbsrc.project(f.egress, EPOCH, false).await.is_err());
    assert_eq!(
        node::Entity::find_by_id(f.egress)
            .one(&f.db)
            .await
            .unwrap()
            .unwrap()
            .name,
        "receiver"
    );
    authority.unavailable.store(false, Ordering::Relaxed);
    assert_eq!(
        dbsrc
            .project(f.egress, EPOCH, false)
            .await
            .unwrap()
            .snapshot,
        first
    );
    authority.issue(f.tls, vec![]);
    let revoked = dbsrc
        .project(f.egress, EPOCH, false)
        .await
        .unwrap()
        .snapshot;
    assert_eq!(revoked.config_version, first.config_version + 1);
    assert!(revoked.rules.is_empty() && revoked.egress_policies.is_empty());
}

#[tokio::test]
async fn unauthorized_presentations_never_reach_the_authority() {
    let f = Fixture::new().await;
    let dbsrc = DbSnapshotSource::new(f.db.clone(), EPOCH);
    let authority = Arc::new(Authority::default());
    dbsrc.set_grant_source(authority.clone()).unwrap();
    authority.issue(f.tls, vec![2]);
    let initial = route::Entity::find_by_id(f.tls)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    for patch in [
        json!({"grant_id":null}),
        json!({"grant_id":Uuid::nil()}),
        json!({"proof":null}),
        json!({"proof":"af"}),
        json!({"proof":"bb".repeat(65)}),
        json!({"scheme":"raw"}),
        json!({"origin":"peer"}),
        json!({"tunnel_credential":"ab"}),
        json!({"hop_index":1}),
    ] {
        let mut hops = initial.hops_json.clone();
        hops[0]
            .as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        let mut edited: route::ActiveModel = initial.clone().into();
        edited.hops_json = Set(hops);
        edited.update(&f.db).await.unwrap();
        let snap = dbsrc
            .project(f.egress, EPOCH, false)
            .await
            .unwrap()
            .snapshot;
        assert!(snap.rules.is_empty() && snap.egress_policies.is_empty());
        assert_eq!(
            authority.calls.lock().unwrap().pop(),
            Some((f.egress, BTreeSet::from([f.wss])))
        );
    }
    set_node_status(&f.db, f.ingress, "drain").await;
    let suspended = dbsrc
        .project(f.egress, EPOCH, false)
        .await
        .unwrap()
        .snapshot;
    assert!(suspended.rules.is_empty() && suspended.egress_policies.is_empty());
    assert!(authority.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pump_rechecks_unissued_grants_signs_renewal_and_withdraws_without_events() {
    let f = Fixture::new().await;
    let mut world = make_world(HubLimits::default());
    let mut state = AppState::new(
        f.db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus {
            tx: world.bus_tx.clone(),
        }),
        "/tmp/relvo-hub-secret",
    );
    EPOCH.clone_into(&mut state.cluster_epoch);
    world.hub = Hub::from_state(
        &state,
        Arc::new(Ed25519Signer::new(world.panel_key.clone())),
        HubLimits::default(),
    )
    .unwrap();
    let authority = Arc::new(Authority::default());
    world.hub.set_grant_source(authority.clone()).unwrap();
    let (in_tx, mut out_rx, nonce, now) = raw_session(&world.hub).await;
    let auth = auth_response(&f.receiver_key, f.egress, &nonce, now, now, EPOCH);
    in_tx
        .send(envelope(Payload::AuthResponse(auth), "", ""))
        .await
        .unwrap();
    assert!(matches!(next_payload(&mut out_rx).await, Payload::AuthResult(r) if r.accepted));
    let mut receiver = Agent {
        node_id: f.egress,
        key: f.receiver_key,
        in_tx,
        out_rx,
    };
    let pending = signed_full(&mut receiver, &world, 1).await;
    assert!(pending.rules.is_empty() && pending.egress_policies.is_empty());
    world.hub.start_pump().await;
    authority.issue(f.wss, vec![1]);
    let Payload::FullSnapshot(granted) = next_payload(&mut receiver.out_rx).await else {
        panic!("new role must require a full replacement")
    };
    verify_full_signed(&world, &granted);
    let markers = [SIGNED_TUNNEL_ROLE_CAPABILITY, SIGNED_GRANT_CAPABILITY];
    assert_eq!(granted.required_extensions, markers);
    assert_eq!(granted.config_version, pending.config_version + 1);
    assert_eq!(granted.rules.len(), 1);
    assert_eq!(granted.egress_policies.len(), 1);
    assert_eq!(
        granted.rules[0].pro_extensions[SIGNED_GRANT_CAPABILITY],
        vec![1]
    );
    assert_eq!(granted.egress_policies[0].rule_id, f.wss.to_string());
    authority.issue(f.wss, vec![2]);
    let Payload::FullSnapshot(renewed) = next_payload(&mut receiver.out_rx).await else {
        panic!("renewal changes every projected row and must deliver a checkpoint")
    };
    verify_full_signed(&world, &renewed);
    assert_eq!(renewed.required_extensions, markers);
    assert_eq!(renewed.config_version, granted.config_version + 1);
    assert_eq!(
        renewed.rules[0].pro_extensions[SIGNED_GRANT_CAPABILITY],
        vec![2]
    );
    authority.revoke(f.wss);
    let Payload::FullSnapshot(revoked) = next_payload(&mut receiver.out_rx).await else {
        panic!("withdrawal must remove the role")
    };
    verify_full_signed(&world, &revoked);
    assert_eq!(revoked.config_version, renewed.config_version + 1);
    assert!(revoked.rules.is_empty() && revoked.egress_policies.is_empty());
    assert_eq!(revoked.required_extensions, [] as [String; 0]);
    world.hub.stop_pump().await;
}
