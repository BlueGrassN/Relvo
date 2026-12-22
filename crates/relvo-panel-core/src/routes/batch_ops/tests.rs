#[cfg(test)]
pub(crate) mod suite {
    //! Batch-ops integration tests (temp migrated SQLite, HTTP oneshot).

    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::Router;
    use axum::body::to_bytes;
    use axum::http::{Request, StatusCode as HttpStatus};
    use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, Set};
    use serde_json::{Value, json};
    use tokio::sync::broadcast;
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use super::super::router;
    use crate::dto::route::RouteResponse;
    use crate::entity::{
        node, node_group, node_group_member, quota_grant, quota_policy, workspace,
    };
    use crate::error::ApiError;
    use crate::migration::Migrator;
    use crate::services::auth::{WebSessionAuthorizer, scopes_for_role};
    use crate::services::route::RouteService;
    use crate::state::{AppState, connect_sqlite};
    use crate::traits::{
        AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential, PanelEvent,
    };
    use sea_orm_migration::MigratorTrait;

    struct NoExternal;
    #[async_trait]
    impl ExternalAuthenticator for NoExternal {
        async fn authenticate(
            &self,
            _c: &ExternalCredential,
        ) -> Result<Option<AuthSubject>, ApiError> {
            Ok(None)
        }
    }

    struct CaptureBus {
        tx: broadcast::Sender<PanelEvent>,
    }
    #[async_trait]
    impl EventBus for CaptureBus {
        async fn publish(&self, event: PanelEvent) -> Result<(), ApiError> {
            let _ = self.tx.send(event);
            Ok(())
        }
        fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
            self.tx.subscribe()
        }
    }

    pub(crate) fn admin_subject() -> AuthSubject {
        AuthSubject {
            user_id: Uuid::new_v4(),
            role: "super_admin".to_owned(),
            tenant_id: None,
            scopes: scopes_for_role("super_admin"),
            auth_method: "test".to_owned(),
        }
    }

    pub(crate) fn user_subject(tenant: Uuid) -> AuthSubject {
        AuthSubject {
            user_id: Uuid::new_v4(),
            role: "user".to_owned(),
            tenant_id: Some(tenant),
            scopes: scopes_for_role("user"),
            auth_method: "test".to_owned(),
        }
    }

    pub(crate) struct World {
        pub db: DatabaseConnection,
        path: std::path::PathBuf,
        pub state: AppState,
        pub ws: Uuid,
        pub ws2: Uuid,
        pub group_in: Uuid,
        pub group_in2: Uuid,
        pub group_plain: Uuid,
        pub node_in: Uuid,
        pub node_in2: Uuid,
        pub node_eg: Uuid,
        pub node_eg2: Uuid,
    }

    impl World {
        pub async fn close(self) {
            let _ = self.db.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
            }
        }
        pub fn routes(&self) -> RouteService {
            RouteService::from_state(&self.state)
        }
        pub fn app(&self, subject: AuthSubject) -> Router {
            router()
                .with_state(self.state.clone())
                .layer(axum::Extension(subject))
        }
    }

    async fn seed_workspace(db: &DatabaseConnection, id: Uuid, name: &str) {
        workspace::ActiveModel {
            id: Set(id),
            kind: Set("team".to_owned()),
            name: Set(name.to_owned()),
            status: Set("active".to_owned()),
            external_ref: Set(None),
            metadata: Set(None),
        }
        .insert(db)
        .await
        .expect("workspace");
    }

    async fn seed_group(
        db: &DatabaseConnection,
        id: Uuid,
        name: &str,
        role: &str,
        public: Option<Value>,
    ) {
        node_group::ActiveModel {
            id: Set(id),
            name: Set(name.to_owned()),
            role: Set(role.to_owned()),
            public_addrs: Set(public),
            billing_direction: Set("both_sum".to_owned()),
            multiplier_mode: Set("ingress_only".to_owned()),
            multiplier_bps: Set(10_000),
            overhead_factor_bps: Set(10_000),
            allow_private_targets: Set(false),
            source_policy: Set(None),
        }
        .insert(db)
        .await
        .expect("group");
    }

    async fn seed_node(db: &DatabaseConnection, id: Uuid, name: &str, tunnel: &str, public: Value) {
        node::ActiveModel {
            id: Set(id),
            origin: Set("local".to_owned()),
            peer_grant_id: Set(None),
            name: Set(name.to_owned()),
            status: Set("online".to_owned()),
            port_pool_spec: Set("18000-18999".to_owned()),
            reserved_ports: Set(String::new()),
            nat_port_map: Set(None),
            listen_ips: Set(json!(["0.0.0.0"])),
            public_addrs: Set(public),
            tunnel_endpoint: Set({
                let (addr, port) = tunnel.rsplit_once(':').unwrap();
                json!({"addr":addr,"port":port.parse::<u16>().unwrap()})
            }),
            ed25519_pubkey: Set("aabbcc".to_owned()),
            monthly_traffic_limit_bytes: Set(None),
            billing_reset_day: Set(1),
            billing_timezone: Set("UTC".to_owned()),
            node_billing_direction: Set("nic_bidir_rx_plus_tx".to_owned()),
            over_limit_action: Set("alert".to_owned()),
            provider: Set(None),
            expires_at: Set(None),
            max_offline_secs: Set(None),
            min_retained_seq_id: Set(0),
            config_version: Set(0),
        }
        .insert(db)
        .await
        .expect("node");
    }

    async fn seed_member(db: &DatabaseConnection, group: Uuid, node_id: Uuid) {
        node_group_member::ActiveModel {
            group_id: Set(group),
            node_id: Set(node_id),
            weight: Set(100),
            priority: Set(0),
            is_backup: Set(false),
        }
        .insert(db)
        .await
        .expect("member");
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn setup() -> World {
        let path = std::env::temp_dir().join(format!("relvo-batch-ops-test-{}.db", Uuid::new_v4()));
        let url = format!("sqlite://{}", path.display());
        let db = connect_sqlite(&url).await.expect("connect");
        Migrator::up(&db, None).await.expect("migrate");

        let ws = Uuid::new_v4();
        let ws2 = Uuid::new_v4();
        seed_workspace(&db, ws, "ws").await;
        seed_workspace(&db, ws2, "ws2").await;

        let group_in = Uuid::new_v4();
        seed_group(
            &db,
            group_in,
            "in",
            "ingress",
            Some(json!(["geo.example.com"])),
        )
        .await;
        let group_in2 = Uuid::new_v4();
        seed_group(&db, group_in2, "in2", "ingress", None).await;
        let group_plain = Uuid::new_v4();
        seed_group(&db, group_plain, "inplain", "ingress", None).await;
        let group_egress = Uuid::new_v4();
        seed_group(&db, group_egress, "eg", "egress", None).await;
        let group_egress2 = Uuid::new_v4();
        seed_group(&db, group_egress2, "eg2", "egress", None).await;

        let node_in = Uuid::new_v4();
        seed_node(
            &db,
            node_in,
            "n-in",
            "in.example:9000",
            json!(["node-in.example"]),
        )
        .await;
        seed_member(&db, group_in, node_in).await;
        let node_in2 = Uuid::new_v4();
        seed_node(
            &db,
            node_in2,
            "n-in2",
            "in2.example:9000",
            json!(["pinned.example"]),
        )
        .await;
        seed_member(&db, group_in2, node_in2).await;
        seed_member(&db, group_plain, node_in2).await;
        let node_eg = Uuid::new_v4();
        seed_node(&db, node_eg, "n-eg", "eg1.example:9002", json!([])).await;
        seed_member(&db, group_egress, node_eg).await;
        let node_eg2 = Uuid::new_v4();
        seed_node(&db, node_eg2, "n-eg2", "eg2.example:9102", json!([])).await;
        seed_member(&db, group_egress2, node_eg2).await;

        // Unlimited policy+grant for ws (caps 0, whitelists empty).
        let policy_id = Uuid::new_v4();
        quota_policy::ActiveModel {
            id: Set(policy_id),
            name: Set("p".to_owned()),
            traffic_limit_bytes: Set(0),
            max_rules: Set(0),
            max_ports: Set(0),
            allowed_ingress_group_ids: Set(json!([])),
            allowed_egress_group_ids: Set(json!([])),
            allow_direct: Set(true),
            allow_udp: Set(true),
            reset_cycle: Set("monthly".to_owned()),
            cutoff_mode: Set(crate::dto::enums::CutoffMode::HardCut),
        }
        .insert(&db)
        .await
        .expect("policy");
        quota_grant::ActiveModel {
            id: Set(Uuid::new_v4()),
            workspace_id: Set(ws),
            policy_id: Set(policy_id),
            total_bytes: Set(1_000_000),
            read_only: Set(false),
            used_bytes: Set(0),
            reset_at: Set(None),
            expires_at: Set(None),
            external_ref: Set(None),
            metadata: Set(None),
        }
        .insert(&db)
        .await
        .expect("grant");

        let (tx, _rx) = broadcast::channel::<PanelEvent>(64);
        let state = AppState::new(
            db.clone(),
            Arc::new(WebSessionAuthorizer),
            Arc::new(NoExternal),
            Arc::new(CaptureBus { tx }),
            "/tmp/relvo-secret-test",
        );
        World {
            db,
            path,
            state,
            ws,
            ws2,
            group_in,
            group_in2,
            group_plain,
            node_in,
            node_in2,
            node_eg,
            node_eg2,
        }
    }

    pub(crate) async fn make_route(
        w: &World,
        ws: Uuid,
        group: Uuid,
        port: u32,
        hops: Value,
    ) -> RouteResponse {
        let req = json!({
            "workspace_id": ws,
            "ingress_group_id": group,
            "protocol": "tcp",
            "matcher_type": "port",
            "matcher_value": port.to_string(),
            "targets": [{"host": "origin.example", "port": 443}],
            "hops": hops,
        });
        let svc = w.routes();
        let body: crate::dto::route::RouteCreateRequest =
            serde_json::from_value(req).expect("valid create request");
        svc.create(&body, None).await.expect("create route")
    }

    pub(super) async fn post_json(app: Router, uri: &str, body: Value) -> (HttpStatus, Value) {
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let v: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json body")
        };
        (status, v)
    }

    pub(crate) async fn get_raw(
        app: Router,
        uri: &str,
    ) -> (HttpStatus, Vec<u8>, axum::http::HeaderMap) {
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        (status, bytes.to_vec(), headers)
    }

    async fn node_version(db: &DatabaseConnection, id: Uuid) -> i64 {
        node::Entity::find_by_id(id)
            .one(db)
            .await
            .expect("node query")
            .expect("node row")
            .config_version
    }

    async fn get_route(w: &World, id: Uuid) -> RouteResponse {
        w.routes().get(id).await.expect("get route")
    }

    const PREVIEW: &str = "/api/v1/routes/batch-ops/preview";
    const APPLY: &str = "/api/v1/routes/batch-ops";

    #[tokio::test]
    async fn batch_ops_preview_checks_all_changes_and_uses_the_reviewed_revision() {
        let w = setup().await;
        let hops = json!([{"hop_index":0,"node_id":w.node_eg,"scheme":"tls","endpoint":"eg1.example:9002"}]);
        let a = make_route(&w, w.ws, w.group_in, 18115, hops).await;
        let b = make_route(&w, w.ws, w.group_in, 18116, json!([])).await;
        let before = node_version(&w.db, w.node_in).await;
        for (op, params, old, new) in [
            (
                "switch_ingress",
                json!({"ingress_group_id":w.group_in2}),
                json!([w.group_in]),
                json!([w.group_in2]),
            ),
            (
                "switch_egress",
                json!({"egress_node_id":w.node_eg2}),
                json!([w.node_eg, "eg1.example:9002"]),
                json!([w.node_eg2, "eg2.example:9102"]),
            ),
            (
                "replace_target",
                json!({"targets":[{"host":"new.example","port":443}]}),
                json!(["origin.example:443"]),
                json!(["new.example:443"]),
            ),
        ] {
            let body =
                json!({"mode":"atomic","op":op,"route_ids":[a.id,b.id,a.id],"params":params});
            let (status, v) = post_json(w.app(admin_subject()), PREVIEW, body).await;
            assert_eq!(status, HttpStatus::OK, "{v}");
            let results = &v["data"]["results"];
            assert_eq!(results.as_array().unwrap().len(), 2);
            assert_eq!(results[0]["change"]["before"], old, "{v}");
            assert_eq!(results[0]["change"]["after"], new, "{v}");
            assert_eq!(results[0]["change"]["config_revision"], a.config_revision);
            assert_eq!(results[1]["ok"], op != "switch_egress");
            assert_eq!(node_version(&w.db, w.node_in).await, before);
            assert_eq!(get_route(&w, a.id).await.config_revision, a.config_revision);
        }
        let body = json!({"mode":"atomic","op":"replace_target","route_ids":[a.id],
          "params":{"targets":[{"host":"new.example","port":443}]},
          "expected_revisions":{a.id.to_string():a.config_revision}});
        let (status, _) = post_json(w.app(admin_subject()), APPLY, body.clone()).await;
        assert_eq!(status, HttpStatus::OK);
        let (status, v) = post_json(w.app(admin_subject()), APPLY, body).await;
        assert_eq!(status, HttpStatus::CONFLICT, "{v}");
        assert_eq!(v["details"]["reason_code"], "stale_route");
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_preview_checks_in_batch_conflicts_without_exposing_other_workspaces() {
        let w = setup().await;
        let group = Uuid::new_v4();
        let node = Uuid::new_v4();
        seed_group(&w.db, group, "third", "ingress", None).await;
        seed_node(&w.db, node, "third", "third.example:9015", json!([])).await;
        seed_member(&w.db, group, node).await;
        let a = make_route(&w, w.ws, w.group_in, 18117, json!([])).await;
        let b = make_route(&w, w.ws, w.group_in2, 18117, json!([])).await;
        let outside = make_route(&w, w.ws2, w.group_in2, 18118, json!([])).await;
        let before = node_version(&w.db, node).await;
        let body = json!({"mode":"best_effort","op":"switch_ingress","route_ids":[a.id,b.id,outside.id],
            "params":{"ingress_group_id":group}});
        let (status, v) = post_json(w.app(user_subject(w.ws)), PREVIEW, body).await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        let rows = &v["data"]["results"];
        assert_eq!(rows[0]["ok"], true, "{v}");
        assert_eq!(rows[1]["error"]["code"], "CONFLICT", "{v}");
        assert_eq!(rows[2]["error"]["code"], "FORBIDDEN", "{v}");
        assert!(rows[2].get("change").is_none());
        assert_eq!(node_version(&w.db, node).await, before);
        assert_eq!(get_route(&w, a.id).await.ingress_group_id, Some(w.group_in));
        make_route(&w, w.ws, group, 18117, json!([])).await;
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_atomic_rollback_unknown_route_applies_nothing() {
        let w = setup().await;
        let r1 = make_route(&w, w.ws, w.group_in, 18100, json!([])).await;
        let before = node_version(&w.db, w.node_in).await;
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "set_tags",
                "route_ids": [r1.id, Uuid::new_v4()],
                "params": {"tags": ["changed"]}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::NOT_FOUND, "{v}");
        assert_eq!(get_route(&w, r1.id).await.tags, Vec::<String>::new());
        assert_eq!(node_version(&w.db, w.node_in).await, before);
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_atomic_replace_target_ssrf_rejected_no_write() {
        let w = setup().await;
        let r1 = make_route(&w, w.ws, w.group_in, 18101, json!([])).await;
        let before = node_version(&w.db, w.node_in).await;
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "replace_target",
                "route_ids": [r1.id],
                "params": {"targets": [{"host": "10.0.0.5", "port": 443}]}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::UNPROCESSABLE_ENTITY, "{v}");
        assert_eq!(v["code"], "SSRF_BLOCKED");
        let after = get_route(&w, r1.id).await;
        assert_eq!(after.targets[0].host, "origin.example");
        assert_eq!(node_version(&w.db, w.node_in).await, before);

        // Same private target is accepted when the target opts in.
        let app = w.app(admin_subject());
        let (status, v) = post_json(
        app,
        "/api/v1/routes/batch-ops",
        json!({
            "mode": "atomic", "op": "replace_target",
            "route_ids": [r1.id],
            "params": {"targets": [{"host": "10.0.0.5", "port": 443, "allow_private_lan": true}]}
        }),
    )
    .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(get_route(&w, r1.id).await.targets[0].host, "10.0.0.5");
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_best_effort_partial_and_per_item_authz() {
        let w = setup().await;
        let own = make_route(&w, w.ws, w.group_in, 18102, json!([])).await;
        let foreign = make_route(&w, w.ws2, w.group_in, 18103, json!([])).await;
        let app = w.app(user_subject(w.ws));
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "best_effort", "op": "set_tags",
                "route_ids": [own.id, foreign.id, Uuid::new_v4(), own.id],
                "params": {"tags": ["t1"]}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        let results = v["data"]["results"].as_array().expect("results");
        assert_eq!(results.len(), 3, "duplicate id deduped: {v}");
        assert_eq!(results[0]["ok"], json!(true));
        assert_eq!(results[1]["error"]["code"], "FORBIDDEN");
        assert_eq!(results[2]["error"]["code"], "NOT_FOUND");
        assert_eq!(get_route(&w, own.id).await.tags, vec!["t1"]);
        assert_eq!(get_route(&w, foreign.id).await.tags, Vec::<String>::new());
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_switch_ingress_membership_validation() {
        let w = setup().await;
        let r1 = make_route(&w, w.ws, w.group_in, 18104, json!([])).await;
        // Pinned node_in is not a member of group_in2 -> validation.
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "switch_ingress",
                "route_ids": [r1.id],
                "params": {"ingress_group_id": w.group_in2, "pinned_ingress_node_id": w.node_in}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{v}");
        assert_eq!(v["code"], "VALIDATION_FAILED");
        assert_eq!(
            get_route(&w, r1.id).await.ingress_group_id,
            Some(w.group_in)
        );

        // Group-only switch succeeds; explicit group+pinned succeeds
        // (pinned-only derivation is covered by its own regression test).
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "switch_ingress",
                "route_ids": [r1.id],
                "params": {"ingress_group_id": w.group_in2}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(
            get_route(&w, r1.id).await.ingress_group_id,
            Some(w.group_in2)
        );
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "switch_ingress",
                "route_ids": [r1.id],
                "params": {"ingress_group_id": w.group_in2, "pinned_ingress_node_id": w.node_in2}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        let after = get_route(&w, r1.id).await;
        assert_eq!(after.pinned_ingress_node_id, Some(w.node_in2));
        assert_eq!(after.ingress_group_id, Some(w.group_in2));
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_switch_egress_resolves_each_scheme_and_respects_pins() {
        use relvo_crypto::ed25519::{generate_keypair, public_key_to_hex};

        let mut w = setup().await;
        w.state.assigned_streams =
            crate::state::AssignedStreams::new(&["fixture_stream", "second_stream"]).unwrap();
        for (id, addr) in [
            (w.node_in, "entry.example"),
            (w.node_eg, "old.example"),
            (w.node_eg2, "new.example"),
        ] {
            let key = generate_keypair().unwrap();
            node::ActiveModel {
                id: Set(id),
                ed25519_pubkey: Set(public_key_to_hex(&key.verifying_key())),
                tunnel_endpoint: Set(json!({"addr":addr, "port":8443, "tunnel_listens":[
                    {"scheme":"fixture_stream", "addr":addr, "port":9443},
                    {"scheme":"second_stream", "addr":addr, "port":9555},
                    {"scheme":"wss", "addr":addr, "port":7443}
                ]})),
                ..Default::default()
            }
            .update(&w.db)
            .await
            .unwrap();
        }
        let mut ids = Vec::new();
        for (port, scheme, listener) in [
            (18140, "tls", 8443),
            (18141, "fixture_stream", 9443),
            (18142, "second_stream", 9555),
            (18144, "wss", 7443),
        ] {
            let hops = json!([{"hop_index":0, "node_id":w.node_eg, "scheme":scheme,
                "endpoint":format!("old.example:{listener}")}]);
            let saved = make_route(&w, w.ws, w.group_in, port, hops).await;
            assert_eq!(
                saved.hops[0].server_name,
                relvo_crypto::ca::node_dns_name(*w.node_eg.as_bytes())
            );
            ids.push(saved.id);
        }
        let switch = |routes: &[Uuid]| {
            post_json(
                w.app(admin_subject()),
                "/api/v1/routes/batch-ops",
                json!({"mode":"atomic", "op":"switch_egress", "route_ids":routes,
                "params":{"egress_node_id":w.node_eg2}}),
            )
        };
        let (status, body) = switch(&ids).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        for (id, port) in ids.into_iter().zip([8443, 9443, 9555, 7443]) {
            let route = get_route(&w, id).await;
            let hop = &route.hops[0];
            assert_eq!(hop.node_id, w.node_eg2);
            assert_eq!(hop.endpoint, format!("new.example:{port}"));
            let dns = relvo_crypto::ca::node_dns_name(*w.node_eg2.as_bytes());
            assert_eq!(hop.server_name, dns);
        }

        let pin = "ab".repeat(32);
        let hops = json!([{"hop_index":0, "node_id":w.node_eg, "scheme":"fixture_stream",
            "endpoint":"old.example:9443", "pinned_spki_sha256":pin}]);
        let pinned = make_route(&w, w.ws, w.group_in, 18143, hops).await;
        let (status, body) = switch(&[pinned.id]).await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{body}");
        let unchanged = get_route(&w, pinned.id).await;
        assert_eq!(unchanged.hops[0].node_id, w.node_eg);
        assert_eq!(unchanged.hops[0].pinned_spki_sha256, pin);
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_switch_egress_websocket_requires_matching_listener_or_manual_address() {
        use relvo_crypto::ed25519::{generate_keypair, public_key_to_hex};

        let w = setup().await;
        let fresh_node = |listeners: Value| node::ActiveModel {
            id: Set(w.node_eg2),
            ed25519_pubkey: Set(public_key_to_hex(
                &generate_keypair().unwrap().verifying_key(),
            )),
            tunnel_endpoint: Set(
                json!({"addr":"new.example", "port":8443, "tunnel_listens":listeners}),
            ),
            ..Default::default()
        };
        fresh_node(json!([])).update(&w.db).await.unwrap();
        let mut routes = Vec::new();
        for (port, scheme) in [(18146, "wss"), (18147, "cdn_wss")] {
            let hops = json!([{"hop_index":0,"node_id":w.node_eg,"scheme":scheme,
                "endpoint":"old.example:8443/bridge?v=1"}]);
            let saved = make_route(&w, w.ws, w.group_in, port, hops).await;
            routes.push(saved.id);
        }
        let mut request = json!({"mode":"atomic", "op":"switch_egress", "route_ids":routes,
            "params":{"egress_node_id":w.node_eg2}});
        let (status, body) = post_json(
            w.app(admin_subject()),
            "/api/v1/routes/batch-ops/preview",
            request.clone(),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        let results = body["data"]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|item| item["ok"] == false
            && item["error"]["details"]["reason_code"] == "egress_listener_required"));
        let (status, _) = post_json(
            w.app(admin_subject()),
            "/api/v1/routes/batch-ops",
            request.clone(),
        )
        .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST);
        for &id in &routes {
            assert_eq!(get_route(&w, id).await.hops[0].node_id, w.node_eg);
        }
        fresh_node(json!([{"scheme":"wss","addr":"new.example","port":7443}]))
            .update(&w.db)
            .await
            .unwrap();
        request["route_ids"] = json!([routes[0]]);
        let (status, body) = post_json(
            w.app(admin_subject()),
            "/api/v1/routes/batch-ops",
            request.clone(),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        let ws = get_route(&w, routes[0]).await;
        assert_eq!(ws.hops[0].endpoint, "new.example:7443/bridge?v=1");
        request["route_ids"] = json!([routes[1]]);
        let (status, _) = post_json(
            w.app(admin_subject()),
            "/api/v1/routes/batch-ops",
            request.clone(),
        )
        .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST);
        request["params"]["egress_endpoint"] = json!("edge.example:443/ws");
        let (status, body) =
            post_json(w.app(admin_subject()), "/api/v1/routes/batch-ops", request).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        let cdn = get_route(&w, routes[1]).await;
        assert_eq!(cdn.hops[0].endpoint, "edge.example:443/ws");
        assert_eq!(cdn.hops[0].node_id, w.node_eg2);
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_switch_egress_group_rechecks_membership_before_commit() {
        use sea_orm::{ColumnTrait, QueryFilter};

        let w = setup().await;
        let destination = node_group_member::Entity::find()
            .filter(node_group_member::Column::NodeId.eq(w.node_eg2))
            .one(&w.db)
            .await
            .unwrap()
            .unwrap()
            .group_id;
        let hops = json!([{"hop_index":0,"node_id":w.node_eg,"scheme":"tls","endpoint":"eg1.example:9002"}]);
        let saved = make_route(&w, w.ws, w.group_in, 18148, hops).await;
        let mut req = json!({"mode":"atomic","op":"switch_egress","route_ids":[saved.id],
            "params":{"egress_group_id":destination}});
        let send = |preview, body| {
            post_json(
                w.app(admin_subject()),
                if preview {
                    "/api/v1/routes/batch-ops/preview"
                } else {
                    "/api/v1/routes/batch-ops"
                },
                body,
            )
        };
        let (status, body) = send(true, req.clone()).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        assert_eq!(
            body["data"]["results"][0]["error"]["details"]["reason_code"],
            "egress_group_unsupported"
        );
        req["params"]["egress_node_id"] = json!(w.node_eg2);
        let (status, body) = send(true, req.clone()).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        let item = &body["data"]["results"][0];
        assert_eq!(item["ok"], true);
        req["expected_revisions"][saved.id.to_string()] = item["change"]["config_revision"].clone();
        // Membership in a different eligible group is insufficient.
        let other = Uuid::new_v4();
        seed_group(&w.db, other, "other", "egress", None).await;
        seed_member(&w.db, other, w.node_eg2).await;
        node_group_member::Entity::delete_by_id((destination, w.node_eg2))
            .exec(&w.db)
            .await
            .unwrap();
        let (status, body) = send(false, req.clone()).await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{body}");
        assert_eq!(get_route(&w, saved.id).await.hops[0].node_id, w.node_eg);
        let (_, body) = send(true, req.clone()).await;
        assert_eq!(
            body["data"]["results"][0]["error"]["details"]["reason_code"],
            "egress_membership"
        );
        seed_member(&w.db, destination, w.node_eg2).await;
        let (status, body) = send(false, req).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        assert_eq!(get_route(&w, saved.id).await.hops[0].node_id, w.node_eg2);
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_switch_egress_membership_endpoint_and_direct_reject() {
        let w = setup().await;
        let hops = json!([{
            "hop_index": 0, "node_id": w.node_eg, "scheme": "tls",
            "endpoint": "eg1.example:9002"
        }]);
        let r1 = make_route(&w, w.ws, w.group_in, 18105, hops).await;
        let direct = make_route(&w, w.ws, w.group_in, 18106, json!([])).await;

        // node_in belongs to no egress/hybrid group -> membership validation.
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "switch_egress",
                "route_ids": [r1.id],
                "params": {"egress_node_id": w.node_in}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{v}");

        // Valid egress switch derives the endpoint from the new node.
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "switch_egress",
                "route_ids": [r1.id],
                "params": {"egress_node_id": w.node_eg2}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        let after = get_route(&w, r1.id).await;
        assert_eq!(after.hops[0].node_id, w.node_eg2);
        assert_eq!(after.hops[0].endpoint, "eg2.example:9102");

        // An unresolved egress may not inherit the previous node's endpoint.
        node::ActiveModel {
            id: Set(w.node_eg),
            tunnel_endpoint: Set(json!({"hostname":"old.example","port":9000})),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .unwrap();
        let (status, body) = post_json(
            w.app(admin_subject()),
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "switch_egress",
                "route_ids": [r1.id],
                "params": {"egress_node_id": w.node_eg}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{body}");
        let unchanged = get_route(&w, r1.id).await;
        assert_eq!(unchanged.hops[0].node_id, w.node_eg2);
        assert_eq!(unchanged.hops[0].endpoint, "eg2.example:9102");

        // Direct route has no egress hop to switch.
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "best_effort", "op": "switch_egress",
                "route_ids": [direct.id],
                "params": {"egress_node_id": w.node_eg2}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(v["data"]["results"][0]["ok"], json!(false));
        assert_eq!(
            v["data"]["results"][0]["error"]["code"],
            "VALIDATION_FAILED"
        );
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_directional_rates_reach_the_signed_view() {
        use crate::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};

        let w = setup().await;
        let route = make_route(&w, w.ws, w.group_in, 18107, json!([])).await;
        let patch = serde_json::from_value(json!({
            "rate_limit": {"default_rate_bps": 98_760, "burst_bytes": 500_000, "max_conns": 53}
        }))
        .unwrap();
        w.routes().update(route.id, &patch, None).await.unwrap();
        let source = DbSnapshotSource::new(w.db.clone(), "rates");
        let mut previous = source.preview(w.node_in).await.unwrap();
        for (params, expected) in [
            (json!({"bandwidth_up_bps": 8_000_000}), (1_000_000, 12_345)),
            (
                json!({"bandwidth_down_bps": 16_000_000}),
                (1_000_000, 2_000_000),
            ),
            (json!({"bandwidth_up_bps": 0}), (0, 2_000_000)),
            (
                json!({"bandwidth_up_bps": 1, "bandwidth_down_bps": 17}),
                (1, 2),
            ),
            (json!({"bandwidth_down_bps": null}), (1, 12_345)),
            (json!({"bandwidth_up_bps": null}), (12_345, 12_345)),
        ] {
            let (status, result) = post_json(
                w.app(admin_subject()),
                "/api/v1/routes/batch-ops",
                json!({
                    "mode": "atomic", "op": "set_rate_limit",
                    "route_ids": [route.id], "params": params,
                }),
            )
            .await;
            assert_eq!(status, HttpStatus::OK, "{result}");
            let view = source.preview(w.node_in).await.unwrap();
            assert!(view.config_version > previous.config_version);
            let rate = view.rules[0].rate_limit.as_ref().unwrap();
            assert_eq!(rate.byte_rates(), expected);
            assert_eq!(rate.burst_bytes, 500_000);
            assert_eq!(rate.max_conns, 53);
            assert_eq!(view.egress_policies[0].rate_limit.as_ref(), Some(rate));
            previous = view;
        }
        assert!(
            previous.rules[0]
                .rate_limit
                .as_ref()
                .unwrap()
                .pro_extensions
                .is_empty()
        );
        drop(source);
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_set_rate_limit_set_clear_and_negative() {
        let w = setup().await;
        let r1 = make_route(&w, w.ws, w.group_in, 18107, json!([])).await;
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "set_rate_limit",
                "route_ids": [r1.id],
                "params": {"bandwidth_up_bps": 1000, "bandwidth_down_bps": 2000}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        let after = get_route(&w, r1.id).await;
        assert_eq!(after.bandwidth_up_bps, Some(1000));
        assert_eq!(after.bandwidth_down_bps, Some(2000));

        // Explicit null clears up; absent down stays unchanged.
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "set_rate_limit",
                "route_ids": [r1.id],
                "params": {"bandwidth_up_bps": null}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        let after = get_route(&w, r1.id).await;
        assert_eq!(after.bandwidth_up_bps, None);
        assert_eq!(after.bandwidth_down_bps, Some(2000));

        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "set_rate_limit",
                "route_ids": [r1.id],
                "params": {"bandwidth_up_bps": -5}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{v}");
        assert_eq!(v["code"], "VALIDATION_FAILED");
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_suspend_resume_tags_sort_and_cap() {
        let w = setup().await;
        let r1 = make_route(&w, w.ws, w.group_in, 18108, json!([])).await;
        let r2 = make_route(&w, w.ws, w.group_in, 18109, json!([])).await;

        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "suspend",
                "route_ids": [r1.id, r2.id]
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(
            get_route(&w, r1.id).await.lifecycle_state,
            crate::dto::enums::RouteLifecycleState::Suspended
        );

        // Already paused: the shared lifecycle service must not re-publish
        // either rule or advance the node's configuration version.
        let paused = node_version(&w.db, w.node_in).await;
        let (status, v) = post_json(
            w.app(admin_subject()),
            "/api/v1/routes/batch-ops",
            json!({"mode": "atomic", "op": "suspend", "route_ids": [r1.id, r2.id]}),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(node_version(&w.db, w.node_in).await, paused);
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "best_effort", "op": "resume",
                "route_ids": [r1.id, r2.id]
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(
            get_route(&w, r2.id).await.lifecycle_state,
            crate::dto::enums::RouteLifecycleState::Active
        );

        // Drag sort-order map (route_ids derived from sort_orders).
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "set_sort_order",
                "route_ids": [],
                "params": {"sort_orders": [
                    {"route_id": r1.id, "sort_order": 7},
                    {"route_id": r2.id, "sort_order": 3}
                ]}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(get_route(&w, r1.id).await.sort_order, 7);
        assert_eq!(get_route(&w, r2.id).await.sort_order, 3);

        // Over-cap request rejected before any work.
        let many: Vec<Value> = (0..501)
            .map(|_| json!(Uuid::new_v4().to_string()))
            .collect();
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({"mode": "atomic", "op": "suspend", "route_ids": many}),
        )
        .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{v}");
        assert_eq!(v["code"], "VALIDATION_FAILED");
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_pinned_only_switch_ingress_derives_group() {
        let w = setup().await;
        // Single-membership pinned node in group_in2 only (node_in2
        // also sits in group_plain, which would make the derived
        // group order-dependent); fresh route is in group_in.
        let pinned_only = Uuid::new_v4();
        seed_node(
            &w.db,
            pinned_only,
            "n-in2-only",
            "in2only.example:9000",
            json!([]),
        )
        .await;
        seed_member(&w.db, w.group_in2, pinned_only).await;
        let r1 = make_route(&w, w.ws, w.group_in, 18300, json!([])).await;
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "best_effort", "op": "switch_ingress",
                "route_ids": [r1.id],
                "params": {"pinned_ingress_node_id": pinned_only}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(v["data"]["results"][0]["ok"], json!(true), "{v}");
        let after = get_route(&w, r1.id).await;
        assert_eq!(after.ingress_group_id, Some(w.group_in2));
        assert_eq!(after.pinned_ingress_node_id, Some(pinned_only));

        // Multi-item atomic pinned-only switch also derives the group.
        let r2 = make_route(&w, w.ws, w.group_in, 18301, json!([])).await;
        let r3 = make_route(&w, w.ws, w.group_in, 18302, json!([])).await;
        let app = w.app(admin_subject());
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "switch_ingress",
                "route_ids": [r2.id, r3.id],
                "params": {"pinned_ingress_node_id": pinned_only}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        for route in [get_route(&w, r2.id).await, get_route(&w, r3.id).await] {
            assert_eq!(route.ingress_group_id, Some(w.group_in2));
            assert_eq!(route.pinned_ingress_node_id, Some(pinned_only));
        }
        w.close().await;
    }

    #[tokio::test]
    async fn batch_ops_atomic_mid_apply_failure_rolls_back_everything() {
        let w = setup().await;
        let hops = json!([{
            "hop_index": 0, "node_id": w.node_eg, "scheme": "tls",
            "endpoint": "eg1.example:9002"
        }]);
        let r1 = make_route(&w, w.ws, w.group_in, 18303, hops).await;
        let direct = make_route(&w, w.ws, w.group_in, 18304, json!([])).await;
        let versions_before: Vec<i64> = vec![
            node_version(&w.db, w.node_in).await,
            node_version(&w.db, w.node_eg).await,
            node_version(&w.db, w.node_eg2).await,
        ];
        let global_before = w
            .state
            .config_version
            .load(std::sync::atomic::Ordering::SeqCst);
        let mut events = w.state.event_bus.subscribe();
        let app = w.app(admin_subject());
        // Second item fails validation inside the atomic txn (direct
        // route has no egress hop) after the first item was applied
        // in-txn: the whole transaction must roll back.
        let (status, v) = post_json(
            app,
            "/api/v1/routes/batch-ops",
            json!({
                "mode": "atomic", "op": "switch_egress",
                "route_ids": [r1.id, direct.id],
                "params": {"egress_node_id": w.node_eg2}
            }),
        )
        .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{v}");
        assert_eq!(v["code"], "VALIDATION_FAILED");
        let after = get_route(&w, r1.id).await;
        assert_eq!(after.hops[0].node_id, w.node_eg);
        assert_eq!(after.hops[0].endpoint, "eg1.example:9002");
        assert_eq!(
            vec![
                node_version(&w.db, w.node_in).await,
                node_version(&w.db, w.node_eg).await,
                node_version(&w.db, w.node_eg2).await,
            ],
            versions_before
        );
        assert_eq!(
            w.state
                .config_version
                .load(std::sync::atomic::Ordering::SeqCst),
            global_before
        );
        assert!(
            matches!(
                events.try_recv(),
                Err(broadcast::error::TryRecvError::Empty)
            ),
            "no events may publish for a rolled-back atomic batch"
        );
        w.close().await;
    }
}
