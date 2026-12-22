#[cfg(test)]
mod suite {
    //! Status-page tests: sanitization, counts, rate limiting.

    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use axum::body::to_bytes;
    use axum::http::{Request, StatusCode as HttpStatus};
    use chrono::{TimeZone, Utc};
    use sea_orm::{ActiveModelTrait, DatabaseConnection, Set};
    use serde_json::{Value, json};
    use tokio::sync::broadcast;
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use super::super::{StatusRateLimiter, router, router_with_limiter};
    use crate::entity::{node, node_group, route, route_node_status, workspace};
    use crate::error::ApiError;
    use crate::migration::Migrator;
    use crate::state::{AppState, connect_sqlite};
    use crate::traits::{
        AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential, PanelEvent,
    };
    use sea_orm_migration::MigratorTrait;

    struct AllowAll;
    #[async_trait]
    impl crate::traits::PolicyAuthorizer for AllowAll {
        async fn authorize(
            &self,
            _s: &AuthSubject,
            _a: crate::traits::AuthAction,
            _r: crate::traits::AuthResource,
            _o: Option<Uuid>,
        ) -> Result<(), ApiError> {
            Ok(())
        }
    }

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

    struct Bus {
        tx: broadcast::Sender<PanelEvent>,
    }
    #[async_trait]
    impl EventBus for Bus {
        async fn publish(&self, event: PanelEvent) -> Result<(), ApiError> {
            let _ = self.tx.send(event);
            Ok(())
        }
        fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
            self.tx.subscribe()
        }
    }

    struct World {
        db: DatabaseConnection,
        path: std::path::PathBuf,
        state: AppState,
        ws: Uuid,
        group: Uuid,
    }

    async fn setup() -> World {
        let path = std::env::temp_dir().join(format!("relvo-status-test-{}.db", Uuid::new_v4()));
        let url = format!("sqlite://{}", path.display());
        let db = connect_sqlite(&url).await.expect("connect");
        Migrator::up(&db, None).await.expect("migrate");
        let ws = Uuid::new_v4();
        workspace::ActiveModel {
            id: Set(ws),
            kind: Set("team".to_owned()),
            name: Set("ws".to_owned()),
            status: Set("active".to_owned()),
            external_ref: Set(None),
            metadata: Set(None),
        }
        .insert(&db)
        .await
        .expect("workspace");
        let group = Uuid::new_v4();
        node_group::ActiveModel {
            id: Set(group),
            name: Set("in".to_owned()),
            role: Set("ingress".to_owned()),
            public_addrs: Set(Some(json!(["203.0.113.77"]))),
            billing_direction: Set("both_sum".to_owned()),
            multiplier_mode: Set("ingress_only".to_owned()),
            multiplier_bps: Set(10_000),
            overhead_factor_bps: Set(10_000),
            allow_private_targets: Set(false),
            source_policy: Set(None),
        }
        .insert(&db)
        .await
        .expect("group");
        let (tx, _rx) = broadcast::channel::<PanelEvent>(64);
        let state = AppState::new(
            db.clone(),
            Arc::new(AllowAll),
            Arc::new(NoExternal),
            Arc::new(Bus { tx }),
            "/tmp/relvo-secret-test",
        );
        World {
            db,
            path,
            state,
            ws,
            group,
        }
    }

    impl World {
        async fn close(self) {
            let _ = self.db.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
            }
        }
    }

    async fn seed_node(db: &DatabaseConnection, name: &str, status: &str) -> Uuid {
        let id = Uuid::new_v4();
        node::ActiveModel {
            id: Set(id),
            origin: Set("local".to_owned()),
            peer_grant_id: Set(None),
            name: Set(name.to_owned()),
            status: Set(status.to_owned()),
            port_pool_spec: Set("18000-18999".to_owned()),
            reserved_ports: Set(String::new()),
            nat_port_map: Set(None),
            listen_ips: Set(json!(["198.51.100.9"])),
            public_addrs: Set(json!(["203.0.113.77"])),
            tunnel_endpoint: Set(json!({"addr":"tunnel-secret.example","port":9999})),
            ed25519_pubkey: Set("deadbeefcafe-secret-pubkey".to_owned()),
            monthly_traffic_limit_bytes: Set(None),
            billing_reset_day: Set(1),
            billing_timezone: Set("UTC".to_owned()),
            node_billing_direction: Set("nic_bidir_rx_plus_tx".to_owned()),
            over_limit_action: Set("alert".to_owned()),
            provider: Set(None),
            expires_at: Set(None),
            max_offline_secs: Set(None),
            min_retained_seq_id: Set(0),
            config_version: Set(42),
        }
        .insert(db)
        .await
        .expect("node");
        id
    }

    async fn seed_route(
        db: &DatabaseConnection,
        ws: Uuid,
        group: Uuid,
        lifecycle: &str,
        matcher: &str,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let port = matcher.parse::<u32>().expect("single test listener");
        route::ActiveModel {
            id: Set(id),
            workspace_id: Set(ws),
            ingress_group_id: Set(group),
            pinned_ingress_node_id: Set(None),
            external_ref: Set(Some(format!("ext-secret-ref-{matcher}"))),
            metadata: Set(None),
            remark: Set("remark-secret".to_owned()),
            tags: Set(json!([])),
            sort_order: Set(0),
            lifecycle_state: Set(serde_json::from_value(json!(lifecycle)).unwrap()),
            protocol: Set("tcp".to_owned()),
            matcher_type: Set("port".to_owned()),
            matcher_value: Set(matcher.to_owned()),
            port_map_mode: Set("one_to_one".to_owned()),
            direction: Set("forward".to_owned()),
            hops_json: Set(json!([])),
            target_pool_json: Set(json!([{"host": "203.0.113.9", "port": 443}])),
            dns_policy: Set("prefer_v4".to_owned()),
            listen_ip_override: Set(None),
            egress_bind_ip_override: Set(None),
            tcp_idle_timeout_secs: Set(None),
            udp_idle_timeout_secs: Set(None),
            inbound_proxy_protocol: Set("off".to_owned()),
            outbound_proxy_protocol: Set("off".to_owned()),
            guard_policy_json: Set(crate::services::route::model::persisted_guard(
                &crate::dto::GuardDto::default(),
                &[],
                &crate::dto::RateLimitDto::default(),
                port,
                port,
            )),
            multiplier_override_bps: Set(None),
            traffic_limit_bytes: Set(None),
            traffic_used_bytes: Set(0),
            traffic_reset_cycle: Set("none".to_owned()),
            traffic_reset_at: Set(None),
            traffic_alert_pct: Set(None),
            bandwidth_up_bps: Set(None),
            bandwidth_down_bps: Set(None),
            cutoff_mode_override: Set(None),
            max_concurrent_conns_override: Set(None),
            max_concurrent_per_ip_override: Set(None),
            expires_at: Set(None),
        }
        .insert(db)
        .await
        .expect("route");
        id
    }

    async fn seed_status(
        db: &DatabaseConnection,
        route_id: Uuid,
        node_id: Uuid,
        state: &str,
        updated_at: chrono::DateTime<Utc>,
    ) {
        route_node_status::ActiveModel {
            route_id: Set(route_id),
            node_id: Set(node_id),
            state: Set(state.to_owned()),
            last_error: Set("sync-error-secret".to_owned()),
            reported_version: Set(7),
            applied_version: Set(7),
            actual_listen_port: Set(None),
            updated_at: Set(updated_at),
        }
        .insert(db)
        .await
        .expect("status row");
    }

    async fn get_status(app: axum::Router) -> (HttpStatus, axum::http::HeaderMap, String) {
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/status-page")
                    .body(axum::body::Body::empty())
                    .expect("request"),
            )
            .await
            .expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        (
            status,
            headers,
            String::from_utf8(bytes.to_vec()).expect("utf8"),
        )
    }

    #[tokio::test]
    async fn status_page_sanitization_counts_and_cache_header() {
        let w = setup().await;
        let n1 = seed_node(&w.db, "alpha-node", "offline").await;
        let n2 = seed_node(&w.db, "beta-node", "online").await;
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        w.state.hub_registry.insert(n1, sender);
        let n3 = seed_node(&w.db, "gamma-node", "weird-status").await;
        let r1 = seed_route(&w.db, w.ws, w.group, "active", "18200").await;
        let r2 = seed_route(&w.db, w.ws, w.group, "suspended", "18201").await;
        let at = Utc
            .timestamp_opt(1_767_225_600, 0)
            .single()
            .expect("instant");
        seed_status(&w.db, r1, n1, "synced", at).await;
        seed_status(&w.db, r2, n1, "pending", at).await;
        seed_status(&w.db, r1, n2, "failed", at).await;
        seed_status(&w.db, r2, n2, "received", at).await;
        seed_status(&w.db, r1, n3, "bound", at).await;

        let app = router().with_state(w.state.clone());
        let (status, headers, body) = get_status(app).await;
        assert_eq!(status, HttpStatus::OK, "{body}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cc")
                .to_str()
                .expect("cc"),
            "max-age=30"
        );
        let v: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(v["data"]["node_counts"]["total"], 3);
        assert_eq!(v["data"]["node_counts"]["online"], 1);
        assert_eq!(v["data"]["node_counts"]["offline"], 1);
        assert_eq!(v["data"]["route_counts"]["total"], 2);
        assert_eq!(v["data"]["route_counts"]["active"], 1);
        assert_eq!(v["data"]["route_counts"]["suspended"], 1);
        assert_eq!(v["data"]["sync_counts"]["synced"], 1);
        assert_eq!(v["data"]["sync_counts"]["pending"], 1);
        assert_eq!(v["data"]["sync_counts"]["received"], 1);
        assert_eq!(v["data"]["sync_counts"]["bound"], 1);
        assert_eq!(v["data"]["sync_counts"]["total"], 5);
        assert_eq!(v["data"]["sync_counts"]["failed"], 1);
        let nodes = v["data"]["nodes"].as_array().expect("nodes");
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0]["name"], "alpha-node");
        assert_eq!(nodes[0]["status"], "online");
        assert_eq!(nodes[1]["status"], "offline");
        assert!(nodes[0]["updated_at"].is_string(), "{body}");
        assert_eq!(nodes[2]["name"], "gamma-node");
        assert_eq!(nodes[2]["status"], "unknown");

        // Sanitization: no ids, topology, addresses, endpoints, keys,
        // remarks, external refs, or sync error text in the body.
        for forbidden in [
            n1.to_string().as_str(),
            n2.to_string().as_str(),
            r1.to_string().as_str(),
            w.ws.to_string().as_str(),
            w.group.to_string().as_str(),
            "203.0.113.77",
            "198.51.100.9",
            "tunnel-secret.example",
            "deadbeefcafe-secret-pubkey",
            "ext-secret-ref",
            "remark-secret",
            "sync-error-secret",
            "listen_ips",
            "public_addrs",
            "tunnel_endpoint",
            "ed25519_pubkey",
            "config_version",
        ] {
            assert!(!body.contains(forbidden), "leaked {forbidden}: {body}");
        }
        w.close().await;
    }

    #[tokio::test]
    async fn status_page_masks_all_positive_stages_after_a_panel_restart() {
        use crate::entity::node_snapshot_view;
        use crate::hub::db::DbRouteStatusSink;

        let w = setup().await;
        let id = seed_node(&w.db, "restarting", "online").await;
        node::ActiveModel {
            id: Set(id),
            config_version: Set(7),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .unwrap();
        node_snapshot_view::ActiveModel {
            node_id: Set(id),
            version: Set(7),
            fingerprint: Set(vec![1; 32]),
            confirmed_hash: Set(Some(vec![2; 32])),
            status_pending: Set(false),
        }
        .insert(&w.db)
        .await
        .unwrap();
        for (i, state) in ["received", "bound", "synced", "failed", "withdrawn"]
            .iter()
            .enumerate()
        {
            let port = (18_200 + i).to_string();
            let rule = seed_route(&w.db, w.ws, w.group, "active", &port).await;
            seed_status(&w.db, rule, id, state, Utc::now()).await;
        }
        for live in [true, false] {
            if !live {
                DbRouteStatusSink::reset_on_startup(&w.db).await.unwrap();
            }
            let (code, _, body) = get_status(router().with_state(w.state.clone())).await;
            assert_eq!(code, HttpStatus::OK);
            let response: Value = serde_json::from_str(&body).unwrap();
            let counts = &response["data"]["sync_counts"];
            assert_eq!(counts["total"], 4);
            assert_eq!(counts["failed"], 1);
            assert_eq!(counts["pending"], if live { 0 } else { 3 });
            for state in ["received", "bound", "synced"] {
                assert_eq!(counts[state], i32::from(live));
            }
        }
        w.close().await;
    }

    #[tokio::test]
    async fn status_page_rate_limited_per_ip() {
        let w = setup().await;
        let limiter = Arc::new(StatusRateLimiter::with_limits(
            2,
            100,
            Duration::from_secs(60),
        ));
        let app = router_with_limiter(limiter).with_state(w.state.clone());
        let (s1, _h, _b) = get_status(app.clone()).await;
        let (s2, _h, _b) = get_status(app.clone()).await;
        let (s3, _h, body3) = get_status(app).await;
        assert_eq!(s1, HttpStatus::OK);
        assert_eq!(s2, HttpStatus::OK);
        assert_eq!(s3, HttpStatus::TOO_MANY_REQUESTS, "{body3}");
        assert!(body3.contains("RATE_LIMITED"), "{body3}");
        w.close().await;
    }
}
