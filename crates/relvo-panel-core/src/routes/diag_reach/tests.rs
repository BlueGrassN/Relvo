// The whole file is one gated module so the gate's production
// scanner excludes test-only code (mirrors inline `#[cfg(test)]`,
// cf. relvo-panel `router_tests.rs`). Declared from the parent as
// `#[cfg(test)] mod tests;`, hence the `super::super` paths below.
#[cfg(test)]
mod inline_tests {
    //! Inline route tests: oneshot only, loopback-free (no sockets, no
    //! DNS), fake dispatcher seam, real session store + authorizer.

    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use relvo_proto::v1::control_envelope::Payload;
    use relvo_proto::v1::{ControlEnvelope, ReachabilityProbeRequest, ReachabilityProbeResult};
    use sea_orm::ActiveModelTrait;
    use sea_orm_migration::MigratorTrait;
    use serde_json::{Value, json};
    use tokio::sync::Mutex;
    use tower::ServiceExt;
    use uuid::Uuid;

    use super::super::*;
    use crate::error::ErrorCode;
    use crate::hub::pending::pending_counts;
    use crate::migration::Migrator;
    use crate::routes::auth::csrf::SESSION_COOKIE_NAME;
    use crate::services::auth::SessionStore;
    use crate::services::auth::policy::{ROLE_USER, WebSessionAuthorizer, scopes_for_role};
    use crate::state::{AppState, connect_sqlite};
    use crate::traits::{
        AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential, PanelEvent,
    };
    use relvo_crypto::ed25519::{NonceCache, VerifyingKey, generate_keypair};
    use relvo_proto::v1::{CertRenewRequest, CertRenewResponse, TrafficBatchAck};

    use crate::hub::seams::{
        CertRenewer, CrlSource, HintSource, NodeKeySource, NodeSnapshot, RouteStatusSink,
        RouteStatusUpsert, SnapshotSource, TrafficSink,
    };
    use crate::hub::signer::Ed25519Signer;
    use crate::hub::{Hub, HubDeps, HubLimits, PendingRegistry, reply_envelope};

    struct AllowExternal;
    #[async_trait::async_trait]
    impl ExternalAuthenticator for AllowExternal {
        async fn authenticate(
            &self,
            _cred: &ExternalCredential,
        ) -> Result<Option<AuthSubject>, ApiError> {
            Ok(None)
        }
    }

    struct NullBus;
    #[async_trait::async_trait]
    impl EventBus for NullBus {
        async fn publish(&self, _event: PanelEvent) -> Result<(), ApiError> {
            Ok(())
        }
        fn subscribe(&self) -> tokio::sync::broadcast::Receiver<PanelEvent> {
            tokio::sync::broadcast::channel(1).0.subscribe()
        }
    }

    /// Records every call; replays one canned outcome.
    struct FakeDispatcher {
        calls: Arc<Mutex<Vec<(Uuid, ReachabilityProbeRequest, Uuid)>>>,
        result: Option<ReachabilityProbeResult>,
        error: Option<(ErrorCode, &'static str)>,
    }

    impl FakeDispatcher {
        fn returning(result: ReachabilityProbeResult) -> Arc<Self> {
            Arc::new(Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                result: Some(result),
                error: None,
            })
        }

        fn failing(code: ErrorCode, message: &'static str) -> Arc<Self> {
            Arc::new(Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                result: None,
                error: Some((code, message)),
            })
        }
    }

    #[async_trait::async_trait]
    impl DiagDispatcher for FakeDispatcher {
        async fn probe(
            &self,
            node_id: Uuid,
            req: ReachabilityProbeRequest,
            principal: DiagViewer,
        ) -> Result<ReachabilityProbeResult, ApiError> {
            self.calls
                .lock()
                .await
                .push((node_id, req, principal.user_id));
            if let Some((code, message)) = self.error {
                return Err(ApiError::new(code, message));
            }
            Ok(self.result.clone().expect("fake result configured"))
        }
    }

    struct Fixture {
        app: Router,
        state: AppState,
        dir: std::path::PathBuf,
    }

    fn subject(role: &str, scopes: Vec<String>) -> AuthSubject {
        AuthSubject {
            user_id: Uuid::new_v4(),
            role: role.to_owned(),
            tenant_id: None,
            scopes,
            auth_method: "cookie-session".to_owned(),
        }
    }

    async fn fixture(dispatcher: Arc<dyn DiagDispatcher>, subj: &AuthSubject) -> (Fixture, String) {
        let dir = std::env::temp_dir().join(format!("relvo-diagreach-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db = connect_sqlite(&format!("sqlite://{}", dir.join("panel.db").display()))
            .await
            .expect("connect");
        Migrator::up(&db, None).await.expect("migrate");
        // `session.user_id` FKs to `user.id` (m0003): seed the row.
        crate::entity::user::ActiveModel {
            id: sea_orm::Set(subj.user_id),
            email: sea_orm::Set(format!("{}@example.test", subj.user_id)),
            password_hash: sea_orm::Set("test-only-not-a-credential".to_owned()),
            role: sea_orm::Set(subj.role.clone()),
            tg_chat_id: sea_orm::Set(String::new()),
            external_ref: sea_orm::Set(None),
            metadata: sea_orm::Set(None),
        }
        .insert(&db)
        .await
        .expect("seed user");
        let sessions = SessionStore::new(db.clone());
        let mut state = AppState::new(
            db,
            Arc::new(WebSessionAuthorizer),
            Arc::new(AllowExternal),
            Arc::new(NullBus),
            dir.join("secret").to_string_lossy().into_owned(),
        );
        state.session_store = Some(sessions.clone());
        let cookie = sessions.create(subj).await.expect("session").session_token;
        let state_clone = state.clone();
        let app = super::super::router(dispatcher).with_state(state);
        (
            Fixture {
                app,
                state: state_clone,
                dir,
            },
            cookie,
        )
    }

    fn probe_body(probe_id: Uuid) -> Value {
        json!({
            "probe_id": probe_id,
            "host": "Example.COM.",
            "port": 443,
            "timeout_ms": 2000,
        })
    }

    async fn post_probe(
        app: &Router,
        node_id: Uuid,
        cookie: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/nodes/{node_id}/diag-reachability"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={cookie}"));
        }
        let resp = app
            .clone()
            .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn canned_result(probe_id: Uuid) -> ReachabilityProbeResult {
        ReachabilityProbeResult {
            probe_id: probe_id.to_string(),
            reachable: true,
            latency_ms: 12.5,
            resolved_ip: "93.184.216.34".to_owned(),
            error_message: String::new(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn happy_path_result_passthrough_field_for_field() {
        let probe_id = Uuid::new_v4();
        let dispatcher = FakeDispatcher::returning(canned_result(probe_id));
        let subj = subject(ROLE_USER, scopes_for_role(ROLE_USER));
        let (fx, cookie) = fixture(dispatcher.clone(), &subj).await;
        let node_id = Uuid::new_v4();
        let (status, body) =
            post_probe(&fx.app, node_id, Some(&cookie), probe_body(probe_id)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let data = &body["data"];
        assert_eq!(data["probe_id"], probe_id.to_string());
        assert_eq!(data["reachable"], true);
        assert_eq!(data["latency_ms"], 12.5);
        assert_eq!(data["resolved_ip"], "93.184.216.34");
        assert_eq!(data["error_message"], "");
        let calls = dispatcher.calls.lock().await;
        assert_eq!(calls.len(), 1);
        let (seen_node, req, principal) = &calls[0];
        assert_eq!(*seen_node, node_id);
        assert_eq!(req.probe_id, probe_id.to_string());
        // Host forwarded verbatim (no normalize/lowercase on the panel).
        assert_eq!(req.host, "Example.COM.");
        assert_eq!(req.port, 443);
        assert_eq!(req.timeout_ms, 2000);
        assert_eq!(*principal, subj.user_id);
        drop(calls);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn agent_inband_failure_is_200_passthrough() {
        let probe_id = Uuid::new_v4();
        let mut result = canned_result(probe_id);
        result.reachable = false;
        result.resolved_ip = String::new();
        result.error_message = "port 25 is blocked by egress policy".to_owned();
        let dispatcher = FakeDispatcher::returning(result);
        let subj = subject(ROLE_USER, scopes_for_role(ROLE_USER));
        let (fx, cookie) = fixture(dispatcher, &subj).await;
        let (status, body) =
            post_probe(&fx.app, Uuid::new_v4(), Some(&cookie), probe_body(probe_id)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"]["reachable"], false);
        assert_eq!(
            body["data"]["error_message"],
            "port 25 is blocked by egress policy"
        );
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn no_session_is_401() {
        let dispatcher = FakeDispatcher::returning(canned_result(Uuid::new_v4()));
        let subj = subject(ROLE_USER, scopes_for_role(ROLE_USER));
        let (fx, _cookie) = fixture(dispatcher.clone(), &subj).await;
        let (status, body) =
            post_probe(&fx.app, Uuid::new_v4(), None, probe_body(Uuid::new_v4())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(dispatcher.calls.lock().await.is_empty());
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn missing_diag_run_scope_is_403_and_dispatcher_not_called() {
        let dispatcher = FakeDispatcher::returning(canned_result(Uuid::new_v4()));
        // speedtest:run only: must not satisfy diag:run.
        let subj = subject(ROLE_USER, vec!["speedtest:run".to_owned()]);
        let (fx, cookie) = fixture(dispatcher.clone(), &subj).await;
        let (status, body) = post_probe(
            &fx.app,
            Uuid::new_v4(),
            Some(&cookie),
            probe_body(Uuid::new_v4()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "FORBIDDEN");
        assert!(dispatcher.calls.lock().await.is_empty());
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn validation_rejects_bad_shapes_before_dispatch() {
        let probe_id = Uuid::new_v4();
        let dispatcher = FakeDispatcher::returning(canned_result(probe_id));
        let subj = subject(ROLE_USER, scopes_for_role(ROLE_USER));
        let (fx, cookie) = fixture(dispatcher.clone(), &subj).await;
        let good = probe_body(probe_id);
        let mut cases: Vec<Value> = Vec::new();
        let mut nil = good.clone();
        nil["probe_id"] = json!(Uuid::nil().to_string());
        cases.push(nil);
        for bad_host in ["", "  ", "bad host", "bad_host!", "a\u{1}b"] {
            let mut c = good.clone();
            c["host"] = json!(bad_host);
            cases.push(c);
        }
        for bad_port in [0, 65_536] {
            let mut c = good.clone();
            c["port"] = json!(bad_port);
            cases.push(c);
        }
        for bad_timeout in [0, 15_001] {
            let mut c = good.clone();
            c["timeout_ms"] = json!(bad_timeout);
            cases.push(c);
        }
        for case in cases {
            let (status, body) = post_probe(&fx.app, Uuid::new_v4(), Some(&cookie), case).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body["code"], "VALIDATION_FAILED", "{body}");
        }
        assert!(dispatcher.calls.lock().await.is_empty());
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn dispatcher_errors_propagate_status_and_code() {
        // Timeout mapping lives in the dispatcher (Conflict + reason);
        // the route must propagate it unchanged.
        let probe_id = Uuid::new_v4();
        let dispatcher =
            FakeDispatcher::failing(ErrorCode::Conflict, "agent did not reply in time");
        let subj = subject(ROLE_USER, scopes_for_role(ROLE_USER));
        let (fx, cookie) = fixture(dispatcher, &subj).await;
        let (status, body) =
            post_probe(&fx.app, Uuid::new_v4(), Some(&cookie), probe_body(probe_id)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "CONFLICT");
        let _ = std::fs::remove_dir_all(&fx.dir);

        let dispatcher =
            FakeDispatcher::failing(ErrorCode::RateLimited, "too many probes in flight");
        let (fx, cookie) = fixture(dispatcher, &subj).await;
        let (status, body) =
            post_probe(&fx.app, Uuid::new_v4(), Some(&cookie), probe_body(probe_id)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["code"], "RATE_LIMITED");
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn missing_dispatcher_extension_is_500_not_panic() {
        let subj = subject(ROLE_USER, scopes_for_role(ROLE_USER));
        let dispatcher = FakeDispatcher::returning(canned_result(Uuid::new_v4()));
        let (fx, cookie) = fixture(dispatcher, &subj).await;
        // Rebuild the same route without the Extension layer.
        let bare = Router::new()
            .route(
                "/api/v1/nodes/{node_id}/diag-reachability",
                axum::routing::post(super::super::probe_reachability),
            )
            .with_state(fx.state.clone());
        let (status, body) = post_probe(
            &bare,
            Uuid::new_v4(),
            Some(&cookie),
            probe_body(Uuid::new_v4()),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn await_result_timeout_maps_to_conflict_reason_timeout() {
        let (_tx, mut rx) = mpsc::channel::<ControlEnvelope>(1);
        let err = await_probe_result(&mut rx, Duration::from_millis(20), "probe-1")
            .await
            .expect_err("timeout expected");
        assert_eq!(err.code, ErrorCode::Conflict);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("timeout")
        );
    }

    #[tokio::test]
    async fn await_result_mismatched_probe_id_is_conflict() {
        let (tx, mut rx) = mpsc::channel::<ControlEnvelope>(1);
        tx.send(ControlEnvelope {
            msg_id: "m1".to_owned(),
            sent_at_unix: 0,
            correlation_id: "other".to_owned(),
            reply_to: "m0".to_owned(),
            payload: Some(Payload::ReachabilityProbeResult(ReachabilityProbeResult {
                probe_id: "other".to_owned(),
                reachable: true,
                latency_ms: 1.0,
                resolved_ip: String::new(),
                error_message: String::new(),
                ..Default::default()
            })),
            pro_extensions: std::collections::HashMap::new(),
        })
        .await
        .expect("send");
        let err = await_probe_result(&mut rx, Duration::from_secs(1), "probe-1")
            .await
            .expect_err("mismatch expected");
        assert_eq!(err.code, ErrorCode::Conflict);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("probe_mismatch")
        );
    }

    #[tokio::test]
    async fn cross_node_reply_is_dropped_by_pending_deliver() {
        let registry = PendingRegistry::new(32, 8, Duration::from_secs(60));
        let owner = Uuid::new_v4();
        let impostor = Uuid::new_v4();
        let mut rx = registry
            .register(owner, "probe-1", "msg-1")
            .expect("register");
        let reply = ControlEnvelope {
            msg_id: "reply-1".to_owned(),
            sent_at_unix: 0,
            correlation_id: "probe-1".to_owned(),
            reply_to: "msg-1".to_owned(),
            payload: Some(Payload::ReachabilityProbeResult(ReachabilityProbeResult {
                probe_id: "probe-1".to_owned(),
                reachable: true,
                latency_ms: 1.0,
                resolved_ip: String::new(),
                error_message: String::new(),
                ..Default::default()
            })),
            pro_extensions: std::collections::HashMap::new(),
        };
        // Same correlation from a different (authenticated) node: dropped.
        assert!(!registry.deliver(impostor, &reply, "probe-1", None));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), rx.recv())
                .await
                .is_err(),
            "nothing must reach the owning waiter"
        );
        // Owning node: delivered.
        assert!(registry.deliver(owner, &reply, "probe-1", None));
        let got = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("reply in time")
            .expect("reply present");
        assert_eq!(got.msg_id, "reply-1");
    }

    #[test]
    fn inflight_limiter_enforces_global_and_per_subject_caps() {
        let limiter = Arc::new(DiagInflightLimiter::new(2, 4));
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        let p1 = limiter.try_acquire(a).expect("first");
        let p2 = limiter.try_acquire(b).expect("second");
        let err = limiter
            .try_acquire(c)
            .err()
            .expect("global cap must reject");
        assert_eq!(err.code, ErrorCode::RateLimited);
        drop(p1);
        let p3 = limiter.try_acquire(c).expect("slot freed on drop");
        drop(p2);
        drop(p3);

        let limiter = Arc::new(DiagInflightLimiter::new(32, 2));
        let _p1 = limiter.try_acquire(a).expect("first");
        let _p2 = limiter.try_acquire(a).expect("second");
        let err = limiter
            .try_acquire(a)
            .err()
            .expect("per-subject cap must reject");
        assert_eq!(err.code, ErrorCode::RateLimited);
        // Other subjects unaffected by a's cap.
        let _p3 = limiter.try_acquire(b).expect("other subject ok");
    }

    // ---- HubDiagDispatcher integration (real Hub, fake agent) ----

    struct NoKeys;
    #[async_trait::async_trait]
    impl NodeKeySource for NoKeys {
        async fn node_key(&self, _node_id: Uuid) -> Result<Option<VerifyingKey>, ApiError> {
            Ok(None)
        }
    }

    struct NoSnapshots;
    #[async_trait::async_trait]
    impl SnapshotSource for NoSnapshots {
        async fn preview(&self, _node_id: Uuid) -> Result<NodeSnapshot, ApiError> {
            Err(ApiError::internal("unused in diag_reach tests"))
        }
        async fn nodes_for_route(&self, _route_id: Uuid) -> Result<Vec<Uuid>, ApiError> {
            Ok(Vec::new())
        }
    }

    struct NoStatuses;
    #[async_trait::async_trait]
    impl RouteStatusSink for NoStatuses {
        async fn upsert(&self, _upsert: &RouteStatusUpsert) -> Result<(), ApiError> {
            Ok(())
        }
    }

    struct NoTraffic;
    #[async_trait::async_trait]
    impl TrafficSink for NoTraffic {
        async fn ingest(
            &self,
            _authed_node: Uuid,
            _report: &relvo_proto::v1::TrafficBatchReport,
        ) -> Result<TrafficBatchAck, ApiError> {
            Ok(TrafficBatchAck::default())
        }
    }

    struct NoCrl;
    impl CrlSource for NoCrl {
        fn current(&self) -> Result<(u64, relvo_proto::v1::CrlUpdate), ApiError> {
            Err(ApiError::internal("unused in diag_reach tests"))
        }
    }

    struct NoCerts;
    #[async_trait::async_trait]
    impl CertRenewer for NoCerts {
        async fn renew(
            &self,
            _authed_node: Uuid,
            _request: &CertRenewRequest,
        ) -> Result<CertRenewResponse, ApiError> {
            Err(ApiError::internal("unused in diag_reach tests"))
        }
    }

    struct NoHints;
    #[async_trait::async_trait]
    impl HintSource for NoHints {
        async fn user_for_route(&self, _route_id: Uuid) -> Result<Option<String>, ApiError> {
            Ok(None)
        }
    }

    fn test_hub(pending_ttl: Duration) -> Arc<Hub> {
        Hub::new(HubDeps {
            cluster_epoch: "diag-reach-test".to_owned(),
            event_bus: Arc::new(NullBus),
            keys: Arc::new(NoKeys),
            snapshots: Arc::new(NoSnapshots),
            statuses: Arc::new(NoStatuses),
            traffic: Arc::new(NoTraffic),
            crl: Arc::new(NoCrl),
            certs: Arc::new(NoCerts),
            hints: Arc::new(NoHints),
            signer: Arc::new(Ed25519Signer::new(generate_keypair().expect("panel key"))),
            nonce_cache: Arc::new(NonceCache::new(16)),
            limits: HubLimits {
                pending_ttl,
                ..HubLimits::default()
            },
            hub_registry: None,
        })
    }

    fn probe_request(probe_id: Uuid, port: u32) -> ReachabilityProbeRequest {
        ReachabilityProbeRequest {
            probe_id: probe_id.to_string(),
            host: "example.test".to_owned(),
            port,
            timeout_ms: 2_000,
        }
    }

    #[test]
    fn reply_wait_is_capped_by_pending_ttl() {
        assert_eq!(
            reply_wait(15_000, Duration::from_secs(15)),
            Duration::from_secs(15)
        );
        assert_eq!(
            reply_wait(2_000, Duration::from_secs(60)),
            Duration::from_secs(7)
        );
        assert_eq!(
            reply_wait(15_000, Duration::from_secs(60)),
            Duration::from_secs(20)
        );
    }

    #[tokio::test]
    async fn offline_node_probe_is_404_and_leaks_no_registration() {
        let hub = test_hub(Duration::from_secs(60));
        let dispatcher = HubDiagDispatcher::new(hub.clone());
        let node_id = Uuid::new_v4();
        for _ in 0..3 {
            let err = dispatcher
                .probe(
                    node_id,
                    probe_request(Uuid::new_v4(), 443),
                    Uuid::new_v4().into(),
                )
                .await
                .expect_err("offline node must 404");
            assert_eq!(err.code, ErrorCode::NotFound);
            assert_eq!(hub.pending().len(), 0);
            assert!(pending_counts(hub.pending()).is_empty());
        }
    }

    #[tokio::test]
    async fn send_failure_rolls_back_pending_registration() {
        let hub = test_hub(Duration::from_secs(60));
        let node_id = Uuid::new_v4();
        // Slot whose channel is already closed: send fails after
        // registration (disconnect race), entry must be rolled back.
        let (tx, rx) = mpsc::channel::<ControlEnvelope>(1);
        drop(rx);
        let _close_rx = hub.open_slot(node_id, tx, uuid::Uuid::new_v4());
        let err = hub
            .dispatch_with_pending(
                node_id,
                Payload::ReachabilityProbeRequest(probe_request(Uuid::new_v4(), 443)),
                "corr-rollback",
            )
            .expect_err("closed slot must fail");
        assert_eq!(err.code, ErrorCode::NotFound);
        assert_eq!(hub.pending().len(), 0);
        // Per-node counter rolled back to zero (key may remain).
        assert!(pending_counts(hub.pending()).values().all(|&c| c == 0));
    }

    #[tokio::test]
    async fn concurrent_probes_same_probe_id_complete_independently() {
        let hub = test_hub(Duration::from_secs(60));
        let node_id = Uuid::new_v4();
        let (tx, mut rx) = mpsc::channel::<ControlEnvelope>(8);
        let _close_rx = hub.open_slot(node_id, tx, uuid::Uuid::new_v4());
        // Fake agent: answers each payload-28 with latency_ms = port,
        // after a delay so both probes are in flight together.
        let agent_hub = hub.clone();
        let agent = tokio::spawn(async move {
            while let Some(envelope) = rx.recv().await {
                let Payload::ReachabilityProbeRequest(req) =
                    envelope.payload.clone().expect("probe request")
                else {
                    continue;
                };
                tokio::time::sleep(Duration::from_millis(50)).await;
                let reply = reply_envelope(
                    &envelope,
                    Payload::ReachabilityProbeResult(ReachabilityProbeResult {
                        probe_id: req.probe_id.clone(),
                        reachable: true,
                        latency_ms: f64::from(req.port),
                        resolved_ip: String::new(),
                        error_message: String::new(),
                        ..Default::default()
                    }),
                );
                assert!(
                    agent_hub
                        .pending()
                        .deliver(node_id, &reply, &req.probe_id, None),
                    "the matching in-flight probe receives its own reply"
                );
            }
        });
        let dispatcher = HubDiagDispatcher::new(hub.clone());
        let shared_probe_id = Uuid::new_v4();
        let principal = Uuid::new_v4();
        let (first, second) = tokio::join!(
            dispatcher.probe(
                node_id,
                probe_request(shared_probe_id, 1111),
                principal.into()
            ),
            dispatcher.probe(
                node_id,
                probe_request(shared_probe_id, 2222),
                principal.into()
            ),
        );
        let first = first.expect("first probe completes");
        let second = second.expect("second probe completes");
        assert_eq!(first.latency_ms, 1111.0);
        assert_eq!(second.latency_ms, 2222.0);
        assert_eq!(first.probe_id, shared_probe_id.to_string());
        assert_eq!(second.probe_id, shared_probe_id.to_string());
        agent.abort();
        // Delivered entries are held by the registry until TTL
        // expiry (landed semantics); both waiters completed above.
    }

    #[tokio::test]
    async fn host_253_chars_with_trailing_dot_passes_shape() {
        let probe_id = Uuid::new_v4();
        let dispatcher = FakeDispatcher::returning(canned_result(probe_id));
        let subj = subject(ROLE_USER, scopes_for_role(ROLE_USER));
        let (fx, cookie) = fixture(dispatcher.clone(), &subj).await;
        // 253-char DNS name (63+1+63+1+63+1+61) + trailing root dot:
        // valid_target_host strips the dot before its 253 bound.
        let host = format!(
            "{}.{}.{}.{}.",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(host.len(), 254);
        let mut body = probe_body(probe_id);
        body["host"] = json!(host);
        let (status, resp) = post_probe(&fx.app, Uuid::new_v4(), Some(&cookie), body).await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        let calls = dispatcher.calls.lock().await;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1.host.len(), 254);
        drop(calls);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }
}
