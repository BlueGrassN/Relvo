// The whole file is one gated module so the gate's production
// scanner excludes test-only code (mirrors diag_reach/tests.rs).
// Declared from the parent as `#[cfg(test)] mod tests;`.
#[cfg(test)]
mod inline_tests {
    //! Route tests: oneshot only, fake dispatcher seam + real
    //! session store, mirroring `diag_reach` tests.

    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use relvo_proto::v1::control_envelope::Payload;
    use relvo_proto::v1::{
        ControlEnvelope, DiagProgressEvent, DiagSegmentResult, DiagStage as ProtoStage,
        RingLogEntry, RingLogSnapshot,
    };
    use sea_orm::ActiveModelTrait;
    use sea_orm_migration::MigratorTrait;
    use serde_json::{Value, json};
    use tokio::sync::{Mutex, mpsc};
    use tower::ServiceExt;
    use uuid::Uuid;

    use super::super::*;
    use crate::error::ErrorCode;
    use crate::hub::signer::Ed25519Signer;
    use crate::hub::{Hub, HubDeps, HubLimits, reply_envelope};
    use crate::migration::Migrator;
    use crate::routes::auth::csrf::SESSION_COOKIE_NAME;
    use crate::services::auth::SessionStore;
    use crate::services::auth::policy::{ROLE_USER, WebSessionAuthorizer, scopes_for_role};
    use crate::state::{AppState, connect_sqlite};
    use crate::traits::{
        AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential, PanelEvent,
    };
    use relvo_crypto::ed25519::{NonceCache, VerifyingKey, generate_keypair};

    use crate::hub::seams::{
        CertRenewer, CrlSource, HintSource, NodeKeySource, NodeSnapshot, RouteStatusSink,
        RouteStatusUpsert, SnapshotSource, TrafficSink,
    };
    use relvo_proto::v1::{CertRenewRequest, CertRenewResponse, TrafficBatchReport};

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

    struct TestBus(tokio::sync::broadcast::Sender<PanelEvent>);
    impl TestBus {
        fn new() -> Self {
            Self(tokio::sync::broadcast::channel(8).0)
        }
    }
    #[async_trait::async_trait]
    impl EventBus for TestBus {
        async fn publish(&self, event: PanelEvent) -> Result<(), ApiError> {
            let _ = self.0.send(event);
            Ok(())
        }
        fn subscribe(&self) -> tokio::sync::broadcast::Receiver<PanelEvent> {
            self.0.subscribe()
        }
    }

    #[derive(Default)]
    struct FakeTaskDispatcher {
        segment_calls: Arc<Mutex<Vec<(Uuid, DiagTaskRequest, Uuid)>>>,
        throughput_calls: Arc<Mutex<Vec<(Uuid, DiagThroughputRequest, Uuid)>>>,
        ring_calls: Arc<Mutex<Vec<(Uuid, RingLogRequest, Uuid)>>>,
        segment_result: Option<DiagProgressEvent>,
        throughput_result: Option<DiagProgressEvent>,
        ring_result: Option<RingLogSnapshot>,
        timeout_ring: bool,
    }

    #[async_trait::async_trait]
    impl DiagTaskDispatcher for FakeTaskDispatcher {
        async fn segment(
            &self,
            node_id: Uuid,
            req: DiagTaskRequest,
            principal: DiagViewer,
        ) -> Result<DiagProgressEvent, ApiError> {
            self.segment_calls
                .lock()
                .await
                .push((node_id, req, principal.user_id));
            Ok(self
                .segment_result
                .clone()
                .expect("segment result configured"))
        }
        async fn throughput(
            &self,
            node_id: Uuid,
            req: DiagThroughputRequest,
            principal: DiagViewer,
        ) -> Result<DiagProgressEvent, ApiError> {
            self.throughput_calls
                .lock()
                .await
                .push((node_id, req, principal.user_id));
            Ok(self
                .throughput_result
                .clone()
                .expect("throughput result configured"))
        }
        async fn ring_log(
            &self,
            node_id: Uuid,
            req: RingLogRequest,
            principal: Uuid,
        ) -> Result<RingLogSnapshot, ApiError> {
            self.ring_calls.lock().await.push((node_id, req, principal));
            if self.timeout_ring {
                return Err(conflict("timeout", "agent did not reply in time"));
            }
            Ok(self.ring_result.clone().expect("ring result configured"))
        }
    }

    struct Fixture {
        app: Router,
        dir: std::path::PathBuf,
        subject: AuthSubject,
    }

    fn subject(role: &str) -> AuthSubject {
        AuthSubject {
            user_id: Uuid::new_v4(),
            role: role.to_owned(),
            tenant_id: None,
            scopes: scopes_for_role(role),
            auth_method: "cookie-session".to_owned(),
        }
    }

    async fn fixture(dispatcher: Arc<dyn DiagTaskDispatcher>) -> (Fixture, String) {
        fixture_for(dispatcher, ROLE_USER).await
    }

    async fn fixture_for(dispatcher: Arc<dyn DiagTaskDispatcher>, role: &str) -> (Fixture, String) {
        let subj = subject(role);
        let dir = std::env::temp_dir().join(format!("relvo-diag-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db = connect_sqlite(&format!("sqlite://{}", dir.join("panel.db").display()))
            .await
            .expect("connect");
        Migrator::up(&db, None).await.expect("migrate");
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
            Arc::new(TestBus::new()),
            dir.join("secret").to_string_lossy().into_owned(),
        );
        state.session_store = Some(sessions.clone());
        let cookie = sessions.create(&subj).await.expect("session").session_token;
        let app = super::super::router(dispatcher).with_state(state);
        (
            Fixture {
                app,
                dir,
                subject: subj,
            },
            cookie,
        )
    }

    async fn send(
        app: &Router,
        method: &str,
        uri: String,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={cookie}"));
        }
        let payload = match &body {
            Some(_) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.expect("present").to_string())
            }
            None => Body::empty(),
        };
        let resp = app
            .clone()
            .oneshot(builder.body(payload).expect("request"))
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

    fn completed_segment(task_id: Uuid) -> DiagProgressEvent {
        DiagProgressEvent {
            task_id: task_id.to_string(),
            seq: 2,
            completed: true,
            throughput_mbps: 0.0,
            segments: vec![DiagSegmentResult {
                hop_index: 0,
                from_node_id: Uuid::new_v4().to_string(),
                to_label: "hop-a".to_owned(),
                latency_ms: 3.5,
                packet_loss_pct: 0.0,
                reachable: true,
                error_message: String::new(),
                ..Default::default()
            }],
            error: None,
            stage_state: i32::from(ProtoStage::Completed),
        }
    }

    #[tokio::test]
    async fn segment_route_happy_path_and_shape_validation() {
        let task_id = Uuid::new_v4();
        let node_id = Uuid::new_v4();
        let dispatcher = Arc::new(FakeTaskDispatcher {
            segment_result: Some(completed_segment(task_id)),
            ..Default::default()
        });
        let (fx, cookie) = fixture(dispatcher.clone()).await;
        let body = json!({
            "task_id": task_id,
            "rule_id": Uuid::new_v4(),
            "target_host": "example.com",
            "target_port": 443,
            "probe_count": 3,
            "timeout_ms": 1000,
            "include_hops": true,
        });
        let uri = format!("/api/v1/nodes/{node_id}/diag-segment");
        let (status, resp) = send(
            &fx.app,
            "POST",
            uri.clone(),
            Some(&cookie),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(resp["data"]["task_id"], task_id.to_string());
        assert_eq!(resp["data"]["completed"], true);
        assert_eq!(resp["data"]["segments"][0]["reachable"], true);
        assert_eq!(resp["data"]["stage_state"], "completed");
        let calls = dispatcher.segment_calls.lock().await;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, node_id);
        assert_eq!(calls[0].1.target_host, "example.com");
        assert_eq!(calls[0].2, fx.subject.user_id);
        drop(calls);
        // probe_count above the agent bound → 400 field probe_count.
        let mut bad = body.clone();
        bad["probe_count"] = json!(9);
        let (status, resp) = send(&fx.app, "POST", uri.clone(), Some(&cookie), Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
        assert_eq!(resp["params"]["field"], "probe_count");
        // Unauthenticated → 401.
        let (status, _) = send(&fx.app, "POST", uri, None, Some(body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn throughput_route_decodes_credential_and_validates_streams() {
        let task_id = Uuid::new_v4();
        let node_id = Uuid::new_v4();
        let mut done = completed_segment(task_id);
        done.throughput_mbps = 42.5;
        let dispatcher = Arc::new(FakeTaskDispatcher {
            throughput_result: Some(done),
            ..Default::default()
        });
        let (fx, cookie) = fixture_for(
            dispatcher.clone(),
            crate::services::auth::policy::ROLE_SUPER_ADMIN,
        )
        .await;
        // The response DTO never serializes the credential back.
        let body = json!({
            "task_id": task_id,
            "target_node_id": Uuid::new_v4(),
            "endpoint": "hop.example:9000",
            "scheme": "tls",
            "duration_secs": 5,
            "streams": 1,
            "tunnel_credential": "aabbcc",
        });
        let uri = format!("/api/v1/nodes/{node_id}/diag-throughput");
        let (reader, session) = fixture(dispatcher.clone()).await;
        let (status, _) = send(
            &reader.app,
            "POST",
            uri.clone(),
            Some(&session),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(dispatcher.throughput_calls.lock().await.is_empty());
        let (status, resp) = send(
            &fx.app,
            "POST",
            uri.clone(),
            Some(&cookie),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(resp["data"]["throughput_mbps"], 42.5);
        let calls = dispatcher.throughput_calls.lock().await;
        assert_eq!(calls[0].1.tunnel_credential, vec![0xaa, 0xbb, 0xcc]);
        assert_eq!(calls[0].1.scheme, "tls");
        drop(calls);
        let mut bad = body;
        bad["streams"] = json!(2);
        let (status, resp) = send(&fx.app, "POST", uri, Some(&cookie), Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
        assert_eq!(resp["params"]["field"], "streams");
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn ring_log_route_delivers_and_maps_entries() {
        let node_id = Uuid::new_v4();
        let dispatcher = Arc::new(FakeTaskDispatcher {
            ring_result: Some(RingLogSnapshot {
                node_id: node_id.to_string(),
                entries: vec![
                    RingLogEntry {
                        timestamp_unix: 1_700_000_000,
                        target: "relvo_agent".to_owned(),
                        message: "started".to_owned(),
                        log_level: i32::from(ProtoLogLevel::Info),
                    },
                    RingLogEntry {
                        timestamp_unix: 1_700_000_060,
                        target: "relvo_agent::conn".to_owned(),
                        message: "boom".to_owned(),
                        log_level: i32::from(ProtoLogLevel::Error),
                    },
                ],
            }),
            ..Default::default()
        });
        let (fx, cookie) = fixture(dispatcher.clone()).await;
        let uri = format!(
            "/api/v1/nodes/{node_id}/ring-log?max_entries=10&since_unix=100&min_level=warn"
        );
        let (status, resp) = send(&fx.app, "GET", uri, Some(&cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert_eq!(resp["data"]["node_id"], node_id.to_string());
        assert_eq!(
            resp["data"]["entries"].as_array().expect("entries").len(),
            2
        );
        assert_eq!(resp["data"]["entries"][0]["level"], "info");
        assert_eq!(resp["data"]["entries"][1]["level"], "error");
        assert_eq!(
            resp["data"]["entries"][0]["timestamp"],
            "2023-11-14T22:13:20Z"
        );
        let calls = dispatcher.ring_calls.lock().await;
        assert_eq!(calls[0].1.max_entries, 10);
        assert_eq!(calls[0].1.since_unix, Some(100));
        assert_eq!(calls[0].1.min_level, i32::from(ProtoLogLevel::Warn));
        drop(calls);
        // Query validation: bogus level / oversized page → 400.
        let uri = format!("/api/v1/nodes/{node_id}/ring-log?min_level=bogus");
        let (status, _) = send(&fx.app, "GET", uri, Some(&cookie), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let uri = format!("/api/v1/nodes/{node_id}/ring-log?max_entries=1001");
        let (status, _) = send(&fx.app, "GET", uri, Some(&cookie), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[tokio::test]
    async fn ring_log_timeout_maps_to_conflict_reason_timeout() {
        let node_id = Uuid::new_v4();
        let dispatcher = Arc::new(FakeTaskDispatcher {
            timeout_ring: true,
            ..Default::default()
        });
        let (fx, cookie) = fixture(dispatcher).await;
        let uri = format!("/api/v1/nodes/{node_id}/ring-log");
        let (status, resp) = send(&fx.app, "GET", uri, Some(&cookie), None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{resp}");
        assert_eq!(resp["code"], "CONFLICT");
        assert_eq!(resp["params"]["reason"], "timeout");
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    // ---- HubDiagTaskDispatcher against a real Hub + fake agent -----

    struct NoKeys;
    #[async_trait::async_trait]
    impl NodeKeySource for NoKeys {
        async fn node_key(&self, _n: Uuid) -> Result<Option<VerifyingKey>, ApiError> {
            Ok(None)
        }
    }
    struct NoSnapshots;
    #[async_trait::async_trait]
    impl SnapshotSource for NoSnapshots {
        async fn preview(&self, _n: Uuid) -> Result<NodeSnapshot, ApiError> {
            Err(ApiError::internal("unused"))
        }
        async fn nodes_for_route(&self, _r: Uuid) -> Result<Vec<Uuid>, ApiError> {
            Ok(Vec::new())
        }
    }
    struct NoStatuses;
    #[async_trait::async_trait]
    impl RouteStatusSink for NoStatuses {
        async fn upsert(&self, _u: &RouteStatusUpsert) -> Result<(), ApiError> {
            Ok(())
        }
    }
    struct NoTraffic;
    #[async_trait::async_trait]
    impl TrafficSink for NoTraffic {
        async fn ingest(
            &self,
            _n: Uuid,
            _r: &TrafficBatchReport,
        ) -> Result<relvo_proto::v1::TrafficBatchAck, ApiError> {
            Ok(relvo_proto::v1::TrafficBatchAck::default())
        }
    }
    struct NoCrl;
    impl CrlSource for NoCrl {
        fn current(&self) -> Result<(u64, relvo_proto::v1::CrlUpdate), ApiError> {
            Err(ApiError::internal("unused"))
        }
    }
    struct NoCerts;
    #[async_trait::async_trait]
    impl CertRenewer for NoCerts {
        async fn renew(
            &self,
            _n: Uuid,
            _r: &CertRenewRequest,
        ) -> Result<CertRenewResponse, ApiError> {
            Err(ApiError::internal("unused"))
        }
    }
    struct NoHints;
    #[async_trait::async_trait]
    impl HintSource for NoHints {
        async fn user_for_route(&self, _r: Uuid) -> Result<Option<String>, ApiError> {
            Ok(None)
        }
    }

    fn test_hub(pending_ttl: Duration) -> Arc<Hub> {
        Hub::new(HubDeps {
            cluster_epoch: "diag-test".to_owned(),
            event_bus: Arc::new(TestBus::new()),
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

    #[tokio::test]
    async fn hub_segment_awaits_terminal_progress_event() {
        let hub = test_hub(Duration::from_secs(60));
        let node_id = Uuid::new_v4();
        let (tx, mut rx) = mpsc::channel::<ControlEnvelope>(8);
        let _close_rx = hub.open_slot(node_id, tx);
        let task_id = Uuid::new_v4().to_string();
        let agent_task_id = task_id.clone();
        let agent_hub = hub.clone();
        let viewer = DiagViewer {
            user_id: Uuid::new_v4(),
            workspace_id: Some(Uuid::new_v4()),
        };
        let mut web = hub.event_bus.subscribe();
        let agent = tokio::spawn(async move {
            let task_id = agent_task_id;
            while let Some(envelope) = rx.recv().await {
                let Payload::DiagTaskRequest(_req) = envelope.payload.clone().expect("request")
                else {
                    continue;
                };
                let started = reply_envelope(
                    &envelope,
                    Payload::DiagProgressEvent(DiagProgressEvent {
                        task_id: task_id.clone(),
                        seq: 0,
                        completed: false,
                        throughput_mbps: 0.0,
                        segments: vec![],
                        error: None,
                        stage_state: i32::from(ProtoStage::Started),
                    }),
                );
                assert!(
                    agent_hub
                        .pending()
                        .deliver(node_id, &started, &task_id, Some(0)),
                    "registered waiter accepts the started event"
                );
                let done = reply_envelope(
                    &envelope,
                    Payload::DiagProgressEvent(DiagProgressEvent {
                        task_id: task_id.clone(),
                        seq: 1,
                        completed: true,
                        throughput_mbps: 0.0,
                        segments: vec![DiagSegmentResult {
                            hop_index: 0,
                            from_node_id: node_id.to_string(),
                            to_label: "hop".to_owned(),
                            latency_ms: 1.0,
                            packet_loss_pct: 0.0,
                            reachable: true,
                            error_message: String::new(),
                            ..Default::default()
                        }],
                        error: None,
                        stage_state: i32::from(ProtoStage::Completed),
                    }),
                );
                if let Some(Payload::DiagProgressEvent(progress)) = done.payload.as_ref() {
                    crate::hub::handlers::handle_diag_progress(
                        &agent_hub, node_id, &done, progress,
                    )
                    .await;
                }
            }
        });
        let dispatcher = HubDiagTaskDispatcher::new(hub.clone());
        let event = dispatcher
            .segment(
                node_id,
                DiagTaskRequest {
                    task_id: task_id.clone(),
                    rule_id: Uuid::new_v4().to_string(),
                    target_host: "example.com".to_owned(),
                    target_port: 443,
                    probe_count: 1,
                    timeout_ms: 1000,
                    include_hops: true,
                },
                viewer,
            )
            .await
            .expect("segment completes");
        assert!(event.completed);
        assert_eq!(event.segments.len(), 1);
        let published = tokio::time::timeout(Duration::from_secs(1), web.recv())
            .await
            .expect("web publish")
            .expect("event");
        assert!(crate::hub::web::diag_viewer(&published) == Some(viewer));
        let projection = crate::hub::web::project(&published, 1);
        assert_eq!(projection.payload["task_id"], task_id);
        assert!(projection.payload.get("_relvo_web_viewer").is_none());
        agent.abort();
    }

    #[tokio::test]
    async fn hub_ring_log_times_out_and_offline_throughput_404s() {
        let hub = test_hub(Duration::from_millis(60));
        let node_id = Uuid::new_v4();
        let (tx, _rx) = mpsc::channel::<ControlEnvelope>(4);
        let _close_rx = hub.open_slot(node_id, tx);
        let dispatcher = HubDiagTaskDispatcher::new(hub.clone());
        // Connected but silent agent: ring-log wait expires.
        let err = dispatcher
            .ring_log(
                node_id,
                RingLogRequest {
                    node_id: node_id.to_string(),
                    max_entries: 0,
                    since_unix: None,
                    min_level: 0,
                },
                Uuid::new_v4(),
            )
            .await
            .expect_err("timeout expected");
        assert_eq!(err.code, ErrorCode::Conflict);
        assert_eq!(
            err.params.get("reason").map(String::as_str),
            Some("timeout")
        );
        // Offline node: throughput fails 404 before registration.
        let err = dispatcher
            .throughput(
                Uuid::new_v4(),
                DiagThroughputRequest {
                    task_id: Uuid::new_v4().to_string(),
                    ..Default::default()
                },
                Uuid::new_v4().into(),
            )
            .await
            .expect_err("offline must 404");
        assert_eq!(err.code, ErrorCode::NotFound);
    }
}
