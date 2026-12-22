//! Encrypted scheduler output is captured as binary HTTP bodies, not replayed
//! from the scheduler's file. A different master and DB are used per delivery.
use super::*;
use axum::{
    Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{HeaderMap, Method, Uri},
};
use common::query_i64;
use relvo_panel_core::{
    backup::{
        ActivationOutcome, BackupService, activate_pending_restore,
        s3::S3Config,
        scheduler::{BackupScheduler, SchedulerConfig},
        tg::TgConfig,
        webdav::WebdavConfig,
    },
    migration::{Migrator, Schema},
    services::ca::CaService,
};

const PASS: &[u8] = b"ephemeral CA test archive";

fn attachment(headers: &HeaderMap, body: &Bytes) -> Vec<u8> {
    let kind = headers["content-type"].to_str().unwrap();
    let boundary = kind.strip_prefix("multipart/form-data; boundary=").unwrap();
    let mark = b"Content-Type: application/octet-stream\r\n\r\n";
    let start = body.windows(mark.len()).position(|x| x == mark).unwrap() + mark.len();
    assert!(String::from_utf8_lossy(&body[..start]).contains("name=\"document\""));
    let suffix = format!("\r\n--{boundary}--\r\n");
    body[start..]
        .strip_suffix(suffix.as_bytes())
        .unwrap()
        .to_vec()
}

impl Panel {
    async fn capture_archives(&self) -> Vec<Vec<u8>> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::channel(3);
        let app = Router::new()
            .fallback(
                move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
                    let tx = tx.clone();
                    async move {
                        let bytes = match method {
                            Method::POST => {
                                assert_eq!(uri.path(), "/botfixture/sendDocument");
                                attachment(&headers, &body)
                            }
                            Method::PUT => {
                                let auth = headers["authorization"].to_str().unwrap();
                                if uri.path().starts_with("/archive/") {
                                    assert!(auth.starts_with("AWS4-HMAC-SHA256 "));
                                    assert!(headers.contains_key("x-amz-content-sha256"));
                                } else {
                                    assert!(uri.path().starts_with("/dav/"));
                                    assert!(auth.starts_with("Basic "));
                                }
                                body.to_vec()
                            }
                            _ => panic!("unexpected method"),
                        };
                        tx.send(bytes).await.unwrap();
                        axum::Json(json!({"ok":true}))
                    }
                },
            )
            .layer(DefaultBodyLimit::max(16 * 1024 * 1024));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut telegram = TgConfig::new("fixture", "local");
        telegram.api_base = endpoint.clone();
        let s3 = S3Config::new(&endpoint, "archive", "fixture", "test-signing-input");
        let mut webdav = WebdavConfig::new(format!("{endpoint}/dav"), "test", "local");
        webdav.allow_http = true;
        let service = self.assembled.state.backup_service.clone().unwrap();
        let scheduler = BackupScheduler::new(
            service,
            SchedulerConfig::default(),
            self.dir.path.join("exports"),
            Some(telegram),
            Some(s3),
            Some(webdav),
        )
        .with_alerts(self.assembled.state.event_bus.clone());
        let report = scheduler.run_once(PASS).await.unwrap();
        assert_eq!(report.failed_sinks.len(), 0);
        assert_eq!(report.pushed, ["telegram", "s3", "webdav"]);
        let expected = std::fs::read(report.backup_path).unwrap();
        let mut payloads = Vec::new();
        for _ in 0..3 {
            let bytes = rx.try_recv().unwrap();
            assert!(bytes == expected, "remote delivery changed the archive");
            payloads.push(bytes);
        }
        server.abort();
        payloads
    }

    async fn activate(&self, archive: &[u8]) -> (TempDir, String) {
        let target = temp_dir("control-handover-restore");
        let secret = target.path.join("secrets");
        let stage = target.path.join("backup-stage");
        let db = common::migrated_db(&target.path).await;
        let service = BackupService::new(
            db.clone(),
            secret.clone(),
            stage.clone(),
            Schema::new(Migrator),
        );
        service.stage_restore(archive, PASS).await.unwrap();
        drop(service);
        db.close().await.unwrap();
        let ActivationOutcome::Swapped { new_epoch } = activate_pending_restore(
            &stage,
            &target.path.join("panel.db"),
            &secret,
            &Schema::new(Migrator),
        )
        .await
        .unwrap() else {
            panic!("no activation")
        };
        assert_ne!(new_epoch, self.ca().cluster_epoch());
        (target, new_epoch)
    }

    pub(super) async fn restore_to_new_master(&self, offsite: bool) -> (TempDir, String) {
        if !offsite {
            let service = self.assembled.state.backup_service.clone().unwrap();
            return self
                .activate(&service.export_bytes(PASS).await.unwrap().0)
                .await;
        }
        let mut activated = None;
        for archive in self.capture_archives().await {
            let (target, epoch) = self.activate(&archive).await;
            let db = common::migrated_db(&target.path).await;
            let ca = CaService::load_or_create(db.clone(), &target.path.join("secrets"), &epoch)
                .await
                .unwrap();
            assert_eq!(ca.ca_bundle_pem(), self.ca().ca_bundle_pem());
            assert_eq!(ca.panel_public_key_hex(), self.ca().panel_public_key_hex());
            let status = ca.rotation_status().await.unwrap();
            assert_eq!(
                status.waiting.len(),
                1,
                "require a fresh installation receipt"
            );
            for query in [
                "SELECT COUNT(*) AS v FROM node_group_member JOIN node ON node.id=node_group_member.node_id JOIN route ON route.ingress_group_id=node_group_member.group_id WHERE route.lifecycle_state='active'",
                "SELECT COUNT(*) AS v FROM grant_usage_period WHERE used_bytes=569 AND total_bytes=100000000",
                "SELECT COUNT(*) AS v FROM traffic_rollup WHERE billed_bytes=569 AND raw_in_bytes=420 AND raw_out_bytes=149",
            ] {
                assert_eq!(query_i64(&db, query, vec![]).await, 1);
            }
            drop(ca);
            db.close().await.unwrap();
            activated = Some((target, epoch));
        }
        activated.unwrap()
    }
}
