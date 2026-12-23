//! CA disaster recovery and import fixtures for six format classes.
//!
//! Disaster recovery: seed a source panel (DB rows + Root CA
//! material under its master key), export an encrypted backup,
//! then *destroy* the source (master-key secret dir and live
//! DB deleted) and restore onto a fresh secret dir + empty
//! DB purely from the backup bytes + passphrase via
//! `stage_restore` + `activate_pending_restore`. Assertions:
//! rows restored, CA panel pubkey + root cert identical to
//! the source, `cluster_epoch` rotated to a fresh identity
//! (agents bound to the previous epoch must re-authenticate and
//! resync because the hub checks epoch equality
//! in `hub/session.rs`), and a wrong passphrase is refused at
//! both validate and stage time.
//!
//! Imports cover realm, gost v3, generic JSON/CSV, text templates and
//! the documented FLVX, Aurora and Nyanpass structured subsets.
//! Unrecognized export schemas retain `IMPORT_UNSUPPORTED_FORMAT`.
#![allow(dead_code, clippy::too_many_lines)]

use std::path::{Path, PathBuf};

use relvo_panel_core::backup::{ActivationOutcome, BackupService, read_pending_restore};
use relvo_panel_core::dto::Protocol;
use relvo_panel_core::entity::{system_meta, workspace};
use relvo_panel_core::importer::{
    ImportContext, ImportFormat, ImportParseError, UNSUPPORTED_FORMAT_CODE, parse_import,
};
use relvo_panel_core::migration::{Migrator, Schema};
use relvo_panel_core::services::ca::CaService;
use relvo_panel_core::state::connect_sqlite;
use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, Set};
use sea_orm_migration::MigratorTrait as _;
use uuid::Uuid;

const PASS: &[u8] = b"m3-e2e25-disaster-recovery-passphrase";
const SOURCE_EPOCH: &str = "epoch-source-m3w3";
const TARGET_EPOCH: &str = "epoch-target-old-m3w3";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relvo-{tag}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

async fn migrated_db(
    path: &Path,
    secret_dir: &Path,
    epoch: &str,
    ws_name: &str,
) -> (DatabaseConnection, Uuid, std::sync::Arc<CaService>) {
    let db = connect_sqlite(&format!("sqlite://{}", path.display()))
        .await
        .expect("connect");
    Migrator::up(&db, None).await.expect("migrate");
    system_meta::ActiveModel {
        id: Set(1),
        cluster_epoch: Set(epoch.to_owned()),
        updated_at: Set(chrono::Utc::now()),
    }
    .insert(&db)
    .await
    .expect("seed system_meta");
    let ws_id = Uuid::new_v4();
    workspace::ActiveModel {
        id: Set(ws_id),
        kind: Set("personal".to_owned()),
        name: Set(ws_name.to_owned()),
        status: Set("active".to_owned()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(&db)
    .await
    .expect("seed workspace");
    let ca = CaService::load_or_create(db.clone(), secret_dir, epoch)
        .await
        .expect("ca load");
    (db, ws_id, ca)
}

async fn workspace_name(db: &DatabaseConnection, id: Uuid) -> Option<String> {
    workspace::Entity::find_by_id(id)
        .one(db)
        .await
        .expect("workspace query")
        .map(|row| row.name)
}

async fn system_epoch(db: &DatabaseConnection) -> String {
    system_meta::Entity::find_by_id(1)
        .one(db)
        .await
        .expect("meta query")
        .expect("meta row")
        .cluster_epoch
}

fn remove_db_sidecars(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut owned = path.as_os_str().to_owned();
        owned.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(owned));
    }
}

#[tokio::test]
async fn e2e25_disaster_recovery_from_encrypted_backup_only() {
    let dir = temp_dir("e2e25-disaster");
    // ---- source host: seed + export ----
    let secret_source = dir.join("secret-source");
    let source_db_path = dir.join("source.db");
    let (source_db, seed_ws, source_ca) =
        migrated_db(&source_db_path, &secret_source, SOURCE_EPOCH, "Seed WS").await;
    let source_panel_hex = source_ca.panel_public_key_hex();
    let source_cert_pem = source_ca.root_cert_pem();
    assert_eq!(source_ca.cluster_epoch(), SOURCE_EPOCH);
    let source_svc = BackupService::new(
        source_db.clone(),
        secret_source.clone(),
        dir.join("staging-source"),
        Schema::new(Migrator),
    );
    let (bytes, manifest) = source_svc.export_bytes(PASS).await.expect("export");
    assert_eq!(manifest.cluster_epoch, SOURCE_EPOCH);
    assert_eq!(manifest.system_meta_epoch.as_deref(), Some(SOURCE_EPOCH));
    source_db.close().await.expect("close source db");

    // ---- destroy the source host: master key + live DB gone ----
    std::fs::remove_dir_all(&secret_source).expect("destroy source master key dir");
    remove_db_sidecars(&source_db_path);
    assert!(!secret_source.exists(), "source secret dir must be gone");
    assert!(!source_db_path.exists(), "source live DB must be gone");

    // ---- fresh target: new secret dir + empty (migrated) DB ----
    let secret_target = dir.join("secrets-fresh");
    let live_db_path = dir.join("panel.db");
    let (live_conn, target_ws, _target_ca) =
        migrated_db(&live_db_path, &secret_target, TARGET_EPOCH, "Target Old WS").await;
    let staging_target = secret_target.join("backup-staging");
    let target_svc = BackupService::new(
        live_conn.clone(),
        secret_target.clone(),
        staging_target.clone(),
        Schema::new(Migrator),
    );

    // Wrong passphrase: refused at validate and at stage.
    let err = target_svc
        .validate_restore(&bytes, b"not the backup passphrase")
        .await
        .expect_err("wrong passphrase must fail validation");
    assert_ne!(err.to_string(), "");
    target_svc
        .stage_restore(&bytes, b"not the backup passphrase")
        .await
        .expect_err("wrong passphrase must fail staging");
    assert!(
        read_pending_restore(&staging_target)
            .expect("marker read")
            .is_none(),
        "failed stage must leave no pending marker"
    );

    // Correct passphrase stages; activation swaps at "boot".
    let stage = target_svc
        .stage_restore(&bytes, PASS)
        .await
        .expect("stage restore");
    assert_eq!(stage.validation.manifest.cluster_epoch, SOURCE_EPOCH);
    assert!(stage.validation.ca_verified);
    live_conn.close().await.expect("close live db");

    let outcome = relvo_panel_core::backup::activate_pending_restore(
        &staging_target,
        &live_db_path,
        &secret_target,
        &Schema::new(Migrator),
    )
    .await
    .expect("activate pending restore");
    let new_epoch = match outcome {
        ActivationOutcome::Swapped { new_epoch } => new_epoch,
        other => panic!("expected Swapped, got {other:?}"),
    };
    assert_ne!(new_epoch, SOURCE_EPOCH, "epoch must rotate on restore");
    assert_ne!(new_epoch, TARGET_EPOCH);
    assert!(
        read_pending_restore(&staging_target)
            .expect("marker read")
            .is_none(),
        "activation clears the marker"
    );

    // ---- restored live DB: rows, epoch lineage, CA material ----
    let db = connect_sqlite(&format!("sqlite://{}", live_db_path.display()))
        .await
        .expect("reopen restored db");
    assert_eq!(system_epoch(&db).await, new_epoch);
    assert_eq!(
        workspace_name(&db, seed_ws).await.as_deref(),
        Some("Seed WS"),
        "seeded row survives disaster recovery"
    );
    assert_eq!(
        workspace_name(&db, target_ws).await,
        None,
        "pre-restore target rows are replaced"
    );
    let ca = CaService::load_or_create(db.clone(), &secret_target, "")
        .await
        .expect("ca reload after activation");
    assert_eq!(ca.panel_public_key_hex(), source_panel_hex);
    assert_eq!(ca.root_cert_pem(), source_cert_pem);
    assert_eq!(ca.cluster_epoch(), new_epoch);
    db.close().await.expect("close restored db");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------- import fixtures ----------

fn ctx() -> ImportContext {
    ImportContext {
        workspace_id: Uuid::nil(),
        ingress_group_id: None,
        pinned_ingress_node_id: None,
        default_protocol: Protocol::Tcp,
        allow_private_lan: false,
    }
}

#[test]
fn e2e25_import_realm_fixture() {
    let doc = r#"
[[endpoints]]
listen = "0.0.0.0:5000"
remote = "1.1.1.1:443"

[[endpoints]]
listen = "127.0.0.2:4000"
remote = "www.google.com:443"
"#;
    let out = parse_import(ImportFormat::Realm, doc.as_bytes(), &ctx()).expect("realm parse");
    assert_eq!(out.format, ImportFormat::Realm);
    assert_eq!(out.report.accepted, 2);
    assert_eq!(out.report.rejected, 0);
    assert_eq!(out.items.len(), 2);
    assert_eq!(out.items[0].matcher_value, "5000");
    assert_eq!(out.items[0].listen_port_start, 5000);
    assert_eq!(out.items[0].listen_ip_override, None);
    assert_eq!(out.items[0].protocol, Protocol::Tcp);
    assert_eq!(out.items[0].targets.len(), 1);
    assert_eq!(out.items[0].targets[0].host, "1.1.1.1");
    assert_eq!(out.items[0].targets[0].port, 443);
    assert_eq!(out.items[1].matcher_value, "4000");
    assert_eq!(
        out.items[1].listen_ip_override.as_deref(),
        Some("127.0.0.2")
    );
    assert_eq!(out.items[1].targets[0].host, "www.google.com");
    assert_eq!(out.items[1].targets[0].port, 443);
}

#[test]
fn e2e25_import_gost_v3_fixture() {
    let doc = r#"
services:
  - name: web-tcp
    addr: ":8080"
    handler:
      type: tcp
    listener:
      type: tcp
    forwarder:
      nodes:
        - name: origin-1
          addr: "1.1.1.1:443"
  - name: dns-udp
    addr: "0.0.0.0:5353"
    listener:
      type: udp
    handler:
      type: udp
    forwarder:
      nodes:
        - name: resolver-1
          addr: "8.8.8.8:53"
"#;
    let out = parse_import(ImportFormat::GostV3, doc.as_bytes(), &ctx()).expect("gost parse");
    assert_eq!(out.format, ImportFormat::GostV3);
    assert_eq!(out.report.accepted, 2);
    assert_eq!(out.report.rejected, 0);
    assert_eq!(out.items[0].remark, "web-tcp");
    assert_eq!(out.items[0].protocol, Protocol::Tcp);
    assert_eq!(out.items[0].matcher_value, "8080");
    assert_eq!(out.items[0].targets[0].host, "1.1.1.1");
    assert_eq!(out.items[0].targets[0].port, 443);
    assert_eq!(out.items[1].remark, "dns-udp");
    assert_eq!(out.items[1].protocol, Protocol::Udp);
    assert_eq!(out.items[1].matcher_value, "5353");
    assert_eq!(out.items[1].targets[0].host, "8.8.8.8");
    assert_eq!(out.items[1].targets[0].port, 53);
}

#[test]
fn e2e25_import_generic_json_fixture() {
    let doc = r#"[
  {
    "name": "alpha",
    "listen_host": "0.0.0.0",
    "listen_port": 18080,
    "target_host": "example.com",
    "target_port": 443,
    "protocol": "tcp",
    "tags": ["edge", "web"],
    "bandwidth_down_bps": 1000000
  },
  {
    "name": "beta",
    "listen_port": "18081",
    "target_host": "8.8.8.8",
    "target_port": "53",
    "protocol": "udp",
    "traffic_limit_bytes": 1073741824
  }
]"#;
    let out = parse_import(ImportFormat::GenericJson, doc.as_bytes(), &ctx()).expect("json parse");
    assert_eq!(out.format, ImportFormat::GenericJson);
    assert_eq!(out.report.accepted, 2);
    assert_eq!(out.report.rejected, 0);
    assert_eq!(out.items[0].remark, "alpha");
    assert_eq!(out.items[0].protocol, Protocol::Tcp);
    assert_eq!(out.items[0].matcher_value, "18080");
    assert_eq!(out.items[0].targets[0].host, "example.com");
    assert_eq!(out.items[0].targets[0].port, 443);
    assert_eq!(out.items[0].tags, ["edge", "web"]);
    assert_eq!(out.items[0].bandwidth_down_bps, Some(1_000_000));
    assert_eq!(out.items[1].remark, "beta");
    assert_eq!(out.items[1].protocol, Protocol::Udp);
    assert_eq!(out.items[1].matcher_value, "18081");
    assert_eq!(out.items[1].targets[0].host, "8.8.8.8");
    assert_eq!(out.items[1].targets[0].port, 53);
    assert_eq!(out.items[1].traffic_limit_bytes, Some(1_073_741_824));
}

#[test]
fn e2e25_import_generic_csv_fixture() {
    let doc = "name,listen_host,listen_port,target_host,target_port,protocol,traffic_limit_bytes,bandwidth_up_bps,tags\n\
               csv-alpha,0.0.0.0,19080,example.com,443,tcp,,5000000,edge;web\n\
               csv-beta,,19081,1.1.1.1,853,tcp_udp,2048,,\n";
    let out = parse_import(ImportFormat::GenericCsv, doc.as_bytes(), &ctx()).expect("csv parse");
    assert_eq!(out.format, ImportFormat::GenericCsv);
    assert_eq!(out.report.accepted, 2);
    assert_eq!(out.report.rejected, 0);
    assert_eq!(out.items[0].remark, "csv-alpha");
    assert_eq!(out.items[0].protocol, Protocol::Tcp);
    assert_eq!(out.items[0].matcher_value, "19080");
    assert_eq!(out.items[0].targets[0].host, "example.com");
    assert_eq!(out.items[0].targets[0].port, 443);
    assert_eq!(out.items[0].bandwidth_up_bps, Some(5_000_000));
    assert_eq!(out.items[0].tags, ["edge", "web"]);
    assert_eq!(out.items[1].remark, "csv-beta");
    assert_eq!(out.items[1].protocol, Protocol::TcpUdp);
    assert_eq!(out.items[1].matcher_value, "19081");
    assert_eq!(out.items[1].targets[0].host, "1.1.1.1");
    assert_eq!(out.items[1].targets[0].port, 853);
    assert_eq!(out.items[1].traffic_limit_bytes, Some(2048));
}

#[test]
fn e2e25_direct_text_templates() {
    for (format, row) in [
        (ImportFormat::Flux, "example.org:443|web|18080"),
        (ImportFormat::NyanpassLegacy, "web#18080#example.org#443"),
    ] {
        assert!(format.is_supported());
        let out = parse_import(format, row.as_bytes(), &ctx()).expect("direct template");
        assert_eq!(out.report.accepted, 1);
        assert_eq!(out.report.rejected, 0);
        assert_eq!(out.report.warnings[0].code, "direct_template");
        let batch = out.into_batch_request();
        assert_eq!(batch.items.len(), 1);
        let item = &batch.items[0];
        assert_eq!(item.remark, "web");
        assert_eq!(item.protocol, Protocol::Tcp);
        assert_eq!(item.listen_port_start, 18080);
        assert!(item.hops.is_empty());
        assert_eq!(item.targets[0].host, "example.org");
        assert_eq!(item.targets[0].port, 443);
        let err = parse_import(format, br#"{"name":"web"}"#, &ctx()).expect_err("JSON");
        assert!(matches!(err, ImportParseError::Unsupported(item)
            if item.format == format && item.code == UNSUPPORTED_FORMAT_CODE));
    }
}

#[test]
fn e2e25_import_unsupported_schemas_stable_code() {
    for format in [ImportFormat::Aurora, ImportFormat::Nyanpass] {
        let err = parse_import(format, b"representative exporter bytes", &ctx())
            .expect_err("unsupported format must fail");
        match err {
            ImportParseError::Unsupported(item) => {
                assert_eq!(item.format, format);
                assert_eq!(item.code, UNSUPPORTED_FORMAT_CODE);
                assert_eq!(item.code, "IMPORT_UNSUPPORTED_FORMAT");
                assert_ne!(item.contract_change_request, "");
            }
            other @ ImportParseError::Api(_) => {
                panic!("{format:?}: expected Unsupported, got {other:?}")
            }
        }
        assert!(format.is_supported());
    }
}

#[test]
fn e2e25_structured_direct_import_fixtures() {
    for (format, doc, protocol, count) in [
        (
            ImportFormat::Flux,
            include_bytes!("../../relvo-panel-core/tests/import_structured/flvx.json").as_slice(),
            Protocol::Tcp,
            1,
        ),
        (
            ImportFormat::NyanpassLegacy,
            include_bytes!("../../relvo-panel-core/tests/import_structured/nyanpass_legacy.json")
                .as_slice(),
            Protocol::Tcp,
            2,
        ),
        (
            ImportFormat::Nyanpass,
            include_bytes!("../../relvo-panel-core/tests/import_structured/nyanpass.json")
                .as_slice(),
            Protocol::Tcp,
            2,
        ),
        (
            ImportFormat::Nyanpass,
            include_bytes!("../../relvo-panel-core/tests/import_structured/nyanpass.jsonl")
                .as_slice(),
            Protocol::Tcp,
            2,
        ),
        (
            ImportFormat::Aurora,
            include_bytes!("../../relvo-panel-core/tests/import_structured/aurora.json").as_slice(),
            Protocol::TcpUdp,
            1,
        ),
    ] {
        assert!(format.is_supported());
        let out = parse_import(format, doc, &ctx()).expect("structured export");
        assert_eq!(out.report.accepted, count);
        assert_eq!(out.report.rejected, 0);
        assert_eq!(out.report.warnings[0].code, "direct_template");
        let batch = out.into_batch_request();
        assert_eq!(batch.items.len(), count);
        let item = &batch.items[0];
        assert_eq!(item.protocol, protocol);
        assert_eq!(item.listen_port_start, 18080);
        assert_eq!(item.listen_port_end, 18080);
        let host = if format == ImportFormat::Aurora {
            "1.1.1.1"
        } else {
            "example.org"
        };
        assert_eq!(item.targets[0].host, host);
        assert_eq!(item.targets[0].port, 443);
        assert!(item.hops.is_empty());
    }
}

#[tokio::test]
async fn v020_backup_can_be_restored_and_upgraded_to_alert_outbox_schema() {
    use relvo_panel_core::migration::{MigratorV020, community_schema};
    use sea_orm_migration::SchemaManager;

    let dir = temp_dir("v020-backup-upgrade");
    let source_secret = dir.join("source-secret");
    let source_path = dir.join("source.db");
    let (source, ws, source_ca) =
        migrated_db(&source_path, &source_secret, SOURCE_EPOCH, "Legacy WS").await;
    // Recreate the original v0.2.0 schema precisely; no alert rows exist.
    Migrator::down(&source, Some(1)).await.unwrap();
    let source_key = source_ca.panel_public_key_hex();
    let source_svc = BackupService::new(
        source.clone(),
        source_secret,
        dir.join("source-stage"),
        Schema::new(MigratorV020),
    );
    let (bytes, manifest) = source_svc.export_bytes(PASS).await.unwrap();
    assert_eq!(
        manifest.migrations.last().map(String::as_str),
        Some("m0049_agent_control")
    );
    source.close().await.unwrap();

    let target_secret = dir.join("target-secret");
    let target_path = dir.join("target.db");
    let (target, _, _) = migrated_db(&target_path, &target_secret, TARGET_EPOCH, "Target WS").await;
    let staging = target_secret.join("backup-staging");
    let target_svc = BackupService::new(
        target.clone(),
        target_secret.clone(),
        staging.clone(),
        community_schema(),
    );
    let staged = target_svc.stage_restore(&bytes, PASS).await.unwrap();
    assert_eq!(staged.validation.manifest.migrations, manifest.migrations);
    target.close().await.unwrap();
    relvo_panel_core::backup::activate_pending_restore(
        &staging,
        &target_path,
        &target_secret,
        &community_schema(),
    )
    .await
    .unwrap();
    let restored = connect_sqlite(&format!("sqlite://{}", target_path.display()))
        .await
        .unwrap();
    let manager = SchemaManager::new(&restored);
    assert!(!manager.has_table("alert_outbox").await.unwrap());
    community_schema().open(&restored).await.unwrap();
    assert!(manager.has_table("alert_outbox").await.unwrap());
    assert_eq!(
        workspace_name(&restored, ws).await.as_deref(),
        Some("Legacy WS")
    );
    let ca = CaService::load_or_create(restored.clone(), &target_secret, "")
        .await
        .unwrap();
    assert_eq!(ca.panel_public_key_hex(), source_key);
    restored.close().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
