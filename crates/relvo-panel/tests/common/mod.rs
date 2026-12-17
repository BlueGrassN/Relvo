//! The end-to-end test harness runs the `relvo-panel` binary on leased
//! loopback ports. It uses raw WebSocket `ControlEnvelope` clients, TCP
//! echo chains, REST node setup through the binary (session cookie and
//! CSRF), and in-process `relvo_agent::AgentRuntime` instances.
#![allow(dead_code, clippy::too_many_lines)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, TimeZone, Utc};
use relvo_crypto::ed25519::{SigningKey, public_key_to_hex, sign_challenge};
use relvo_panel_core::migration::Migrator;
use relvo_panel_core::state::connect_sqlite;
use relvo_panel_core::traits::{EventBus, PanelEvent};
use relvo_proto::Message as _;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{AuthResponse, AuthResult, Challenge, ControlEnvelope};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement, Value};
use sea_orm_migration::MigratorTrait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::broadcast;
use uuid::Uuid;

pub const ADMIN_EMAIL: &str = "admin@relvo.local";
pub const ADMIN_PASSWORD: &str = "w4-e2e-admin-password-0123456789abcdef";
pub const SECRET: &str = "/e2e-secret";

pub fn dt(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().expect("fixed ts")
}
pub fn uid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub struct TempDir {
    pub path: PathBuf,
}

pub fn temp_dir(tag: &str) -> TempDir {
    let path = std::env::temp_dir().join(format!("relvo-w4-{tag}-{}", Uuid::new_v4()));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(&path).expect("tempdir");
    TempDir { path }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub fn db_url(dir: &Path) -> String {
    format!("sqlite://{}", dir.join("panel.db").display())
}

pub async fn migrated_db(dir: &Path) -> DatabaseConnection {
    let db = connect_sqlite(&db_url(dir)).await.expect("connect sqlite");
    Migrator::up(&db, None).await.expect("migrate");
    db
}

pub async fn open_db(dir: &Path) -> DatabaseConnection {
    connect_sqlite(&db_url(dir)).await.expect("open sqlite")
}

pub fn vu(v: Uuid) -> Value {
    Value::Uuid(Some(v))
}
pub fn vs(v: &str) -> Value {
    Value::String(Some(v.to_owned()))
}
pub fn vbi(v: i64) -> Value {
    Value::BigInt(Some(v))
}
pub fn vi(v: i32) -> Value {
    Value::Int(Some(v))
}
pub fn vb(v: bool) -> Value {
    Value::Bool(Some(v))
}
pub fn vt(v: i64) -> Value {
    Value::ChronoDateTimeUtc(Some(dt(v)))
}
pub fn vtn(v: Option<i64>) -> Value {
    v.map_or(Value::ChronoDateTimeUtc(None), vt)
}
pub fn vbin(v: Option<i64>) -> Value {
    v.map_or(Value::BigInt(None), vbi)
}

pub async fn exec(db: &DatabaseConnection, sql: &str, vals: Vec<Value>) {
    db.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite, sql, vals))
        .await
        .expect("seed exec");
}

pub async fn query_i64(db: &DatabaseConnection, sql: &str, vals: Vec<Value>) -> i64 {
    let rows = db
        .query_all_raw(Statement::from_sql_and_values(DbBackend::Sqlite, sql, vals))
        .await
        .expect("query i64");
    assert!(!rows.is_empty(), "no rows for {sql}");
    let row = &rows[0];
    row.try_get::<i64>("", "v").expect("i64 column v")
}

pub async fn seed_workspace(db: &DatabaseConnection, id: Uuid) {
    exec(
        db,
        "INSERT INTO workspace (id, kind, name, status) VALUES (?, ?, ?, ?)",
        vec![vu(id), vs("personal"), vs("ws"), vs("active")],
    )
    .await;
}

pub async fn seed_policy(
    db: &DatabaseConnection,
    id: Uuid,
    max_rules: i32,
    max_ports: i32,
    traffic_limit: i64,
) {
    exec(
        db,
        "INSERT INTO quota_policy (id, name, traffic_limit_bytes, max_rules, max_ports, allowed_ingress_group_ids, allowed_egress_group_ids, allow_direct, allow_udp, reset_cycle, cutoff_mode) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![
            vu(id),
            vs("p"),
            vbi(traffic_limit),
            vi(max_rules),
            vi(max_ports),
            vs("[]"),
            vs("[]"),
            vb(true),
            vb(true),
            vs("none"),
            vs("hard_cut"),
        ],
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn seed_group(
    db: &DatabaseConnection,
    id: Uuid,
    role: &str,
    billing_direction: &str,
    multiplier_mode: &str,
    multiplier_bps: i32,
    overhead_bps: i32,
) {
    exec(
        db,
        "INSERT INTO node_group (id, name, role, billing_direction, multiplier_mode, multiplier_bps, overhead_factor_bps, allow_private_targets) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        vec![
            vu(id),
            vs("g"),
            vs(role),
            vs(billing_direction),
            vs(multiplier_mode),
            vi(multiplier_bps),
            vi(overhead_bps),
            vb(false),
        ],
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn seed_node(
    db: &DatabaseConnection,
    id: Uuid,
    name: &str,
    pubkey_hex: &str,
    nic_direction: &str,
    over_limit_action: &str,
    monthly_limit: Option<i64>,
    tz: &str,
    pool_spec: &str,
    reserved: &str,
) {
    exec(
        db,
        "INSERT INTO node (id, origin, name, status, port_pool_spec, reserved_ports, listen_ips, public_addrs, tunnel_endpoint, ed25519_pubkey, monthly_traffic_limit_bytes, billing_reset_day, billing_timezone, node_billing_direction, over_limit_action, min_retained_seq_id, config_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![
            vu(id),
            vs("local"),
            vs(name),
            vs("online"),
            vs(pool_spec),
            vs(reserved),
            vs("[\"0.0.0.0\"]"),
            vs("[]"),
            vs("null"),
            vs(pubkey_hex),
            vbin(monthly_limit),
            vi(1),
            vs(tz),
            vs(nic_direction),
            vs(over_limit_action),
            vbi(0),
            vbi(0),
        ],
    )
    .await;
}

pub async fn seed_member(db: &DatabaseConnection, group: Uuid, node: Uuid) {
    exec(
        db,
        "INSERT INTO node_group_member (group_id, node_id, weight, priority, is_backup) VALUES (?, ?, ?, ?, ?)",
        vec![vu(group), vu(node), vi(100), vi(0), vb(false)],
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn seed_grant(
    db: &DatabaseConnection,
    id: Uuid,
    ws: Uuid,
    policy: Uuid,
    total: i64,
    used: i64,
    reset_at: Option<i64>,
    expires_at: Option<i64>,
) {
    exec(
        db,
        "INSERT INTO quota_grant (id, workspace_id, policy_id, total_bytes, used_bytes, reset_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        vec![vu(id), vu(ws), vu(policy), vbi(total), vbi(used), vtn(reset_at), vtn(expires_at)],
    )
    .await;
}

pub async fn seed_route(
    db: &DatabaseConnection,
    id: Uuid,
    ws: Uuid,
    group: Uuid,
    traffic_limit: Option<i64>,
) {
    exec(
        db,
        "INSERT INTO route (id, workspace_id, ingress_group_id, remark, tags, lifecycle_state, protocol, matcher_type, matcher_value, port_map_mode, direction, hops_json, target_pool_json, dns_policy, inbound_proxy_protocol, outbound_proxy_protocol, guard_policy_json, traffic_used_bytes, traffic_reset_cycle, traffic_limit_bytes, multiplier_override_bps) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![
            vu(id),
            vu(ws),
            vu(group),
            vs(""),
            vs("[]"),
            vs("active"),
            vs("tcp"),
            vs("port"),
            vs("443"),
            vs("one_to_one"),
            vs("forward"),
            vs("[]"),
            vs("[{\"host\":\"203.0.113.9\",\"port\":443,\"weight\":1}]"),
            vs("prefer_v4"),
            vs("off"),
            vs("off"),
            vs(r#"{"listen_port_start":443,"listen_port_end":443}"#),
            vbi(0),
            vs("none"),
            vbin(traffic_limit),
            Value::Int(None),
        ],
    )
    .await;
}

/// `CaptureBus` event sink for service-level tests.
#[derive(Clone, Default)]
pub struct CaptureBus {
    pub events: Arc<Mutex<Vec<PanelEvent>>>,
}

#[async_trait::async_trait]
impl EventBus for CaptureBus {
    async fn publish(&self, event: PanelEvent) -> Result<(), relvo_panel_core::ApiError> {
        self.events.lock().expect("bus lock").push(event);
        Ok(())
    }
    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        broadcast::channel(64).1
    }
}

impl CaptureBus {
    pub fn types(&self) -> Vec<String> {
        self.events
            .lock()
            .expect("bus lock")
            .iter()
            .map(|e| e.event_type.clone())
            .collect()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn ingest_item(
    route_id: Uuid,
    leg_role: &str,
    raw_in: i64,
    raw_out: i64,
    wire_rx: i64,
    wire_tx: i64,
    diag: i64,
    period: i64,
) -> relvo_panel_core::services::billing::IngestItem {
    relvo_panel_core::services::billing::IngestItem {
        route_id,
        leg_role: leg_role.to_owned(),
        raw_in_bytes: raw_in,
        raw_out_bytes: raw_out,
        wire_rx_bytes: wire_rx,
        wire_tx_bytes: wire_tx,
        diag_bytes: diag,
        period_hour_unix: period,
    }
}

pub fn ingest_batch(
    node_id: Uuid,
    seq: i64,
    reported: i64,
    items: Vec<relvo_panel_core::services::billing::IngestItem>,
) -> relvo_panel_core::services::billing::IngestBatch {
    relvo_panel_core::services::billing::IngestBatch {
        node_id,
        seq_id: seq,
        reported_at_unix: reported,
        items,
    }
}

fn ensure_ring() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub struct Panel {
    pub dir: TempDir,
    child: Option<Child>,
    pub port: u16,
    control_port: u16,
    pub secret: String,
    stderr_path: PathBuf,
    pub pkg_dir: PathBuf,
}

async fn lease_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("lease bind");
    let port = listener.local_addr().expect("lease addr").port();
    drop(listener);
    port
}

impl Panel {
    /// Spawn the real panel binary (lease-retry) against `dir/panel.db`.
    pub async fn spawn(dir: TempDir, secret: &str, extra_toml: &str) -> Panel {
        ensure_ring();
        let pkg_dir = dir.path.join("pkg-cache");
        std::fs::create_dir_all(&pkg_dir).expect("pkg dir");
        let token_path = dir.path.join("init-token.txt");
        std::fs::write(&token_path, format!("{ADMIN_PASSWORD}\n")).expect("init token");
        let stderr_path = dir.path.join("panel-stderr.log");
        let mut last_err = String::new();
        for _attempt in 0..6 {
            let port = lease_port().await;
            let control_port = lease_port().await;
            let cfg_path = dir.path.join("panel.toml");
            let cfg = format!(
                "listen = \"127.0.0.1:{port}\"\nsecret_base_path = \"{secret}\"\ndatabase_path = \"{}\"\nsecret_dir = \"{}\"\npanel_domain = \"127.0.0.1\"\nadmin_email = \"{ADMIN_EMAIL}\"\npkg_cache_dir = \"{}\"\ntls_termination = \"external\"\npublic_base_url = \"https://127.0.0.1{secret}\"\nprivate_control_listen = \"127.0.0.1:{control_port}\"\n{extra_toml}",
                dir.path.join("panel.db").display(),
                dir.path.join("secrets").display(),
                pkg_dir.display(),
            );
            std::fs::write(&cfg_path, cfg).expect("panel config");
            let stderr = std::fs::File::create(&stderr_path).expect("stderr file");
            let mut child = Command::new(env!("CARGO_BIN_EXE_relvo-panel"))
                .args([
                    "serve",
                    "--config",
                    cfg_path.to_str().expect("cfg path"),
                    "--init-token-file",
                    token_path.to_str().expect("token path"),
                ])
                .env("RUST_LOG", "warn")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::from(stderr))
                .kill_on_drop(true)
                .spawn()
                .expect("spawn panel");
            let health = format!("http://127.0.0.1:{port}{secret}/api/v1/health");
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .build()
                .expect("health client");
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut ok = false;
            while Instant::now() < deadline {
                if let Ok(Some(status)) = child.try_wait() {
                    last_err = format!("panel exited early: {status}");
                    break;
                }
                if let Ok(resp) = client.get(&health).send().await
                    && resp.status().is_success()
                {
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if ok {
                return Panel {
                    dir,
                    child: Some(child),
                    port,
                    control_port,
                    secret: secret.to_owned(),
                    stderr_path,
                    pkg_dir,
                };
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            if last_err.is_empty() {
                last_err = format!("panel on port {port} never became healthy");
            }
        }
        let log = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        panic!(
            "panel spawn failed: {last_err}\nstderr tail:\n{}",
            tail(&log, 4000)
        );
    }

    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn url(&self, path: &str) -> String {
        // `path` is secret-relative, e.g. "/api/v1/nodes".
        format!("{}{}{}", self.base(), self.secret, path)
    }

    pub fn stderr_tail(&self) -> String {
        tail(
            &std::fs::read_to_string(&self.stderr_path).unwrap_or_default(),
            2000,
        )
    }

    pub async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                let _ = child.kill().await;
                let _ = child.wait().await;
            })
            .await;
        }
    }

    pub fn is_running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => child.try_wait().is_ok_and(|s| s.is_none()),
            None => false,
        }
    }

    /// Login as bootstrap admin; cookies echoed manually (no cookie-store feature).
    pub async fn login(&self) -> Auth {
        ensure_ring();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("login client");
        let resp = client
            .post(self.url("/api/v1/auth/login"))
            .json(&serde_json::json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}))
            .send()
            .await
            .expect("login request");
        let status = resp.status();
        let (mut csrf, mut session) = (String::new(), String::new());
        for v in resp.headers().get_all(reqwest::header::SET_COOKIE) {
            let text = v.to_str().unwrap_or_default();
            if let Some(rest) = text.strip_prefix("relvo_csrf=") {
                csrf = rest.split(';').next().unwrap_or_default().to_owned();
            }
            if let Some(rest) = text.strip_prefix("relvo_session=") {
                session = rest.split(';').next().unwrap_or_default().to_owned();
            }
        }
        let body = resp.text().await.unwrap_or_default();
        assert!(status.is_success(), "login failed {status}: {body}");
        assert!(
            !csrf.is_empty() && !session.is_empty(),
            "login must set session+csrf cookies"
        );
        Auth {
            client,
            csrf,
            session,
        }
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }
}

fn tail(text: &str, max: usize) -> String {
    if text.len() <= max {
        text.to_owned()
    } else {
        text[text.len() - max..].to_owned()
    }
}

/// Authenticated browser session (manual cookie echo).
pub struct Auth {
    pub client: reqwest::Client,
    pub csrf: String,
    pub session: String,
}

impl Auth {
    pub fn cookie_header(&self) -> String {
        format!("relvo_session={}; relvo_csrf={}", self.session, self.csrf)
    }
}

/// Mutating request: session cookie + CSRF echo + same-host `Origin`.
pub fn authed(req: reqwest::RequestBuilder, panel: &Panel, auth: &Auth) -> reqwest::RequestBuilder {
    req.header("Cookie", auth.cookie_header())
        .header("x-csrf-token", &auth.csrf)
        .header(reqwest::header::ORIGIN, panel.base())
}

/// Extract `data` from the success envelope, asserting success.
/// The frozen success shape is `{"data": ...}` with no `code`
/// field (`dto/envelope.rs::ApiResponse`); error envelopes carry
/// `code`. Callers assert the exact HTTP status separately.
pub fn envelope_data(body: &serde_json::Value) -> serde_json::Value {
    if let Some(code) = body.get("code").and_then(|c| c.as_str()) {
        assert_eq!(code, "OK", "envelope not OK: {body}");
    }
    body.get("data").cloned().expect("envelope data")
}

/// Browser-shaped REST POST (session cookie + CSRF echo +
/// same-host Origin) returning `(status, parsed JSON body)`.
/// Callers assert the exact status (201 for creates).
pub async fn rest_post_authed(
    panel: &Panel,
    auth: &Auth,
    path: &str,
    body: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let resp = authed(auth.client.post(panel.url(path)), panel, auth)
        .json(&body)
        .send()
        .await
        .expect("rest post");
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    (status, value)
}

/// Browser-shaped REST GET (session cookie only; GETs are not
/// CSRF-guarded) returning `(status, parsed JSON body)`.
pub async fn rest_get_authed(
    panel: &Panel,
    auth: &Auth,
    path: &str,
) -> (reqwest::StatusCode, serde_json::Value) {
    let resp = auth
        .client
        .get(panel.url(path))
        .header("Cookie", auth.cookie_header())
        .send()
        .await
        .expect("rest get");
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    (status, value)
}

/// Node-create JSON body for REST seeding (server assigns the id).
pub fn node_create_body(
    name: &str,
    pubkey_hex: &str,
    max_offline_secs: Option<i64>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "name": name,
        "port_pool_spec": "24000-24999",
        "reserved_ports": "",
        "listen_ips": ["0.0.0.0"],
        "public_addrs": [],
        "tunnel_endpoint": {"addr": "10.0.0.5", "port": 9443},
        "ed25519_pubkey": pubkey_hex,
        "billing_reset_day": 1,
        "billing_timezone": "UTC",
        "node_billing_direction": "nic_bidir_rx_plus_tx",
        "over_limit_action": "alert"
    });
    if let Some(secs) = max_offline_secs {
        body["max_offline_secs"] = serde_json::json!(secs);
    }
    body
}

/// Create a node through the real binary's REST API; asserts the
/// exact `201 Created` and returns the parsed `NodeResponse`.
pub async fn rest_create_node(
    panel: &Panel,
    auth: &Auth,
    body: serde_json::Value,
) -> relvo_panel_core::dto::node::NodeResponse {
    let (status, value) = rest_post_authed(panel, auth, "/api/v1/nodes", body).await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "node create must be exact 201: {value}"
    );
    serde_json::from_value(envelope_data(&value)).expect("node response")
}

/// Issue a one-time enroll token through REST; asserts exact
/// `201 Created` and returns the shown-once token string.
pub async fn rest_issue_enroll_token(panel: &Panel, auth: &Auth, node_id: Uuid) -> String {
    let (status, value) = rest_post_authed(
        panel,
        auth,
        &format!("/api/v1/nodes/{node_id}/enroll-token"),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "enroll-token issue must be exact 201: {value}"
    );
    let data = envelope_data(&value);
    data.get("token")
        .and_then(|t| t.as_str())
        .expect("enroll token in response")
        .to_owned()
}

/// Real private mTLS with raw WebSocket frames for protocol assertions.
pub struct WsAgent {
    stream: tokio_rustls::client::TlsStream<TcpStream>,
    buf: Vec<u8>,
}

impl WsAgent {
    pub async fn connect(panel: &Panel, node: Uuid, signing_key: &SigningKey) -> WsAgent {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let db = open_db(&panel.dir.path).await;
        let nodes = relvo_panel_core::services::node::NodeService::new(db, "127.0.0.1");
        let issued = nodes
            .issue_enroll_token(
                node,
                &relvo_panel_core::dto::EnrollTokenCreateRequest { ttl_secs: None },
            )
            .await
            .unwrap();
        let payload = serde_json::json!({
            "token":issued.token.expose(),
            "ed25519_pubkey":public_key_to_hex(&signing_key.verifying_key()),
            "csr_pem":relvo_agent::enroll::csr::mint_csr_pem(signing_key).unwrap()
        });
        let response = reqwest::Client::new()
            .post(panel.url("/enroll"))
            .json(&payload)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        let data = envelope_data(&response);
        let ca = relvo_crypto::ca::root_store(data["ca_bundle_pem"].as_str().unwrap()).unwrap();
        let cert =
            CertificateDer::from_pem_slice(data["cert_pem"].as_str().unwrap().as_bytes()).unwrap();
        let pem = relvo_crypto::ed25519::private_key_to_pem(signing_key).unwrap();
        let private = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(ca)
            .with_client_auth_cert(vec![cert], private)
            .unwrap();
        let addr = format!("127.0.0.1:{}", panel.control_port);
        let tcp = TcpStream::connect(&addr).await.expect("ws tcp connect");
        let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("127.0.0.1".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let key = B64.encode(Uuid::new_v4().as_bytes());
        let req = format!(
            "GET {}/agent-ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            panel.secret
        );
        stream
            .write_all(req.as_bytes())
            .await
            .expect("ws handshake write");
        let mut buf: Vec<u8> = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let header_end = loop {
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                break pos + 4;
            }
            assert!(Instant::now() < deadline, "ws handshake timeout");
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .expect("ws handshake read timeout")
                .expect("ws handshake read");
            assert!(
                n > 0,
                "ws handshake closed: {}",
                String::from_utf8_lossy(&buf)
            );
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        assert!(
            head.starts_with("HTTP/1.1 101"),
            "ws upgrade refused: {head}"
        );
        buf.drain(..header_end);
        WsAgent { stream, buf }
    }

    async fn fill(&mut self, need: usize) -> Result<(), String> {
        while self.buf.len() < need {
            let mut chunk = vec![0u8; 8192];
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("ws read: {e}"))?;
            if n == 0 {
                return Err("ws closed by peer".to_owned());
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }

    async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        self.fill(n).await?;
        Ok(self.buf.drain(..n).collect())
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut frame = vec![0x80u8 | opcode];
        let mask: [u8; 4] = *Uuid::new_v4().as_bytes().first_chunk::<4>().expect("uuid");
        let len = payload.len();
        if len < 126 {
            frame.push(0x80u8 | u8::try_from(len).expect("len"));
        } else if len <= 0xffff {
            frame.push(0x80 | 0x7e);
            frame.extend_from_slice(&(u16::try_from(len).expect("len")).to_be_bytes());
        } else {
            frame.push(0x80 | 0x7f);
            frame.extend_from_slice(&(u64::try_from(len).expect("len")).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| format!("ws write: {e}"))?;
        self.stream
            .flush()
            .await
            .map_err(|e| format!("ws flush: {e}"))
    }

    pub async fn send_envelope(&mut self, env: &ControlEnvelope) {
        let bytes = env.encode_to_vec();
        self.send_frame(2, &bytes).await.expect("send envelope");
    }

    /// Next binary envelope, with a hard deadline.
    pub async fn recv_envelope(&mut self, timeout: Duration) -> ControlEnvelope {
        let fut = self.recv_envelope_inner();
        tokio::time::timeout(timeout, fut)
            .await
            .expect("ws recv timeout")
            .expect("ws recv")
    }

    async fn recv_envelope_inner(&mut self) -> Result<ControlEnvelope, String> {
        let mut assembled: Vec<u8> = Vec::new();
        loop {
            let hdr = self.read_exact(2).await?;
            let fin = hdr[0] & 0x80 != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = hdr[1] & 0x80 != 0;
            let mut len = u64::from(hdr[1] & 0x7f);
            if len == 126 {
                let b = self.read_exact(2).await?;
                len = u64::from(u16::from_be_bytes([b[0], b[1]]));
            } else if len == 127 {
                let b = self.read_exact(8).await?;
                len = u64::from_be_bytes(b.try_into().expect("8 bytes"));
            }
            let mask_key = if masked {
                self.read_exact(4).await?
            } else {
                Vec::new()
            };
            let n = usize::try_from(len).map_err(|_| "frame too large".to_owned())?;
            let mut payload = self.read_exact(n).await?;
            if masked {
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask_key[i % 4];
                }
            }
            match opcode {
                9 => {
                    self.send_frame(10, &payload).await?;
                }
                10 | 1 => {}
                8 => return Err("ws close frame".to_owned()),
                2 | 0 => {
                    assembled.extend_from_slice(&payload);
                    if fin {
                        return ControlEnvelope::decode(assembled.as_slice())
                            .map_err(|e| format!("decode envelope: {e}"));
                    }
                }
                other => return Err(format!("unexpected ws opcode {other}")),
            }
        }
    }

    /// Authenticate; `offset_secs` shifts the signed timestamp (skew probe).
    pub async fn authenticate(
        &mut self,
        node_id: Uuid,
        key: &SigningKey,
        offset_secs: i64,
    ) -> AuthResult {
        let challenge_env = self.recv_envelope(Duration::from_secs(5)).await;
        let Payload::Challenge(Challenge {
            nonce,
            server_unix,
            cluster_epoch,
        }) = challenge_env.payload.clone().expect("challenge payload")
        else {
            panic!("expected Challenge, got {:?}", challenge_env.payload);
        };
        let nonce_arr: [u8; 32] = nonce.as_slice().try_into().expect("32B nonce");
        let ts = server_unix + offset_secs;
        let sig = sign_challenge(key, &node_id.to_string(), &nonce_arr, ts, &cluster_epoch);
        self.send_envelope(&ControlEnvelope {
            msg_id: Uuid::new_v4().to_string(),
            sent_at_unix: ts,
            correlation_id: String::new(),
            reply_to: String::new(),
            payload: Some(Payload::AuthResponse(AuthResponse {
                node_id: node_id.to_string(),
                nonce: nonce.clone(),
                client_unix: ts,
                signature: sig.to_vec(),
                cluster_epoch,
                agent_version: String::new(),
            })),
            pro_extensions: std::collections::HashMap::new(),
        })
        .await;
        let reply = self.recv_envelope(Duration::from_secs(5)).await;
        match reply.payload {
            Some(Payload::AuthResult(result)) => result,
            other => panic!("expected AuthResult, got {other:?}"),
        }
    }

    pub fn envelope(payload: Payload) -> ControlEnvelope {
        ControlEnvelope {
            msg_id: Uuid::new_v4().to_string(),
            sent_at_unix: Utc::now().timestamp(),
            correlation_id: String::new(),
            reply_to: String::new(),
            payload: Some(payload),
            pro_extensions: std::collections::HashMap::new(),
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Convenience: fresh node keypair + hex pubkey for seeding.
pub fn node_keypair() -> (SigningKey, String) {
    let key = relvo_crypto::ed25519::generate_keypair().expect("keypair");
    let hex = public_key_to_hex(&key.verifying_key());
    (key, hex)
}

#[cfg(unix)]
pub fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}
