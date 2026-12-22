//! Real control, supervisor, CA and backup activation. All state, listeners and
//! keys belong to this test. The running agent survives replacement of the DB.
use super::continuity::Traffic;
use super::*;
use relvo_agent::{
    snapshot::{SnapshotStore, VerifyOptions},
    supervisor::{SupervisorConfig, run},
};
use relvo_core::dns::DnsResolver;
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;

impl Panel {
    fn handover_request(&self, method: &str) -> reqwest::RequestBuilder {
        self.http
            .request(
                method.parse().unwrap(),
                format!("{}/api/v1/security/ca", self.base),
            )
            .header("cookie", &self.cookie)
            .header("Origin", self.base.strip_suffix(SECRET).unwrap())
            .header(
                "x-csrf-token",
                self.cookie
                    .split("; ")
                    .find_map(|item| item.strip_prefix("relvo_csrf="))
                    .unwrap(),
            )
    }

    async fn handover_status(&self) -> Value {
        self.handover_request("GET")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["data"]
            .clone()
    }

    async fn advance(&self, status: &Value, action: &str, expected: u16) -> Value {
        let result = self
            .handover_request("POST")
            .json(&json!({"action":action,"generation":status["generation"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(result.status().as_u16(), expected, "{action}");
        result.json::<Value>().await.unwrap()["data"].clone()
    }

    async fn wait_ready(&self, phase: &str, id: &EnrolledIdentity) -> Value {
        timeout(Duration::from_secs(20), async {
            loop {
                let status = self.handover_status().await;
                assert_eq!(status["phase"], phase);
                assert_eq!(status["enrolled"], 1);
                if self.assembled.hub.is_connected(id.node_id)
                    && status["waiting"] == json!([])
                    && *id.ca_bundle_pem() == self.ca().ca_bundle_pem()
                {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "no installed confirmation during {phase}, connected {}",
                self.assembled.hub.is_connected(id.node_id)
            )
        })
    }

    pub(super) fn supervisor(
        &self,
        identity: Arc<EnrolledIdentity>,
        name: &str,
    ) -> SupervisorConfig {
        let agent_config = AgentConfig::from_toml_str(&format!(
            "agent_endpoints=['{}']\npanel_public_key_hex='{}'\n[identity]\nstate_dir='{}'",
            identity.agent_endpoints[0],
            self.ca().panel_public_key_hex(),
            self.dir.path.join(name).display()
        ))
        .unwrap();
        let crl_verifier = Arc::new(CrlVerifier::new(self.ca().panel_verifying_key()));
        crl_verifier
            .update(&self.ca().current_snapshot().unwrap())
            .unwrap();
        SupervisorConfig {
            agent_config,
            identity,
            transports: Arc::new(TransportRegistry::new()),
            pipes: Arc::new(PipePool::new(16, 65_536)),
            tunnel_factory: Arc::new(|| {
                DnsResolver::new()
                    .ok()
                    .map(|dns| (TransportRegistry::new(), dns))
            }),
            config_path: None,
            known_extensions: Vec::new(),
            selector_factory: None,
            crl_verifier,
        }
    }

    async fn assert_epoch(&self, config: &AgentConfig) {
        timeout(BOUND, async {
            loop {
                let store = SnapshotStore::with_persist_path(
                    self.ca().panel_verifying_key(),
                    VerifyOptions::default(),
                    config.identity.state_dir.join("snapshot.wal"),
                );
                if store
                    .load_persisted()
                    .unwrap()
                    .is_some_and(|s| s.cluster_epoch == self.ca().cluster_epoch())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("agent persisted the current epoch");
    }
}

#[tokio::test]
async fn restored_dual_trust_forces_fresh_confirmation_and_full_sync_before_retirement() {
    timeout(Duration::from_secs(65), handover(false))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires the isolated direct loopback namespace"]
async fn traffic_stays_live_during_rotation_and_reopens_on_a_new_restore_epoch() {
    timeout(Duration::from_secs(120), handover(true))
        .await
        .unwrap();
}

async fn handover(traffic: bool) {
    let panel = Panel::start().await;
    let id = panel.enroll("rotating-node").await;
    let port = reqwest::Url::parse(&id.agent_endpoints[0])
        .unwrap()
        .port()
        .unwrap();
    let original = id.serial_hex();
    let mut stream = if traffic {
        Some(Traffic::seed(&panel.assembled.state.db, id.node_id).await)
    } else {
        None
    };
    let stable = panel.handover_status().await;
    assert_eq!(stable["phase"], "stable");
    let prepared = panel.advance(&stable, "prepare", 200).await;
    assert_eq!(prepared["phase"], "preparing");
    assert_eq!(prepared["waiting"], json!([id.node_id]));
    panel.advance(&stable, "prepare", 409).await;
    panel.advance(&prepared, "activate", 409).await;

    let supervisor = panel.supervisor(id.clone(), "rotating-node");
    let config = supervisor.agent_config.clone();
    let running = tokio::spawn(run(supervisor));
    let ready = panel.wait_ready("preparing", &id).await;
    assert_eq!(id.serial_hex(), original);
    panel.assert_epoch(&config).await;
    Traffic::probe(&mut stream).await;

    // Renewal must always extend the validity of the original certificate.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let promoted = panel.advance(&ready, "activate", 200).await;
    assert_eq!(promoted["active_sha256"], ready["secondary_sha256"]);
    assert_eq!(promoted["secondary_sha256"], stable["active_sha256"]);
    assert_eq!(promoted["waiting"], json!([id.node_id]));
    let ready = panel.wait_ready("renewing", &id).await;
    assert_ne!(id.serial_hex(), original);
    let current = id.serial_hex();
    Traffic::probe(&mut stream).await;
    let (restored, epoch) = panel.restore_to_new_master(traffic).await;
    let original_dir = panel.stop_and_save().await;
    Traffic::probe(&mut stream).await;
    let panel = Panel::fixture_on(restored, true, port).await;
    assert_eq!(panel.ca().cluster_epoch(), epoch);
    let confirmed = panel.wait_ready("renewing", &id).await;
    assert_eq!(confirmed["generation"], ready["generation"]);
    panel.assert_epoch(&config).await;
    Traffic::require_retired(&mut stream).await;
    Traffic::probe(&mut stream).await;
    let final_status = panel.advance(&confirmed, "complete", 200).await;
    assert_eq!(final_status["phase"], "stable");
    assert!(final_status["secondary_sha256"].is_null());
    panel.wait_ready("stable", &id).await;
    assert_eq!(id.serial_hex(), current);
    Traffic::probe(&mut stream).await;
    let loaded = load_identity(&config, &original_dir.path).unwrap();
    assert_eq!(loaded.serial_hex(), current);
    assert_eq!(*loaded.ca_bundle_pem(), panel.ca().root_cert_pem());
    running.abort();
    panel.stop_and_save().await;
}
