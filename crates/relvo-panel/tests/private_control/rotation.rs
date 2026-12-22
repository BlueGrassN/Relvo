//! Three generations with identical CA names exercise real issuer changes.
use super::*;
use relvo_crypto::ca::RootCa;
use relvo_panel_core::services::ca::{CaService, ROOT_CA_COMMON_NAME};

impl Panel {
    pub(super) fn ca(&self) -> &CaService {
        self.assembled.state.ca_service.as_deref().unwrap()
    }

    fn endpoint(&self) -> Endpoint {
        // Every boot gets fresh ephemeral loopback ports.
        Endpoint::parse(&self.assembled.state.control_endpoints()[0]).unwrap()
    }

    pub(super) async fn stop_and_save(self) -> TempDir {
        self.stop.send_replace(true);
        timeout(BOUND, self.job).await.unwrap().unwrap().unwrap();
        self.dir
    }

    async fn authenticated(&self, id: &Arc<EnrolledIdentity>) -> Ws {
        let mut ws = connect(&self.dialer(id), &self.endpoint()).await;
        auth(&mut ws, id, true).await;
        self.status(id.node_id, true, "online").await;
        signed_resume(&mut ws, self.ca()).await;
        ws
    }

    async fn rotate_and_enroll(&self, name: &str) -> Arc<EnrolledIdentity> {
        let old = self.ca().root_cert_pem();
        let root = Arc::new(RootCa::generate(ROOT_CA_COMMON_NAME, Utc::now()).unwrap());
        self.ca().rotate_to(root.clone()).await.unwrap();
        assert_eq!(self.ca().retiring_root_pem().as_ref(), Some(&old));
        let id = self.enroll(name).await;
        assert_eq!(
            id.ca_bundle_pem().as_str(),
            format!("{}\n{old}", root.certificate_pem())
        );
        assert!(root.signed_control_leaf(&id.certificate_der()).unwrap());
        id
    }

    async fn rejected(&self, id: &Arc<EnrolledIdentity>) {
        let endpoint = self.endpoint();
        if let Ok(tls) = self.dialer(id).dial(&endpoint, &[]).await {
            assert!(Ws::client_handshake(tls, &endpoint, 4096).await.is_err());
        }
        self.status(id.node_id, false, "offline").await;
    }
}

#[tokio::test]
async fn pre_rotation_identity_can_reconnect_during_dual_trust() {
    timeout(Duration::from_secs(35), async {
        let panel = Panel::start().await;
        let a = panel.enroll("first-root").await;
        assert_eq!(a.ca_bundle_pem().as_str(), panel.ca().root_cert_pem());
        drop(panel.authenticated(&a).await);
        panel.status(a.node_id, false, "offline").await;

        let b = panel.rotate_and_enroll("second-root").await;
        // Acceptance of B proves the listener has installed the new pair
        // before the A-only agent tries to come back.
        let mut post = panel.authenticated(&b).await;
        let mut back = panel.authenticated(&a).await;
        let dir = panel.stop_and_save().await;
        assert!(post.recv_message().await.is_err());
        assert!(back.recv_message().await.is_err());

        let panel = Panel::start_in(dir).await;
        assert_eq!(panel.ca().ca_bundle_pem(), *b.ca_bundle_pem());
        let mut old = panel.authenticated(&a).await;
        let middle = panel.authenticated(&b).await;
        let endpoint = panel.endpoint();
        let pending = panel.dialer(&a).dial(&endpoint, &[]).await.unwrap();

        // The next rotation replaces A with B in the retiring slot.
        let c = panel.rotate_and_enroll("third-root").await;
        let _current = panel.authenticated(&c).await;
        panel.status(a.node_id, false, "offline").await;
        assert!(old.recv_message().await.is_err());
        assert!(
            Ws::client_handshake(pending, &endpoint, 4096)
                .await
                .is_err()
        );
        assert!(panel.dialer(&a).dial(&endpoint, &[]).await.is_err());

        // Give the A leaf today's server trust. The listener must reject
        // that client even when it can authenticate the server.
        let config = AgentConfig::from_toml_str(
            "agent_endpoints=['wss://localhost/agent-ws']\n[identity]\nstate_dir='first-root'",
        )
        .unwrap();
        std::fs::write(
            config.identity.ca_path(&panel.dir.path),
            panel.ca().ca_bundle_pem(),
        )
        .unwrap();
        let stale = Arc::new(load_identity(&config, &panel.dir.path).unwrap());
        assert_eq!(stale.serial_hex(), a.serial_hex());
        assert_eq!(stale.ca_bundle_pem(), c.ca_bundle_pem());
        panel.rejected(&stale).await;

        panel.status(b.node_id, true, "online").await;
        drop(middle);
        panel.status(b.node_id, false, "offline").await;
        let _reconnected = panel.authenticated(&b).await;
        panel.ca().revoke_serial(&b.serial_hex()).await.unwrap();
        panel.status(b.node_id, false, "offline").await;
        panel.rejected(&b).await;
        panel.status(c.node_id, true, "online").await;
        drop(panel.stop_and_save().await);
    })
    .await
    .expect("bounded rotation, restart and authenticated reconnects");
}
