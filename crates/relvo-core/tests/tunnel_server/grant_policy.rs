use relvo_core::tunnel_server::{FlowPermit, FlowStream};
use relvo_transport::frame::DEFAULT_HOP_TTL;

struct Allowed;
#[async_trait]
impl FlowPermit for Allowed {
    async fn expired(&self) {
        std::future::pending::<()>().await;
    }
    async fn reserve(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn meter<'a>(
        &'a self,
        stream: &'a mut dyn relvo_transport::AsyncStream,
    ) -> Box<dyn FlowStream + 'a> {
        Box::new(stream)
    }
}
struct AuthorizedGrant;

#[async_trait]
impl PeerGrantVerifier for AuthorizedGrant {
    async fn verify_grant(
        &self,
        grant_id: Uuid,
        proof: &[u8],
        rule_id: Uuid,
    ) -> Result<VerifiedPeerGrant, CoreError> {
        AcceptGrant.verify_grant(grant_id, proof, rule_id).await
    }
    fn open_flow(&self, _: &VerifiedPeerGrant) -> Result<Box<dyn FlowPermit>, CoreError> {
        Ok(Box::new(Allowed))
    }
}

#[tokio::test]
async fn single_tcp_hop_with_standard_ttl_still_runs_the_egress_guard() {
    let server = server(Policy {
        egress: Some(egress("127.0.0.1", 9)),
        ..Policy::default()
    })
    .with_grant_verifier(Some(Arc::new(AuthorizedGrant)));
    let mut frame = grant_frame();
    frame.hop_ttl = DEFAULT_HOP_TTL;
    let error = rejected(server.clone(), frame.clone()).await;
    assert!(matches!(error, CoreError::BlockedTarget(_)), "{error:?}");

    for cmd in [
        FrameCmd::UdpStream,
        FrameCmd::DiagThroughput,
        FrameCmd::DiagEcho,
    ] {
        frame.cmd = cmd;
        let error = rejected(server.clone(), frame.clone()).await;
        assert!(
            matches!(error, CoreError::PolicyDenied(ref reason) if reason.contains("expected an authorized TCP edge")),
            "{error:?}"
        );
    }
    frame.cmd = FrameCmd::TcpConnect;
    frame.plan = Some(PLAN);
    let mut wire = Vec::new();
    assert!(write_header(&mut wire, &frame).await.is_err());
    assert_eq!(wire, b"");
}

#[tokio::test]
async fn ordinary_tcp_relays_ignore_an_unrelated_grant_verifier() {
    timeout(DEADLINE, async {
        let mut fixture = PrivateRelay::new().await;
        fixture.server = fixture
            .server
            .with_grant_verifier(Some(Arc::new(RejectGrant)));
        let (mut client, mut downstream, handler) = fixture.connect("example.invalid:443").await;
        client.write_all(b"ordinary").await.unwrap();
        client.shutdown().await.unwrap();
        let mut payload = Vec::new();
        downstream.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"ordinary");
        downstream.shutdown().await.unwrap();
        handler.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

struct Misbound(fn(&mut VerifiedPeerGrant));

#[async_trait]
impl PeerGrantVerifier for Misbound {
    async fn verify_grant(
        &self,
        grant_id: Uuid,
        proof: &[u8],
        rule_id: Uuid,
    ) -> Result<VerifiedPeerGrant, CoreError> {
        let mut checked = AcceptGrant.verify_grant(grant_id, proof, rule_id).await?;
        (self.0)(&mut checked);
        Ok(checked)
    }

    fn open_flow(&self, _: &VerifiedPeerGrant) -> Result<Box<dyn FlowPermit>, CoreError> {
        panic!("invalid verification must never request a flow permit")
    }
}

#[tokio::test]
async fn expired_or_misbound_identity_is_refused_before_flow_authorization() {
    for invalid in [
        Misbound(|v| v.grant_id = Uuid::new_v4()),
        Misbound(|v| v.subject_rule_id = Some(Uuid::new_v4())),
        Misbound(|v| v.subject_rule_id = None),
        Misbound(|v| v.expires_at_unix = 0),
    ] {
        let server = server(Policy::default()).with_grant_verifier(Some(Arc::new(invalid)));
        let error = rejected(server, grant_frame()).await;
        assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("grant")));
    }
}
