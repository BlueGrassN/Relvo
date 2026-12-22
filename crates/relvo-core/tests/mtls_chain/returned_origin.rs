//! An idle return registration carries no client. The application request
//! after the authenticated handoff must preserve the admitted source.
use super::{
    super::{BIND, WAIT, assert_stream, fixture, route::bind_ingress},
    ACTIVE, Ingress, certificates, node,
};
use relvo_core::dns::DnsResolver;
use relvo_core::engine::{RuleManager, Runtime};
use relvo_core::tunnel_server::{
    EgressPolicy, ShouldSendPp, TunnelPolicy, TunnelServerModule, return_scheme,
};
use relvo_core::{ResolvedHop, TargetEndpoint};
use relvo_proto::v1::{DnsPolicy, EgressRulePolicy, OutboundProxyProto, RouteLifecycleState};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{FLAG_PROXY_PROTO, FrameCmd, RvFrameHeader};
use relvo_transport::proxy_proto::{encode_ppv1, encode_ppv2, wrap_udp_ppv2};
use relvo_transport::reverse::{ReturnPeer, ReversePool};
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use uuid::Uuid;

struct Exit(FrameCmd, EgressPolicy);

impl TunnelPolicy for Exit {
    fn egress_on(
        &self,
        scheme: &str,
        _: SocketAddr,
        identity: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<&EgressPolicy> {
        (scheme == return_scheme("tls")
            && identity == Some(node(0))
            && frame.cmd == self.0
            && frame.rule_id == ACTIVE
            && frame.flags == FLAG_PROXY_PROTO)
            .then_some(&self.1)
    }

    fn allow_udp_mux(
        &self,
        scheme: &str,
        peer: SocketAddr,
        identity: Uuid,
        frame: &RvFrameHeader,
    ) -> bool {
        self.egress_on(scheme, peer, Some(identity), frame)
            .is_some()
    }
}

async fn start(cmd: FrameCmd, dst: SocketAddr) -> (SocketAddr, RuleManager) {
    let make = certificates();
    let mut entry = make(0);
    let ingress = Ingress::with_registries(entry.clone(), make(1)).await;
    entry.reverse = ingress.pool.clone();
    let target = TargetEndpoint {
        host: dst.ip().to_string(),
        port: dst.port(),
        weight: 1,
        dns_policy: DnsPolicy::Ipv4Only,
        allow_private_lan: true,
    };
    let action = Exit(
        cmd,
        EgressPolicy {
            rule: EgressRulePolicy {
                rule_id: ACTIVE.to_string(),
                lifecycle_state: RouteLifecycleState::Active.into(),
                outbound_proxy_proto: OutboundProxyProto::V2.into(),
                ..Default::default()
            },
            target: target.clone(),
            egress_bind_ip: None,
            proxy: Some(ShouldSendPp),
        },
    );
    let edge = ResolvedHop {
        hop_index: 0,
        node_id: node(1),
        scheme: return_scheme("tls"),
        endpoint: ingress.endpoint.endpoint.clone(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions: HashMap::new(),
    };
    let _exit = TunnelServerModule::new(
        ingress.client,
        DnsResolver::new().unwrap(),
        Arc::new(action),
        None,
    )
    .with_reverse_paths(
        ReversePool::default(),
        HashMap::new(),
        [(ReturnPeer::new(node(0), "tls"), (ACTIVE, ingress.endpoint))].into(),
    );
    let parked = ingress.server.accept(&ingress.listener).await.unwrap();
    let mut manager = RuleManager::new(Runtime {
        local_node: node(0),
        routes: HashMap::from([(ACTIVE, vec![edge])]),
        transports: Arc::new(entry),
        dns: Arc::new(DnsResolver::new().unwrap()),
        pipes: Arc::new(PipePool::new(1, 4096)),
        udp_workers: NonZeroUsize::MIN,
        udp_capacity: NonZeroUsize::new(4).unwrap(),
        udp_idle_secs: NonZeroU64::new(20).unwrap(),
    });
    if cmd == FrameCmd::UdpMux {
        manager = manager.with_udp_mux_rules([ACTIVE]);
    }
    let address = bind_ingress(
        &mut manager,
        cmd,
        vec![node(1)],
        target,
        &Arc::default(),
        OutboundProxyProto::V2,
    )
    .await;
    assert!(!parked.is_finished());
    (address, manager)
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn returned_tcp_uses_the_verified_origin_instead_of_the_parked_peer() {
    timeout(WAIT, async {
        let server = TcpListener::bind(BIND).await.unwrap();
        let dst = (fixture(), server.local_addr().unwrap().port()).into();
        let source = "192.0.2.24:2999".parse().unwrap();
        let (listen, manager) = start(FrameCmd::TcpConnect, dst).await;
        let mut client = TcpStream::connect(listen).await.unwrap();
        client
            .write_all(&encode_ppv1(source, listen).unwrap())
            .await
            .unwrap();
        client.write_all(b"body").await.unwrap();
        client.shutdown().await.unwrap();
        let (mut upstream, _) = server.accept().await.unwrap();
        let mut expected = encode_ppv2(source, dst).unwrap().to_vec();
        expected.extend_from_slice(b"body");
        assert_stream(&mut upstream, &expected).await;
        upstream.write_all(b"ok").await.unwrap();
        upstream.shutdown().await.unwrap();
        assert_stream(&mut client, b"ok").await;
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the isolated mtls-chain loopback namespace"]
async fn returned_udp_preserves_origin_only_on_the_first_datagram() {
    timeout(WAIT, async {
        let server = UdpSocket::bind(BIND).await.unwrap();
        let dst = (fixture(), server.local_addr().unwrap().port()).into();
        let source = "192.0.2.25:3000".parse().unwrap();
        let (listen, manager) = start(FrameCmd::UdpMux, dst).await;
        let client = UdpSocket::bind(BIND).await.unwrap();
        client.connect(listen).await.unwrap();
        let mut buf = [0; 96];
        for (index, packet) in [b"hello".as_slice(), b"again"].into_iter().enumerate() {
            client
                .send(&wrap_udp_ppv2(source, listen, packet).unwrap())
                .await
                .unwrap();
            let (n, sender) = server.recv_from(&mut buf).await.unwrap();
            if index == 0 {
                assert_eq!(&buf[..n], wrap_udp_ppv2(source, dst, packet).unwrap());
            } else {
                assert_eq!(&buf[..n], packet);
            }
            server.send_to(packet, sender).await.unwrap();
            let n = client.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], packet);
        }
        manager.shutdown().await;
    })
    .await
    .unwrap();
}
