use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use relvo_core::dns::DnsResolver;
use relvo_core::sockopt::{SocketOptions, bind_udp, connect_tcp};
use relvo_core::tunnel_server::{
    EgressPolicy, EgressSocket, ShouldSendPp, TunnelListener, TunnelPolicy, TunnelServerModule,
    TunnelStream, forward_connected,
};
use relvo_core::{
    CoreError, ListenerConfig, PeerGrantVerifier, TargetEndpoint, TransportError, TunnelEndpoint,
    VerifiedPeerGrant,
};
use relvo_proto::v1::{DnsPolicy, EgressRulePolicy, OutboundProxyProto, RouteLifecycleState};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{
    FLAG_HAS_GRANT, FLAG_PROXY_PROTO, FrameCmd, GrantAuth, MAX_UDP_DGRAM_LEN, NextHopSpec,
    RvFrameHeader, read_header, read_udp_dgram, write_header, write_udp_dgram,
};
use relvo_transport::proxy_proto::{
    encode_ppv1, encode_ppv2, unwrap_udp_ppv2_endpoints, wrap_udp_ppv2,
};
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::{BoxedSessionAcceptor, TransportFactory, TunnelSession};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use uuid::Uuid;

const LOOPBACK: &str = "127.0.0.1:0";
const LOOPBACK_V6: &str = "[::1]:0";
const DEADLINE: Duration = Duration::from_secs(3);
const RULE: Uuid = Uuid::from_u128(42);

include!("tunnel_server/policy.rs");
include!("tunnel_server/grant_policy.rs");
include!("tunnel_server/forwarding.rs");

#[tokio::test]
async fn relay_meters_wire_bytes_when_copy_fails_mid_stream() {
    use relvo_core::metrics::RuleMetrics;
    use socket2::SockRef;

    timeout(DEADLINE, async {
        let next = TcpListener::bind(LOOPBACK).await.unwrap();
        let hop = NextHopSpec {
            next_node_id: Uuid::nil(),
            scheme_code: 1,
            endpoint: next.local_addr().unwrap().to_string(),
            via_endpoint: None,
        };
        let metrics = Arc::new(RuleMetrics::default());
        let resolver: Arc<dyn Fn(Uuid) -> Arc<RuleMetrics> + Send + Sync> = Arc::new({
            let metrics = metrics.clone();
            move |_| metrics.clone()
        });
        let mut transports = TransportRegistry::new();
        transports.register(Arc::new(RawTransportModule));
        let server = TunnelServerModule::new(
            transports,
            DnsResolver::new().unwrap(),
            Arc::new(Policy {
                relay: Some(approved_hop(&hop)),
                ..Default::default()
            }),
            None,
        )
        .with_metrics_for(Some(resolver));
        let listener = server.listen(&listener_config()).await.unwrap();
        let addr = registered_addr(&listener);
        let handler = tokio::spawn(async move { server.accept(&listener).await });
        let mut frame = header("127.0.0.1:443");
        frame.hop_ttl = 2;
        frame.remaining_hops.push(hop);
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client, &frame).await.unwrap();
        client.write_all(b"request-bytes").await.unwrap();

        let (mut downstream, _) = next.accept().await.unwrap();
        let forwarded = read_header(&mut downstream).await.unwrap();
        assert_eq!(forwarded.cmd, FrameCmd::TcpConnect);
        let mut request = [0u8; 13];
        downstream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request-bytes");

        assert_eq!(metrics.wire_totals(), (13, 13));
        // A reset must not re-credit data or count pending reads.
        SockRef::from(&downstream)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(downstream);

        let error = handler.await.unwrap().unwrap().await.unwrap().unwrap_err();
        assert!(matches!(error, CoreError::Io(_)), "{error:?}");
        let delta = metrics.drain_delta();
        assert_eq!((delta.wire_rx, delta.wire_tx), (13, 13));
        assert_eq!((delta.raw_in, delta.raw_out), (0, 0));
        let _ = client.shutdown().await;
    })
    .await
    .unwrap();
}
