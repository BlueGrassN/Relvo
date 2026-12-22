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
    FLAG_HAS_GRANT, FLAG_PROXY_PROTO, FrameCmd, GrantAuth, MAX_UDP_DGRAM_LEN, RvFrameHeader,
    read_header, read_udp_dgram, write_header, write_udp_dgram,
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
include!("tunnel_server/private_relay.rs");
include!("tunnel_server/grant_policy.rs");
include!("tunnel_server/forwarding.rs");

#[tokio::test]
async fn relay_meters_wire_bytes_when_copy_fails_mid_stream() {
    use relvo_core::metrics::RuleMetrics;
    timeout(DEADLINE, async {
        let mut fixture = PrivateRelay::new().await;
        let metrics = Arc::new(RuleMetrics::default());
        let resolver: Arc<dyn Fn(Uuid) -> Arc<RuleMetrics> + Send + Sync> = Arc::new({
            let metrics = metrics.clone();
            move |_| metrics.clone()
        });
        fixture.server = fixture.server.with_metrics_for(Some(resolver));
        let (mut client, mut downstream, handler) = fixture.connect("127.0.0.1:443").await;
        client.write_all(b"request-bytes").await.unwrap();
        let mut request = [0u8; 13];
        downstream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request-bytes");

        assert_eq!(metrics.wire_totals(), (13, 13));
        // A TLS stream dropped without close_notify is a failed copy.
        drop(downstream);

        let error = handler.await.unwrap().unwrap_err();
        assert!(matches!(error, CoreError::Io(_)), "{error:?}");
        let delta = metrics.drain_delta();
        assert_eq!((delta.wire_rx, delta.wire_tx), (13, 13));
        assert_eq!((delta.raw_in, delta.raw_out), (0, 0));
        let _ = client.shutdown().await;
    })
    .await
    .unwrap();
}
