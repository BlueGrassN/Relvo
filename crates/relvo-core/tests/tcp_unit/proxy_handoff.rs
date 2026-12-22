//! Native loopback E2E-11. Exercise the full direct forwarder for each header pair.
use super::{
    DEADLINE, GuardModule, ProxyProtoMode, SourceIpPolicy, TcpConfig, connect, encode_ppv2, finish,
    fixture_target, ingress, listener, route,
};
use relvo_core::metrics::RuleMetrics;
use relvo_transport::proxy_proto::encode_ppv1;
use std::{net::SocketAddr, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

fn header(v1: bool, source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    let encode = if v1 { encode_ppv1 } else { encode_ppv2 };
    encode(source, destination).unwrap().to_vec()
}

async fn round_trip(input: ProxyProtoMode, v1: bool, output: ProxyProtoMode, claimed: SocketAddr) {
    let backend = listener().await;
    let destination = fixture_target(backend.local_addr().unwrap().port());
    let guard = Arc::new(GuardModule::new(
        SourceIpPolicy::parse(&[claimed.ip().to_string()], &[]).unwrap(),
        None,
    ));
    let metrics = Arc::new(RuleMetrics::default());
    let relay = ingress(
        TcpConfig {
            proxy_mode: input,
            outbound_proxy_mode: output,
            trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
            metrics: Some(metrics.clone()),
            idle_timeout: Some(DEADLINE),
            ..TcpConfig::default()
        },
        route("198.18.0.1", destination.port()),
        guard.clone(),
    );
    let pool = relay.pipes.clone();
    let (mut client, _, task) = connect(relay).await;
    let original = if claimed.is_ipv6() {
        "[2001:db8::4]:443".parse().unwrap()
    } else {
        client.peer_addr().unwrap()
    };
    let mut first = header(v1, claimed, original);
    first.extend_from_slice(b"retained");
    client.write_all(&first).await.unwrap();

    let (mut target, _) = backend.accept().await.unwrap();
    let destination = if claimed.is_ipv6() {
        SocketAddr::new(
            std::net::Ipv4Addr::new(198, 18, 0, 1)
                .to_ipv6_mapped()
                .into(),
            destination.port(),
        )
    } else {
        destination
    };
    let mut expected = header(output == ProxyProtoMode::V1Only, claimed, destination);
    expected.extend_from_slice(b"retained");
    let mut actual = vec![0; expected.len()];
    target.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, expected);
    // Only bytes submitted AFTER the initial prefix arrived can exercise
    // the upload splice. No response is in flight at this point.
    let body: Vec<_> = (0..=255_u8).cycle().take(131_073).collect();
    let mut received = Vec::new();
    let send = async {
        client.write_all(&body).await.unwrap();
        client.shutdown().await.unwrap();
    };
    let read = async {
        (&mut target)
            .take(body.len() as u64 + 1)
            .read_to_end(&mut received)
            .await
            .unwrap();
    };
    tokio::join!(send, read);
    assert!(received == body);
    assert!(pool.total_created() > 0);
    target.write_all(b"done").await.unwrap();
    target.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.take(5).read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"done");
    finish(task).await.unwrap();
    assert_eq!(pool.in_use(), 0);
    assert_eq!(guard.active_connections(), 0);
    assert_eq!(metrics.raw_in.load(), body.len() as u64 + 8);
    assert_eq!(metrics.raw_out.load(), 4);
}

#[tokio::test]
#[ignore = "requires the udp loopback namespace with the TCP DNAT fixture"]
async fn trusted_inbound_to_direct_outbound_matrix() {
    use ProxyProtoMode::{AutoAccept, V1Only, V2Only};
    for (input, v1) in [
        (V1Only, true),
        (V2Only, false),
        (AutoAccept, true),
        (AutoAccept, false),
    ] {
        for output in [V1Only, V2Only] {
            for claimed in ["192.0.2.3:54321", "[2001:db8::3]:54321"] {
                timeout(
                    DEADLINE,
                    round_trip(input, v1, output, claimed.parse().unwrap()),
                )
                .await
                .unwrap();
            }
        }
    }
}
