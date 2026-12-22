use super::{
    BIND, CONFIG_ARGS, FIRST, Fixture, FrameCmd, HOST, PRIVATE, RAW, RULE, SNI, config, hop,
    private_peer, read_header, retry_bind, rule, stop,
};
use relvo_transport::frame::{
    read_udp_dgram,
    udp_mux::{self, Op},
};
use relvo_transport::{ListenerConfig, TransportFactory};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{Duration, timeout};

fn udp_config(
    addr: std::net::SocketAddr,
    via: &str,
    mux: bool,
    plan: Option<uuid::Uuid>,
) -> String {
    let options = if mux { "udp_mux = true\n" } else { "" };
    let stage = plan.map_or_else(String::new, |id| {
        format!("plan_id = '{id}'\nremaining = 3\n")
    });
    let row = rule(RULE, addr, HOST, 53).replace("'tcp'", "'udp'")
        + options
        + &hop(FIRST, "tls", "logical.invalid:443", via)
        + &format!("server_name = '{SNI}'\n{stage}");
    config(PRIVATE, &row)
}

async fn check(mux: bool, unsupported: bool, plan: Option<uuid::Uuid>) {
    let dir = Fixture::new();
    let tls = private_peer(&dir);
    let server = tls
        .listen(&ListenerConfig {
            scheme: "tls".into(),
            listen_addr: BIND.parse().unwrap(),
            tls_server_name: Some(SNI.into()),
            pro_extensions: std::collections::HashMap::new(),
        })
        .await
        .unwrap();
    let via = server.local_addr().unwrap().to_string();
    let (mut child, addr) = retry_bind(async || {
        let addr = UdpSocket::bind(BIND).await.unwrap().local_addr().unwrap();
        dir.write("rules.toml", udp_config(addr, &via, mux, plan));
        Ok((dir.startup(CONFIG_ARGS).await?, addr))
    })
    .await;
    dir.exchange_while_serving(&mut child, async {
        let client = UdpSocket::bind(BIND).await.unwrap();
        client.connect(addr).await.unwrap();
        client.send(b"first").await.unwrap();
        let session = server.accept_session().await.unwrap();
        let mut stream = session.open_stream().await.unwrap();
        let frame = read_header(&mut stream).await.unwrap();
        assert_eq!(frame.rule_id, RULE);
        assert_eq!(frame.plan, plan.map(uuid::Uuid::into_bytes));
        if plan.is_some() {
            assert_eq!(frame.hop_ttl, 3);
        }
        assert_eq!(frame.flags, 0);
        assert_eq!(frame.target, format!("{HOST}:53"));
        if !mux {
            assert_eq!(frame.cmd, FrameCmd::UdpStream);
            let mut data = vec![];
            read_udp_dgram(&mut stream, &mut data).await.unwrap();
            assert_eq!(data, b"first");
            return;
        }
        assert_eq!(frame.cmd, FrameCmd::UdpMux);
        let mut buf = [0; 64];
        assert!(
            timeout(Duration::from_millis(120), stream.read(&mut buf))
                .await
                .is_err(),
            "client data sent before explicit UdpMux acknowledgement"
        );
        if unsupported {
            stream.write_all(b"RVUM\x02").await.unwrap();
            stream.flush().await.unwrap();
            match stream.read(&mut buf).await {
                Ok(n) => assert_eq!(n, 0, "unsupported peer received payload"),
                Err(error) => assert!(matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
                )),
            }
            assert!(
                timeout(Duration::from_millis(180), server.accept_session())
                    .await
                    .is_err(),
                "automatic legacy fallback"
            );
            return;
        }
        udp_mux::ready(&mut stream).await.unwrap();
        let first = udp_mux::read(&mut stream).await.unwrap().unwrap();
        assert_eq!(first.op, Op::Open);
        assert_eq!(first.payload, b"first");
        udp_mux::write(&mut stream, Op::Close, first.id, b"")
            .await
            .unwrap();
        // A reply for the closed id must not leak to the next generation
        // using this same client address.
        udp_mux::write(&mut stream, Op::Reply, first.id, b"stale")
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(100), client.recv(&mut buf))
                .await
                .is_err()
        );
        client.send(b"second").await.unwrap();
        let second = udp_mux::read(&mut stream).await.unwrap().unwrap();
        assert!(second.id > first.id);
        assert_eq!(second.op, Op::Open);
        assert_eq!(second.payload, b"second");
        udp_mux::write(&mut stream, Op::Reply, first.id, b"retired")
            .await
            .unwrap();
        udp_mux::write(&mut stream, Op::Reply, second.id, b"valid")
            .await
            .unwrap();
        let n = client.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"valid");
    })
    .await;
    stop(&mut child).await;
}

#[tokio::test]
async fn opt_in_and_retired_id_isolation() {
    check(true, false, None).await;
}
#[tokio::test]
async fn shared_udp_carries_the_local_stage() {
    check(true, false, Some(uuid::Uuid::new_v4())).await;
}
#[tokio::test]
async fn unsupported_peer_receives_no_payload_or_automatic_downgrade() {
    check(true, true, None).await;
}
#[tokio::test]
async fn legacy_udp_is_still_the_default() {
    check(false, false, None).await;
}

#[tokio::test]
async fn unsupported_rule_types_are_rejected_before_readiness() {
    let dir = Fixture::new();
    let addr = UdpSocket::bind(BIND).await.unwrap().local_addr().unwrap();
    let row = rule(RULE, addr, HOST, 53) + "udp_mux = true\n";
    for protocol in ["udp", "tcp", "tcp_udp"] {
        let text = row.replace("'tcp'", &format!("'{protocol}'"));
        dir.write("rules.toml", config(RAW, &text));
        let diagnostic = dir.rejection(protocol, CONFIG_ARGS).await;
        assert!(diagnostic.contains("udp_mux"), "{diagnostic}");
    }
}
