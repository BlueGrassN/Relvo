//! Authenticate a local peer and verify what the actual standalone binary sends.
use super::{
    BIND, CONFIG_ARGS, FIRST, Fixture, FrameCmd, HOST, PRIVATE, RULE, SNI, config, hop,
    private_peer, read_header, retry_bind, rule, stop,
};
use relvo_transport::frame::{
    FLAG_PROXY_PROTO, proxy::Origin, read_udp_dgram, udp_mux, write_udp_dgram,
};
use relvo_transport::proxy_proto::wrap_udp_ppv2;
use relvo_transport::{ListenerConfig, TransportFactory};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const CLIENT: &str = "192.0.2.17:2022";

fn policy(version: &str, via: &str) -> String {
    format!(
        "trusted_proxies = ['127.0.0.1/32']\ninbound_proxy_protocol = 'auto'\n\
         outbound_proxy_protocol = '{version}'\n{}server_name = '{SNI}'\n",
        hop(FIRST, "tls", "logical.invalid:443", via)
    )
}

fn local_tls() -> ListenerConfig {
    ListenerConfig {
        scheme: "tls".into(),
        listen_addr: BIND.parse().unwrap(),
        tls_server_name: Some(SNI.into()),
        pro_extensions: std::collections::HashMap::new(),
    }
}

#[tokio::test]
async fn authenticated_tcp_carries_the_validated_origin_and_selected_format() {
    let dir = Fixture::new();
    let tls = private_peer(&dir);
    let server = tls.listen(&local_tls()).await.unwrap();
    let via = server.local_addr().unwrap().to_string();
    for version in ["v1", "v2"] {
        let (mut child, [listen]) = dir
            .serving(&[], |[listen]| {
                config(
                    PRIVATE,
                    &(rule(RULE, listen, HOST, 443) + &policy(version, &via)),
                )
            })
            .await;
        dir.exchange_while_serving(&mut child, async {
            let mut client = TcpStream::connect(listen).await.unwrap();
            client
                .write_all(b"PROXY TCP4 192.0.2.17 192.0.2.11 2022 443\r\nhello")
                .await
                .unwrap();
            let session = server.accept_session().await.unwrap();
            let mut stream = session.open_stream().await.unwrap();
            let frame = read_header(&mut stream).await.unwrap();
            assert_eq!(frame.cmd, FrameCmd::TcpConnect);
            assert_eq!(frame.flags, FLAG_PROXY_PROTO);
            let origin = Origin::read(&mut stream).await.unwrap();
            assert_eq!(origin.client(), CLIENT.parse().unwrap());
            assert_eq!(origin.v2(), version == "v2");
            let mut payload = [0; 5];
            stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"hello");
            stream.write_all(b"reply").await.unwrap();
            stream.flush().await.unwrap();
            client.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"reply");
        })
        .await;
        stop(&mut child).await;
    }
}

#[tokio::test]
async fn authenticated_udp_stream_and_mux_send_each_origin_once() {
    let dir = Fixture::new();
    let tls = private_peer(&dir);
    let server = tls.listen(&local_tls()).await.unwrap();
    let via = server.local_addr().unwrap().to_string();
    let source = CLIENT.parse().unwrap();
    for mux in [false, true] {
        let (mut child, listen) = retry_bind(async || {
            let listen = UdpSocket::bind(BIND).await.unwrap().local_addr().unwrap();
            let rule = rule(RULE, listen, HOST, 53).replace("'tcp'", "'udp'")
                + &format!("udp_mux = {mux}\n")
                + &policy("v2", &via);
            dir.write("rules.toml", config(PRIVATE, &rule));
            Ok((dir.startup(CONFIG_ARGS).await?, listen))
        })
        .await;
        dir.exchange_while_serving(&mut child, async {
            let client = UdpSocket::bind(BIND).await.unwrap();
            client.connect(listen).await.unwrap();
            client
                .send(&wrap_udp_ppv2(source, listen, b"first").unwrap())
                .await
                .unwrap();
            let session = server.accept_session().await.unwrap();
            let mut stream = session.open_stream().await.unwrap();
            let frame = read_header(&mut stream).await.unwrap();
            assert_eq!(frame.flags, FLAG_PROXY_PROTO);
            let next = wrap_udp_ppv2(source, listen, b"second").unwrap();
            if mux {
                assert_eq!(frame.cmd, FrameCmd::UdpMux);
                udp_mux::ready(&mut stream).await.unwrap();
                let first = udp_mux::read(&mut stream).await.unwrap().unwrap();
                assert_eq!(first.op, udp_mux::Op::Open);
                let (origin, payload) = Origin::split_open(&first.payload).unwrap();
                assert_eq!(origin.client(), source);
                assert_eq!(payload, b"first");
                client.send(&next).await.unwrap();
                let second = udp_mux::read(&mut stream).await.unwrap().unwrap();
                assert_eq!(second.op, udp_mux::Op::Data);
                assert_eq!(second.id, first.id);
                assert_eq!(second.payload, b"second");
                udp_mux::write(&mut stream, udp_mux::Op::Reply, second.id, b"reply")
                    .await
                    .unwrap();
            } else {
                assert_eq!(frame.cmd, FrameCmd::UdpStream);
                let origin = Origin::read(&mut stream).await.unwrap();
                assert_eq!(origin.client(), source);
                assert!(origin.v2());
                let mut data = Vec::new();
                read_udp_dgram(&mut stream, &mut data).await.unwrap();
                assert_eq!(data, b"first");
                client.send(&next).await.unwrap();
                read_udp_dgram(&mut stream, &mut data).await.unwrap();
                assert_eq!(data, b"second");
                write_udp_dgram(&mut stream, b"reply").await.unwrap();
                stream.flush().await.unwrap();
            }
            let mut data = [0; 64];
            let n = client.recv(&mut data).await.unwrap();
            assert_eq!(&data[..n], b"reply");
        })
        .await;
        stop(&mut child).await;
    }
}
