use std::fmt::Write as _;
use std::io::ErrorKind;

use relvo_transport::wss::WssTransportModule;
use relvo_transport::{ListenerConfig, TransportError, TransportFactory};
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

use super::{
    BIND, FIRST, Fixture, HOST, LAST, NEXT, NEXT_VIA, PRIVATE, RULE, SNI, client_request, config,
    framed_exchange, hop, private_peer, rule, stop,
};

const WRONG_FIRST: Uuid = Uuid::from_u128(5);
const LOGICAL: &str = "logical.invalid:443";

async fn assert_closed(stream: &mut (impl AsyncRead + Unpin)) {
    match stream.read(&mut [0; 1]).await {
        Ok(n) => assert_eq!(n, 0, "rejected connection carried application data"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ),
            "reading rejected connection: {e}"
        ),
    }
}

async fn check_assignment(dir: &Fixture, factory: &dyn TransportFactory, endpoint: &str) {
    let scheme = factory.scheme();
    let peer = factory
        .listen(&ListenerConfig {
            scheme: scheme.into(),
            listen_addr: BIND.parse().unwrap(),
            tls_server_name: Some(SNI.into()),
            pro_extensions: std::collections::HashMap::new(),
        })
        .await
        .unwrap();
    let via = peer.local_addr().unwrap().to_string();
    for (assigned, remaining) in [
        (FIRST, None),
        (WRONG_FIRST, None),
        (FIRST, Some(1)),
        (FIRST, Some(3)),
        (WRONG_FIRST, Some(2)),
    ] {
        let mut hops = hop(assigned, scheme, endpoint, &via) + &format!("server_name = '{SNI}'\n");
        let id = Uuid::new_v4();
        if let Some(count) = remaining {
            writeln!(hops, "plan_id = '{id}'\nremaining = {count}").unwrap();
        }
        let (mut child, [listen]) = dir
            .serving(&[], |[listen]| {
                config(PRIVATE, &(rule(RULE, listen, HOST, 443) + &hops))
            })
            .await;
        dir.exchange_while_serving(&mut child, async {
            let mut client = client_request(listen).await;
            let session = peer.accept_session().await;
            if assigned == FIRST {
                let mut stream = session.unwrap().open_stream().await.unwrap();
                framed_exchange(&mut stream, &mut client, HOST, remaining.map(|n| (id, n))).await;
            } else {
                match session {
                    Err(TransportError::Tls(_)) => (),
                    Ok(session) => match session.open_stream().await {
                        Err(_) => (),
                        Ok(mut stream) => assert_closed(&mut stream).await,
                    },
                    Err(error) => panic!("unexpected {scheme} peer error: {error}"),
                }
                assert_closed(&mut client).await;
            }
        })
        .await;
        stop(&mut child).await;
    }
}

#[tokio::test]
async fn rejects_incomplete_unauthenticated_or_invalid_stages_before_readiness() {
    let dir = Fixture::new();
    private_peer(&dir);
    let valid = dir
        .accepted(|[listen]| super::first_hop(listen, PRIVATE, "tls"))
        .await;
    let id = Uuid::new_v4();
    for fields in [
        format!("plan_id = '{id}'"),
        "remaining = 1".into(),
        format!("plan_id = '{}'\nremaining = 1", Uuid::nil()),
        format!("plan_id = '{id}'\nremaining = 0"),
        format!("plan_id = '{id}'\nremaining = 4"),
        "plan_id = 'invalid'\nremaining = 1".into(),
    ] {
        dir.rejects("invalid stage", &format!("{valid}{fields}\n"))
            .await;
    }
    let stage = format!("plan_id = '{id}'\nremaining = 2\n");
    let raw = dir
        .accepted(|[listen]| super::first_hop(listen, super::RAW, "raw"))
        .await;
    dir.rejects("unauthenticated stage", &(raw + &stage)).await;
    for protocol in ["udp", "tcp_udp"] {
        let config = valid.replace("'tcp'", &format!("'{protocol}'")) + &stage;
        dir.rejects("only TCP and shared UDP can use a plan", &config)
            .await;
    }
}

#[tokio::test]
async fn private_tls_loads_relative_identity_and_authenticates_first_hop() {
    let dir = Fixture::new();
    check_assignment(&dir, &private_peer(&dir), LOGICAL).await;
}

#[tokio::test]
async fn private_tls_rejects_a_complete_path_even_with_an_authenticated_next_node() {
    let dir = Fixture::new();
    private_peer(&dir);
    let valid = dir
        .accepted(|[listen]| {
            config(
                PRIVATE,
                &(rule(RULE, listen, HOST, 443) + &hop(FIRST, "tls", LOGICAL, NEXT_VIA)),
            )
        })
        .await;
    for extra in [LAST, FIRST] {
        dir.rejects(
            "unexpected downstream assignment",
            &(valid.clone() + &hop(extra, "tls", NEXT, NEXT_VIA)),
        )
        .await;
    }
}

#[tokio::test]
async fn private_wss_authenticates_first_hop() {
    let dir = Fixture::new();
    let factory = WssTransportModule::new(private_peer(&dir), "/private").unwrap();
    check_assignment(&dir, &factory, "logical.invalid:443/private").await;
}
