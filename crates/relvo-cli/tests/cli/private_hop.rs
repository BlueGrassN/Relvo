use std::io::ErrorKind;

use relvo_transport::frame::NextHopSpec;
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

async fn check_assignment(
    dir: &Fixture,
    factory: &dyn TransportFactory,
    endpoint: &str,
    next_node: Option<Uuid>,
) {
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
    let mut cases = vec![(FIRST, next_node), (WRONG_FIRST, next_node)];
    if next_node.is_some() {
        // A certificate assigned to a later hop must not authenticate this first hop.
        cases.push((WRONG_FIRST, Some(FIRST)));
    }
    for (assigned, onward) in cases {
        let remaining = onward.map_or_else(String::new, |id| hop(id, "tls", NEXT, NEXT_VIA));
        let hops = hop(assigned, scheme, endpoint, &via)
            + &format!("server_name = '{SNI}'\n")
            + &remaining;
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
                let expected = onward
                    .into_iter()
                    .map(|id| NextHopSpec {
                        next_node_id: id,
                        scheme_code: 2,
                        endpoint: NEXT.into(),
                        via_endpoint: Some(NEXT_VIA.into()),
                    })
                    .collect();
                framed_exchange(&mut stream, &mut client, HOST, expected).await;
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
async fn private_tls_loads_relative_identity_and_authenticates_first_hop() {
    let dir = Fixture::new();
    check_assignment(&dir, &private_peer(&dir), LOGICAL, None).await;
}

#[tokio::test]
async fn private_tls_authenticates_first_hop_and_preserves_remaining_hop() {
    let dir = Fixture::new();
    check_assignment(&dir, &private_peer(&dir), LOGICAL, Some(LAST)).await;
}

#[tokio::test]
async fn private_wss_authenticates_first_hop_and_preserves_remaining_hop() {
    let dir = Fixture::new();
    let factory = WssTransportModule::new(private_peer(&dir), "/private").unwrap();
    check_assignment(&dir, &factory, "logical.invalid:443/private", Some(LAST)).await;
}
