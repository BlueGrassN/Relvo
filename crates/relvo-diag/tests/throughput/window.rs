use super::*;
use relvo_core::metrics::RuleMetrics;
use std::time::Duration;
use tokio::io::{AsyncReadExt, duplex};

const PREFIX: &[u8] = b"\xe1\x01\x01\x00\x00\x00\x04a";

async fn exchange(bytes: &[u8]) -> (Result<u32, CoreError>, Vec<u8>) {
    let metrics = RuleMetrics::default();
    let (mut client, mut server) = duplex(128);
    client.write_all(bytes).await.unwrap();
    client.shutdown().await.unwrap();
    let transfer = Transfer {
        deadline: Instant::now() + Duration::from_secs(1),
        metrics: &metrics,
    };
    let result = receive(&transfer, &mut server, PREFIX, 4).await;
    drop(server);
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(
        metrics.raw_in.load()
            + metrics.raw_out.load()
            + metrics.wire_rx.load()
            + metrics.wire_tx.load(),
        0
    );
    assert!(metrics.diag_bytes.load() > 0);
    (result, response)
}

#[tokio::test]
async fn forged_prefixes_never_receive_ready() {
    for offset in [0, 1, 6, 7] {
        let mut wrong = PREFIX.to_vec();
        wrong[offset] ^= 1;
        let (result, response) = exchange(&wrong).await;
        assert!(result.is_err());
        assert_eq!(response, Vec::<u8>::new());
    }
}

#[tokio::test]
async fn only_confirm_an_exactly_terminated_bounded_upload() {
    for suffix in [
        b"\0\0".as_slice(),
        b"\0\x05abcde",
        b"\0\x04a",
        b"\0\x04abcd\0\x01a",
    ] {
        let (result, response) = exchange(&[PREFIX, suffix].concat()).await;
        assert!(result.is_err());
        assert_eq!(response, [READY]);
    }
    let (result, response) = exchange(&[PREFIX, b"\0\x04abcd\0\0"].concat()).await;
    assert_eq!(result.unwrap(), 4);
    assert_eq!(response, [READY, 0, 0, 0, 4]);
}
