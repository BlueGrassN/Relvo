use super::*;
use relvo_core::metrics::RuleMetrics;
use std::time::Duration;
use tokio::io::{AsyncReadExt, duplex};

fn sample_window() -> Window {
    let mut window = Window::new(
        &relvo_proto::v1::DiagThroughputPermit {
            protocol: "tcp".into(),
            streams: 1,
            duration_secs: 1,
            payload_bytes: 1024,
            probe_id: "a".into(),
            ..Default::default()
        },
        std::sync::Arc::default(),
    )
    .unwrap();
    // Exercise the block parser with a deliberately small byte fixture.
    window.bytes = 4;
    window
}

fn prefix() -> Vec<u8> {
    let mut request = offer(&sample_window()).unwrap();
    request.push(0);
    request
}

async fn exchange(bytes: &[u8]) -> (Result<u32, CoreError>, Vec<u8>) {
    let metrics = RuleMetrics::default();
    let (mut client, mut server) = duplex(128);
    client.write_all(bytes).await.unwrap();
    client.shutdown().await.unwrap();
    let transfer = Transfer {
        deadline: Instant::now() + Duration::from_secs(1),
        metrics: &metrics,
    };
    let window = sample_window();
    let result = async {
        let lane = accept(&transfer, &mut server, &offer(&window)?, &window).await?;
        receive(&transfer, &mut server, &lane, None).await
    }
    .await;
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
    for offset in 0..prefix().len() {
        let mut wrong = prefix();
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
        let (result, response) = exchange(&[prefix().as_slice(), suffix].concat()).await;
        assert!(result.is_err());
        assert_eq!(response, [READY]);
    }
    let (result, response) = exchange(&[prefix().as_slice(), b"\0\x04abcd\0\0"].concat()).await;
    assert_eq!(result.unwrap(), 4);
    assert_eq!(response, [READY, 0, 0, 0, 4]);
}
