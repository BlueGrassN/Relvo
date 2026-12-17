//! E2E-12. Run on an idle Linux host with `bash scripts/test-rate-accuracy.sh`.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use relvo_core::dns::DnsResolver;
use relvo_core::guard::GuardModule;
use relvo_core::sockopt::{SocketOptions, accept_tcp, connect_tcp};
use relvo_core::tcp::pacing::RateBuckets;
use relvo_core::tcp::{TcpConfig, TcpModule};
use relvo_core::{CoreError, RouteDecision};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const SAMPLE_BYTES: u32 = 10_000_000;

async fn pair() -> io::Result<(TcpStream, TcpStream)> {
    let options = SocketOptions {
        bind_ip: Some(Ipv4Addr::LOCALHOST.into()),
        ..SocketOptions::default()
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let client = connect_tcp(listener.local_addr()?, &options).await?;
    let (accepted, _) = accept_tcp(&listener, &options).await?;
    Ok((client, accepted))
}

async fn measure(
    mut client: TcpStream,
    mut target: TcpStream,
    rates: &RateBuckets,
) -> Result<u64, CoreError> {
    // Prove the relay is already forwarding before either live rate update.
    client.write_u8(0xa5).await?;
    assert_eq!(target.read_u8().await?, 0xa5);
    let mut total = 1;
    for rate in [2_500_000_u32, 5_000_000] {
        // Send enough real traffic to spend any accrued burst and an outstanding
        // splice grant. Each word identifies the phase and its stream position.
        let warmup = 2 * rates.upload.burst_bytes();
        let mut sent = vec![0; warmup + SAMPLE_BYTES as usize];
        let mut received = vec![0; sent.len()];
        let (words, remainder) = sent.as_chunks_mut::<8>();
        assert_eq!(remainder, &[]);
        for (word, sequence) in words.iter_mut().zip((u64::from(rate) << 32)..) {
            *word = sequence.to_be_bytes();
        }
        rates.upload.set_rate_bps(rate.into());
        tokio::try_join!(
            client.write_all(&sent[..warmup]),
            target.read_exact(&mut received[..warmup])
        )?;

        let start = Instant::now();
        tokio::try_join!(
            client.write_all(&sent[warmup..]),
            target.read_exact(&mut received[warmup..])
        )?;
        let seconds = start.elapsed().as_secs_f64();
        assert!(received == sent, "payload changed at {rate} B/s");
        total += sent.len() as u64;

        let measured = f64::from(SAMPLE_BYTES) / seconds;
        let error = 100.0 * (measured - f64::from(rate)) / f64::from(rate);
        println!(
            "{SAMPLE_BYTES} bytes in {seconds:.6}s, target {rate} B/s, measured {measured:.0} B/s, error {error:+.3}%"
        );
        assert!(error.abs() <= 5.0, "rate error {error:+.3}% exceeds ±5%");
    }
    client.shutdown().await?;
    assert_eq!(target.read(&mut [0]).await?, 0, "unexpected trailing data");
    target.shutdown().await?;
    assert_eq!(client.read(&mut [0]).await?, 0);
    Ok(total)
}

#[tokio::test]
#[ignore = "wall-clock acceptance requires exclusive slots via scripts/test-rate-accuracy.sh"]
async fn live_splice_rate_accuracy() -> Result<(), CoreError> {
    timeout(Duration::from_secs(30), async {
        let rates = Arc::new(RateBuckets::new(0, 0, super::BURST));
        let config = TcpConfig {
            rate_buckets: Some(rates.clone()),
            ..TcpConfig::default()
        };
        let module = TcpModule {
            selector: Arc::new(RouteDecision {
                rule_id: config.rule_id,
                hops: Vec::new(),
                target: None,
                pro_extensions: HashMap::new(),
            }),
            config,
            interceptor: Arc::new(GuardModule::default()),
            dns: Arc::new(DnsResolver::new().unwrap()),
            transports: Arc::new(TransportRegistry::new()),
            pipes: Arc::new(PipePool::new(2, 0)),
            matcher: None,
        };
        let (client, ingress) = pair().await?;
        let (outbound, target) = pair().await?;
        let (stats, total) = tokio::try_join!(
            module.relay_direct(ingress, outbound, Bytes::new()),
            measure(client, target, &rates)
        )?;
        assert_eq!((stats.a_to_b, stats.b_to_a), (total, 0));
        assert!(!stats.fallback_used, "relay fell back to buffered copy");
        assert!(module.pipes.total_created() > 0);
        assert_eq!(module.pipes.in_use(), 0);
        Ok(())
    })
    .await
    .expect("paced transfer or shutdown exceeded 30 seconds")
}
