//! The UDP tuple is fixed by the authenticated TLS connection, never a
//! request address. The receiver binds locally for this job only. All replies,
//! including the first-packet proof and final receipt, stay inside mutual TLS.
use super::{
    PAYLOAD_SEED, READY, Transfer,
    budget::{DATAGRAM, Lane, Receipt},
    denied, fill_payload, require,
};
use relvo_core::CoreError;
use relvo_transport::AsyncStream;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::UdpSocket,
    time::{Instant, timeout_at},
};

const SIZE: usize = DATAGRAM as usize;
const SIGNED: usize = SIZE - 32;
const CONFIRMED: u8 = 0xac;
const TAIL: Duration = Duration::from_millis(120);

pub(super) async fn send(
    transfer: &Transfer<'_>,
    io: &mut dyn AsyncStream,
    lane: &Lane<'_>,
    peer: SocketAddr,
) -> Result<Receipt, CoreError> {
    let mut secret = [0; 32];
    transfer.read(io, &mut secret).await?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let any = match peer {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = UdpSocket::bind((any, 0)).await?;
    socket.connect(peer).await?;
    let mut packet = [0; SIZE];
    let mut seed = PAYLOAD_SEED;
    fill_payload(&mut packet[12..SIGNED], &mut seed);
    let mut sent = 0;
    let start = Instant::now();
    while sent < lane.bytes / DATAGRAM {
        lane.pace(sent * DATAGRAM).await;
        if Instant::now() >= lane.window.until() {
            break;
        }
        let micros = u64::try_from(start.elapsed().as_micros()).map_err(|_| denied())?;
        packet[..4].copy_from_slice(&sent.to_be_bytes());
        packet[4..12].copy_from_slice(&micros.to_be_bytes());
        let tag = hmac::sign(&key, &packet[..SIGNED]);
        packet[SIGNED..].copy_from_slice(tag.as_ref());
        require(socket.send(&packet).await? == SIZE)?;
        transfer.metrics.diag_bytes.add(u64::from(DATAGRAM));
        lane.window.add(DATAGRAM);
        sent += 1;
        if sent == 1 {
            // No sustained UDP upload until the encrypted peer proves receipt.
            let mut ack = [0];
            transfer.read(io, &mut ack).await?;
            require(ack == [CONFIRMED])?;
        }
    }
    require(sent > 0)?;
    lane.pace(sent * DATAGRAM).await;
    transfer.write(io, &sent.to_be_bytes()).await?;
    io.flush().await?;
    let mut reply = [0; 12];
    transfer.read(io, &mut reply).await?;
    let received = parse_count(&reply[..4])?;
    let jitter_ms = f64::from_be_bytes(reply[4..].try_into().map_err(|_| denied())?);
    require((1..=sent).contains(&received) && jitter_ms.is_finite() && jitter_ms >= 0.0)?;
    Ok(Receipt {
        delivered_bytes: received * DATAGRAM,
        packets_sent: sent,
        packets_received: received,
        jitter_ms,
    })
}

fn parse_count(bytes: &[u8]) -> Result<u32, CoreError> {
    Ok(u32::from_be_bytes(bytes.try_into().map_err(|_| denied())?))
}

struct Samples {
    key: hmac::Key,
    // A maximum 256 MiB transfer needs at most 32 KiB of sequence state.
    seen: Vec<u64>,
    max: u32,
    count: u32,
    highest: u32,
    previous: Option<f64>,
    jitter_ms: f64,
}

impl Samples {
    fn new(secret: &[u8], limit: u32) -> Self {
        let max = limit / DATAGRAM;
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
            seen: vec![0; max.div_ceil(64) as usize],
            max,
            count: 0,
            highest: 0,
            previous: None,
            jitter_ms: 0.0,
        }
    }

    fn record(&mut self, packet: &[u8], elapsed: Duration) -> Result<bool, CoreError> {
        if packet.len() != SIZE
            || hmac::verify(&self.key, &packet[..SIGNED], &packet[SIGNED..]).is_err()
        {
            return Ok(false);
        }
        let index = parse_count(&packet[..4])?;
        require(index < self.max)?;
        let word = &mut self.seen[(index / 64) as usize];
        let bit = 1 << (index % 64);
        if *word & bit != 0 {
            return Ok(false);
        }
        *word |= bit;
        let micros = u64::from_be_bytes(packet[4..12].try_into().map_err(|_| denied())?);
        require(micros <= 15_000_000)?;
        let transit =
            (elapsed.as_secs_f64() - Duration::from_micros(micros).as_secs_f64()) * 1000.0;
        if let Some(prev) = self.previous.replace(transit) {
            self.jitter_ms += ((transit - prev).abs() - self.jitter_ms) / 16.0;
        }
        self.count += 1;
        self.highest = self.highest.max(index);
        Ok(true)
    }
}

async fn collect(
    packet: &[u8],
    transfer: &Transfer<'_>,
    samples: &mut Samples,
    lane: &Lane<'_>,
    start: Instant,
    send_to: Option<&UdpSocket>,
) -> Result<(), CoreError> {
    if samples.record(packet, start.elapsed())? {
        transfer.metrics.diag_bytes.add(u64::from(DATAGRAM));
        lane.pace((samples.count - 1) * DATAGRAM).await;
        if let Some(downstream) = send_to {
            require(downstream.send(packet).await? == SIZE)?;
            transfer.metrics.diag_bytes.add(u64::from(DATAGRAM));
        }
    }
    Ok(())
}

pub(super) async fn receive(
    transfer: &Transfer<'_>,
    io: &mut dyn AsyncStream,
    lane: &Lane<'_>,
    ip: IpAddr,
    listener: SocketAddr,
    mut next: Option<(Box<dyn AsyncStream>, SocketAddr)>,
) -> Result<u32, CoreError> {
    require(listener.port() != 0)?;
    let socket = UdpSocket::bind(listener).await?;
    let mut ready = [READY; 33];
    let downstream = if let Some((stream, peer)) = &mut next {
        // The receiving endpoint supplies this one-job authentication key
        // over the verified stream. No secret or destination is on UDP.
        transfer.read(stream.as_mut(), &mut ready[1..]).await?;
        let any = if peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let out = UdpSocket::bind((any, 0)).await?;
        out.connect(*peer).await?;
        Some(out)
    } else {
        SystemRandom::new()
            .fill(&mut ready[1..])
            .map_err(|_| denied())?;
        None
    };
    let mut samples = Samples::new(&ready[1..], lane.bytes);
    transfer.write(io, &ready).await?;
    io.flush().await?;
    let mut packet = [0; SIZE + 1];
    let start = Instant::now();
    loop {
        let (n, peer) = socket.recv_from(&mut packet).await?;
        if peer.ip().to_canonical() == ip.to_canonical()
            && samples.record(&packet[..n], start.elapsed())?
        {
            require(samples.highest == 0)?;
            socket.connect(peer).await?;
            transfer.metrics.diag_bytes.add(u64::from(DATAGRAM));
            break;
        }
    }
    if let (Some(output), Some((stream, _))) = (&downstream, &mut next) {
        require(output.send(&packet[..SIZE]).await? == SIZE)?;
        transfer.metrics.diag_bytes.add(u64::from(DATAGRAM));
        let mut confirmed = [0];
        transfer.read(stream.as_mut(), &mut confirmed).await?;
        require(confirmed == [CONFIRMED])?;
    }
    transfer.write(io, &[CONFIRMED]).await?;
    io.flush().await?;
    let mut count = [0; 4];
    {
        let finish = transfer.read(io, &mut count);
        tokio::pin!(finish);
        loop {
            tokio::select! {
                biased;
                result=&mut finish=>{result?;break;}
                // Once consumed, a packet must finish pacing and forwarding,
                // even if the authenticated terminator arrives concurrently.
                result=socket.recv(&mut packet)=>collect(&packet[..result?],transfer,&mut samples,lane,start,downstream.as_ref()).await?,
            }
        }
    }
    let sent = parse_count(&count)?;
    require((1..=samples.max).contains(&sent))?;
    let until = Instant::now()
        + if downstream.is_some() {
            Duration::from_millis(20)
        } else {
            TAIL
        };
    while samples.count < sent {
        let Ok(size) = timeout_at(until, socket.recv(&mut packet)).await else {
            break;
        };
        collect(
            &packet[..size?],
            transfer,
            &mut samples,
            lane,
            start,
            downstream.as_ref(),
        )
        .await?;
    }
    require(samples.highest < sent && samples.count <= sent)?;
    let mut reply = [0; 12];
    if let Some((stream, _)) = &mut next {
        transfer.write(stream.as_mut(), &count).await?;
        stream.flush().await?;
        transfer.read(stream.as_mut(), &mut reply).await?;
        require((1..=samples.count).contains(&parse_count(&reply[..4])?))?;
    } else {
        reply[..4].copy_from_slice(&samples.count.to_be_bytes());
        reply[4..].copy_from_slice(&samples.jitter_ms.to_be_bytes());
    }
    transfer.write(io, &reply).await?;
    io.flush().await?;
    Ok(parse_count(&reply[..4])? * DATAGRAM)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unauthenticated_duplicate_and_reordered_datagrams() {
        let mut stats = Samples::new(&[9; 32], 3 * DATAGRAM);
        let mut packet = [0; SIZE];
        let elapsed = Duration::from_millis(3);
        assert!(!stats.record(&packet, elapsed).unwrap());
        for seq in [0_u32, 2, 1] {
            packet[..4].copy_from_slice(&seq.to_be_bytes());
            let tag = hmac::sign(&stats.key, &packet[..SIGNED]);
            packet[SIGNED..].copy_from_slice(tag.as_ref());
            assert!(stats.record(&packet, elapsed * seq).unwrap());
            assert!(!stats.record(&packet, elapsed).unwrap());
            packet[100] ^= 1;
            assert!(!stats.record(&packet, elapsed).unwrap());
        }
        assert_eq!(stats.count, 3);
        assert!(stats.jitter_ms > 0.0);
    }
}
