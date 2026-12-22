//! Linux small datagrams on one already authorized, connected UDP socket.
//! Never wait for another frame, join payloads or change their destinations.
use super::{Client, CoreError, Egress, Instant, Op, Packet, mux};
use nix::sys::socket::{MsgFlags, MultiHeaders, SockaddrStorage, sendmmsg};
use std::cell::RefCell;
use std::io::IoSlice;
use std::os::fd::AsRawFd;

const SMALL: usize = 512;
type Payloads = [Vec<u8>; mux::READ_AHEAD];

thread_local! {
    static HEADERS: RefCell<MultiHeaders<SockaddrStorage>> =
        RefCell::new(MultiHeaders::preallocate(mux::READ_AHEAD, None));
}

#[derive(Default)]
struct Prefix {
    accepted: usize,
    bytes: u64,
    short: bool,
}

impl Prefix {
    fn note(&mut self, wanted: usize, written: usize) {
        self.accepted += 1;
        if wanted == written {
            self.bytes += written as u64;
        } else {
            self.short = true;
        }
    }
}

fn submit(client: &Client, payloads: &[Vec<u8>]) -> Prefix {
    let mut slices = [[IoSlice::new(&[])]; mux::READ_AHEAD];
    for (slot, bytes) in slices.iter_mut().zip(payloads) {
        slot[0] = IoSlice::new(bytes);
    }
    HEADERS.with_borrow_mut(|headers| {
        let mut sent = Prefix::default();
        if let Ok(messages) = sendmmsg(
            client.socket.as_raw_fd(),
            headers,
            &slices[..payloads.len()],
            &[None; mux::READ_AHEAD][..payloads.len()],
            [],
            MsgFlags::MSG_DONTWAIT,
        ) {
            for (packet, message) in payloads.iter().zip(messages) {
                sent.note(packet.len(), message.bytes);
            }
        }
        sent
    })
}

impl Egress<'_> {
    pub(super) fn can_batch(&self, packet: &Packet) -> bool {
        packet.op == Op::Data
            && packet.payload.len() <= SMALL
            && packet.id <= self.high
            && self.target.buckets.is_none()
            && self.clients.contains_key(&packet.id)
    }

    pub(super) async fn batch_requests(
        &mut self,
        rx: &mut mux::Frames,
        first: Packet,
    ) -> Result<(), CoreError> {
        let id = first.id;
        let mut payloads = Payloads::default();
        payloads[0] = first.payload;
        let mut count = 1;
        let mut following = None;
        for slot in &mut payloads[1..] {
            let Ok(frame) = rx.try_recv() else { break };
            match frame {
                Ok(packet)
                    if packet.op == Op::Data
                        && packet.id == id
                        && packet.payload.len() <= SMALL =>
                {
                    *slot = packet.payload;
                    count += 1;
                }
                other => {
                    following = Some(other);
                    break;
                }
            }
        }
        self.deliver(id, payloads, count, submit).await?;
        if let Some(packet) = following {
            self.request(packet?).await?;
        }
        Ok(())
    }

    async fn deliver(
        &mut self,
        id: u64,
        payloads: Payloads,
        count: usize,
        submit_batch: impl FnOnce(&Client, &[Vec<u8>]) -> Prefix,
    ) -> Result<(), CoreError> {
        let Some(client) = self.clients.get_mut(&id) else {
            return Ok(());
        };
        if client.expires <= Instant::now() {
            return self.close(id);
        }
        let mut sent = Prefix::default();
        if count > 1 {
            sent = submit_batch(client, &payloads[..count]);
            if sent.accepted != 0 {
                client.expires = Instant::now() + self.idle;
                if let Some(metrics) = &self.target.metrics {
                    metrics.add_forwarded(sent.bytes);
                }
            }
            if sent.short {
                return self.close(id);
            }
        }
        // No replay of accepted messages. Ordinary sends retain their
        // deadline, error handling and exact-length accounting.
        for payload in payloads.into_iter().take(count).skip(sent.accepted) {
            self.request(Packet {
                op: Op::Data,
                id,
                payload,
            })
            .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::STREAMS;
    use super::super::duplex::{client, empty};
    use super::super::{Arc, Duration, RateBuckets, RuleMetrics, UdpSocket, timeout};
    use super::*;
    use tokio::sync::mpsc;
    use uuid::Uuid;

    fn data(id: u64, payload: &[u8]) -> Packet {
        Packet {
            op: Op::Data,
            id,
            payload: payload.to_vec(),
        }
    }

    #[tokio::test]
    async fn partial_success_retries_only_the_remaining_datagrams() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let path = STREAMS.acquire(Uuid::new_v4(), 256, 32).unwrap();
        let (session, source) = client(&path, &target).await;
        let mut state = empty(&path);
        state.high = 1;
        state.clients.insert(1, session);
        let metrics = Arc::new(RuleMetrics::default());
        state.target.metrics = Some(metrics.clone());
        let packets = array_payloads();
        state
            .deliver(1, packets.clone(), 4, |socket, group| {
                let prefix = submit(socket, &group[..2]);
                assert_eq!(prefix.accepted, 2);
                prefix
            })
            .await
            .unwrap();
        let mut buf = [0_u8; 1024];
        for payload in &packets[..4] {
            let (len, from) = timeout(Duration::from_secs(2), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, source);
            assert_eq!(&buf[..len], payload);
        }
        assert_eq!(
            target.try_recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(metrics.wire_totals(), (643, 643));
        assert!(state.closing.is_empty());
    }

    fn array_payloads() -> Payloads {
        let mut packets = Payloads::default();
        packets[0] = vec![11; 64];
        packets[2] = vec![22; 67];
        packets[3] = vec![33; 512];
        packets
    }

    #[tokio::test]
    async fn sender_keeps_mixed_lengths_sources_and_close_order() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let path = STREAMS.acquire(Uuid::new_v4(), 256, 32).unwrap();
        let (first, source) = client(&path, &target).await;
        let (second, other) = client(&path, &target).await;
        let mut state = empty(&path);
        state.high = 2;
        state.clients = [(1, first), (2, second)].into();
        let packets = array_payloads();
        let first = data(1, &packets[0]);
        assert!(!state.can_batch(&data(3, b"future")));
        assert!(!state.can_batch(&data(1, &[0; 513])));
        state.target.buckets = Some(Arc::new(RateBuckets::new(1, 1, 1)));
        assert!(!state.can_batch(&first));
        state.target.buckets = None;
        assert!(state.can_batch(&first));
        let (tx, mut rx) = mpsc::channel(mux::READ_AHEAD);
        for packet in &packets[1..4] {
            tx.try_send(Ok(data(1, packet))).unwrap();
        }
        tx.try_send(Ok(data(2, b"other"))).unwrap();
        tx.try_send(Ok(Packet {
            op: Op::Close,
            id: 1,
            payload: Vec::new(),
        }))
        .unwrap();
        tx.try_send(Ok(data(1, b"stale"))).unwrap();
        state.requests(&mut rx, first).await.unwrap();
        let close = rx.try_recv().unwrap().unwrap();
        assert_eq!(close.op, Op::Close);
        state.requests(&mut rx, close).await.unwrap();
        state.requests(&mut rx, data(1, b"late")).await.unwrap();
        let mut buf = [0_u8; 1024];
        for payload in &packets[..4] {
            let (n, from) = timeout(Duration::from_secs(2), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, source);
            assert_eq!(&buf[..n], payload);
        }
        assert_eq!(
            timeout(Duration::from_secs(2), target.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            (5, other)
        );
        assert_eq!(&buf[..5], b"other");
        assert_eq!(
            target.try_recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
