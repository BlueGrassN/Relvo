//! Drain one bounded burst on the same connected upstream. Never retain
//! buffers across a yield or combine associations, endpoints or policies.
use std::cell::RefCell;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use nix::errno::Errno;
use nix::sys::socket::{
    ControlMessage, MsgFlags, MultiHeaders, SockaddrStorage, sendmmsg, sendmsg,
};
use tokio::net::UdpSocket;

use super::{Reader, ReplyAddress, SLOTS, UdpRouteConfig, send};
use crate::udp::relay::reply::Mode;
use crate::udp::{is_transient_udp_error, note_transient_udp_error, same_socket_addr};

type Headers = RefCell<MultiHeaders<SockaddrStorage>>;
thread_local! {
    // Each family has a different control length. Do not retain control
    // information when switching from a wildcard to a bound listener.
    static BOUND: Headers = RefCell::new(MultiHeaders::preallocate(SLOTS, None));
    static V4: Headers = RefCell::new(MultiHeaders::preallocate(SLOTS, Some(nix::cmsg_space!([u32; 3]))));
    static V6: Headers = RefCell::new(MultiHeaders::preallocate(SLOTS, Some(nix::cmsg_space!([u32; 5]))));
}

impl Reader {
    pub(in super::super) fn replies(
        &mut self,
        mode: &Mode,
        upstream: &UdpSocket,
        listener: &UdpSocket,
        peer: SocketAddr,
        reply: &ReplyAddress,
    ) -> io::Result<Option<(bool, usize)>> {
        let Mode::Direct { target, policy } = mode else {
            return Ok(None);
        };
        let route = policy.load();
        let batch = match self.receive(upstream, &route, SLOTS) {
            Ok(Some(batch)) => batch,
            Ok(None) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Some((false, 0))),
            Err(e) => return Err(e),
        };
        let mut chunks = [[IoSlice::new(&[])]; SLOTS];
        let mut count = 0;
        for packet in batch.packets() {
            if same_socket_addr(*target, packet.peer) {
                chunks[count][0] = IoSlice::new(packet.payload());
                count += 1;
            }
        }
        let parts = &chunks[..count];
        if let Some(bytes) = self.segments(listener, peer, reply, parts)? {
            if let Some(metrics) = &route.metrics {
                metrics.record_payload(0, bytes as u64, bytes as u64);
            }
            return Ok(Some((true, batch.received)));
        }
        let mut accepted = [0; SLOTS];
        let result = if count > 1 {
            reply.with_control(|control| send_many(listener, peer, parts, control, &mut accepted))
        } else {
            Ok(0)
        };
        let sent = match result {
            Ok(sent) => sent,
            Err(error) => {
                if matches!(error, Errno::ENOSYS | Errno::EOPNOTSUPP | Errno::EPERM) {
                    self.enabled = false;
                }
                0
            }
        };
        deliver(
            &route,
            parts,
            &accepted[..sent],
            &mut self.failures,
            |data| reply.send_to(listener, peer, data),
        )
        .map(|delivered| Some((delivered, batch.received)))
    }

    // A single GSO submission can address only one client and one local
    // source. Keep the listener's packet info, even on wildcard bindings.
    // If the path cannot segment this batch, fall through to sendmmsg.
    fn segments(
        &mut self,
        listener: &UdpSocket,
        peer: SocketAddr,
        reply: &ReplyAddress,
        parts: &[[IoSlice<'_>; 1]],
    ) -> io::Result<Option<usize>> {
        if parts.len() < 2 || self.segmented == Some(false) {
            return Ok(None);
        }
        let size = parts[0][0].len();
        let total = size * parts.len();
        if size == 0
            || total > send::MAX_AGGREGATE
            || parts.iter().any(|[part]| part.len() != size)
            || !*self
                .segmented
                .get_or_insert_with(|| send::supports_gso(listener))
        {
            return Ok(None);
        }
        let segment = u16::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?;
        let dest = SockaddrStorage::from(peer);
        let result = reply.with_control(|info| {
            let transmit = |controls: &[ControlMessage<'_>]| {
                sendmsg(
                    listener.as_raw_fd(),
                    parts.as_flattened(),
                    controls,
                    MsgFlags::MSG_DONTWAIT,
                    Some(&dest),
                )
            };
            let gso = ControlMessage::UdpGsoSegments(&segment);
            match info {
                Some(info) => transmit(&[gso, info]),
                None => transmit(&[gso]),
            }
        });
        match result {
            Ok(sent) if sent == total => Ok(Some(total)),
            // A partially accepted write must never be replayed.
            Ok(_) => Err(io::ErrorKind::WriteZero.into()),
            Err(error) => {
                if matches!(
                    error,
                    Errno::ENOPROTOOPT | Errno::EOPNOTSUPP | Errno::ENOSYS | Errno::EPERM
                ) {
                    self.segmented = Some(false);
                }
                Ok(None)
            }
        }
    }
}

// A successful partial sendmmsg consumed only a prefix. Retry the unsent
// suffix in order, propagating permanent errors without duplicating data.
fn deliver(
    route: &UdpRouteConfig,
    parts: &[[IoSlice<'_>; 1]],
    sent: &[usize],
    errors: &mut u64,
    fallback: impl Fn(&[u8]) -> io::Result<usize>,
) -> io::Result<bool> {
    let mut delivered = false;
    let mut short = false;
    for (index, [packet]) in parts.iter().enumerate() {
        if index >= sent.len() {
            match fallback(packet) {
                Ok(n) if n == packet.len() => {}
                Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                Err(e) if is_transient_udp_error(&e) => {
                    note_transient_udp_error(errors, &e);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        if sent.get(index).is_some_and(|n| *n != packet.len()) {
            // A consumed short write can neither be charged nor retried.
            short = true;
            continue;
        }
        if let Some(metrics) = &route.metrics {
            let n = packet.len() as u64;
            metrics.record_payload(0, n, n);
        }
        delivered = true;
    }
    if short {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(delivered)
}

fn send_many(
    socket: &UdpSocket,
    peer: SocketAddr,
    parts: &[[IoSlice<'_>; 1]],
    control: Option<ControlMessage<'_>>,
    accepted: &mut [usize; SLOTS],
) -> nix::Result<usize> {
    let headers = match &control {
        Some(ControlMessage::Ipv4PacketInfo(_)) => &V4,
        Some(ControlMessage::Ipv6PacketInfo(_)) => &V6,
        Some(_) => return Err(Errno::EOPNOTSUPP),
        None => &BOUND,
    };
    let destinations = [Some(SockaddrStorage::from(peer)); SLOTS];
    headers.with_borrow_mut(|buffer| {
        let result = sendmmsg(
            socket.as_raw_fd(),
            buffer,
            parts,
            &destinations[..parts.len()],
            control.as_slice(),
            MsgFlags::MSG_DONTWAIT,
        )?;
        let mut count = 0;
        for (size, message) in accepted.iter_mut().zip(result) {
            *size = message.bytes;
            count += 1;
        }
        Ok(count)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::GuardModule;
    use crate::metrics::RuleMetrics;
    use crate::udp::{UdpProxyConfig, pktinfo};
    use arc_swap::ArcSwap;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    fn policy(target: SocketAddr) -> UdpRouteConfig {
        UdpRouteConfig {
            target,
            guard: Arc::new(GuardModule::default()),
            allow_private_lan: true,
            egress_bind_ip: None,
            proxy: UdpProxyConfig::default(),
            peek: crate::peek::PeekPolicy::default(),
            rate_buckets: None,
            metrics: Some(Arc::new(RuleMetrics::default())),
            idle_override: None,
            version: 1,
        }
    }

    #[test]
    fn retry_only_unsent_packets_preserving_order_and_accounting() {
        let route = policy(([127, 0, 0, 1], 1234).into());
        let parts = [b"first".as_slice(), b"", b"second", b"third", b"last"]
            .map(|data| [IoSlice::new(data)]);
        let mut errors = 0;
        let calls = RefCell::new(Vec::new());
        let send = |data: &[u8]| {
            calls.borrow_mut().push(data.to_vec());
            if data == b"third" {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(data.len())
        };
        assert!(deliver(&route, &parts, &[5, 0], &mut errors, send).unwrap());
        assert_eq!(*calls.borrow(), [b"second".as_slice(), b"third", b"last"]);
        assert_eq!(errors, 1);
        let metrics = route.metrics.as_ref().unwrap();
        assert_eq!(metrics.wire_totals(), (15, 15));
        calls.borrow_mut().clear();
        let err = deliver(&route, &parts, &[5, 0, 4, 5], &mut errors, send).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);
        assert_eq!(*calls.borrow(), [b"last"]);
        assert_eq!(metrics.wire_totals(), (29, 29));
    }

    #[tokio::test]
    async fn equal_replies_keep_each_boundary_source_and_debit() {
        timeout(Duration::from_secs(5), async {
            for bind in ["127.0.0.1:0", "0.0.0.0:0", "[::]:0"] {
                let listener = match std::net::UdpSocket::bind(bind) {
                    Ok(socket) => socket,
                    Err(error)
                        if bind.starts_with('[')
                            && matches!(
                                error.kind(),
                                io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
                            ) =>
                    {
                        continue;
                    }
                    Err(error) => panic!("{bind} bind failed {error}"),
                };
                listener.set_nonblocking(true).unwrap();
                pktinfo::enable(&listener).unwrap();
                let listener = UdpSocket::from_std(listener).unwrap();
                let local = listener.local_addr().unwrap();
                let addr = match bind {
                    "0.0.0.0:0" => SocketAddr::from(([127, 0, 0, 2], local.port())),
                    "[::]:0" => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, local.port())),
                    _ => local,
                };
                let client = UdpSocket::bind(if local.is_ipv6() {
                    "[::1]:0"
                } else {
                    "127.0.0.1:0"
                })
                .await
                .unwrap();
                client.send_to(b"open", addr).await.unwrap();
                listener.readable().await.unwrap();
                let mut data = vec![0; 65535];
                let (_, peer, info) = pktinfo::Receiver::new(local)
                    .try_recv(&listener, &mut data)
                    .unwrap();
                let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let target = source.local_addr().unwrap();
                upstream.connect(target).await.unwrap();
                let route = Arc::new(policy(target));
                let mode = Mode::Direct {
                    target,
                    policy: Arc::new(ArcSwap::from(route.clone())),
                };
                let mut reader = Reader::new(target, None);
                for round in 1..=2 {
                    if round == 2 {
                        reader.segmented = Some(false);
                    }
                    for i in 0..8 {
                        source
                            .send_to(&[i; 1200], upstream.local_addr().unwrap())
                            .await
                            .unwrap();
                    }
                    upstream.readable().await.unwrap();
                    assert_eq!(
                        reader
                            .replies(&mode, &upstream, &listener, peer, &info)
                            .unwrap(),
                        Some((true, 8))
                    );
                    if round == 1 {
                        assert_eq!(reader.segmented, Some(send::supports_gso(&listener)));
                    }
                    for i in 0..8 {
                        let (len, sender) = client.recv_from(&mut data).await.unwrap();
                        assert_eq!(sender, addr);
                        assert_eq!(data[..len], [i; 1200]);
                    }
                    let bytes = round * 9600;
                    assert_eq!(
                        route.metrics.as_ref().unwrap().wire_totals(),
                        (bytes, bytes)
                    );
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mixed_replies_keep_source_boundaries_and_accounting() {
        timeout(Duration::from_secs(5), async {
            for wildcard in [false, true, false] {
                let listener =
                    std::net::UdpSocket::bind(if wildcard { "0.0.0.0:0" } else { "127.0.0.1:0" })
                        .unwrap();
                listener.set_nonblocking(true).unwrap();
                pktinfo::enable(&listener).unwrap();
                let listener = UdpSocket::from_std(listener).unwrap();
                let local = listener.local_addr().unwrap();
                let address =
                    SocketAddr::from(([127, 0, 0, if wildcard { 2 } else { 1 }], local.port()));
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let target_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let target = target_socket.local_addr().unwrap();
                upstream.connect(target).await.unwrap();
                client.send_to(b"open", address).await.unwrap();
                listener.readable().await.unwrap();
                let mut buf = vec![0; 65_535];
                let (_, peer, info) = pktinfo::Receiver::new(local)
                    .try_recv(&listener, &mut buf)
                    .unwrap();
                assert_eq!(info.local_addr(), address);
                let route = Arc::new(policy(target));
                let policy = Arc::new(ArcSwap::from(route.clone()));
                let mode = Mode::Direct {
                    target,
                    policy: policy.clone(),
                };
                let mut reader = Reader::new(target, None);
                let payloads = [vec![1; 1200], vec![], vec![2; 17], vec![7; 60000]];
                for data in &payloads {
                    target_socket
                        .send_to(data, upstream.local_addr().unwrap())
                        .await
                        .unwrap();
                }
                upstream.readable().await.unwrap();
                let mut limited = (*route).clone();
                limited.rate_buckets =
                    Some(Arc::new(crate::tcp::pacing::RateBuckets::new(1, 1, 1)));
                policy.store(Arc::new(limited));
                assert_eq!(
                    reader
                        .replies(&mode, &upstream, &listener, peer, &info)
                        .unwrap(),
                    None
                );
                policy.store(route.clone());
                assert_eq!(
                    reader
                        .replies(&mode, &upstream, &listener, peer, &info)
                        .unwrap(),
                    Some((true, 4))
                );
                assert!(reader.enabled);
                for expected in payloads {
                    let (len, sender) = client.recv_from(&mut buf).await.unwrap();
                    assert_eq!(sender, address);
                    assert_eq!(buf[..len], expected);
                }
                assert_eq!(
                    route.metrics.as_ref().unwrap().wire_totals(),
                    (61217, 61217)
                );
            }
        })
        .await
        .unwrap();
    }
}
