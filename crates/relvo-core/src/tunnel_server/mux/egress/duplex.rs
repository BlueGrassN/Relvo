#![cfg(test)]

//! A blocked response must not stop delivery of complete incoming requests.
use super::super::STREAMS;
use super::*;
use tokio::io::{AsyncReadExt, duplex};
use uuid::Uuid;

pub(super) async fn client(path: &Permit, target: &UdpSocket) -> (Client, SocketAddr) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(target.local_addr().unwrap()).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let client = Client {
        socket,
        expires: Instant::now() + DEFAULT_IDLE,
        _permit: SOCKETS.acquire(path.node, 1024, 256).unwrap(),
        _gauge: None,
    };
    (client, addr)
}

pub(super) fn empty(path: &Permit) -> Egress<'_> {
    Egress {
        path,
        target: Destination {
            candidates: Vec::new(),
            proxy: false,
            allow_lan: false,
            opts: SocketOptions::default(),
            deadline: std::time::Instant::now() + DEFAULT_IDLE,
            idle: None,
            buckets: None,
            metrics: None,
        },
        idle: DEFAULT_IDLE,
        clients: BTreeMap::new(),
        high: 0,
        closing: VecDeque::new(),
        history: History::new(),
    }
}

#[test]
fn pending_close_ids_are_bounded_and_ordered() {
    let path = STREAMS.acquire(Uuid::new_v4(), 256, 32).unwrap();
    let mut state = empty(&path);
    let cap = u64::try_from(MAX_CLIENTS).unwrap();
    for id in 1..=cap {
        state.close(id).unwrap();
    }
    assert!(state.close(cap + 1).is_err());
    assert!(state.closing.into_iter().eq(1..=cap));
}

#[tokio::test]
async fn blocked_reply_still_drains_uploads_beyond_reader_capacity() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let path = STREAMS.acquire(Uuid::new_v4(), 256, 32).unwrap();
    let (first, old_addr) = client(&path, &target).await;
    let (second, new_addr) = client(&path, &target).await;
    let mut state = empty(&path);
    state.clients = [(1, first), (2, second)].into();
    state.high = 2;
    let (mut peer, server) = duplex(32);
    let (reader, mut writer) = tokio::io::split(server);
    let run = mux::with_reader(reader, |rx| state.drive(&mut writer, rx));
    let exercise = async {
        target.send_to(&[7; 128], old_addr).await.unwrap();
        // One byte confirms the first reply is mid-write. Deliberately leave
        // the rest unread until more than eight requests cross the stream.
        assert_eq!(peer.read_u8().await.unwrap(), Op::Reply as u8);
        udp_mux::write(&mut peer, Op::Close, 1, &[]).await.unwrap();
        // No candidate is available for this OPEN. Its CLOSE must wait
        // behind the partially written reply without blocking client 2.
        udp_mux::write(&mut peer, Op::Open, 3, &[]).await.unwrap();
        let upload = async {
            for n in 0..32 {
                udp_mux::write(&mut peer, Op::Data, 2, &[n; 64])
                    .await
                    .unwrap();
            }
        };
        let observe = async {
            for n in 0..32 {
                let mut buf = [0; 64];
                assert_eq!(target.recv_from(&mut buf).await.unwrap(), (64, new_addr));
                assert_eq!(buf, [n; 64]);
            }
        };
        tokio::join!(upload, observe);
        assert_eq!(peer.read_u64().await.unwrap(), 1);
        assert_eq!(peer.read_u16().await.unwrap(), 128);
        let mut tail = [0; 128];
        peer.read_exact(&mut tail).await.unwrap();
        assert_eq!(tail, [7; 128]);
        let close = udp_mux::read(&mut peer).await.unwrap().unwrap();
        assert_eq!((close.op, close.id), (Op::Close, 3));
        target.send_to(b"post-burst", new_addr).await.unwrap();
        let reply = udp_mux::read(&mut peer).await.unwrap().unwrap();
        assert_eq!((reply.op, reply.id), (Op::Reply, 2));
        assert_eq!(reply.payload, b"post-burst");
        peer.shutdown().await.unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(2), async {
        tokio::join!(run, exercise)
    })
    .await
    .expect("blocked reply stalled both directions");
    result.unwrap();
    assert!(!state.clients.contains_key(&1));
    assert!(state.clients.contains_key(&2));
}
