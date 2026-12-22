//! Linux read-ahead for unpaced direct listeners. The kernel's
//! reuseport mapping, session ownership and connected upstream stay unchanged.
use std::cell::{Cell, RefCell};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::udp::pktinfo::{self, ReplyAddress};
use nix::errno::Errno;
use nix::sys::socket::{MsgFlags, MultiHeaders, SockaddrStorage, recvmmsg};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use super::super::UdpRouteConfig;

mod replies;
mod send;

const SLOTS: usize = 16;
const MAX_DATAGRAM: usize = u16::MAX as usize;

thread_local! {
    // recvmmsg writes msg_namelen back into each header. Keep the two
    // families separate so IPv4 lengths never truncate IPv6 addresses.
    static IPV4: RefCell<MultiHeaders<SockaddrStorage>> = RefCell::new(MultiHeaders::preallocate(SLOTS, None));
    static IPV4_WILDCARD: RefCell<MultiHeaders<SockaddrStorage>> = RefCell::new(wildcard_headers());
    static IPV6: RefCell<MultiHeaders<SockaddrStorage>> = RefCell::new(MultiHeaders::preallocate(SLOTS, None));
    // A publication could introduce pacing after the receive syscall.
    // A task awaiting those tokens keeps the credit of its original thread.
    static IN_USE: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    static FREE: Cell<Vec<Packet>> = const { Cell::new(Vec::new()) };
}

fn wildcard_headers() -> MultiHeaders<SockaddrStorage> {
    MultiHeaders::preallocate(SLOTS, Some(nix::cmsg_space!([u32; 3], [u32; 5])))
}

pub(super) struct Reader {
    local: SocketAddr,
    enabled: bool,
    segmented: Option<bool>,
    failures: u64,
}

fn plain(route: &UdpRouteConfig) -> bool {
    // Signed users have a live rate pair even at zero. Keep checking the
    // current pair so taking a new limit immediately disables batching.
    route.proxy.trusted_proxies.is_none()
        && !route.proxy.send_v2
        && route.guard.listener.is_none()
        && route
            .guard
            .policy
            .as_ref()
            .is_none_or(|p| p.allows_udp_batch())
        && route
            .rate_buckets
            .as_ref()
            .is_none_or(|b| b.upload.is_unlimited() && b.download.is_unlimited())
}

impl Reader {
    pub(super) fn new(local: SocketAddr, socket_buffer: Option<usize>) -> Self {
        Self {
            local,
            // Explicit memory-budget profiles keep the single-buffer path.
            enabled: socket_buffer.is_none(),
            segmented: None,
            failures: 0,
        }
    }

    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        route: &UdpRouteConfig,
        left: usize,
    ) -> io::Result<Option<Batch>> {
        if !self.enabled || !plain(route) {
            return Ok(None);
        }
        let Some(mut batch) = Batch::take() else {
            return Ok(None);
        };
        let headers = if self.local.is_ipv4() { &IPV4 } else { &IPV6 };
        let result = socket.try_io(Interest::READABLE, || {
            if self.local.ip().to_canonical().is_unspecified() {
                // The kernel overwrites control lengths. Dual-stack sockets can
                // alternate between one and two messages in the same slot.
                if self.local.is_ipv6() {
                    batch.read(socket, &mut wildcard_headers(), left, self.local)
                } else {
                    IPV4_WILDCARD.with_borrow_mut(|headers| {
                        let result = batch.read(socket, headers, left, self.local);
                        if batch.received > batch.count {
                            // Restore full control space after missing pktinfo.
                            *headers = wildcard_headers();
                        }
                        result
                    })
                }
            } else {
                headers.with_borrow_mut(|headers| batch.read(socket, headers, left, self.local))
            }
        });
        match result {
            Ok(()) => Ok(Some(batch)),
            Err(error)
                if matches!(
                    error.raw_os_error().map(Errno::from_raw),
                    Some(Errno::ENOSYS | Errno::EOPNOTSUPP | Errno::EPERM)
                ) =>
            {
                tracing::warn!(%error, "UDP batch receive unavailable, reverting to single packets");
                self.enabled = false;
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

pub(super) struct Packet {
    pub(super) peer: SocketAddr,
    pub(super) reply: ReplyAddress,
    len: usize,
    data: Vec<u8>,
}

impl Packet {
    pub(super) fn payload(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

pub(super) struct Batch {
    in_use: Arc<AtomicBool>,
    storage: Vec<Packet>,
    count: usize,
    pub(super) received: usize,
}

impl Batch {
    fn take() -> Option<Self> {
        let in_use =
            IN_USE.with(|busy| (!busy.swap(true, Ordering::Acquire)).then(|| busy.clone()))?;
        // At most one spare MiB per receiving thread, allocated lazily.
        // No listener, idle session or pending readiness wait holds a batch.
        let mut storage = FREE.take();
        storage.resize_with(SLOTS, || Packet {
            peer: ([0; 4], 0).into(),
            reply: ReplyAddress::bound(([0; 4], 0).into()),
            len: 0,
            data: vec![0; MAX_DATAGRAM],
        });
        Some(Self {
            in_use,
            storage,
            count: 0,
            received: 0,
        })
    }

    pub(super) fn packets(&self) -> &[Packet] {
        &self.storage[..self.count]
    }

    fn read(
        &mut self,
        socket: &UdpSocket,
        headers: &mut MultiHeaders<SockaddrStorage>,
        left: usize,
        local: SocketAddr,
    ) -> io::Result<()> {
        let mut packets = self.storage.iter_mut();
        let mut slices: [[IoSliceMut<'_>; 1]; SLOTS] = std::array::from_fn(|_| {
            [IoSliceMut::new(
                packets.next().map_or(&mut [], |p| &mut p.data),
            )]
        });
        let result = recvmmsg(
            socket.as_raw_fd(),
            headers,
            &mut slices[..left.min(SLOTS)],
            MsgFlags::MSG_DONTWAIT,
            None,
        )?;
        let mut metadata = [const { None }; SLOTS];
        for (slot, msg) in metadata.iter_mut().zip(result) {
            self.received += 1;
            match pktinfo::decode(&msg, local) {
                Ok(packet) => *slot = Some(packet),
                Err(error) => tracing::warn!(%error, "UDP batch dropped invalid packet"),
            }
        }
        for (index, item) in metadata.into_iter().enumerate() {
            if let Some((len, peer, reply)) = item {
                self.storage.swap(index, self.count);
                let packet = &mut self.storage[self.count];
                packet.peer = peer;
                packet.len = len;
                packet.reply = reply;
                self.count += 1;
            }
        }
        if self.received == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.in_use.store(false, Ordering::Release);
        FREE.set(std::mem::take(&mut self.storage));
    }
}
