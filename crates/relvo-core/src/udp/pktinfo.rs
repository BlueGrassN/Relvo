use std::io;
use std::net::SocketAddr;

use socket2::SockRef;
use tokio::net::UdpSocket;

#[cfg(target_os = "linux")]
use std::{
    io::{IoSlice, IoSliceMut},
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV6},
    os::fd::AsRawFd,
};

#[cfg(target_os = "linux")]
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt::{Ipv4PacketInfo, Ipv6RecvPacketInfo},
};
#[cfg(target_os = "linux")]
use tokio::io::Interest;

/// The datagram's local destination and the information needed to reply on its listener.
#[derive(Clone)]
pub(super) struct ReplyAddress {
    local: SocketAddr,
    #[cfg(target_os = "linux")]
    packet_info: Option<ControlMessageOwned>,
}

#[cfg(target_os = "linux")]
pub(super) fn enable(socket: &std::net::UdpSocket) -> io::Result<()> {
    let local = socket.local_addr()?;
    if !local.ip().to_canonical().is_unspecified() {
        return Ok(());
    }
    if local.is_ipv6() {
        setsockopt(socket, Ipv6RecvPacketInfo, &true)?;
        if SockRef::from(socket).only_v6()? {
            return Ok(());
        }
    }
    // Dual-stack listeners also need IP_PKTINFO for IPv4-mapped datagrams.
    setsockopt(socket, Ipv4PacketInfo, &true)?;
    Ok(())
}

/// One cached local address and control buffer per receive queue. Wildcard
/// Linux sockets need room for both IPv4 and IPv6 packet-info messages.
pub(super) struct Receiver {
    local: SocketAddr,
    #[cfg(target_os = "linux")]
    control: Option<Vec<u8>>,
}

impl Receiver {
    pub(super) fn new(local: SocketAddr) -> Self {
        Self {
            local,
            #[cfg(target_os = "linux")]
            control: local
                .ip()
                .to_canonical()
                .is_unspecified()
                .then(|| nix::cmsg_space!([u32; 3], [u32; 5])),
        }
    }

    pub(super) fn try_recv(
        &mut self,
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, ReplyAddress)> {
        #[cfg(target_os = "linux")]
        if let Some(control) = &mut self.control {
            return socket.try_io(Interest::READABLE, || {
                recv_packet(socket, self.local, buffer, control)
            });
        }
        let (len, peer) = socket.try_recv_from(buffer)?;
        Ok((len, peer, ReplyAddress::bound(self.local)))
    }
}

impl ReplyAddress {
    pub(super) fn bound(local: SocketAddr) -> Self {
        Self {
            local,
            #[cfg(target_os = "linux")]
            packet_info: None,
        }
    }

    pub(super) fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Attempt one nonblocking send. The caller decides how to handle `WouldBlock`.
    pub(super) fn send_to(
        &self,
        socket: &UdpSocket,
        peer: SocketAddr,
        payload: &[u8],
    ) -> io::Result<usize> {
        #[cfg(not(target_os = "linux"))]
        let _ = self;
        #[cfg(target_os = "linux")]
        return self.with_control(|info| match info {
            Some(control) => send_packet(socket, peer, payload, control),
            None => SockRef::from(socket).send_to(payload, &peer.into()),
        });
        #[cfg(not(target_os = "linux"))]
        SockRef::from(socket).send_to(payload, &peer.into())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn with_control<T>(&self, send: impl FnOnce(Option<ControlMessage<'_>>) -> T) -> T {
        match &self.packet_info {
            Some(ControlMessageOwned::Ipv4PacketInfo(info)) => {
                let mut info = *info;
                // ipi_spec_dst already holds the kernel's local unicast address.
                // Leave interface selection to routing so it cannot override the source.
                info.ipi_ifindex = 0;
                send(Some(ControlMessage::Ipv4PacketInfo(&info)))
            }
            Some(ControlMessageOwned::Ipv6PacketInfo(info)) => {
                let mut info = *info;
                let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                if ip.is_multicast() {
                    // Let the kernel pick a unicast source on the receiving interface.
                    info.ipi6_addr.s6_addr = Ipv6Addr::UNSPECIFIED.octets();
                } else if !ip.is_unicast_link_local() {
                    info.ipi6_ifindex = 0;
                }
                send(Some(ControlMessage::Ipv6PacketInfo(&info)))
            }
            _ => send(None),
        }
    }
}

#[cfg(target_os = "linux")]
fn recv_packet(
    socket: &UdpSocket,
    local: SocketAddr,
    buffer: &mut [u8],
    control: &mut [u8],
) -> io::Result<(usize, SocketAddr, ReplyAddress)> {
    let mut iov = [IoSliceMut::new(buffer)];
    // Retry EINTR in place: a signal must not tear down the receive worker.
    let msg = loop {
        match recvmsg::<SockaddrStorage>(
            socket.as_raw_fd(),
            &mut iov,
            Some(control),
            MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(msg) => break msg,
            Err(nix::errno::Errno::EINTR) => {}
            Err(error) => return Err(error.into()),
        }
    };
    decode(&msg, local)
}

#[cfg(target_os = "linux")]
pub(super) fn decode(
    msg: &nix::sys::socket::RecvMsg<'_, '_, SockaddrStorage>,
    local: SocketAddr,
) -> io::Result<(usize, SocketAddr, ReplyAddress)> {
    if msg.flags.contains(MsgFlags::MSG_TRUNC) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let peer = msg.address.and_then(|addr| {
        addr.as_sockaddr_in()
            .map(|addr| (*addr).into())
            .or_else(|| addr.as_sockaddr_in6().map(|addr| (*addr).into()))
    });
    let peer: SocketAddr = peer.ok_or(io::ErrorKind::InvalidData)?;
    if !local.ip().to_canonical().is_unspecified() {
        return Ok((msg.bytes, peer, ReplyAddress::bound(local)));
    }
    if !msg.flags.contains(MsgFlags::MSG_CTRUNC) {
        for info in msg.cmsgs()? {
            if let Some(destination) = packet_destination(&info, peer, local.port()) {
                let reply = ReplyAddress {
                    local: destination,
                    packet_info: Some(info),
                };
                return Ok((msg.bytes, peer, reply));
            }
        }
    }
    // Never conflate different destinations under the wildcard address.
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing UDP destination packet info",
    ))
}

#[cfg(target_os = "linux")]
fn packet_destination(
    info: &ControlMessageOwned,
    peer: SocketAddr,
    port: u16,
) -> Option<SocketAddr> {
    let mapped = matches!(peer, SocketAddr::V6(addr) if addr.ip().to_ipv4_mapped().is_some());
    match info {
        ControlMessageOwned::Ipv4PacketInfo(info) if peer.is_ipv4() || mapped => {
            let ip = Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes());
            if mapped {
                Some((ip.to_ipv6_mapped(), port).into())
            } else {
                Some((ip, port).into())
            }
        }
        ControlMessageOwned::Ipv6PacketInfo(info) if peer.is_ipv6() && !mapped => {
            let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
            let scope = if ip.is_unicast_link_local() {
                info.ipi6_ifindex
            } else {
                0
            };
            Some(SocketAddrV6::new(ip, port, 0, scope).into())
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn send_packet(
    socket: &UdpSocket,
    peer: SocketAddr,
    payload: &[u8],
    info: ControlMessage<'_>,
) -> io::Result<usize> {
    let peer = SockaddrStorage::from(peer);
    loop {
        match sendmsg(
            socket.as_raw_fd(),
            &[IoSlice::new(payload)],
            &[info],
            MsgFlags::MSG_DONTWAIT,
            Some(&peer),
        ) {
            Ok(sent) => return Ok(sent),
            Err(nix::errno::Errno::EINTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}
