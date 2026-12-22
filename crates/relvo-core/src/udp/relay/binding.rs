//! Bind an entire listener group before any worker starts reading.
use std::{io, net::SocketAddr};

use super::{DEFAULT_UDP_DRAIN_TIMEOUT, UdpRelay, UdpRelayConfig, UdpReloadHandle, UdpRouteConfig};
use crate::peek::PeekPolicy;
use crate::sockopt::bind_udp;
#[cfg(target_os = "linux")]
use crate::udp::pktinfo;

impl UdpRelay {
    /// Binds one socket per worker. Multiple receive queues require Linux.
    /// Reuse is enabled only for groups. The initial route carries a default
    /// peek policy; publish the intended route (including peek) through
    /// `reload_handle` before passing the relay to `run`.
    pub fn bind(addr: SocketAddr, config: UdpRelayConfig) -> io::Result<(Self, SocketAddr)> {
        Self::bind_with_base(addr, config, None)
    }

    pub(crate) fn bind_with_base(
        addr: SocketAddr,
        config: UdpRelayConfig,
        base: Option<std::net::UdpSocket>,
    ) -> io::Result<(Self, SocketAddr)> {
        let routes = UdpReloadHandle::new(UdpRouteConfig {
            target: config.target,
            guard: config.guard.clone(),
            proxy: config.proxy.clone(),
            allow_private_lan: config.allow_private_lan,
            egress_bind_ip: config.egress_bind_ip,
            peek: PeekPolicy::default(),
            rate_buckets: None,
            metrics: None,
            idle_override: None,
            version: 1,
        })?;
        Self::bind_group(addr, config, routes, base)
    }

    /// Binds a worker group serving through an existing handle (dispatcher
    /// restart), so publications keep reaching it. Only worker/cache fields
    /// of `config` are used; the handle carries the current route.
    pub(crate) fn bind_with_handle(
        addr: SocketAddr,
        config: UdpRelayConfig,
        routes: UdpReloadHandle,
    ) -> io::Result<(Self, SocketAddr)> {
        Self::bind_group(addr, config, routes, None)
    }

    fn bind_group(
        addr: SocketAddr,
        mut config: UdpRelayConfig,
        routes: UdpReloadHandle,
        base: Option<std::net::UdpSocket>,
    ) -> io::Result<(Self, SocketAddr)> {
        let workers = config.workers.get();
        if workers > config.capacity.get() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        config.listener_options.reuse_port = workers > 1;
        let mut sockets = Vec::new();
        let mut addr = addr;
        if let Some(socket) = base {
            if socket.local_addr()? != addr {
                return Err(io::Error::other("UDP handover address changed"));
            }
            #[cfg(target_os = "linux")]
            if workers > 1 {
                socket2::SockRef::from(&socket).set_reuse_port(true)?;
            }
            #[cfg(target_os = "linux")]
            pktinfo::enable(&socket)?;
            sockets.push(socket);
        }
        for _ in sockets.len()..workers {
            let socket = bind_udp(addr, &config.listener_options)?;
            #[cfg(target_os = "linux")]
            pktinfo::enable(&socket)?;
            addr = socket.local_addr()?;
            sockets.push(socket);
        }
        if let Some(listener) = &config.guard.listener {
            for socket in &sockets {
                listener.configure_udp(socket)?;
            }
        }
        let relay = Self {
            sockets,
            routes,
            capacity: config.capacity,
            idle: config.idle,
            drain_timeout: DEFAULT_UDP_DRAIN_TIMEOUT,
        };
        Ok((relay, addr))
    }
}
