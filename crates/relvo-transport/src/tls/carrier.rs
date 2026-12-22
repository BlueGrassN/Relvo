//! Optional outer TLS for existing certificate-authenticated transports.
//! The private handshake and its peer, pin and revocation checks always follow.
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, TlsStream};

use super::{ServerTls, TlsTransportModule, tls_error};
use crate::{TransportError, TunnelEndpoint};

pub type OuterClient = (ServerName<'static>, Arc<ClientConfig>);
pub type OuterServer = (String, Arc<ServerConfig>);

/// Return None only for sockets that do not use a second TLS layer.
/// An unavailable required identity must return an error, with no fallback.
pub trait TlsLayer: Send + Sync {
    fn client(&self, target: &TunnelEndpoint) -> Result<Option<OuterClient>, TransportError>;
    fn server(&self, bind: SocketAddr) -> Result<Option<OuterServer>, TransportError>;
}

impl TlsTransportModule {
    #[must_use]
    pub fn with_outer_tls(mut self, layer: Arc<dyn TlsLayer>) -> Self {
        self.2 = Some(layer);
        self
    }

    pub(super) async fn outgoing(
        &self,
        tcp: TcpStream,
        target: &TunnelEndpoint,
    ) -> Result<Carrier, TransportError> {
        let Some(layer) = self.2.as_ref() else {
            return Ok(Carrier::Tcp(tcp));
        };
        let Some((name, config)) = layer.client(target)? else {
            return Ok(Carrier::Tcp(tcp));
        };
        let tls = TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(tls_error)?;
        Ok(Carrier::Tls(Box::new(tls.into())))
    }

    pub(super) async fn incoming(
        &self,
        tcp: TcpStream,
        bind: SocketAddr,
    ) -> Result<Carrier, TransportError> {
        let Some(layer) = self.2.as_ref() else {
            return Ok(Carrier::Tcp(tcp));
        };
        let Some((name, config)) = layer.server(bind)? else {
            return Ok(Carrier::Tcp(tcp));
        };
        let tls = ServerTls {
            config,
            expected_sni: Some(name),
        }
        .handshake(tcp)
        .await?;
        Ok(Carrier::Tls(Box::new(tls.into())))
    }
}

pub(crate) enum Carrier {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}
impl Carrier {
    pub(super) fn socket(&self) -> &TcpStream {
        match self {
            Self::Tcp(tcp) => tcp,
            Self::Tls(tls) => tls.get_ref().0,
        }
    }
    pub(crate) fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket().peer_addr()
    }
}

impl AsyncRead for Carrier {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_read(cx, buf),
            Self::Tls(tls) => Pin::new(tls).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for Carrier {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_write(cx, buf),
            Self::Tls(tls) => Pin::new(tls).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_flush(cx),
            Self::Tls(tls) => Pin::new(tls).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(socket) => Pin::new(socket).poll_shutdown(cx),
            Self::Tls(tls) => Pin::new(tls).poll_shutdown(cx),
        }
    }
}
