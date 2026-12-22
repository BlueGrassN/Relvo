//! Plain-TCP staging dialer: direct, HTTP `CONNECT`, SOCKS5.
//!
//! Extracted from `proxy_dial.rs` to keep each file within the line
//! cap. All handshakes share a cumulative timeout and bounded reads.

use std::fmt::Write as _;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::{ControlProxyConfig, ProxyKind};

use super::{
    BoxedControlStream, ControlDialer, DEFAULT_DIAL_TIMEOUT, Endpoint, MAX_CONNECT_HEADER_BYTES,
    ProxyDialError, base64_encode, bracket_host,
};

/// Plain-TCP control dialer: direct, HTTP `CONNECT`, or SOCKS5 origin
/// dialing in-process (no shelling out). Returns the plaintext stream;
/// `wss://` TLS upgrade is layered by [`super::WssControlDialer`],
/// which composes this stage (see module docs). `pins` are unused at this
/// layer by design — pinning happens in [`PinnedServerCertVerifier`].
#[derive(Debug, Clone)]
pub struct TcpControlDialer {
    proxy: Option<Arc<ControlProxyConfig>>,
    timeout: Duration,
}

impl Default for TcpControlDialer {
    fn default() -> Self {
        Self::direct()
    }
}

impl TcpControlDialer {
    #[must_use]
    pub fn direct() -> Self {
        Self {
            proxy: None,
            timeout: DEFAULT_DIAL_TIMEOUT,
        }
    }

    #[must_use]
    pub fn via_proxy(proxy: Arc<ControlProxyConfig>, timeout: Duration) -> Self {
        Self {
            proxy: Some(proxy),
            timeout,
        }
    }

    /// Dial the origin TCP stream (direct or via proxy), bounded by
    /// the cumulative timeout across every handshake stage.
    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<TcpStream, ProxyDialError> {
        let stage = async {
            match &self.proxy {
                None => TcpStream::connect((host, port))
                    .await
                    .map_err(ProxyDialError::from),
                Some(proxy) => dial_via_proxy(proxy, host, port).await,
            }
        };
        let stream = tokio::time::timeout(self.timeout, stage)
            .await
            .map_err(|_| ProxyDialError::Timeout)??;
        // Receipt, bind and activation are separate small WSS frames. A
        // pending TCP ACK must not hold the next status until delayed ACK
        // expiry, including on a local HTTP CONNECT or SOCKS5 hop.
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

impl ControlDialer for TcpControlDialer {
    fn dial<'a>(
        &'a self,
        endpoint: &'a Endpoint,
        _pins: &'a [[u8; 32]],
    ) -> Pin<Box<dyn Future<Output = Result<BoxedControlStream, ProxyDialError>> + Send + 'a>> {
        Box::pin(async move {
            if endpoint.scheme == "wss" {
                return Err(ProxyDialError::WssRequiresTls);
            }
            let stream = self.dial_tcp(&endpoint.host, endpoint.port).await?;
            Ok(Box::new(stream) as BoxedControlStream)
        })
    }
}

async fn dial_via_proxy(
    proxy: &ControlProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, ProxyDialError> {
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(ProxyDialError::from)?;
    match proxy.kind {
        ProxyKind::Http => http_connect(&mut stream, proxy, target_host, target_port).await?,
        ProxyKind::Socks5 => socks5_connect(&mut stream, proxy, target_host, target_port).await?,
    }
    Ok(stream)
}

fn authority(host: &str, port: u16) -> String {
    format!("{}:{port}", bracket_host(host))
}

async fn http_connect(
    stream: &mut TcpStream,
    proxy: &ControlProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), ProxyDialError> {
    let target = authority(target_host, target_port);
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((user, pass)) = proxy_credentials(proxy) {
        write!(
            request,
            "Proxy-Authorization: Basic {}\r\n",
            base64_encode(format!("{user}:{pass}").as_bytes())
        )
        .map_err(|_| ProxyDialError::Handshake)?;
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(ProxyDialError::from)?;
    // Bounded header read: accumulate until the blank line, capped.
    // (A TLS origin sends nothing before ClientHello, so a read chunk
    // cannot overrun into origin payload at this stage.)
    let mut headers: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        if headers.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if headers.len() > MAX_CONNECT_HEADER_BYTES {
            return Err(ProxyDialError::Handshake);
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(ProxyDialError::from)?;
        if read == 0 {
            return Err(ProxyDialError::Handshake);
        }
        headers.extend_from_slice(&chunk[..read]);
    }
    let text = String::from_utf8_lossy(&headers);
    let status_ok = text.lines().next().is_some_and(|line| {
        line == "HTTP/1.1 200 Connection established" || line.contains(" 200 ")
    });
    if !status_ok {
        return Err(ProxyDialError::Handshake);
    }
    Ok(())
}

fn proxy_credentials(proxy: &ControlProxyConfig) -> Option<(String, String)> {
    proxy.username.as_ref().map(|user| {
        (
            user.clone(),
            proxy.password.as_deref().cloned().unwrap_or_default(),
        )
    })
}

async fn socks5_connect(
    stream: &mut TcpStream,
    proxy: &ControlProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), ProxyDialError> {
    let creds = proxy_credentials(proxy);
    let greeting: &[u8] = if creds.is_some() {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    };
    stream
        .write_all(greeting)
        .await
        .map_err(ProxyDialError::from)?;
    let mut reply = [0_u8; 2];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(ProxyDialError::from)?;
    if reply[0] != 5 {
        return Err(ProxyDialError::Handshake);
    }
    if reply[1] == 2 {
        let (user, pass) = creds.ok_or(ProxyDialError::Handshake)?;
        if user.len() > 255 || pass.len() > 255 {
            return Err(ProxyDialError::InvalidConfig);
        }
        let user_len = u8::try_from(user.len()).map_err(|_| ProxyDialError::InvalidConfig)?;
        let pass_len = u8::try_from(pass.len()).map_err(|_| ProxyDialError::InvalidConfig)?;
        let mut auth = vec![1_u8, user_len];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass_len);
        auth.extend_from_slice(pass.as_bytes());
        stream
            .write_all(&auth)
            .await
            .map_err(ProxyDialError::from)?;
        let mut auth_reply = [0_u8; 2];
        stream
            .read_exact(&mut auth_reply)
            .await
            .map_err(ProxyDialError::from)?;
        if auth_reply[1] != 0 {
            return Err(ProxyDialError::Handshake);
        }
    } else if reply[1] != 0 {
        return Err(ProxyDialError::Handshake);
    }
    let mut request = vec![5_u8, 1, 0];
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) => {
            request.push(1);
            request.extend_from_slice(&addr.octets());
        }
        Ok(IpAddr::V6(addr)) => {
            request.push(4);
            request.extend_from_slice(&addr.octets());
        }
        Err(_) => {
            if target_host.len() > 255 || target_host.is_empty() {
                return Err(ProxyDialError::InvalidConfig);
            }
            request.push(3);
            request
                .push(u8::try_from(target_host.len()).map_err(|_| ProxyDialError::InvalidConfig)?);
            request.extend_from_slice(target_host.as_bytes());
        }
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(ProxyDialError::from)?;
    let mut head = [0_u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(ProxyDialError::from)?;
    if head[0] != 5 || head[1] != 0 {
        return Err(ProxyDialError::Handshake);
    }
    // Consume the bound address + port before handing back the tunnel.
    let addr_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0_u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(ProxyDialError::from)?;
            usize::from(len[0])
        }
        _ => return Err(ProxyDialError::Handshake),
    };
    let mut rest = vec![0_u8; addr_len + 2];
    stream
        .read_exact(&mut rest)
        .await
        .map_err(ProxyDialError::from)?;
    Ok(())
}
