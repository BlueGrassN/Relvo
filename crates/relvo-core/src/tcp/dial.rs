//! Only DNS and connection establishment may advance to another address.
//! Once a socket is connected, failure to write the PROXY header is final.

use super::{DIAL_TIMEOUT, TcpModule};
use crate::dns::DnsError;
use crate::guard::validate_resolved_endpoint;
use crate::sockopt::connect_tcp;
use crate::{CoreError, TargetEndpoint};
use bytes::Bytes;
use relvo_transport::proxy_proto::{ProxyProtoMode, encode_ppv1, encode_ppv2, wire_endpoints};
use std::io;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

pub(super) fn timed_out() -> CoreError {
    CoreError::Io(io::ErrorKind::TimedOut.into())
}

fn dns_error(error: DnsError) -> CoreError {
    match error {
        DnsError::LookupFailed(_) | DnsError::NoAddresses => CoreError::Io(io::Error::other(error)),
        DnsError::AllAddressesBlockedBySsrf
        | DnsError::Port25Blocked
        | DnsError::ZeroDestinationPort => CoreError::BlockedTarget(error.to_string()),
        DnsError::InvalidTargetHost
        | DnsError::NoAddressesForPolicy
        | DnsError::ResolverConfig(_) => CoreError::PolicyDenied(error.to_string()),
    }
}

impl TcpModule {
    pub(super) async fn dial_direct(
        &self,
        target: &TargetEndpoint,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<TcpStream, CoreError> {
        timeout(DIAL_TIMEOUT, async {
            let stream = self.connect_target(target, local).await?;
            self.write_proxy(stream, source).await
        })
        .await
        .map_err(|_| timed_out())?
    }

    pub(super) async fn connect_target(
        &self,
        target: &TargetEndpoint,
        local: SocketAddr,
    ) -> Result<TcpStream, CoreError> {
        let lan = target.allow_private_lan;
        let candidates = self
            .dns
            .resolve_and_validate(&target.host, target.port, target.dns_policy, lan, true)
            .await
            .map_err(dns_error)?;
        let options = &self.config.direct_options;
        let mut last = None;
        for candidate in candidates {
            let address = validate_resolved_endpoint(candidate, lan)?;
            if local.ip().to_canonical() == address.ip() && local.port() == address.port() {
                return Err(CoreError::PolicyDenied("self route".to_owned()));
            }
            if options
                .bind_ip
                .is_some_and(|ip| ip.is_ipv4() != address.is_ipv4())
            {
                continue;
            }
            match connect_tcp(address, options).await {
                Ok(stream) => return Ok(stream),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    return Err(CoreError::PolicyDenied(error.to_string()));
                }
                Err(error) => last = Some(error),
            }
        }
        Err(last.map_or_else(
            || CoreError::PolicyDenied("no target matches the source address family".to_owned()),
            CoreError::Io,
        ))
    }

    pub(super) async fn write_proxy(
        &self,
        mut stream: TcpStream,
        source: SocketAddr,
    ) -> Result<TcpStream, CoreError> {
        if self.config.outbound_proxy_mode != ProxyProtoMode::Off {
            let (source, destination) = wire_endpoints(source, stream.peer_addr()?);
            let prefix = match self.config.outbound_proxy_mode {
                ProxyProtoMode::V1Only => encode_ppv1(source, destination),
                ProxyProtoMode::V2Only => encode_ppv2(source, destination),
                ProxyProtoMode::AutoAccept => {
                    return Err(CoreError::PolicyDenied(
                        "invalid outbound proxy mode".into(),
                    ));
                }
                ProxyProtoMode::Off => Ok(Bytes::new()),
            }
            .map_err(|error| CoreError::PolicyDenied(error.to_string()))?;
            if let Some(buckets) = &self.config.rate_buckets {
                buckets.upload.acquire(prefix.len()).await;
            }
            stream.write_all(&prefix).await?;
            stream.flush().await?;
        }
        Ok(stream)
    }
}
