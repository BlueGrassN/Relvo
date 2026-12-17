use http::{
    Uri,
    uri::{Authority, PathAndQuery},
};
use socket2::SockRef;
use tokio::net::TcpStream;

use super::invalid;
use crate::{TransportError, TunnelEndpoint};

pub(crate) struct LogicalEndpoint {
    pub(crate) authority: Authority,
    pub(crate) path: Option<PathAndQuery>,
    port: u16,
}

impl LogicalEndpoint {
    pub(crate) fn parse(target: &TunnelEndpoint, scheme: &str) -> Result<Self, TransportError> {
        let websocket = matches!(scheme, "wss" | "cdn_wss");
        let wire_scheme = if websocket { "wss" } else { scheme };
        let mut address = target.endpoint.as_str();
        if let Some((prefix, rest)) = address.split_once("://")
            && !prefix.contains(['/', '?'])
        {
            if prefix != wire_scheme && prefix != scheme {
                return Err(invalid("invalid logical endpoint scheme"));
            }
            address = rest;
        }
        let uri: Uri = format!("{wire_scheme}://{address}")
            .parse()
            .map_err(|_| invalid("malformed logical endpoint"))?;
        if address.contains('#') {
            return Err(invalid("invalid logical endpoint scheme or fragment"));
        }
        let path = uri.path_and_query();
        if !websocket && path.is_some_and(|path| path.as_str() != "/") {
            return Err(invalid("TCP endpoints accept only an authority"));
        }
        let authority = uri
            .authority()
            .ok_or_else(|| invalid("missing authority"))?;
        let port = dial_port(authority, websocket.then_some(443))?;
        Ok(Self {
            authority: authority.clone(),
            path: websocket.then(|| {
                path.cloned()
                    .unwrap_or_else(|| PathAndQuery::from_static("/"))
            }),
            port,
        })
    }

    pub(crate) fn host(&self) -> &str {
        host(&self.authority)
    }

    fn dial_address<'a>(&'a self, via: Option<&'a (Authority, u16)>) -> (&'a str, u16) {
        match via {
            Some((authority, port)) => (host(authority), *port),
            None => (self.host(), self.port),
        }
    }

    pub(crate) async fn dial(&self, target: &TunnelEndpoint) -> Result<TcpStream, TransportError> {
        let via = target.via_endpoint.as_deref().map(parse_via).transpose()?;
        let tcp = TcpStream::connect(self.dial_address(via.as_ref())).await?;
        tcp.set_nodelay(true)?;
        SockRef::from(&tcp).set_keepalive(true)?;
        Ok(tcp)
    }
}

pub(crate) fn parse_via(via: &str) -> Result<(Authority, u16), TransportError> {
    let authority = via
        .parse()
        .map_err(|_| invalid("malformed via_endpoint authority"))?;
    let port = dial_port(&authority, None)?;
    Ok((authority, port))
}

fn host(authority: &Authority) -> &str {
    authority.host().trim_matches(['[', ']'])
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_zone(zone: &str) -> bool {
    if zone.bytes().all(|b| b.is_ascii_digit()) {
        return zone.parse::<u32>().is_ok();
    }
    // Linux interface names occupy IFNAMSIZ bytes including the terminating NUL.
    (!cfg!(target_os = "linux") || zone.len() < 16)
        && !matches!(zone, "." | "..")
        && zone.bytes().all(|b| b.is_ascii_graphic())
        && !zone.contains(['%', ':', '[', ']', '@', '/', '?', '#'])
}

fn valid_ipv6_literal(literal: &str) -> bool {
    let address = match literal.split_once('%') {
        Some((address, zone)) if valid_zone(zone) => address,
        Some(_) => return false,
        None => literal,
    };
    address.parse::<std::net::Ipv6Addr>().is_ok()
}

fn dial_port(authority: &Authority, fallback: Option<u16>) -> Result<u16, TransportError> {
    let name = authority.host();
    let valid_host = if name.starts_with('[') {
        name.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .is_some_and(valid_ipv6_literal)
    } else {
        let dns = name.strip_suffix('.').unwrap_or(name);
        dns.len() <= 253 && dns.split('.').all(valid_label)
    };
    if !valid_host {
        return Err(invalid("invalid endpoint host"));
    }
    let port = match authority.as_str().strip_prefix(name) {
        Some("") => fallback,
        Some(rest) => rest.strip_prefix(':').and_then(|s| {
            s.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| s.parse::<u16>().ok())
                .flatten()
        }),
        None => None,
    };
    port.filter(|port| *port != 0)
        .ok_or_else(|| invalid("missing or invalid endpoint port"))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn dial_address_preserves_native_ipv6_scope() {
        let target = TunnelEndpoint {
            scheme: "raw".into(),
            endpoint: "[fe80::1%025002]:9443".into(),
            via_endpoint: Some("[fe80::2%lo]:8443".into()),
            server_name: None,
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: std::collections::HashMap::new(),
        };
        let logical = LogicalEndpoint::parse(&target, "raw").unwrap();
        let via = parse_via(target.via_endpoint.as_deref().unwrap()).unwrap();
        let lo_index = std::fs::read_to_string("/sys/class/net/lo/ifindex")
            .unwrap()
            .trim()
            .parse::<u32>()
            .unwrap();
        let direct = logical.dial_address(None);
        let indirect = logical.dial_address(Some(&via));
        for (address, expected, scope) in [
            (direct, ("fe80::1%025002", 9443), 25002),
            (indirect, ("fe80::2%lo", 8443), lo_index),
        ] {
            assert_eq!(address, expected);
            // Exercise Tokio's socket address conversion without making a connection.
            let mut resolved = tokio::net::lookup_host(address).await.unwrap();
            let Some(SocketAddr::V6(socket)) = resolved.next() else {
                panic!("expected an IPv6 socket address");
            };
            assert_eq!((socket.port(), socket.scope_id()), (expected.1, scope));
        }
    }
}
