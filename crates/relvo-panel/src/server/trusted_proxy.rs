//! Client IP resolution at the explicit external TLS boundary.
//! Trust the actual socket peer first, then remove only independently
//! allowlisted proxy hops from the right of the forwarding chain.
use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, Request},
    http::HeaderMap,
};

const MAX_FORWARDING_BYTES: usize = 4096;
const MAX_FORWARDING_HOPS: usize = 64;

fn allowed(ip: IpAddr, trusted: &[IpAddr]) -> bool {
    trusted
        .iter()
        .any(|candidate| candidate.to_canonical() == ip)
}

pub(super) fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    let peer = peer.to_canonical();
    if !allowed(peer, trusted) {
        return peer;
    }
    let values = headers.get_all("x-forwarded-for");
    let mut values = values.iter();
    let Some(value) = values.next().and_then(|value| value.to_str().ok()) else {
        return peer;
    };
    // Refuse ambiguous duplicated fields; expect the reverse proxy to write
    // one complete field. Never let malformed fields widen trust.
    if values.next().is_some() || value.len() > MAX_FORWARDING_BYTES {
        return peer;
    }
    for (index, hop) in value.rsplit(',').enumerate() {
        if index >= MAX_FORWARDING_HOPS {
            return peer;
        }
        let Ok(addr) = hop.trim().parse::<IpAddr>() else {
            return peer;
        };
        let addr = addr.to_canonical();
        if addr.is_unspecified()
            || addr.is_multicast()
            || addr == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        {
            return peer;
        }
        if !allowed(addr, trusted) {
            // Earlier values may have been supplied by that client and
            // are irrelevant even if malformed.
            return addr;
        }
    }
    peer
}

pub(super) fn apply(request: &mut Request, trusted: &[IpAddr]) {
    let Some(ConnectInfo(peer)) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .copied()
    else {
        return;
    };
    let resolved = client_ip(peer.ip(), request.headers(), trusted);
    if resolved != peer.ip() {
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(resolved, 0)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn actual_peer_is_required_and_only_trusted_suffix_is_skipped() {
        let trusted = [ip("127.0.0.1"), ip("::1")];
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("forged-invalid, 198.51.100.2, ::ffff:127.0.0.1"),
        );
        // Padding a trusted chain on its left cannot overwrite the nearest
        // untrusted hop that the real reverse proxy observed.
        assert_eq!(client_ip(ip("::1"), &headers, &trusted), ip("198.51.100.2"));
        assert_eq!(
            client_ip(ip("127.0.0.2"), &headers, &trusted),
            ip("127.0.0.2")
        );
        assert_eq!(client_ip(ip("127.0.0.1"), &headers, &[]), ip("127.0.0.1"));
    }

    #[test]
    fn malformed_duplicate_or_absent_chain_falls_back_to_peer() {
        let trusted = [ip("127.0.0.1")];
        let peer = trusted[0];
        for value in [
            "",
            "unknown",
            "192.0.2.1,",
            "192.0.2.1:10",
            "127.0.0.1",
            "192.0.2.1, invalid",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
            assert_eq!(client_ip(peer, &headers, &trusted), peer);
        }
        let mut headers = HeaderMap::new();
        assert_eq!(client_ip(peer, &headers, &trusted), peer);
        headers.append("x-forwarded-for", HeaderValue::from_static("192.0.2.1"));
        headers.append("x-forwarded-for", HeaderValue::from_static("192.0.2.2"));
        assert_eq!(client_ip(peer, &headers, &trusted), peer);
    }
}
