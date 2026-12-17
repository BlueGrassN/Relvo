use std::io;
use std::net::Ipv6Addr;

use relvo_transport::frame::MAX_TARGET_LEN;

use super::invalid;
use crate::ResolvedHop;

/// Check the RV address fields for one mapped TCP target, without resolving it.
/// Route authorization, hop count and scheme selection are checked by `Rule::route`.
pub(super) fn validate(hops: &[ResolvedHop], host: &str, port: u16) -> io::Result<()> {
    // The first hop goes to its registered factory, not into the RV header.
    let Some((_, remaining)) = hops.split_first() else {
        return Ok(());
    };
    if host.is_empty() || port == 0 {
        return Err(invalid("empty tunnel target host or zero port"));
    }

    // dial_tunnel preserves the original host spelling, adding brackets only for IPv6 literals.
    let brackets = 2 * usize::from(host.parse::<Ipv6Addr>().is_ok());
    if host.len() + brackets + 1 + port.to_string().len() > MAX_TARGET_LEN {
        return Err(invalid("tunnel target authority exceeds RV byte limit"));
    }
    let wire_len = 1..=MAX_TARGET_LEN;
    for hop in remaining {
        if !wire_len.contains(&hop.endpoint.len()) {
            return Err(invalid("invalid RV hop endpoint length"));
        }
        // An empty via decodes as None and cannot match an approved Some("") at relay.
        if let Some(via) = &hop.via_endpoint
            && !wire_len.contains(&via.len())
        {
            return Err(invalid("invalid RV hop via length"));
        }
    }
    Ok(())
}
