//! Endpoint identity normalization for loop validation: shared host
//! normalization on the host part, canonical numeric port tail, no
//! DNS resolution ever.

use relvo_core::dns::normalize_target_host;

/// Canonical port tail: a numeric port (`09000`) renders without
/// leading zeros (`9000`); a non-numeric tail is kept verbatim.
fn canonical_port(port: &str) -> String {
    match port.parse::<u16>() {
        Ok(value) => value.to_string(),
        Err(_) => port.to_owned(),
    }
}

/// Normalize `host[:port]` / `[v6][:port]` for identity comparison:
/// shared host normalization (one trailing root dot stripped, ASCII
/// lower-cased) on the host part only; a numeric port tail is
/// canonicalized via `u16` (`09000` == `9000`), a non-numeric tail is
/// kept verbatim. Never resolves DNS.
pub(crate) fn normalize_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = canonical_host(&rest[..end]);
        let tail = rest[end + 1..].trim();
        return match tail.strip_prefix(':') {
            Some(port) => format!("{host}:{}", canonical_port(port.trim())),
            None => format!("{host}{tail}"),
        };
    }
    if trimmed.matches(':').count() == 1
        && let Some((host, port)) = trimmed.split_once(':')
    {
        return format!("{}:{}", canonical_host(host), canonical_port(port.trim()));
    }
    canonical_host(trimmed)
}

fn canonical_host(host: &str) -> String {
    let normalized = normalize_target_host(host);
    normalized
        .parse::<std::net::IpAddr>()
        .map_or(normalized, |ip| ip.to_canonical().to_string())
}
