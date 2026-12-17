//! Lexical checks only. No DNS, trust lookup, or routable endpoint type.

use toml::de::DeTable;
use url::{Host, Url};

// An explicit origin and a dedicated, literal path. Require the source
// authority to agree with the URL parser so aliases such as shortened numeric
// IPv4 or a missing port after ':' are never silently reinterpreted.
pub(super) fn parse(raw: &str) -> Option<Url> {
    let (authority, path) = raw.strip_prefix("wss://")?.split_once('/')?;
    if raw.len() > 2048
        || !raw.is_ascii()
        || !path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~'))
        })
    {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    let host = url.host_str()?;
    if let Host::Domain(domain) = url.host()?
        && (domain.len() > 253
            || !domain.split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return None;
    }
    let port = url.port_or_known_default()?;
    (port != 0
        && (authority.eq_ignore_ascii_case(host)
            || authority.eq_ignore_ascii_case(&format!("{host}:{port}"))))
    .then_some(url)
}

// Every current mount is {secret}/agent-ws. Also reject overlap with explicitly
// listed private targets. This is NOT a claim that reverse-proxy isolation has
// been proved; that cannot be deduced from a URL and the stage stays closed.
pub(super) fn private_endpoint_conflict(public: &Url, doc: &DeTable<'_>) -> bool {
    if public
        .path()
        .rsplit('/')
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("agent-ws"))
    {
        return true;
    }
    let Some(private_targets) = doc.get("agent_endpoints") else {
        return false;
    };
    let Some(entries) = private_targets.get_ref().as_array() else {
        return true;
    };
    entries.iter().any(|entry| {
        let Some(private) = entry
            .get_ref()
            .as_str()
            .and_then(|raw| Url::parse(raw).ok())
        else {
            return true;
        };
        private.scheme() != "wss"
            || (private.host_str().map(|s| s.trim_end_matches('.')) == public.host_str()
                && private.port_or_known_default() == public.port_or_known_default()
                && (private.path().contains('%')
                    || private
                        .path()
                        .trim_end_matches('/')
                        .eq_ignore_ascii_case(public.path())))
    })
}
