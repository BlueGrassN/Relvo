//! Exact, case-insensitive DNS names in the outer TLS `ClientHello`.
//! This is a listener admission check, not authentication of the client.
use std::collections::HashSet;
use std::net::IpAddr;

use crate::dns::valid_target_host;

#[derive(Debug)]
pub struct SniPolicy {
    matcher: Option<String>,
    allow: HashSet<String>,
    deny: HashSet<String>,
}

fn name(value: &str) -> Result<String, &'static str> {
    if value.ends_with('.') || value.parse::<IpAddr>().is_ok() || !valid_target_host(value) {
        return Err("SNI requires an exact DNS name without a trailing dot");
    }
    Ok(value.to_ascii_lowercase())
}

impl SniPolicy {
    /// A matcher narrows the allow set. Never install a policy that rejects
    /// its own matcher or all of its explicitly allowed names.
    pub fn compile(
        matcher: Option<&str>,
        whitelist: &[String],
        blacklist: &[String],
    ) -> Result<Option<Self>, &'static str> {
        if matcher.is_none() && whitelist.is_empty() && blacklist.is_empty() {
            return Ok(None);
        }
        let names = |values: &[String]| {
            values
                .iter()
                .map(|s| name(s))
                .collect::<Result<HashSet<_>, _>>()
        };
        let mut allow = names(whitelist)?;
        let deny = names(blacklist)?;
        let matcher = matcher.map(name).transpose()?;
        if let Some(host) = matcher.as_ref() {
            if !allow.is_empty() && !allow.contains(host) {
                return Err("SNI matcher is outside the allow list");
            }
            allow = HashSet::from([host.clone()]);
        }
        if !allow.is_empty() && allow.is_subset(&deny) {
            return Err("SNI deny list blocks every allowed name");
        }
        Ok(Some(Self {
            matcher,
            allow,
            deny,
        }))
    }

    /// Only an explicit matcher opts a rule into listener sharing.
    pub(crate) fn matcher(&self) -> Option<&str> {
        self.matcher.as_deref()
    }

    #[must_use]
    pub fn permits(&self, sni: &str) -> bool {
        name(sni).is_ok_and(|host| {
            !self.deny.contains(&host) && (self.allow.is_empty() || self.allow.contains(&host))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_and_deny_precedence() {
        let allow = ["app.test".into(), "b.test".into()];
        let deny = ["B.test".into()];
        let p = SniPolicy::compile(Some("APP.test"), &allow, &deny)
            .unwrap()
            .unwrap();
        assert!(p.permits("app.TEST"));
        assert!(!p.permits("other.app.test"));
        assert!(SniPolicy::compile(Some("b.test"), &allow, &deny).is_err());
        assert!(SniPolicy::compile(Some("c.test"), &allow, &deny).is_err());
        let p = SniPolicy::compile(None, &allow, &deny).unwrap().unwrap();
        assert!(!p.permits("b.tEST"));
        assert!(p.permits("app.test"));
        let p = SniPolicy::compile(None, &[], &deny).unwrap().unwrap();
        assert!(p.permits("other.test"));
        for bad in [
            "",
            "*.test",
            "app.test.",
            "1.2.3.4",
            "::1",
            "bad name",
            "b.test",
        ] {
            assert!(!p.permits(bad));
            assert!(SniPolicy::compile(Some(bad), &[], &deny).is_err());
        }
    }
}
