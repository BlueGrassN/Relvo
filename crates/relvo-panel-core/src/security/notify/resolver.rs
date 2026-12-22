//! Resolve once per connection. Pass only the checked answers to the HTTP
//! dialer while preserving the original name for TLS authentication.

use std::io;
use std::net::SocketAddr;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::security::notify_config::is_blocked_ip;

pub(super) struct AlertResolver;

impl Resolve for AlertResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let answers = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(checked(answers)?)
        })
    }
}

fn checked(answers: impl Iterator<Item = SocketAddr>) -> io::Result<Addrs> {
    let mut addresses = Vec::new();
    for answer in answers {
        if addresses.len() >= 32 || is_blocked_ip(answer.ip()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        addresses.push(SocketAddr::new(answer.ip().to_canonical(), 0));
    }
    if addresses.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(Box::new(addresses.into_iter()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_checked_public_answers_reach_the_http_dialer() {
        let public: SocketAddr = "1.1.1.1:0".parse().unwrap();
        let result: Vec<_> = checked(std::iter::once(public)).unwrap().collect();
        assert_eq!(result, vec![public]);
        assert!(checked(std::iter::empty()).is_err());
        assert!(checked(std::iter::repeat_n(public, 33)).is_err());
        for private in [
            "127.0.0.1:0",
            "[::ffff:10.0.0.1]:0",
            "[fd00::1]:0",
            "169.254.169.254:0",
        ] {
            assert!(checked([public, private.parse().unwrap()].into_iter()).is_err());
        }
    }
}
