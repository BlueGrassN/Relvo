use http::uri::PathAndQuery;
use relvo_crypto::cdn_token::normalize_authority;

use super::{PrivateFactory, TransportRegistry};

/// Listener metadata only. A route cannot change the origin, trust
/// roots or local keys selected by the operator.
#[derive(Clone, Default)]
pub struct WebSocketListeners {
    wss: Option<PathAndQuery>,
    cdn: Option<(String, PathAndQuery)>,
}

impl TransportRegistry {
    #[must_use]
    pub fn websocket_listeners(&self) -> WebSocketListeners {
        let private = |scheme| self.factories.get(scheme)?.private.as_ref();
        WebSocketListeners {
            wss: match private("wss") {
                Some(PrivateFactory::Wss(wss)) => Some(wss.listener_path().clone()),
                _ => None,
            },
            cdn: match private("cdn_wss") {
                Some(PrivateFactory::Cdn(cdn)) => cdn
                    .origin()
                    .map(|(host, path)| (host.to_owned(), path.clone())),
                _ => None,
            },
        }
    }
}

impl WebSocketListeners {
    /// Signed addresses include an authority and optional path. The
    /// physical via address and the outer SNI are independent of both.
    #[must_use]
    pub fn accepts(&self, scheme: &str, endpoint: &str) -> bool {
        let (host, path) = endpoint
            .find('/')
            .map_or((endpoint, "/"), |i| endpoint.split_at(i));
        match scheme {
            "wss" => self.wss.as_ref().is_some_and(|p| p.as_str() == path),
            "cdn_wss" => self.cdn.as_ref().is_some_and(|(expected, p)| {
                p.as_str() == path && *expected == normalize_authority(host)
            }),
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WebSocketListeners;

    #[test]
    fn local_upgrade_path_and_audience_cannot_be_changed_by_a_rule() {
        let empty = WebSocketListeners::default();
        assert!(!empty.accepts("cdn_wss", "a.test:443/"));
        assert!(!empty.accepts("wss", "a.test:443/"));
        let listeners = WebSocketListeners {
            wss: Some("/".parse().unwrap()),
            cdn: Some(("a.test:443".into(), "/custom?p=1".parse().unwrap())),
        };
        assert!(listeners.accepts("cdn_wss", "A.test:443/custom?p=1"));
        for target in [
            "b.test:443/custom?p=1",
            "a.test:8443/custom?p=1",
            "a.test:443/custom",
            "a.test:443",
        ] {
            assert!(!listeners.accepts("cdn_wss", target));
        }
        assert!(listeners.accepts("wss", "b.test:443"));
        assert!(!listeners.accepts("wss", "b.test:443/custom?p=1"));
        assert!(listeners.accepts("tls", "b.test:443"));
    }
}
