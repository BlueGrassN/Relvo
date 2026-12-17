//! Published TLS identity for each incoming connection. Treat the config and
//! leaf times as a generation, never update the two independently.

use std::sync::{Arc, RwLock};

use rustls::ServerConfig;

pub(crate) struct TlsIdentity {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
}

#[derive(Clone)]
pub(crate) struct LiveCertificate(Arc<RwLock<Arc<TlsIdentity>>>);

impl LiveCertificate {
    pub(crate) fn new(initial: TlsIdentity) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(initial))))
    }

    pub(crate) fn snapshot(&self) -> Arc<TlsIdentity> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn publish(&self, identity: TlsIdentity) {
        // A complete new ServerConfig includes a fresh session cache. Clients
        // with an old ticket cannot resume through a different identity.
        let replacement = Arc::new(identity);
        let previous = {
            let mut current = self
                .0
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(&mut *current, replacement)
        };
        drop(previous);
    }
}

pub(crate) enum TlsSource {
    Static(Arc<ServerConfig>),
    Acme(LiveCertificate),
    Private(LiveCertificate),
}

impl TlsSource {
    pub(crate) fn for_handshake(&self, now: i64) -> Option<(Arc<ServerConfig>, Option<i64>)> {
        match self {
            Self::Static(config) => Some((config.clone(), None)),
            Self::Acme(live) | Self::Private(live) => {
                let pair = live.snapshot();
                (pair.not_before <= now && now < pair.not_after)
                    .then(|| (pair.config.clone(), Some(pair.not_after)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Arc<ServerConfig> {
        #[expect(deprecated, reason = "Relvo selects the ring provider")]
        let provider = rustls::crypto::ring::default_provider();
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("protocol")
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new())),
        )
    }

    #[test]
    fn expired_acme_state_cannot_begin_another_handshake_and_swap_is_whole() {
        let previous = config();
        let live = LiveCertificate::new(TlsIdentity {
            config: previous.clone(),
            not_before: 20,
            not_after: 40,
        });
        let source = TlsSource::Acme(live.clone());
        assert!(source.for_handshake(19).is_none());
        let (in_flight, end) = source.for_handshake(39).expect("old active generation");
        assert_eq!(end, Some(40));
        assert!(Arc::ptr_eq(&in_flight, &previous));
        assert!(source.for_handshake(40).is_none());

        let renewed = config();
        live.publish(TlsIdentity {
            config: renewed.clone(),
            not_before: 35,
            not_after: 80,
        });
        let (served, end) = source.for_handshake(40).expect("new active generation");
        assert!(Arc::ptr_eq(&served, &renewed));
        assert_eq!(end, Some(80));
        assert!(
            Arc::ptr_eq(&in_flight, &previous),
            "old stream keeps its generation"
        );
    }
}
