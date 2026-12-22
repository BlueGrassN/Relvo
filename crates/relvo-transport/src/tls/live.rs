//! Rebuild private TLS only when the caller publishes a new credential
//! pair. Each handshake pins one complete generation. Established sessions
//! keep their streams while old resumption caches stop serving new dials.
use super::{MtlsPeerPolicy, NodeCertificate, PrivateTls, TlsTransportModule, TransportError};
use std::sync::{Arc, Mutex};

type Credentials = (Arc<NodeCertificate>, Arc<String>);

struct Cached {
    material: Credentials,
    config: Arc<PrivateTls>,
}

pub(super) struct Live {
    policy: MtlsPeerPolicy,
    read: Box<dyn Fn() -> Credentials + Send + Sync>,
    cached: Mutex<Cached>,
}

pub(super) enum Source {
    Fixed(Arc<PrivateTls>),
    Live(Live),
}

impl TlsTransportModule {
    /// Use an atomic, validated pair of node identity and CA bundle for
    /// inbound and outbound handshakes. Return the same Arcs until the
    /// next renewal to preserve the active session cache.
    pub fn renewing(
        policy: &MtlsPeerPolicy,
        read: impl Fn() -> (Arc<NodeCertificate>, Arc<String>) + Send + Sync + 'static,
    ) -> Result<Self, TransportError> {
        let material = read();
        let config = Self::build(policy, &material.1, &material.0, None)?;
        Ok(Self(
            Arc::new(Source::Live(Live {
                policy: policy.clone(),
                read: Box::new(read),
                cached: Mutex::new(Cached { material, config }),
            })),
            false,
            None,
        ))
    }

    pub(super) fn current(&self) -> Result<Arc<PrivateTls>, TransportError> {
        match self.0.as_ref() {
            Source::Fixed(config) => Ok(Arc::clone(config)),
            Source::Live(live) => {
                // Read after taking the lock. A delayed handshake must
                // never republish an older identity over a fresh one.
                let mut cached = live
                    .cached
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let material = (live.read)();
                if !Arc::ptr_eq(&material.0, &cached.material.0)
                    || !Arc::ptr_eq(&material.1, &cached.material.1)
                {
                    let config = Self::build(&live.policy, &material.1, &material.0, None)?;
                    *cached = Cached { material, config };
                }
                Ok(Arc::clone(&cached.config))
            }
        }
    }
}
