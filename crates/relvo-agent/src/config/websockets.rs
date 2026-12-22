//! Operator-owned WebSocket listeners and trust roots for public CDN edges.
//! An authenticated panel rule can select a peer, never a local key or CA.
use super::{ConfigError, TunnelListenConfig, TunnelListenScheme, read_limited_text};
use crate::{enroll::EnrolledIdentity, runtime::TunnelFactory};
use relvo_crypto::{Zeroizing, ca::MtlsPeerPolicy};
use relvo_transport::cdn_wss::EnrolledCdnWss;
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSockets {
    path: Option<String>,
    cdn: Option<Cdn>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cdn {
    ca_file: PathBuf,
    origin: Option<Origin>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    authority: String,
    path: String,
    cert_file: PathBuf,
    key_file: PathBuf,
}

fn invalid_path(path: &str) -> bool {
    !path.starts_with('/')
        || path.contains(['|', '#'])
        || path.bytes().any(|b| !b.is_ascii_graphic())
}

impl WebSockets {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.path.is_none() && self.cdn.is_none()
    }

    pub(super) fn validate(&self, sockets: &[TunnelListenConfig]) -> Result<(), ConfigError> {
        let listener = sockets
            .iter()
            .any(|c| c.scheme == TunnelListenScheme::CdnWss);
        let origin = self.cdn.as_ref().and_then(|c| c.origin.as_ref());
        if self.path.as_deref().is_some_and(invalid_path)
            || listener != origin.is_some()
            || self
                .cdn
                .as_ref()
                .is_some_and(|c| c.ca_file.as_os_str().is_empty())
            || origin.is_some_and(|o| {
                invalid_path(&o.path)
                    || o.authority.is_empty()
                    || o.authority.contains(['@', '/', '#'])
                    || o.cert_file.as_os_str().is_empty()
                    || o.key_file.as_os_str().is_empty()
            })
        {
            return Err(ConfigError::InvalidField("websockets"));
        }
        Ok(())
    }

    /// Retain the same nonce cache across all generations of the registry.
    pub fn install(
        &self,
        base: &Path,
        identity: &EnrolledIdentity,
        policy: &MtlsPeerPolicy,
        factory: TunnelFactory,
    ) -> Result<TunnelFactory, String> {
        if self.is_empty() {
            return Ok(factory);
        }
        let cdn = self
            .cdn
            .as_ref()
            .map(|c| c.load(base, identity, policy))
            .transpose()?;
        let path = self.path.clone();
        Ok(Arc::new(move || {
            let (mut registry, dns) = factory()?;
            if let Some(path) = &path {
                registry.set_wss_path(path).ok()?;
            }
            if let Some(cdn) = &cdn {
                registry.register_enrolled_cdn(cdn.clone());
            }
            Some((registry, dns))
        }))
    }
}

impl Cdn {
    fn load(
        &self,
        base: &Path,
        identity: &EnrolledIdentity,
        policy: &MtlsPeerPolicy,
    ) -> Result<EnrolledCdnWss, String> {
        let roots = read_limited_text(&base.join(&self.ca_file), 2 * 1024 * 1024)
            .map_err(|_| "CDN CA file unavailable")?;
        let roots =
            relvo_crypto::provisioned::ca_roots(&roots).map_err(|_| "invalid CDN CA bundle")?;
        let read = identity.credential_reader();
        let cdn = EnrolledCdnWss::new(
            roots,
            identity
                .tunnel_tls(policy)
                .map_err(|_| "invalid private TLS identity")?,
            identity.node_id,
            identity.signing_key.clone(),
            move || read().0,
        )
        .map_err(|_| "invalid CDN transport")?;
        let Some(origin) = &self.origin else {
            return Ok(cdn);
        };
        let chain = read_limited_text(&base.join(&origin.cert_file), 256 * 1024)
            .map_err(|_| "CDN origin certificate unavailable")?;
        let key = origin_key(&base.join(&origin.key_file))
            .map_err(|_| "invalid CDN origin key or permissions")?;
        cdn.with_origin(&origin.authority, &origin.path, &chain, &key)
            .map_err(|_| "invalid CDN origin certificate, key or endpoint".into())
    }
}

fn origin_key(path: &Path) -> std::io::Result<Zeroizing<String>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > 65536 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    let mut key = Zeroizing::new(String::new());
    if file.take(65537).read_to_string(&mut key)? > 65536 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(key)
}
