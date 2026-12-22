//! Prepare only a published, authenticated local edge. Interest belongs
//! to the active route, not to sessions still draining an old version.
use super::{Active, RuleManager};
use relvo_transport::{TunnelEndpoint, registry::validate_assigned_address};
use std::sync::Arc;

pub(super) struct Preparation(tokio::task::AbortHandle);

impl Drop for Preparation {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl RuleManager {
    pub(super) fn prepare(&self, active: &mut Active) {
        if active.preparation.is_some() {
            return;
        }
        let [hop] = active.path.as_ref() else { return };
        let registry = &self.rt.transports;
        if hop.grant.is_some() || !registry.is_assigned_stream(&hop.scheme) {
            return;
        }
        let Some(factory) = registry.get(&hop.scheme) else {
            return;
        };
        let target = TunnelEndpoint {
            scheme: hop.scheme.clone(),
            endpoint: hop.endpoint.clone(),
            via_endpoint: hop.via_endpoint.clone(),
            server_name: hop.server_name.clone(),
            pinned_spki_sha256: hop.pinned_spki_sha256.clone(),
            auth_credential: hop.tunnel_credential.clone(),
            pro_extensions: hop.pro_extensions.clone(),
        };
        if validate_assigned_address(&target, hop.node_id).is_err() {
            return;
        }
        if let Some(task) = factory.prepare_peer(target, hop.node_id) {
            let root = self.root.clone();
            let job = self.tasks.spawn(async move {
                tokio::select! {
                    () = root.cancelled() => (),
                    () = task => (),
                }
            });
            active.preparation = Some(Arc::new(Preparation(job.abort_handle())));
        }
    }
}
