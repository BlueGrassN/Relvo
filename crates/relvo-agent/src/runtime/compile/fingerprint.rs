use relvo_core::ResolvedHop;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use uuid::Uuid;

/// Diagnostic fingerprint of a compiled route graph; lifecycle reconciliation
/// compares exact rule content and never treats a hash as authority.
#[must_use]
pub fn routes_fingerprint<S: std::hash::BuildHasher>(
    routes: &HashMap<Uuid, Vec<ResolvedHop>, S>,
) -> u64 {
    fn hash_hop<H: Hasher>(hop: &ResolvedHop, hasher: &mut H) {
        hop.hop_index.hash(hasher);
        hop.node_id.hash(hasher);
        hop.scheme.hash(hasher);
        hop.endpoint.hash(hasher);
        hop.via_endpoint.hash(hasher);
        hop.server_name.hash(hasher);
        hop.pinned_spki_sha256.hash(hasher);
        hop.tunnel_credential
            .as_ref()
            .map_or(&[][..], |b| &b[..])
            .hash(hasher);
        match &hop.grant {
            Some(grant) => {
                1u8.hash(hasher);
                grant.grant_id.hash(hasher);
                grant.proof.hash(hasher);
            }
            None => 0u8.hash(hasher),
        }
        let mut ext: Vec<_> = hop.pro_extensions.iter().collect();
        ext.sort_by(|a, b| a.0.cmp(b.0));
        for (key, value) in ext {
            key.hash(hasher);
            value.hash(hasher);
        }
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut ids: Vec<_> = routes.keys().collect();
    ids.sort();
    for id in ids {
        id.hash(&mut hasher);
        if let Some(hops) = routes.get(id) {
            hops.len().hash(&mut hasher);
            for hop in hops {
                hash_hop(hop, &mut hasher);
            }
        }
    }
    hasher.finish()
}
