//! An authorized pair of mutually exclusive, authenticated egress dials.
//! A selector may choose an index only. It never publishes a second RV hop.
use super::{DIAL_TIMEOUT, TcpModule};
use crate::{CoreError, ResolvedHop, TunnelEndpoint, TunnelSession};
use relvo_proto::{
    Message,
    weighted::{WEIGHTED_TLS, WeightedTls},
};
use relvo_transport::registry::validate_assigned_address;
use std::sync::Arc;
use tokio::time::timeout;
use uuid::Uuid;

pub struct WeightedExits {
    pub weights: [u32; 2],
    exits: [(Uuid, TunnelEndpoint); 2],
}

impl WeightedExits {
    /// Validate both dial identities before accepting the ingress view.
    pub fn from_hop(hop: &ResolvedHop) -> Result<Self, &'static str> {
        const INVALID: &str = "invalid signed weighted TLS endpoints";
        let bytes = hop.pro_extensions.get(WEIGHTED_TLS).ok_or(INVALID)?;
        let choice = WeightedTls::decode(bytes.as_ref()).map_err(|_| INVALID)?;
        let other = Uuid::parse_str(&choice.alternate_node_id).map_err(|_| INVALID)?;
        if hop.scheme != "tls"
            || hop.hop_index != 0
            || hop.node_id.is_nil()
            || hop.grant.is_some()
            || hop.via_endpoint.is_some()
            || hop.pinned_spki_sha256.is_some()
            || hop.tunnel_credential.is_some()
            || hop.pro_extensions.len() != 1
            || other.is_nil()
            || other == hop.node_id
            || other.to_string() != choice.alternate_node_id
            || choice.alternate_endpoint == hop.endpoint
            || choice.primary_weight == 0
            || choice.alternate_weight == 0
        {
            return Err(INVALID);
        }
        let endpoint = |endpoint: String, server_name| TunnelEndpoint {
            scheme: "tls".into(),
            endpoint,
            server_name,
            via_endpoint: None,
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: std::collections::HashMap::new(),
        };
        let exits = [
            (
                hop.node_id,
                endpoint(hop.endpoint.clone(), hop.server_name.clone()),
            ),
            (
                other,
                endpoint(
                    choice.alternate_endpoint,
                    Some(choice.alternate_server_name),
                ),
            ),
        ];
        for (id, target) in &exits {
            validate_assigned_address(target, *id).map_err(|_| INVALID)?;
        }
        Ok(Self {
            weights: [choice.primary_weight, choice.alternate_weight],
            exits,
        })
    }

    #[must_use]
    pub fn contains(&self, id: Uuid) -> bool {
        self.exits.iter().any(|(exit, _)| *exit == id)
    }

    /// Share the outer dial deadline. Fallback is only valid *before* the
    /// first RV request. Never replay an application byte or a connect frame.
    pub(super) async fn connect(
        &self,
        module: &TcpModule,
        index: &[u8],
    ) -> Result<Arc<dyn TunnelSession>, CoreError> {
        let [index @ 0..=1] = index else {
            return Err(CoreError::PolicyDenied(
                "invalid weighted exit selection".into(),
            ));
        };
        let index = usize::from(*index);
        let (id, endpoint) = &self.exits[index];
        if let Ok(Ok(session)) = timeout(
            DIAL_TIMEOUT / 3,
            module.transports.connect_hop(endpoint, *id),
        )
        .await
        {
            return Ok(session);
        }
        let (id, endpoint) = &self.exits[1 - index];
        Ok(module.transports.connect_hop(endpoint, *id).await?)
    }
}
