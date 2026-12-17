//! Per-workspace resource authorization for *new signed* tunnel assignments.
//! Groups are fleet-global; membership in just any egress group is not enough
//! when the route's owning workspace only has access to particular groups.

use std::collections::{BTreeMap, BTreeSet};

use sea_orm::{ConnectionTrait, EntityTrait, QuerySelect};
use uuid::Uuid;

use crate::entity::quota_policy;
use crate::error::{ApiError, ErrorCode};
use crate::services::quota::{QuotaService, map_db};

#[derive(Default)]
pub(super) struct GroupAccess(BTreeMap<Uuid, Grant>);

enum Grant {
    Unlimited,
    Restricted {
        ingress: BTreeSet<Uuid>,
        egress: BTreeSet<Uuid>,
    },
    Denied,
}

impl GroupAccess {
    pub(super) async fn allows<C: ConnectionTrait>(
        &mut self,
        txn: &C,
        workspace: Uuid,
        ingress_id: Uuid,
        egress_ids: &[Uuid],
    ) -> Result<bool, ApiError> {
        let grant = match self.0.entry(workspace) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(Self::load(txn, workspace).await?)
            }
        };
        Ok(match grant {
            Grant::Unlimited => true,
            Grant::Denied => false,
            Grant::Restricted { ingress, egress } => {
                (ingress.is_empty() || ingress.contains(&ingress_id))
                    && (egress.is_empty() || egress_ids.iter().any(|g| egress.contains(g)))
            }
        })
    }

    pub(super) async fn allows_peer<C: ConnectionTrait>(
        &mut self,
        txn: &C,
        workspace: Uuid,
        group: Uuid,
        entry: bool,
    ) -> Result<bool, ApiError> {
        let grant = match self.0.entry(workspace) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(Self::load(txn, workspace).await?)
            }
        };
        Ok(match grant {
            Grant::Unlimited => true,
            Grant::Denied => false,
            Grant::Restricted { ingress, egress } => {
                let allowed = if entry { ingress } else { egress };
                allowed.is_empty() || allowed.contains(&group)
            }
        })
    }
    async fn load<C: ConnectionTrait>(txn: &C, workspace: Uuid) -> Result<Grant, ApiError> {
        // Reuse the product's active-grant ordering/no-grants semantics.
        // This does not reapply max rule/port/byte quantities to old routes.
        let policy = match QuotaService::resolve_policy(txn, workspace).await {
            Ok(None) => return Ok(Grant::Unlimited),
            Ok(Some(caps)) => caps.policy_id,
            Err(err) if matches!(err.code, ErrorCode::QuotaExceeded | ErrorCode::NotFound) => {
                return Ok(Grant::Denied);
            }
            Err(err) => return Err(err),
        };
        // The generic quota reader defaults malformed JSON to an empty
        // (=unlimited) list. Never issue new tunnel rights on that fallback.
        let Some((ingress, egress)) = quota_policy::Entity::find_by_id(policy)
            .select_only()
            .column(quota_policy::Column::AllowedIngressGroupIds)
            .column(quota_policy::Column::AllowedEgressGroupIds)
            .into_tuple::<(serde_json::Value, serde_json::Value)>()
            .one(txn)
            .await
            .map_err(map_db)?
        else {
            return Ok(Grant::Denied);
        };
        let (Ok(ingress), Ok(egress)) = (
            serde_json::from_value::<BTreeSet<Uuid>>(ingress),
            serde_json::from_value::<BTreeSet<Uuid>>(egress),
        ) else {
            return Ok(Grant::Denied);
        };
        if ingress.contains(&Uuid::nil()) || egress.contains(&Uuid::nil()) {
            return Ok(Grant::Denied);
        }
        Ok(Grant::Restricted { ingress, egress })
    }
}
