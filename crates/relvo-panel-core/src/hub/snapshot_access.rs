//! Per-workspace resource authorization for *new signed* tunnel assignments.
//! Groups are fleet-global; membership in just any egress group is not enough
//! when the route's owning workspace only has access to particular groups.

use std::collections::{BTreeMap, BTreeSet};

use sea_orm::ConnectionTrait;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::services::quota::{QuotaService, access::PolicyUse};

#[derive(Default)]
pub(super) struct GroupAccess {
    purpose: PolicyUse,
    cache: BTreeMap<Uuid, Grant>,
}

enum Grant {
    Unlimited,
    Restricted {
        ingress: BTreeSet<Uuid>,
        egress: BTreeSet<Uuid>,
    },
    Denied,
}

impl GroupAccess {
    pub(super) fn continued_routes() -> Self {
        Self {
            purpose: PolicyUse::ContinuedRoute,
            cache: BTreeMap::new(),
        }
    }

    async fn grant<C: ConnectionTrait>(
        &mut self,
        txn: &C,
        workspace: Uuid,
    ) -> Result<&Grant, ApiError> {
        Ok(match self.cache.entry(workspace) {
            std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(Self::load(txn, workspace, self.purpose).await?)
            }
        })
    }

    pub(super) async fn allows<C: ConnectionTrait>(
        &mut self,
        txn: &C,
        workspace: Uuid,
        ingress_id: Uuid,
        egress_ids: &[Uuid],
    ) -> Result<bool, ApiError> {
        Ok(match self.grant(txn, workspace).await? {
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
        Ok(match self.grant(txn, workspace).await? {
            Grant::Unlimited => true,
            Grant::Denied => false,
            Grant::Restricted { ingress, egress } => {
                let allowed = if entry { ingress } else { egress };
                allowed.is_empty() || allowed.contains(&group)
            }
        })
    }

    async fn load<C: ConnectionTrait>(
        txn: &C,
        workspace: Uuid,
        purpose: PolicyUse,
    ) -> Result<Grant, ApiError> {
        // PolicyCaps strictly decodes both group lists. Do not turn a missing
        // or revoked grant into unrestricted access for a retained route.
        let caps = match QuotaService::policy_for(txn, workspace, purpose).await {
            Ok(None) if purpose == PolicyUse::Admission => return Ok(Grant::Unlimited),
            Ok(None) => return Ok(Grant::Denied),
            Ok(Some(caps)) => caps,
            Err(err) if matches!(err.code, ErrorCode::QuotaExceeded | ErrorCode::NotFound) => {
                return Ok(Grant::Denied);
            }
            Err(err) => return Err(err),
        };
        let ingress = caps
            .allowed_ingress_group_ids
            .into_iter()
            .collect::<BTreeSet<_>>();
        let egress = caps
            .allowed_egress_group_ids
            .into_iter()
            .collect::<BTreeSet<_>>();
        if ingress.contains(&Uuid::nil()) || egress.contains(&Uuid::nil()) {
            return Ok(Grant::Denied);
        }
        Ok(Grant::Restricted { ingress, egress })
    }
}
