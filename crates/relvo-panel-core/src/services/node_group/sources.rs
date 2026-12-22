//! Intersect group and route allow lists. Deny lists always accumulate.
//! Use the data plane's canonical address parser on both sides.
use super::{
    NodeGroupService,
    crud::{group_exists, lock_group, member_node_ids},
    invalidation::invalidate,
};
use crate::{
    error::{ApiError, ErrorCode},
    services::quota::begin_immediate,
};
use ipnet::IpNet;
use relvo_core::guard::parse_source_network;
use relvo_proto::v1::GuardPolicy;
use sea_orm::{ActiveModelTrait, IntoActiveModel, Set};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupSources {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    /// Send the last seen revision, or null if this group has no policy.
    pub revision: Option<Uuid>,
}
fn networks(entries: &[String]) -> Result<Vec<IpNet>, ApiError> {
    entries
        .iter()
        .map(|s| {
            parse_source_network(s.trim())
                .map(|n| n.trunc())
                .map_err(|_| ApiError::bad_request("invalid source address or prefix"))
        })
        .collect()
}
fn normalize(entries: &mut Vec<String>) -> Result<(), ApiError> {
    if entries.len() > 128 {
        return Err(ApiError::bad_request("at most 128 networks per list"));
    }
    *entries = networks(entries)?.iter().map(ToString::to_string).collect();
    entries.sort_unstable();
    entries.dedup();
    Ok(())
}
impl GroupSources {
    pub(crate) fn read(value: serde_json::Value) -> Result<Self, ApiError> {
        let mut policy: Self = serde_json::from_value(value)
            .map_err(|_| ApiError::internal("invalid group source policy"))?;
        if policy.revision.is_none() {
            return Err(ApiError::internal("missing group source revision"));
        }
        normalize(&mut policy.allow)?;
        normalize(&mut policy.deny)?;
        Ok(policy)
    }
    pub(crate) fn restrict(&self, guard: &mut GuardPolicy) -> Result<(), ApiError> {
        guard.src_deny_cidrs.extend_from_slice(&self.deny);
        if self.allow.is_empty() {
            return Ok(());
        }
        if guard.src_allow_cidrs.is_empty() {
            guard.src_allow_cidrs.clone_from(&self.allow);
            return Ok(());
        }
        let groups = networks(&self.allow)?;
        let routes = networks(&guard.src_allow_cidrs)?;
        let mut intersection = std::collections::BTreeSet::new();
        for group in groups {
            for route in &routes {
                if group.contains(route) {
                    intersection.insert(*route);
                } else if route.contains(&group) {
                    intersection.insert(group);
                }
            }
        }
        // An empty allow list means unrestricted on the wire. A disjoint
        // intersection instead blocks every possible address.
        if intersection.is_empty() {
            guard.src_deny_cidrs = vec!["0.0.0.0/0".into(), "::/0".into()];
        }
        guard.src_allow_cidrs = intersection.iter().map(ToString::to_string).collect();
        Ok(())
    }
}
impl NodeGroupService {
    pub async fn sources(&self, id: Uuid) -> Result<GroupSources, ApiError> {
        Ok(group_exists(&self.db, id)
            .await?
            .source_policy
            .map(GroupSources::read)
            .transpose()?
            .unwrap_or_default())
    }
    pub async fn set_sources(
        &self,
        id: Uuid,
        mut policy: GroupSources,
    ) -> Result<GroupSources, ApiError> {
        normalize(&mut policy.allow)?;
        normalize(&mut policy.deny)?;
        let tx = begin_immediate(&self.db).await?;
        let group = lock_group(&tx, id).await?;
        let previous = group
            .source_policy
            .clone()
            .map(GroupSources::read)
            .transpose()?
            .unwrap_or_default();
        if previous.revision != policy.revision {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "group source policy changed",
            ));
        }
        if !matches!(group.role.as_str(), "ingress" | "hybrid")
            && (!policy.allow.is_empty() || !policy.deny.is_empty())
        {
            return Err(ApiError::bad_request(
                "only ingress and hybrid groups accept source policies",
            ));
        }
        if previous.allow == policy.allow && previous.deny == policy.deny {
            tx.commit().await?;
            return Ok(previous);
        }
        policy.revision = Some(Uuid::new_v4());
        let mut active = group.into_active_model();
        active.source_policy =
            Set(Some(serde_json::to_value(&policy).map_err(|_| {
                ApiError::internal("cannot encode group sources")
            })?));
        active.update(&tx).await?;
        let members = member_node_ids(&tx, id).await?;
        invalidate(&tx, id, &members, &[], None).await?;
        tx.commit().await?;
        self.finish_change().await;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_core::guard::SourceIpPolicy;
    #[test]
    fn source_intersection_and_mapped_deny_are_monotone() {
        let group = GroupSources {
            allow: vec!["::ffff:192.0.2.0/120".into(), "2001:db8::/32".into()],
            deny: vec!["192.0.2.42".into()],
            revision: None,
        };
        let mut policy = GuardPolicy {
            src_allow_cidrs: vec!["192.0.2.0/25".into(), "2001:db8:2::/48".into()],
            src_deny_cidrs: vec!["2001:db8:2::2".into()],
            ..Default::default()
        };
        group.restrict(&mut policy).unwrap();
        let allows = |guard: &GuardPolicy, ip: &str| {
            SourceIpPolicy::parse(&guard.src_allow_cidrs, &guard.src_deny_cidrs)
                .unwrap()
                .check(ip.parse().unwrap())
                .is_ok()
        };
        assert!(allows(&policy, "::ffff:192.0.2.43"));
        assert!(allows(&policy, "2001:db8:2::1"));
        for denied in [
            "192.0.2.140",
            "::ffff:192.0.2.42",
            "2001:db8:2::2",
            "2001:db8:3::1",
        ] {
            assert!(!allows(&policy, denied));
        }
        policy.src_allow_cidrs = vec!["203.0.113.0/24".into()];
        group.restrict(&mut policy).unwrap();
        for denied in ["203.0.113.1", "192.0.2.43", "2001:db8:2::1"] {
            assert!(!allows(&policy, denied));
        }
    }
}
