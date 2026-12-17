//! Issue only leases from the trusted source in the route transaction.
//! Unreturned entries drop both halves of the corresponding projection.

use relvo_proto::SIGNED_GRANT_CAPABILITY;
use sea_orm::DatabaseTransaction;
use uuid::Uuid;

use super::GrantSource;
use super::rule::ProjectedRule;
use crate::error::ApiError;

pub(super) async fn authorize(
    source: &dyn GrantSource,
    txn: &DatabaseTransaction,
    epoch: &str,
    recipient: Uuid,
    candidates: Vec<ProjectedRule>,
) -> Result<Vec<ProjectedRule>, ApiError> {
    let (rules, policies): (Vec<_>, Vec<_>) = candidates.into_iter().unzip();
    let mut leases = source.materialize(txn, epoch, recipient, &rules).await?;
    let mut issued = Vec::with_capacity(rules.len());
    for (mut rule, policy) in rules.into_iter().zip(policies) {
        let id = Uuid::parse_str(&rule.rule_id)
            .map_err(|_| ApiError::internal("invalid projected rule id"))?;
        let Some(lease) = leases.remove(&id) else {
            continue;
        };
        // validate_tunnel_assignment checks the size of this opaque value
        // and the full assignment before either half reaches the fingerprint.
        rule.pro_extensions
            .insert(SIGNED_GRANT_CAPABILITY.to_owned(), lease);
        issued.push((rule, policy));
    }
    Ok(issued)
}
