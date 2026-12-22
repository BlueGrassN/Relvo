//! After admission locks, explicit binds can exclude disjoint listeners.
//! Automatic allocation still needs every socket. Both paths use the same
//! proof of a single occupied port without an external reservation.
mod automatic;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbBackend, EntityTrait, PaginatorTrait, QueryFilter,
    QuerySelect, sea_query::Expr,
};
use uuid::Uuid;

use super::{ExistingRoute, holds, listeners, load_existing, requested_interval, reservation};
use crate::{
    entity::route,
    error::ApiError,
    services::{
        quota::map_db,
        route::model::{PersistedGuard, RouteInput, persisted_guard},
    },
};

/// A retained row can be a range, a member of a multi-node group, a
/// withdrawn assignment or an anonymous hold. Only omitted rows have
/// exactly one rule and one port each.
pub(in crate::services::route) struct Lookup {
    pub rows: Vec<ExistingRoute>,
    omitted: Option<Condition>,
    fetched: i64,
}

impl Lookup {
    pub async fn current<C: ConnectionTrait>(
        db: &C,
        input: &RouteInput,
        exclude: Option<Uuid>,
    ) -> Result<Self, ApiError> {
        let backend = db.get_database_backend();
        let Some(range) = requested_interval(input)? else {
            return Ok(Self {
                rows: automatic::listeners(db, Some(input)).await?,
                omitted: None,
                fetched: 0,
            });
        };
        let templates = templates(db, Some(input)).await?;
        // An explicit bind must retain moving listeners even when only the
        // old socket overlaps. Automatic allocation already loads every ID.
        let mut required = reservation::active_ids();
        required.extend(exclude);
        let omitted = disjoint(backend, templates, range, required);
        let selected = route::Entity::find()
            .filter(omitted.clone().not())
            .all(db)
            .await
            .map_err(map_db)?;
        // Count physical rows *before* filtering withdrawals and adding holds.
        let fetched = i64::try_from(
            selected
                .iter()
                .filter(|r| r.workspace_id == input.workspace_id)
                .count(),
        )
        .map_err(|_| ApiError::internal("listener count overflow"))?;
        let mut rows = listeners(db, &selected).await?;
        rows.extend(holds::load(db).await?.into_iter().map(ExistingRoute::from));
        Ok(Self {
            rows,
            omitted: Some(omitted),
            fetched,
        })
    }

    pub async fn additional<C: ConnectionTrait>(
        &self,
        db: &C,
        workspace: Uuid,
    ) -> Result<i64, ApiError> {
        let Some(omitted) = &self.omitted else {
            return Ok(0);
        };
        // SQLite holds the same write snapshot. Use the workspace index
        // without scanning JSON twice. Under READ COMMITTED count only the
        // proved subset, not the difference of two different snapshots.
        let all = route::Entity::find().filter(route::Column::WorkspaceId.eq(workspace));
        let (query, subtract) = if db.get_database_backend() == DbBackend::Sqlite {
            (all, self.fetched)
        } else {
            (all.filter(omitted.clone()), 0)
        };
        let count = query.count(db).await.map_err(map_db)?;
        i64::try_from(count)
            .ok()
            .filter(|n| *n >= subtract)
            .map(|n| n - subtract)
            .ok_or_else(|| ApiError::internal("inconsistent listener count"))
    }
}

// Validate the entire serialized guard, not just the matcher. Replace only
// the two marked port fields with a canonical integer. A different policy,
// format, range or malformed document falls back to normal typed decoding.
// No user-supplied string is ever interpolated into SQL.
fn guard_template(guard: PersistedGuard) -> Result<Option<String>, ApiError> {
    if guard.external_reservation.is_some() || guard.shared_egress_group.is_some() {
        return Ok(None);
    }
    let mut value =
        serde_json::to_value(guard).map_err(|_| ApiError::internal("cannot encode guard"))?;
    for field in ["listen_port_start", "listen_port_end"] {
        value[field] = "~port~".into();
    }
    // A user list could contain the exact placeholder. Never replace any
    // string other than the two listener fields, even in a stored document.
    let text = value.to_string();
    Ok((text.matches(r#""~port~""#).count() == 2).then_some(text))
}

// A workspace often mixes several policies. A bounded projection provides
// extra typed templates without scanning or caching the listener inventory.
// The template sample is never authoritative: only exact database matches
// can be omitted, and any other shape goes through the same full decoder.
async fn templates<C: ConnectionTrait>(
    db: &C,
    input: Option<&RouteInput>,
) -> Result<Vec<String>, ApiError> {
    const MAX_TEMPLATES: usize = 4;
    let input_guard = input.map(|input| {
        persisted_guard(
            &input.guard,
            &input.trusted_proxies,
            &input.rate_limit,
            1,
            1,
        )
    });
    let mut sample = route::Entity::find()
        .select_only()
        .column(route::Column::GuardPolicyJson);
    if let Some(input) = input {
        sample = sample.filter(route::Column::WorkspaceId.eq(input.workspace_id));
    }
    let samples = sample
        .limit(8)
        .into_tuple::<PersistedGuard>()
        .all(db)
        .await
        .map_err(map_db)?;
    let mut result = Vec::new();
    for guard in input_guard.into_iter().chain(samples) {
        if let Some(template) = guard_template(guard)?
            && !result.contains(&template)
        {
            result.push(template);
            if result.len() >= MAX_TEMPLATES {
                break;
            }
        }
    }
    Ok(result)
}

pub(super) async fn inventory<C: ConnectionTrait>(db: &C) -> Result<Vec<ExistingRoute>, ApiError> {
    automatic::listeners(db, None).await
}

const SQLITE: &str = r#"
 COALESCE((
     CAST(CAST(matcher_value AS INTEGER) AS TEXT) = matcher_value
     AND CAST(matcher_value AS INTEGER) BETWEEN 1 AND 65535
     AND CAST(matcher_value AS INTEGER) NOT BETWEEN ? AND ?
     AND (hops_json = '[]' OR (json_valid(hops_json) AND instr(hops_json, '"peer"') = 0 AND instr(hops_json, '\') = 0))
     AND json_valid(target_pool_json) AND json_valid(tags)
     AND (metadata IS NULL OR json_valid(metadata))
     AND traffic_reset_at IS NULL AND expires_at IS NULL
     AND typeof(id) = 'blob' AND length(id) = 16
     AND typeof(workspace_id) = 'blob' AND length(workspace_id) = 16
     AND typeof(ingress_group_id) = 'blob' AND length(ingress_group_id) = 16
     AND (pinned_ingress_node_id IS NULL OR (typeof(pinned_ingress_node_id) = 'blob' AND length(pinned_ingress_node_id) = 16))
 ), FALSE)"#;

const POSTGRES: &str = r#"
 COALESCE((
     CASE WHEN matcher_value ~ '^[1-9][0-9]{0,4}$'
          THEN CAST(matcher_value AS integer) <= 65535
               AND CAST(matcher_value AS integer) NOT BETWEEN $1 AND $2
          ELSE FALSE END
     AND strpos(hops_json::text, '"peer"') = 0 AND strpos(hops_json::text, chr(92)) = 0
 ), FALSE)"#;

fn disjoint(
    backend: DbBackend,
    templates: Vec<String>,
    (start, end): (u32, u32),
    mut required: Vec<Uuid>,
) -> Condition {
    use route::Column as R;
    if templates.is_empty() {
        return Condition::all().add(Expr::cust("FALSE"));
    }
    let sql = if backend == DbBackend::Postgres {
        POSTGRES
    } else {
        SQLITE
    };
    let mut matching = Condition::any();
    for text in templates {
        let condition = if backend == DbBackend::Postgres {
            Expr::cust_with_values(
                r#"(guard_policy_json::text = replace($1, '"~port~"', matcher_value)
                    OR guard_policy_json::text = replace(($2::jsonb)::text, '"~port~"', matcher_value))"#,
                [text.clone(), text],
            )
        } else {
            Expr::cust_with_values(
                r#"guard_policy_json = replace(?, '"~port~"', matcher_value)"#,
                [text],
            )
        };
        matching = matching.add(condition);
    }
    required.push(Uuid::nil());
    Condition::all()
        .add(R::Id.is_not_in(required))
        .add(R::MatcherType.eq("port"))
        .add(R::Protocol.is_in(["tcp", "udp", "tcp_udp"]))
        .add(R::LifecycleState.is_in([
            "active",
            "suspended",
            "expired_suspended",
            "quota_exceeded",
            "suspended_extension",
        ]))
        .add(
            Condition::any()
                .add(R::CutoffModeOverride.is_null())
                .add(R::CutoffModeOverride.is_in(["hard_cut", "graceful_drain"])),
        )
        .add(Expr::cust_with_values(
            sql,
            [i64::from(start), i64::from(end)],
        ))
        .add(matching)
}
