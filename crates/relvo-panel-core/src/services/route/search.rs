//! Search the authorized projection before pagination. A match on a user
//! must not become an oracle for accounts outside an operator's permissions.
use sea_orm::sea_query::{Expr, ExprTrait, Func, LikeExpr, Query};
use sea_orm::{ColumnTrait, Condition, DbBackend};

use crate::{
    dto::enums::{Protocol, RouteLifecycleState},
    entity::{route, route_node_status, user, workspace, workspace_member},
};

#[derive(Clone, Copy, Default)]
pub(crate) struct RouteFilter {
    pub protocol: Option<Protocol>,
    pub lifecycle_state: Option<RouteLifecycleState>,
}

fn contains(column: impl ColumnTrait, value: &str) -> Expr {
    let escaped = value
        .replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_");
    Func::lower(Expr::col(column)).like(LikeExpr::new(format!("%{escaped}%")).escape('!'))
}

fn account(value: &str) -> Condition {
    use user::Column as U;
    use workspace::Column as W;
    use workspace_member::Column as M;
    let mut owners = Condition::any()
        .add(contains(U::Email, value))
        .add(contains(U::ExternalRef, value));
    let mut spaces = Condition::any()
        .add(contains(W::Name, value))
        .add(contains(W::ExternalRef, value));
    if let Ok(id) = uuid::Uuid::parse_str(value) {
        owners = owners.add(U::Id.eq(id));
        spaces = spaces.add(W::Id.eq(id));
    }
    let users = Query::select()
        .column(U::Id)
        .from(user::Entity)
        .cond_where(owners)
        .to_owned();
    let members = Query::select()
        .column(M::WorkspaceId)
        .from(workspace_member::Entity)
        .and_where(M::UserId.in_subquery(users))
        .to_owned();
    let ids = Query::select()
        .column(W::Id)
        .from(workspace::Entity)
        .cond_where(spaces)
        .to_owned();
    Condition::any()
        .add(route::Column::WorkspaceId.in_subquery(members))
        .add(route::Column::WorkspaceId.in_subquery(ids))
}

pub(super) fn search(backend: DbBackend, value: &str, users: bool) -> Condition {
    use route::Column as R;
    use route_node_status::Column as S;
    let value = value.to_lowercase();
    // Inspect the target field, never the serialized JSON keys or policy values.
    // Explicitly bind all inputs including the wildcard characters in hostnames.
    let target = if backend == DbBackend::Postgres {
        "EXISTS (SELECT 1 FROM jsonb_array_elements(CAST(target_pool_json AS jsonb)) AS t(item) WHERE strpos(lower((t.item->>'host') || ':' || (t.item->>'port')), $1) > 0)"
    } else {
        "EXISTS (SELECT 1 FROM json_each(target_pool_json) AS t WHERE instr(lower(json_extract(t.value, '$.host') || ':' || json_extract(t.value, '$.port')), ?) > 0)"
    };
    let tag = if backend == DbBackend::Postgres {
        "EXISTS (SELECT 1 FROM jsonb_array_elements_text(CAST(tags AS jsonb)) AS tag(label) WHERE strpos(lower(tag.label), $1) > 0)"
    } else {
        "EXISTS (SELECT 1 FROM json_each(tags) AS tag WHERE instr(lower(tag.value), ?) > 0)"
    };
    let mut condition = Condition::any()
        .add(contains(R::Remark, &value))
        .add(contains(R::ExternalRef, &value))
        .add(contains(R::MatcherValue, &value))
        .add(Expr::cust_with_values(tag, [value.as_str()]))
        .add(Expr::cust_with_values(target, [value.as_str()]));
    if let Ok(port) = value.parse::<u16>()
        && port != 0
    {
        let range = if backend == DbBackend::Postgres {
            "$1 BETWEEN CAST(guard_policy_json->>'listen_port_start' AS integer) AND CAST(guard_policy_json->>'listen_port_end' AS integer)"
        } else {
            "? BETWEEN json_extract(guard_policy_json, '$.listen_port_start') AND json_extract(guard_policy_json, '$.listen_port_end')"
        };
        let actual = Query::select()
            .column(S::RouteId)
            .from(route_node_status::Entity)
            .and_where(S::ActualListenPort.eq(i32::from(port)))
            .and_where(Expr::cust(format!("NOT {}", route_node_status::UNVERIFIED)))
            .to_owned();
        condition = condition
            .add(Expr::cust_with_values(range, [i32::from(port)]))
            .add(R::Id.in_subquery(actual));
    }
    if users {
        condition = condition.add(account(&value));
    }
    condition
}
