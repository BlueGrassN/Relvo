//! Node list query (paged, filtered, sorted; no N+1 — the node DTO
//! carries no membership payload, so one count + one page query run).

use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect};

use super::NodeService;
use super::crud::invalid;
use crate::dto::{NodeResponse, PageQuery, PageResponse};
use crate::entity::node;
use crate::error::ApiError;
use sea_orm::prelude::Expr;
#[derive(Clone, Copy)]
enum SortField {
    Name,
    Status,
    ConfigVersion,
}

fn parse_sort(sort: Option<&str>) -> Result<(SortField, bool), ApiError> {
    match sort {
        None | Some("name") => Ok((SortField::Name, true)),
        Some("-name") => Ok((SortField::Name, false)),
        Some("status") => Ok((SortField::Status, true)),
        Some("-status") => Ok((SortField::Status, false)),
        Some("config_version") => Ok((SortField::ConfigVersion, true)),
        Some("-config_version") => Ok((SortField::ConfigVersion, false)),
        Some(other) => Err(invalid(
            "sort",
            format!("unsupported sort `{other}` for nodes"),
        )),
    }
}

fn apply_sort(
    service: &NodeService,
    query: sea_orm::Select<node::Entity>,
    field: SortField,
    ascending: bool,
) -> sea_orm::Select<node::Entity> {
    let query = match field {
        SortField::Name => {
            if ascending {
                query.order_by_asc(node::Column::Name)
            } else {
                query.order_by_desc(node::Column::Name)
            }
        }
        SortField::Status => {
            // Sort *before* pagination using the same live projection as the
            // response. The ID set is bounded by the hub's connection limit.
            let mut expr = Expr::col(node::Column::Status);
            if let Some(registry) = &service.registry {
                let live = registry
                    .iter()
                    .filter(|tx| !tx.is_closed())
                    .map(|tx| *tx.key())
                    .collect::<Vec<_>>();
                expr = Expr::case(node::Column::Origin.ne("local"), expr.clone())
                    .case(
                        node::Column::Status.is_not_in(["online", "offline"]),
                        expr.clone(),
                    )
                    .case(node::Column::Id.is_in(live), "online")
                    .finally("offline")
                    .into();
            }
            if ascending {
                query.order_by_asc(expr)
            } else {
                query.order_by_desc(expr)
            }
        }
        SortField::ConfigVersion => {
            if ascending {
                query.order_by_asc(node::Column::ConfigVersion)
            } else {
                query.order_by_desc(node::Column::ConfigVersion)
            }
        }
    };
    query.order_by_asc(node::Column::Id)
}
impl NodeService {
    pub async fn list_nodes(
        &self,
        page: &PageQuery,
    ) -> Result<PageResponse<NodeResponse>, ApiError> {
        let (sort_field, ascending) = parse_sort(page.sort.as_deref())?;
        let build = || {
            let mut query = node::Entity::find();
            if let Some(q) = page.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                query = query.filter(node::Column::Name.contains(q));
            }
            query
        };
        let total = build().count(&self.db).await?;
        let rows = apply_sort(self, build(), sort_field, ascending)
            .limit(u64::from(page.effective_per_page()))
            .offset(page.offset())
            .all(&self.db)
            .await?;
        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(self.response(row)?);
        }
        Ok(PageResponse::new(
            items,
            total,
            page.effective_page(),
            page.effective_per_page(),
        ))
    }
}
