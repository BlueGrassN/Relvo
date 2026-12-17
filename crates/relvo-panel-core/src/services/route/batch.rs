//! Batch creation in one atomic transaction or independent per-item transactions.

pub(super) mod listeners;
use listeners::Listeners;
use uuid::Uuid;

use super::helpers;
use super::model::input_from_create;
use super::{RouteService, ports, validate};
use crate::dto::enums::BatchMode;
use crate::dto::route::{BatchRouteItemResult, BatchRoutesRequest, BatchRoutesResponse};
use crate::entity::route;
use crate::error::{ApiError, ApiErrorBody};
use crate::services::quota::{begin_immediate, map_db};

impl RouteService {
    async fn batch_item(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        item: &crate::dto::route::RouteCreateRequest,
        listeners: &mut Listeners,
    ) -> Result<route::Model, ApiError> {
        let mut input = input_from_create(item);
        let prepared = validate::prepare_listener(
            txn,
            &mut input,
            &[],
            None,
            &self.capabilities,
            Some(listeners),
        )
        .await?;
        let model = helpers::create_one(txn, &input).await?;
        listeners
            .inserted(txn, ports::listener(&model, prepared.scope)?)
            .await?;
        Ok(model)
    }

    pub async fn batch(
        &self,
        req: &BatchRoutesRequest,
        actor_id: Option<Uuid>,
    ) -> Result<BatchRoutesResponse, ApiError> {
        match req.mode {
            BatchMode::Atomic => {
                let txn = begin_immediate(&self.db).await?;
                let mut listeners = Listeners::new(true);
                let mut created = Vec::with_capacity(req.items.len());
                for item in &req.items {
                    created.push(self.batch_item(&txn, item, &mut listeners).await?);
                }
                txn.commit().await.map_err(map_db)?;
                let mut results = Vec::new();
                for (idx, model) in created.iter().enumerate() {
                    self.finish(model, actor_id, "created").await;
                    results.push(BatchRouteItemResult {
                        index: idx,
                        route_id: Some(model.id),
                        ok: true,
                        error: None,
                    });
                }
                Ok(BatchRoutesResponse {
                    mode: BatchMode::Atomic,
                    results,
                })
            }
            BatchMode::BestEffort => {
                let mut listeners = Listeners::new(false);
                let mut results = Vec::with_capacity(req.items.len());
                for (idx, item) in req.items.iter().enumerate() {
                    let outcome: Result<route::Model, ApiError> = async {
                        let txn = begin_immediate(&self.db).await?;
                        let model = self.batch_item(&txn, item, &mut listeners).await?;
                        txn.commit().await.map_err(map_db)?;
                        Ok(model)
                    }
                    .await;
                    match outcome {
                        Ok(model) => {
                            self.finish(&model, actor_id, "created").await;
                            results.push(BatchRouteItemResult {
                                index: idx,
                                route_id: Some(model.id),
                                ok: true,
                                error: None,
                            });
                        }
                        Err(err) => {
                            listeners.invalidate();
                            results.push(BatchRouteItemResult {
                                index: idx,
                                route_id: None,
                                ok: false,
                                error: Some(ApiErrorBody {
                                    code: err.code,
                                    message: err.message,
                                    params: err.params,
                                    request_id: err.request_id,
                                }),
                            });
                        }
                    }
                }
                Ok(BatchRoutesResponse {
                    mode: BatchMode::BestEffort,
                    results,
                })
            }
        }
    }
}
