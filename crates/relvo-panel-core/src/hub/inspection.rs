//! Optional signed inspection bindings and authenticated reports. Kept
//! independent of the concurrency and rate control coordinator.
use super::{
    Hub,
    flow::{FlowSession, GuardBatch, GuardBindings},
};
use crate::error::ApiError;
use async_trait::async_trait;
use std::sync::Arc;

#[async_trait]
pub trait InspectionSource: Send + Sync {
    fn capability(&self) -> &'static str;
    async fn bindings(&self, batch: GuardBatch<'_>) -> Result<GuardBindings, ApiError>;
    async fn report(&self, session: FlowSession<'_>, data: &[u8]) -> Option<Vec<u8>>;
}

impl Hub {
    pub fn set_inspection_source(
        &self,
        source: Arc<dyn InspectionSource>,
    ) -> Result<(), &'static str> {
        if self
            .flow
            .get()
            .is_some_and(|f| f.capability() == source.capability())
        {
            return Err("duplicate guard capability");
        }
        self.snapshots.set_inspection_source(source.clone())?;
        self.inspection
            .set(source)
            .map_err(|_| "inspection source already installed")
    }
}
