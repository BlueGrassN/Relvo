//! A pending listener change retains the old socket for compensation.
//! Only include leases whose route and workspace are in the particular
//! database being checked. Group listeners follow membership changes.
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

use uuid::Uuid;

use super::ExistingRoute;
use crate::{error::ApiError, services::quota::conflict};

const GLOBAL: usize = 256;
const PER_WORKSPACE: usize = 8;
static IN_FLIGHT: LazyLock<Mutex<HashMap<Uuid, ExistingRoute>>> = LazyLock::new(Mutex::default);

pub(in crate::services::route) struct Reservation(Uuid);

impl Reservation {
    pub(in crate::services::route) fn acquire(original: &ExistingRoute) -> Result<Self, ApiError> {
        let mut entries = IN_FLIGHT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if entries.len() >= GLOBAL
            || entries.contains_key(&original.id)
            || entries
                .values()
                .filter(|v| v.workspace_id == original.workspace_id)
                .count()
                >= PER_WORKSPACE
        {
            return Err(conflict("port mutation busy"));
        }
        entries.insert(original.id, original.clone());
        Ok(Self(original.id))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        IN_FLIGHT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// The current port of a moving listener may be disjoint from the
/// requested range while its rollback port still overlaps.
pub(super) fn active_ids() -> Vec<Uuid> {
    IN_FLIGHT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .keys()
        .copied()
        .collect()
}

pub(in crate::services::route) fn retained(existing: &[ExistingRoute]) -> Vec<ExistingRoute> {
    let entries = IN_FLIGHT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if entries.is_empty() {
        return Vec::new();
    }
    existing
        .iter()
        .filter_map(|row| {
            entries
                .get(&row.id)
                .filter(|old| old.workspace_id == row.workspace_id && old.start != row.start)
                .map(|old| {
                    let mut held = old.clone();
                    if let super::IngressScope::Group { id, .. } = &old.scope
                        && let super::IngressScope::Group { id: current, .. } = &row.scope
                        && id == current
                    {
                        held.scope = row.scope.clone();
                    }
                    held
                })
        })
        .collect()
}
