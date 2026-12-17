//! Session-bound diagnostic commands and signed transfers.

mod control;
mod session;
pub(super) mod transfer;

use super::route;
use crate::diag::DiagState;
pub(crate) use session::Probes;

fn denied(message: &str) -> relvo_core::CoreError {
    relvo_core::CoreError::PolicyDenied(message.to_owned())
}
