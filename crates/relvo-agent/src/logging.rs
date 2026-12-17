//! Log filter selection for the agent supervisor.

use std::env::{self, VarError};

use tracing_subscriber::EnvFilter;

const INVALID_FILTER: &str = "invalid log filter in environment; falling back to info level";

/// Return the filter and a redacted warning to emit after subscriber installation.
/// An absent variable is normal. Parse explicit directives strictly so malformed
/// values never reach stderr through the lossy parser.
#[must_use]
pub fn supervisor_filter() -> (EnvFilter, Option<&'static str>) {
    let warning = match env::var(EnvFilter::DEFAULT_ENV) {
        Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => Some(INVALID_FILTER),
        Ok(value) => match EnvFilter::try_new(value) {
            Ok(filter) => return (filter, None),
            Err(_) => Some(INVALID_FILTER),
        },
    };
    (EnvFilter::new("info"), warning)
}
