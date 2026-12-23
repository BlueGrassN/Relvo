#![forbid(unsafe_code)]
//! `relvo-panel` library target: the community panel assembly
//! (routing, ACME challenges, embedded assets, package cache,
//! service management and the `OpenAPI` inventory) factored out
//! of the `relvo-panel` binary. The CLI in `main.rs` and other
//! callers share the same assembly code.

pub mod acme;
pub mod assemble;
pub mod assets;
pub mod cli;
pub mod config;
pub mod embedded_agents;
pub mod entry;
pub mod openapi;
pub mod pkg_cache;
pub mod router;
pub mod serve;
pub mod server;
pub mod service;

/// Backup staging directory name, forwarded at the crate root.
///
/// The definition stays in [`assemble`] (where the boot-time
/// activation hook reads it), but it is `pub(crate)` there: as a
/// separate crate the `relvo-panel` binary cannot name it through
/// the module. Forwarding the same value here keeps a single
/// source of truth while making it reachable across crates.
pub const BACKUP_STAGING_DIR_NAME: &str = assemble::BACKUP_STAGING_DIR_NAME;
