#![forbid(unsafe_code)]
//! `relvo-panel` library target: the community panel assembly
//! (routing, ACME challenges, embedded assets, package cache,
//! service management and the `OpenAPI` inventory) factored out
//! of the `relvo-panel` binary so downstream editions (e.g.
//! `relvo-panel-pro`) can assemble on the same modules without
//! forking the public crate. The binary in `main.rs` is a thin
//! CLI shell over this library; behaviour is unchanged.

pub mod acme;
pub mod assemble;
pub mod assets;
pub mod cli;
pub mod config;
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
/// separate crate the `relvo-panel` binary (and downstream
/// assembly in `relvo-panel-pro`) cannot name it through the
/// module. Forwarding the same value here keeps a single
/// source of truth while making it reachable across crates.
pub const BACKUP_STAGING_DIR_NAME: &str = assemble::BACKUP_STAGING_DIR_NAME;
