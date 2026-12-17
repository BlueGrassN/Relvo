//! Panel security hardening services: persistent
//! login lockouts layered on the sliding-window limiter, security audit
//! log, active-session administration, invite/open registration
//! modes, operator alerts (Telegram, webhook, TLS SMTP), and the
//! Secret Base Path shape helper.
//!
//! ## Panel integration
//!
//! - Sessions/admin HTTP: `crate::routes::sessions::router()`
//!   — mount under `{secret_base_path}/api/v1`.
//! - Registration HTTP: [`register_route::router`] — mount beside
//!   the sessions router, same prefix.
//! - The login path calls [`lockout::LoginLockoutService::check`] and
//!   reserves a limiter attempt before verifying the password, then
//!   calls `record_failure` or `record_success` for the outcome.
//! - Alerts: subscribe `AppState.event_bus`, map via
//!   [`notify::alert_event_from_panel`], dispatch through a
//!   [`notify::Notifier`] built from persisted settings plus
//!   runtime-injected secrets (`relvo-panel` config/env).
//! - Settings/invites storage: migration `m0040_security`
//!   (registered in `migration::Migrator`).

pub mod admin;
pub mod audit;
pub mod entities;
pub mod invites;
pub mod lockout;
pub mod lockout_bump;
pub mod notify;
pub mod notify_config;
pub mod register_route;
pub mod registration;
pub mod secret_path;
pub mod session_admin;
pub mod settings;
pub mod settings_patch;

pub use audit::{AuditService, SecurityEventRecord};
pub use invites::{CreatedInvite, InviteService, InviteSummary};
pub use lockout::{LockoutState, LoginLockoutService};
pub use notify::{AlertEvent, Notifier, NotifyReport};
pub use notify_config::{AlertConfig, SmtpConfig};
pub use registration::{RegisteredUser, RegistrationService};
pub use secret_path::{normalize_secret_base_path, validate_secret_base_path};
pub use session_admin::{SessionAdminService, SessionSummary};
pub use settings::{
    RegistrationMode, SecuritySettings, SecuritySettingsPatch, SecuritySettingsService,
};
