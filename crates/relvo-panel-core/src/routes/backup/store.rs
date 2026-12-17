//! Backup config persistence + resolution:
//! lazy singleton row, validated merge-on-PUT (blank secrets keep
//! the stored ones), sealed-at-rest secrets, and builders that
//! resolve the stored row into pusher/scheduler configs.

use std::time::Duration;

use chrono::{DateTime, Utc};
use relvo_crypto::Zeroizing;
use sea_orm::{ActiveModelTrait, ConnectionTrait, DbBackend, EntityTrait, Set, Statement};

use super::config::{
    BackupConfigRequest, BackupConfigView, S3Input, TgInput, WebdavInput, row_to_view,
};
use super::secrets;
use crate::backup::s3::S3Config;
use crate::backup::scheduler::SchedulerConfig;
use crate::backup::tg::{DEFAULT_API_BASE, TgConfig};
use crate::backup::webdav::WebdavConfig;
use crate::entity::backup_config;
use crate::error::{ApiError, ErrorCode};
use crate::security::notify_config::validate_alert_url;
use crate::state::AppState;

pub const CONFIG_ROW_ID: i32 = 1;
const DEFAULT_TIMEOUT_SECS: i64 = 120;

fn validation(field: &'static str, message: &str) -> ApiError {
    let mut err = ApiError::new(ErrorCode::ValidationFailed, message);
    err.params.insert("field".to_owned(), field.to_owned());
    err
}

fn stored(enc: Option<&str>) -> bool {
    enc.is_some_and(|s| !s.trim().is_empty())
}

/// Lazily insert the singleton default row (mirrors the
/// `security_setting` precedent).
pub async fn ensure_row(
    db: &sea_orm::DatabaseConnection,
) -> Result<backup_config::Model, ApiError> {
    if let Some(row) = backup_config::Entity::find_by_id(CONFIG_ROW_ID)
        .one(db)
        .await?
    {
        return Ok(row);
    }
    let am = backup_config::ActiveModel {
        id: Set(CONFIG_ROW_ID),
        scheduler_interval_secs: Set(3600),
        scheduler_run_on_start: Set(false),
        scheduler_keep_last: Set(7),
        backup_passphrase_enc: Set(None),
        tg_enabled: Set(false),
        tg_chat_id: Set(None),
        tg_api_base: Set(None),
        tg_timeout_secs: Set(DEFAULT_TIMEOUT_SECS),
        tg_bot_token_enc: Set(None),
        s3_enabled: Set(false),
        s3_endpoint: Set(None),
        s3_bucket: Set(None),
        s3_prefix: Set(None),
        s3_region: Set(None),
        s3_access_key_id: Set(None),
        s3_secret_enc: Set(None),
        s3_path_style: Set(false),
        s3_timeout_secs: Set(DEFAULT_TIMEOUT_SECS),
        webdav_enabled: Set(false),
        webdav_base_url: Set(None),
        webdav_username: Set(None),
        webdav_password_enc: Set(None),
        webdav_allow_http: Set(false),
        webdav_timeout_secs: Set(DEFAULT_TIMEOUT_SECS),
        updated_at: Set(Utc::now()),
    };
    match am.insert(db).await {
        Ok(row) => Ok(row),
        Err(_) => backup_config::Entity::find_by_id(CONFIG_ROW_ID)
            .one(db)
            .await?
            .ok_or_else(|| ApiError::internal("backup config unavailable")),
    }
}

pub async fn load_view(state: &AppState) -> Result<BackupConfigView, ApiError> {
    Ok(row_to_view(&ensure_row(&state.db).await?))
}

fn check_timeout(field: &'static str, value: Option<i64>, fallback: i64) -> Result<i64, ApiError> {
    let secs = value.unwrap_or(fallback);
    if !(1..=600).contains(&secs) {
        return Err(validation(field, "timeout_secs must be in 1..=600"));
    }
    Ok(secs)
}

fn check_len(field: &'static str, value: &str, max: usize) -> Result<(), ApiError> {
    if value.len() > max {
        return Err(validation(field, "value is too long"));
    }
    Ok(())
}

fn parse_url(field: &'static str, raw: &str) -> Result<reqwest::Url, ApiError> {
    let url = reqwest::Url::parse(raw).map_err(|_| validation(field, "url is invalid"))?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(validation(
            field,
            "url must not carry credentials or fragment",
        ));
    }
    Ok(url)
}

/// `updated_at` for a config PUT: strictly greater (at the
/// millisecond granularity the scheduler peek compares) than
/// the row's previous value. Two PUTs landing in the same
/// millisecond (or a backwards clock step) would otherwise
/// leave `updated_at` unchanged and the peek would never see
/// the second edit — with no stored passphrase yet, the
/// scheduler's idle-skip would then lose it permanently.
fn bumped_updated_at(previous: DateTime<Utc>, now: DateTime<Utc>) -> DateTime<Utc> {
    if now.timestamp_millis() > previous.timestamp_millis() {
        now
    } else {
        previous + chrono::Duration::milliseconds(1)
    }
}

/// Validate + persist a full config PUT; returns the redacted
/// view of the stored row.
pub async fn save_config(
    state: &AppState,
    req: BackupConfigRequest,
) -> Result<BackupConfigView, ApiError> {
    let row = ensure_row(&state.db).await?;
    let s = &req.scheduler;
    if !(60..=604_800).contains(&s.interval_secs) {
        return Err(validation(
            "interval_secs",
            "interval_secs must be in 60..=604800",
        ));
    }
    if !(1..=100).contains(&s.keep_last) {
        return Err(validation("keep_last", "keep_last must be in 1..=100"));
    }
    let mut am: backup_config::ActiveModel = row.clone().into();
    am.scheduler_interval_secs = Set(s.interval_secs);
    am.scheduler_run_on_start = Set(s.run_on_start);
    am.scheduler_keep_last = Set(s.keep_last);

    if let Some(pass) = req.passphrase {
        let plain = pass.into_zeroizing();
        if !plain.is_empty() {
            if plain.len() > 1024 {
                return Err(validation(
                    "passphrase",
                    "passphrase must be at most 1024 bytes",
                ));
            }
            if plain.len() < 12 {
                return Err(validation(
                    "passphrase",
                    "passphrase must be at least 12 bytes",
                ));
            }
            am.backup_passphrase_enc =
                Set(Some(secrets::seal(state, "backup_passphrase", &plain)?));
        }
    }
    if let Some(tg) = req.telegram {
        apply_tg(state, &row, &mut am, tg)?;
    }
    if let Some(s3) = req.s3 {
        apply_s3(state, &row, &mut am, s3)?;
    }
    if let Some(wd) = req.webdav {
        apply_webdav(state, &row, &mut am, wd)?;
    }
    am.updated_at = Set(bumped_updated_at(row.updated_at, Utc::now()));
    am.update(&state.db).await?;
    load_view(state).await
}

fn apply_tg(
    state: &AppState,
    row: &backup_config::Model,
    am: &mut backup_config::ActiveModel,
    tg: TgInput,
) -> Result<(), ApiError> {
    check_len("chat_id", &tg.chat_id, 256)?;
    let api_base = tg
        .api_base
        .clone()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| row.tg_api_base.clone())
        .unwrap_or_else(|| DEFAULT_API_BASE.to_owned());
    let token_in = tg
        .bot_token
        .map(crate::dto::SecretString::into_zeroizing)
        .filter(|t| !t.trim().is_empty());
    if tg.enabled {
        if tg.chat_id.is_empty() || tg.chat_id.chars().any(char::is_control) {
            return Err(validation("chat_id", "telegram chat id required"));
        }
        if token_in.is_none() && !stored(row.tg_bot_token_enc.as_deref()) {
            return Err(validation("bot_token", "telegram bot token required"));
        }
        validate_alert_url(&api_base, true)?;
    }
    am.tg_enabled = Set(tg.enabled);
    am.tg_chat_id = Set(Some(tg.chat_id));
    am.tg_api_base = Set(Some(api_base));
    am.tg_timeout_secs = Set(check_timeout(
        "timeout_secs",
        tg.timeout_secs,
        row.tg_timeout_secs,
    )?);
    if let Some(token) = token_in {
        am.tg_bot_token_enc = Set(Some(secrets::seal(state, "tg_bot_token", &token)?));
    }
    Ok(())
}

fn apply_s3(
    state: &AppState,
    row: &backup_config::Model,
    am: &mut backup_config::ActiveModel,
    s3: S3Input,
) -> Result<(), ApiError> {
    for (field, value) in [
        ("endpoint", &s3.endpoint),
        ("bucket", &s3.bucket),
        ("access_key_id", &s3.access_key_id),
    ] {
        check_len(field, value, 512)?;
    }
    let secret_in = s3
        .secret_access_key
        .map(crate::dto::SecretString::into_zeroizing)
        .filter(|t| !t.is_empty());
    if s3.enabled {
        let url = parse_url("endpoint", &s3.endpoint)?;
        if !matches!(url.scheme(), "https" | "http") {
            return Err(validation("endpoint", "s3 endpoint must use http or https"));
        }
        if s3.bucket.is_empty()
            || s3.bucket.len() > 63
            || s3
                .bucket
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '/')
        {
            return Err(validation("bucket", "invalid s3 bucket"));
        }
        if s3.access_key_id.trim().is_empty() {
            return Err(validation("access_key_id", "s3 access key id required"));
        }
        if secret_in.is_none() && !stored(row.s3_secret_enc.as_deref()) {
            return Err(validation(
                "secret_access_key",
                "s3 secret access key required",
            ));
        }
        if let Some(region) = &s3.region
            && (region.is_empty() || region.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(validation("region", "invalid s3 region"));
        }
    }
    am.s3_enabled = Set(s3.enabled);
    am.s3_endpoint = Set(Some(s3.endpoint));
    am.s3_bucket = Set(Some(s3.bucket));
    am.s3_prefix = Set(s3.prefix.or_else(|| row.s3_prefix.clone()));
    am.s3_region = Set(s3.region.or_else(|| row.s3_region.clone()));
    am.s3_access_key_id = Set(Some(s3.access_key_id));
    am.s3_path_style = Set(s3.path_style.unwrap_or(row.s3_path_style));
    am.s3_timeout_secs = Set(check_timeout(
        "timeout_secs",
        s3.timeout_secs,
        row.s3_timeout_secs,
    )?);
    if let Some(secret) = secret_in {
        am.s3_secret_enc = Set(Some(secrets::seal(state, "s3_secret", &secret)?));
    }
    Ok(())
}

fn apply_webdav(
    state: &AppState,
    row: &backup_config::Model,
    am: &mut backup_config::ActiveModel,
    wd: WebdavInput,
) -> Result<(), ApiError> {
    check_len("base_url", &wd.base_url, 2048)?;
    check_len("username", &wd.username, 256)?;
    let allow_http = wd.allow_http.unwrap_or(row.webdav_allow_http);
    let secret_in = wd
        .password
        .map(crate::dto::SecretString::into_zeroizing)
        .filter(|t| !t.is_empty());
    if wd.enabled {
        let url = parse_url("base_url", &wd.base_url)?;
        let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && allow_http);
        if !scheme_ok {
            return Err(validation(
                "base_url",
                "webdav base url must use https (or http with allow_http)",
            ));
        }
        if wd.username.trim().is_empty() {
            return Err(validation("username", "webdav username required"));
        }
        if secret_in.is_none() && !stored(row.webdav_password_enc.as_deref()) {
            return Err(validation("password", "webdav password required"));
        }
    }
    am.webdav_enabled = Set(wd.enabled);
    am.webdav_base_url = Set(Some(wd.base_url));
    am.webdav_username = Set(Some(wd.username));
    am.webdav_allow_http = Set(allow_http);
    am.webdav_timeout_secs = Set(check_timeout(
        "timeout_secs",
        wd.timeout_secs,
        row.webdav_timeout_secs,
    )?);
    if let Some(secret) = secret_in {
        am.webdav_password_enc = Set(Some(secrets::seal(state, "webdav_password", &secret)?));
    }
    Ok(())
}

fn secs_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(120)
}

fn tg_config(state: &AppState, row: &backup_config::Model) -> Result<Option<TgConfig>, ApiError> {
    if !row.tg_enabled {
        return Ok(None);
    }
    let Some(enc) = row
        .tg_bot_token_enc
        .as_ref()
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(None);
    };
    let token = secrets::unseal(state, "tg_bot_token", enc)?;
    let chat_id = row.tg_chat_id.clone().unwrap_or_default();
    let mut cfg = TgConfig::new(token.as_str(), chat_id);
    if let Some(base) = &row.tg_api_base
        && !base.trim().is_empty()
    {
        cfg.api_base.clone_from(base);
    }
    cfg.timeout_secs = secs_u64(row.tg_timeout_secs);
    Ok(Some(cfg))
}

fn s3_config(state: &AppState, row: &backup_config::Model) -> Result<Option<S3Config>, ApiError> {
    if !row.s3_enabled {
        return Ok(None);
    }
    let Some(enc) = row.s3_secret_enc.as_ref().filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let secret = secrets::unseal(state, "s3_secret", enc)?;
    let mut cfg = S3Config::new(
        row.s3_endpoint.clone().unwrap_or_default(),
        row.s3_bucket.clone().unwrap_or_default(),
        row.s3_access_key_id.clone().unwrap_or_default(),
        secret.as_str(),
    );
    cfg.prefix = row.s3_prefix.clone().unwrap_or_default();
    if let Some(region) = &row.s3_region
        && !region.trim().is_empty()
    {
        cfg.region.clone_from(region);
    }
    cfg.path_style = row.s3_path_style;
    cfg.timeout_secs = secs_u64(row.s3_timeout_secs);
    Ok(Some(cfg))
}

fn webdav_config(
    state: &AppState,
    row: &backup_config::Model,
) -> Result<Option<WebdavConfig>, ApiError> {
    if !row.webdav_enabled {
        return Ok(None);
    }
    let Some(enc) = row
        .webdav_password_enc
        .as_ref()
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(None);
    };
    let password = secrets::unseal(state, "webdav_password", enc)?;
    let mut cfg = WebdavConfig::new(
        row.webdav_base_url.clone().unwrap_or_default(),
        row.webdav_username.clone().unwrap_or_default(),
        password.as_str(),
    );
    cfg.allow_http = row.webdav_allow_http;
    cfg.timeout_secs = secs_u64(row.webdav_timeout_secs);
    Ok(Some(cfg))
}

/// One enabled/existing sink resolved for a push-now call.
pub enum ResolvedSink {
    Telegram(TgConfig),
    S3(S3Config),
    Webdav(WebdavConfig),
}

/// Fully resolved scheduler inputs, or `None` when no scheduled
/// passphrase is stored (scheduler stays idle).
pub struct ResolvedBackup {
    pub scheduler: SchedulerConfig,
    pub passphrase: Zeroizing<Vec<u8>>,
    pub tg: Option<TgConfig>,
    pub s3: Option<S3Config>,
    pub webdav: Option<WebdavConfig>,
}

fn stored_passphrase(
    state: &AppState,
    row: &backup_config::Model,
) -> Result<Option<Zeroizing<Vec<u8>>>, ApiError> {
    let Some(enc) = row
        .backup_passphrase_enc
        .as_ref()
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(None);
    };
    let plain = secrets::unseal(state, "backup_passphrase", enc)?;
    Ok(Some(Zeroizing::new(plain.as_bytes().to_vec())))
}

/// Read the scheduler configuration version from the singleton
/// row's `updated_at` column. The result is in
/// epoch milliseconds, selecting only that column. `None` when
/// no row exists yet. Never unseals a secret — callers compare
/// successive values and run the full [`resolve_scheduler`]
/// (Argon2id unseals) only when the value changes or a run is
/// due. A config PUT bumps `updated_at`, so edits are picked up
/// on the next peek.
pub async fn peek_scheduler_updated_at(
    db: &sea_orm::DatabaseConnection,
) -> Result<Option<i64>, ApiError> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT updated_at FROM backup_config WHERE id = ? LIMIT 1",
            vec![CONFIG_ROW_ID.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let updated_at: DateTime<Utc> = row
        .try_get_by_index(0)
        .map_err(|_| ApiError::internal("backup config unavailable"))?;
    Ok(Some(updated_at.timestamp_millis()))
}

pub async fn resolve_scheduler(state: &AppState) -> Result<Option<ResolvedBackup>, ApiError> {
    let row = ensure_row(&state.db).await?;
    let Some(passphrase) = stored_passphrase(state, &row)? else {
        return Ok(None);
    };
    Ok(Some(ResolvedBackup {
        scheduler: SchedulerConfig {
            interval: Duration::from_secs(
                u64::try_from(row.scheduler_interval_secs.max(1)).unwrap_or(3600),
            ),
            run_on_start: row.scheduler_run_on_start,
            keep_last: usize::try_from(row.scheduler_keep_last.max(1)).unwrap_or(7),
        },
        passphrase,
        tg: tg_config(state, &row)?,
        s3: s3_config(state, &row)?,
        webdav: webdav_config(state, &row)?,
    }))
}

/// Resolve one push-now sink plus the stored export passphrase.
pub async fn resolve_push(
    state: &AppState,
    sink: &str,
) -> Result<(Zeroizing<Vec<u8>>, ResolvedSink), ApiError> {
    let row = ensure_row(&state.db).await?;
    let passphrase = stored_passphrase(state, &row)?.ok_or_else(|| {
        validation(
            "passphrase",
            "backup passphrase not configured; set it via backup config",
        )
    })?;
    let resolved = match sink {
        "telegram" => tg_config(state, &row)?.map(ResolvedSink::Telegram),
        "s3" => s3_config(state, &row)?.map(ResolvedSink::S3),
        "webdav" => webdav_config(state, &row)?.map(ResolvedSink::Webdav),
        _ => None,
    };
    let sink =
        resolved.ok_or_else(|| validation("sink", "backup sink not enabled or not configured"))?;
    Ok((passphrase, sink))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm_migration::MigratorTrait as _;

    #[tokio::test]
    async fn peek_scheduler_updated_at_tracks_row_updates() {
        let dir = std::env::temp_dir().join(format!("relvo-backup-peek-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db =
            crate::state::connect_sqlite(&format!("sqlite://{}", dir.join("panel.db").display()))
                .await
                .expect("connect");
        crate::migration::Migrator::up(&db, None)
            .await
            .expect("migrate");
        assert_eq!(
            peek_scheduler_updated_at(&db).await.expect("peek empty"),
            None
        );
        let row = ensure_row(&db).await.expect("ensure row");
        let first = peek_scheduler_updated_at(&db)
            .await
            .expect("peek seeded")
            .expect("row present");
        assert_eq!(first, row.updated_at.timestamp_millis());
        // A later write (what a config PUT does) moves the peek.
        let fixed_ms: i64 = 1_700_000_123_456;
        let fixed = DateTime::<Utc>::from_timestamp_millis(fixed_ms).expect("fixed timestamp");
        let mut am: backup_config::ActiveModel = row.into();
        am.updated_at = Set(fixed);
        am.update(&db).await.expect("update row");
        assert_eq!(
            peek_scheduler_updated_at(&db).await.expect("peek updated"),
            Some(fixed_ms)
        );
        db.close().await.expect("close db");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bumped_updated_at_is_strictly_greater_at_millis_granularity() {
        let previous = DateTime::<Utc>::from_timestamp_millis(1_700_000_123_456).expect("previous");
        // Later wall clock wins as-is.
        let later = previous + chrono::Duration::milliseconds(5);
        assert_eq!(bumped_updated_at(previous, later), later);
        // Same millisecond: advance by 1ms so the peek changes.
        let same_ms = previous + chrono::Duration::microseconds(400);
        assert_eq!(
            bumped_updated_at(previous, same_ms).timestamp_millis(),
            previous.timestamp_millis() + 1
        );
        // Backwards clock step: still strictly greater.
        let earlier = previous - chrono::Duration::seconds(30);
        assert_eq!(
            bumped_updated_at(previous, earlier).timestamp_millis(),
            previous.timestamp_millis() + 1
        );
    }
}
