//! Secret Base Path normalization/validation.
//!
//! Shared rules for the base path checked at configuration load
//! (`relvo-panel/src/config.rs::validate_secret_base_path`).
//! Use `""` (root) or `/seg/seg` where each segment is
//! `[A-Za-z0-9._-]+` and not `.`/`..`; no trailing slash, no `//`,
//! no backslash, no query/fragment, no whitespace, length ≤ 128.
//! The binary mounts the routes and injects the path. Callers can
//! reuse this validation for settings and enrollment URLs.
//!
//! Errors never echo the offending value: the path itself is a
//! security-through-obscurity secret, so messages stay generic.

use crate::error::ApiError;
use crate::error::ErrorCode;

pub const MAX_SECRET_BASE_PATH_LEN: usize = 128;

fn invalid() -> ApiError {
    ApiError::new(ErrorCode::ValidationFailed, "Invalid secret base path")
}

/// Strict validation (binary-compatible): no trimming, no repair.
pub fn validate_secret_base_path(path: &str) -> Result<(), ApiError> {
    if path.is_empty() {
        return Ok(());
    }
    if !path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains(char::is_whitespace)
        || path.len() > MAX_SECRET_BASE_PATH_LEN
    {
        return Err(invalid());
    }
    for segment in path.trim_start_matches('/').split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Normalize operator-typed input, then validate strictly:
/// trims surrounding whitespace, maps `"/"` to `""` (root), and
/// strips trailing slashes. Internal `//`, backslashes, `..`
/// segments, etc. are still rejected rather than repaired.
pub fn normalize_secret_base_path(input: &str) -> Result<String, ApiError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok(String::new());
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        return Ok(String::new());
    }
    validate_secret_base_path(stripped)?;
    Ok(stripped.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_rules_match_binary_contract() {
        for good in ["", "/x", "/a-b_c.d/e2", "/hidden-panel"] {
            validate_secret_base_path(good).expect("valid");
        }
        for bad in [
            "hidden", "/hidden/", "//hidden", "/a//b", "/a/../b", "/a b", "/a?x", "/a#x", "/a\\b",
            "/./x",
        ] {
            assert!(validate_secret_base_path(bad).is_err(), "{bad:?} rejected");
        }
    }

    #[test]
    fn normalize_repairs_only_outer_sloppiness() {
        assert_eq!(normalize_secret_base_path("").expect("root"), "");
        assert_eq!(normalize_secret_base_path("/").expect("root"), "");
        assert_eq!(
            normalize_secret_base_path("  /hidden/ ").expect("trimmed"),
            "/hidden"
        );
        assert!(normalize_secret_base_path("/a//b").is_err());
        assert!(normalize_secret_base_path("/a/../b").is_err());
        assert!(normalize_secret_base_path(" /a b ").is_err());
    }
}
