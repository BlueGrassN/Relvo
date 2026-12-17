//! Serve the embedded SPA and inject the secret base path into `index.html`.
//!
//! Production assets come from `rust-embed` over `web/dist`
//! (`npm run build` first; the committed `.gitkeep` keeps the embed
//! tree non-empty pre-build, in which case every asset misses and
//! the SPA shell degrades to the disguised 404). Tests inject a
//! temporary directory through [`AssetSource::Dir`] — the serving
//! logic is identical, only the source differs.
//!
//! Cache policy: hashed `/assets/*` are `immutable` (one year),
//! `index.html` (and SPA fallbacks) are `no-cache`. Paths outside
//! the secret base never reach this module's handlers; they hit the
//! router fallback and receive [`disguised_not_found`].

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::Extension;
use axum::extract::{Path as AxumPath, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
#[cfg(feature = "embed-web")]
use rust_embed::Embed;
use serde::Serialize;

use relvo_panel_core::state::AppState;

/// Compile-time SPA assets (`web/dist`).
#[cfg(feature = "embed-web")]
#[derive(Embed)]
#[folder = "../../web/dist"]
pub struct WebAssets;

/// Where asset bytes come from.
#[derive(Debug, Clone)]
pub enum AssetSource {
    /// Community console. Empty when the caller supplies a separate bundle.
    Embed,
    /// Another compiled frontend that uses the same router and boot contract.
    Bundle(fn(&str) -> Option<Vec<u8>>),
    /// Filesystem directory (tests / dev override).
    Dir(PathBuf),
}

impl AssetSource {
    /// Read one embedded/dist-relative asset (`assets/app.js`).
    #[must_use]
    pub fn read(&self, rel: &str) -> Option<Vec<u8>> {
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() || rel.contains('\\') || rel.split('/').any(|s| matches!(s, "." | "..")) {
            return None;
        }
        match self {
            #[cfg(feature = "embed-web")]
            Self::Embed => WebAssets::get(rel).map(|file| file.data.into_owned()),
            #[cfg(not(feature = "embed-web"))]
            Self::Embed => None,
            Self::Bundle(read) => read(rel),
            Self::Dir(root) => {
                let path = safe_join(root, rel)?;
                std::fs::read(path).ok()
            }
        }
    }

    /// `index.html` bytes, if the asset tree has one.
    #[must_use]
    pub fn index_html(&self) -> Option<Vec<u8>> {
        self.read("index.html")
    }
}

/// Shared asset source handle (inserted as an axum `Extension`).
pub type SharedAssets = Arc<AssetSource>;

/// Join `rel` under `root`, rejecting `..`/absolute escapes.
fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut out = root.to_path_buf();
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    Some(out)
}

/// Runtime boot payload injected into `index.html` in memory.
/// Mirrors `web/src/lib/boot.ts` (`RelvoBootConfig`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootConfig {
    /// Hidden secret base path (`""` at site root).
    pub secret_base_path: String,
    /// API base path (always `/api/v1` for the community panel).
    pub api_base_path: String,
}

/// Replace the `__RELVO_BOOT__` placeholder with safely-serialized
/// boot JSON. Templates without the placeholder pass through
/// unchanged (frontend falls back to its defaults).
///
/// serde escapes quotes/control chars but not `<`/`>`, which would
/// let a payload break out of the `application/json` script
/// element (`</script>`); those are rewritten to `\u003c`/`\u003e`
/// (valid JSON escapes — the parsed value is unchanged).
#[must_use]
pub fn inject_boot(index_html: &[u8], secret_base_path: &str) -> Vec<u8> {
    let Ok(serialized) = serde_json::to_string(&BootConfig {
        secret_base_path: secret_base_path.to_owned(),
        api_base_path: "/api/v1".to_owned(),
    }) else {
        return index_html.to_vec();
    };
    let payload = serialized.replace('<', "\\u003c").replace('>', "\\u003e");
    let boot = replace_token(index_html, b"__RELVO_BOOT__", payload.as_bytes());
    // Vite emits relative assets so one binary can run at any mount. An
    // opt-in <base> makes the browser resolve those assets against that
    // mount even on a direct visit to a nested client route. Use only
    // validated same-origin path segments in an HTML attribute, never
    // serialize arbitrary strings into it.
    let attr = br#"href="__RELVO_ASSET_BASE__/""#;
    if find_subslice(index_html, attr).is_none() {
        return boot;
    }
    let base = if crate::config::validate_secret_base_path(secret_base_path).is_ok() {
        secret_base_path
    } else {
        ""
    };
    replace_token(&boot, attr, format!(r#"href="{base}/""#).as_bytes())
}

fn replace_token(input: &[u8], needle: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + value.len());
    let mut rest = input;
    while let Some(pos) = find_subslice(rest, needle) {
        out.extend_from_slice(&rest[..pos]);
        out.extend_from_slice(value);
        rest = &rest[pos + needle.len()..];
    }
    out.extend_from_slice(rest);
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Generic disguised 404: no JSON envelope, no product strings.
/// Used for everything outside the secret base path and for
/// unauthorized install-cache requests (FOFA/bandwidth defense).
#[must_use]
pub fn disguised_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "<!doctype html><html><head><title>404 Not Found</title></head>\
         <body><h1>404 Not Found</h1></body></html>",
    )
        .into_response()
}

/// Serve `index.html` with boot injection (`no-cache`).
pub async fn index_handler(
    State(state): State<AppState>,
    Extension(assets): Extension<SharedAssets>,
) -> Response {
    match assets.index_html() {
        Some(template) => {
            let body = inject_boot(&template, &state.secret_base_path);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                body,
            )
                .into_response()
        }
        None => disguised_not_found(),
    }
}

/// Catch-all under the secret base: hashed assets, plain files,
/// SPA client routes, and API-envelope 404s for unknown
/// `/api/v1/*` paths that fell through the API routers.
pub async fn asset_handler(
    State(state): State<AppState>,
    Extension(assets): Extension<SharedAssets>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    let rel = path.trim_start_matches('/');
    if rel == "api/v1" || rel.starts_with("api/v1/") {
        return relvo_panel_core::ApiError::not_found("Not found").into_response();
    }
    if rel == "index.html" {
        return index_handler(State(state), Extension(assets)).await;
    }
    let immutable = rel.starts_with("assets/");
    if let Some(bytes) = assets.read(rel) {
        let content_type = mime_guess::from_path(rel)
            .first_or_octet_stream()
            .to_string();
        let cache = if immutable {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, content_type.as_str()),
                (header::CACHE_CONTROL, cache),
            ],
            bytes,
        )
            .into_response();
    }
    // Missing file with an extension ⇒ real 404; extensionless
    // paths are SPA client routes and get the shell.
    let last_segment = rel.rsplit('/').next().unwrap_or(rel);
    if immutable || last_segment.contains('.') {
        return disguised_not_found();
    }
    index_handler(State(state), Extension(assets)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_injection_replaces_placeholder_with_json() {
        let out = inject_boot(
            b"<script id=\"relvo-boot\">__RELVO_BOOT__</script>",
            "/hidden-x",
        );
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("\"secretBasePath\":\"/hidden-x\""), "{text}");
        assert!(text.contains("\"apiBasePath\":\"/api/v1\""), "{text}");
        assert!(!text.contains("__RELVO_BOOT__"), "{text}");
    }

    #[test]
    fn boot_injection_escapes_secret_safely() {
        let template =
            b"<script id=\"relvo-boot\" type=\"application/json\">__RELVO_BOOT__</script>";
        let out = inject_boot(template, "/a\"b</script><script>alert(1)</script>");
        let text = String::from_utf8(out).expect("utf8");
        // Exactly one real closing tag (the template's own); the
        // hostile payload must be \u003c-escaped, never literal.
        assert_eq!(text.matches("</script>").count(), 1, "{text}");
        assert!(!text.contains("</script><script>"), "{text}");
        assert!(text.contains("\\u003c/script\\u003e"), "{text}");
        let payload_start = text.find('>').expect("open tag") + 1;
        let payload_end = text.rfind("</script>").expect("close tag");
        let parsed: serde_json::Value =
            serde_json::from_str(&text[payload_start..payload_end]).expect("valid JSON");
        assert_eq!(
            parsed["secretBasePath"],
            "/a\"b</script><script>alert(1)</script>"
        );
    }

    #[tokio::test]
    async fn disguised_404_has_no_product_strings() {
        let response = disguised_not_found();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body = String::from_utf8_lossy(&bytes);
        assert!(!body.to_lowercase().contains("relvo"), "{body}");
        assert!(!body.contains("NOT_FOUND"), "{body}");
    }

    #[test]
    fn dir_source_reads_and_blocks_traversal() {
        let dir = std::env::temp_dir().join(format!("relvo-assets-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("assets")).expect("mkdir");
        std::fs::write(dir.join("assets/app.js"), b"console.log(1)").expect("write");
        let source = AssetSource::Dir(dir.clone());
        assert_eq!(
            source.read("assets/app.js").expect("asset"),
            b"console.log(1)".to_vec()
        );
        assert!(source.read("../secret").is_none());
        assert!(source.read("/etc/passwd").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
