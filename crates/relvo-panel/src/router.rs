//! HTTP router assembly.
//!
//! Mount inventory (all under `{secret_base_path}` unless noted;
//! secret path `""` collapses to the site root):
//! - `GET {secret}/api/v1/health` returns a bare `{"status":...}` body.
//!   The site-root `/health` path returns the same disguised 404 as other
//!   paths outside the secret base to prevent fingerprinting.
//! - Authentication, capabilities, traffic, sessions, and registration use
//!   relative paths (`/auth/...`, `/traffic/...`) under `{secret}/api/v1`.
//!   Nodes, node groups, routes, tunnel templates, quotas, announcements,
//!   batch operations, diagnostics, backup, import preview, and public
//!   status use full `/api/v1/...` paths under `{secret}`. Diagnostics use
//!   dispatchers built from the same hub that serves agent connections.
//!   Both API groups use session middleware and the CSRF/Origin guard.
//!   The middleware inserts `Extension<AuthSubject>` only for a valid
//!   session cookie. These layers exclude WebSocket, installation,
//!   static asset, and ACME routes.
//! - Agent WSS upgrades are exclusive to the separate mTLS listener.
//! - `GET {secret}/api/v1/stream/events` — Plane-B SSE
//!   (cookie-session authenticated, fail-closed 401; events are
//!   the hub `web::project` projection with per-connection seq).
//! - `GET {secret}/install.sh`, `GET {secret}/install/{name}` —
//!   token/signature-gated package cache (`pkg_cache.rs`).
//! - `GET {secret}/`, `GET {secret}/{*path}` — embedded SPA with
//!   boot injection (`assets.rs`); hashed assets immutable.
//! - `GET /.well-known/acme-challenge/{token}` — ACME seam
//!   (inert until a solver populates the store).
//! - Fallback: unknown API paths get the frozen envelope 404;
//!   everything outside the secret base gets the disguised 404.

use std::sync::Arc;

use axum::Extension;
use axum::extract::{FromRequestParts, State};
use axum::http::{Request, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use relvo_panel_core::dto::HealthResponse;
use relvo_panel_core::hub::Hub;
use relvo_panel_core::routes::auth::{OptionalAuthSubject, csrf_origin_guard};
use relvo_panel_core::security::register_route;
use relvo_panel_core::state::AppState;
use relvo_panel_core::traits::AuthSubject;

use crate::acme::{SharedChallenges, challenge_handler};
use crate::assets::{SharedAssets, asset_handler, disguised_not_found, index_handler};
use crate::pkg_cache::{SharedPkgCache, binary_handler, install_script_handler};

/// Bare health body (no envelope) — `GET {secret}/api/v1/health`.
pub async fn health_handler() -> Json<HealthResponse> {
    Json(HealthResponse::ok())
}

/// Session-subject middleware for the API groups: resolve the
/// session cookie through [`OptionalAuthSubject`] — the same
/// authoritative lookup `AuthSubjectExtractor` uses (including current
/// account role and active workspace membership) —
/// and, on success only, insert `Extension<AuthSubject>` for the
/// handlers that take `Option<Extension<AuthSubject>>` (nodes,
/// node-groups, routes, quotas, traffic).
///
/// Never short-circuits: absent/invalid credentials insert
/// nothing (and clear any pre-existing subject extension), so
/// those handlers fail closed with `401` themselves while public
/// routes in the same groups (login, capabilities, health) stay
/// reachable unauthenticated, and extractor-based handlers
/// (`/auth/me`) and SSE keep their own fail-closed resolution. A store
/// lookup error also resolves no subject for extension consumers (warn-logged,
/// without the token); the extractor handlers surface their own
/// error and the `Extension` handlers fail closed.
///
/// Wired outside (before) `csrf_origin_guard`: identity is
/// established before the CSRF/Origin check. The guard reads the
/// session cookie and store independently and does not consume
/// the extension, so the order is a wiring convention, not a
/// dependency.
pub async fn session_subject_middleware(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let subject = match OptionalAuthSubject::from_request_parts(&mut parts, &state).await {
        Ok(OptionalAuthSubject(subject)) => subject,
        Err(err) => {
            tracing::warn!(error = %err, "session subject lookup failed; continuing unauthenticated");
            None
        }
    };
    let mut request = Request::from_parts(parts, body);
    let extensions = request.extensions_mut();
    let _ = extensions.remove::<AuthSubject>();
    let Some(subject) = subject else {
        return next.run(request).await;
    };
    let operation = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .and_then(|path| {
            relvo_panel_core::security::audit::operation::Operation::new(
                &subject,
                request.method().as_str(),
                path.as_str(),
            )
        });
    request.extensions_mut().insert(subject);
    let Some(mut operation) = operation else {
        return next.run(request).await;
    };
    let mut response = operation.scope(next.run(request)).await;
    if let Some(id) = response
        .headers()
        .get("x-request-id")
        .and_then(|id| id.to_str().ok())
        .and_then(|id| id.parse().ok())
    {
        operation.request = id;
    } else if let Ok(id) = operation.request.to_string().parse() {
        response.headers_mut().insert("x-request-id", id);
    }
    if state
        .event_bus
        .operation(&operation, response.status().as_u16())
        .await
        .is_err()
    {
        tracing::error!(request = %operation.request, "could not append operation outcome");
    }
    response
}

#[path = "router/errors.rs"]
mod errors;
pub use errors::envelope as api_error_envelope;

#[path = "router/agent_settings.rs"]
pub(crate) mod agent_settings;
#[path = "router/stream.rs"]
mod stream;
pub use stream::stream_handler;

/// Fallback for unmatched paths: envelope 404 inside the API
/// prefix, disguised 404 everywhere else.
pub async fn fallback_handler(State(state): State<AppState>, uri: Uri) -> Response {
    let path = uri.path();
    let api_root = format!("{}/api/v1", state.secret_base_path);
    if path == api_root || path.starts_with(&format!("{api_root}/")) {
        relvo_panel_core::ApiError::not_found("Not found").into_response()
    } else {
        disguised_not_found()
    }
}

/// Build both user diag dispatchers over ONE shared in-flight
/// limiter: the global and per-subject caps must bound ALL user
/// diag traffic jointly (reachability + segment/throughput/ring).
/// The matrix sweep in `serve` keeps its own instance on purpose
/// (system-initiated, nil principal — see there).
fn diag_dispatchers(
    hub: Arc<Hub>,
    links: &relvo_panel_core::routes::diag::links::LinkWindow,
    diag_limiter: Arc<relvo_panel_core::routes::diag_reach::DiagInflightLimiter>,
) -> (
    Arc<dyn relvo_panel_core::routes::diag_reach::DiagDispatcher>,
    Arc<dyn relvo_panel_core::routes::diag::DiagTaskDispatcher>,
) {
    (
        Arc::new(
            relvo_panel_core::routes::diag_reach::HubDiagDispatcher::with_limiter(
                hub.clone(),
                diag_limiter.clone(),
            ),
        ),
        Arc::new(
            relvo_panel_core::routes::diag::HubDiagTaskDispatcher::with_limiter(hub, diag_limiter)
                .with_links(links),
        ),
    )
}

async fn private_no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, no-store"),
    );
    response
}

/// Build the full panel router (state-erased, ready to serve).
/// `shutdown_rx` is the shared shutdown watch receiver (SSE
/// forwarders end when it fires; see `server::shutdown_channel`).
pub fn build_router(
    state: AppState,
    hub: Arc<Hub>,
    assets: &SharedAssets,
    pkg: &SharedPkgCache,
    challenges: SharedChallenges,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Router {
    build_router_with_registration(
        state,
        hub,
        assets,
        pkg,
        challenges,
        shutdown_rx,
        register_route::register_post(),
    )
}

/// Assemble the HTTP tree with a registration route selected by the server.
/// The API prefix, origin checks and session layers always apply here.
pub fn build_router_with_registration(
    state: AppState,
    hub: Arc<Hub>,
    assets: &SharedAssets,
    pkg: &SharedPkgCache,
    challenges: SharedChallenges,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    registration: axum::routing::MethodRouter<AppState>,
) -> Router {
    let secret = state.secret_base_path.clone();
    let api_prefix = format!("{secret}/api/v1");

    // Mount sessions and registration beside the other relative `/auth/...`
    // routes. Traffic, SSE, and health use the same API prefix.
    let api_relative = Router::new()
        .merge(relvo_panel_core::routes::auth::router())
        .merge(relvo_panel_core::routes::sessions::router())
        .merge(agent_settings::router())
        .route(register_route::PATH, registration)
        .merge(relvo_panel_core::routes::traffic::router())
        .route("/stream/events", get(stream_handler))
        .route("/health", get(health_handler))
        .layer(Extension(shutdown_rx))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            csrf_origin_guard,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session_subject_middleware,
        ));

    // These routers include the full API prefix. Both diagnostic
    // dispatchers share this router's hub. The public status page
    // uses GET, so the CSRF guard exempts it but its limiter still applies.
    let (diag_dispatcher, diag_task_dispatcher) =
        diag_dispatchers(hub.clone(), &state.diag_links, state.diag_limiter.clone());
    let mut node_api = relvo_panel_core::routes::nodes::router();
    if let Some(base) = &pkg.public_base {
        node_api = node_api.layer(Extension(
            relvo_panel_core::routes::nodes::PublicInstallBase(base.clone()),
        ));
    }
    let api_full = Router::new()
        .merge(node_api)
        .merge(relvo_panel_core::routes::node_groups::router())
        .merge(relvo_panel_core::routes::routes::router())
        .merge(relvo_panel_core::routes::tunnel_templates::router())
        .merge(relvo_panel_core::routes::quotas::router())
        .merge(relvo_panel_core::routes::announcements::router())
        .merge(relvo_panel_core::routes::batch_ops::router())
        .merge(relvo_panel_core::routes::diag_reach::router(
            diag_dispatcher,
        ))
        .merge(relvo_panel_core::routes::diag::router(diag_task_dispatcher))
        .merge(relvo_panel_core::routes::backup::router())
        .merge(relvo_panel_core::routes::import_routes::router())
        .merge(relvo_panel_core::routes::status_page::router())
        .layer(Extension(hub.clone()))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            csrf_origin_guard,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session_subject_middleware,
        ));

    let api_full_mounted = if secret.is_empty() {
        api_full
    } else {
        Router::new().nest(&secret, api_full)
    };

    // SPA + install cache under the secret base (flat paths so the
    // bare secret root itself serves the shell).
    let index_path = format!("{secret}/");
    let catch_all_path = format!("{secret}/{{*path}}");
    let install_script_path = format!("{secret}/install.sh");
    let install_binary_path = format!("{secret}/install/{{name}}");
    let mut static_and_pkg = Router::new()
        .route(&index_path, get(index_handler))
        .route(&catch_all_path, get(asset_handler))
        .route(&install_script_path, get(install_script_handler))
        .route(&install_binary_path, get(binary_handler));
    if !secret.is_empty() {
        static_and_pkg = static_and_pkg.route(&secret, get(index_handler));
    }
    let static_and_pkg = static_and_pkg
        .layer(Extension(pkg.clone()))
        .layer(Extension(assets.clone()))
        .layer(tower_http::compression::CompressionLayer::new());

    let agent_ws_path = format!("{secret}/agent-ws");
    // Only HTTPS enrollment uses the one-time token, outside session/CSRF groups.
    // Reserve the control path with a 404 so the SPA cannot serve that address.
    let enroll_path = format!("{secret}/enroll");

    Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(challenge_handler),
        )
        .route(&agent_ws_path, get(|| async { disguised_not_found() }))
        .route(
            &enroll_path,
            post(relvo_panel_core::routes::enroll::enroll_handler)
                .layer(middleware::map_response(private_no_store)),
        )
        .layer(Extension(hub))
        .layer(Extension(challenges))
        .merge(Router::new().nest(&api_prefix, api_relative))
        .merge(api_full_mounted)
        .merge(static_and_pkg)
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
        .fallback(fallback_handler)
        .layer(middleware::from_fn_with_state(
            api_prefix,
            api_error_envelope,
        ))
        .with_state(state)
}
