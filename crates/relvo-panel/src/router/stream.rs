//! Pull-based web SSE. No authorized payload is queued for a slow reader.
//! Recheck the cookie and resource policy just before yielding the frame.
//! Local session revocation wakes idle clients; the bounded idle recheck
//! also covers account/tenant edits made by another panel instance.
use std::convert::Infallible;
use std::time::Duration;

use axum::{
    Extension,
    extract::State,
    http::HeaderMap,
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use chrono::Utc;
use relvo_panel_core::{
    ApiError,
    hub::web::{DiagViewer, diag_viewer, project},
    routes::auth::{SESSION_COOKIE_NAME, csrf::cookie_value},
    services::auth::{ROLE_SUPER_ADMIN, SCOPE_DIAG_RUN, session::live::LiveSession},
    state::AppState,
    traits::{AuthAction, AuthResource, AuthSubject, PanelEvent},
};
use tokio::{
    sync::{broadcast, watch},
    time::{Instant, sleep_until},
};
use uuid::Uuid;

#[path = "stream/scope.rs"]
mod scope;
use scope::Audience;

const IDLE_RECHECK: Duration = Duration::from_secs(60);

pub async fn stream_handler(
    State(app): State<AppState>,
    Extension(shutdown): Extension<watch::Receiver<bool>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = {
        let token = cookie_value(&headers, SESSION_COOKIE_NAME)
            .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
        app.session_store
            .as_ref()
            .ok_or_else(|| ApiError::unauthorized("Authentication required"))?
            .open_live(&token)
            .await?
    };
    if !can_connect(&app, &session.subject).await {
        return Err(ApiError::forbidden("No authorized web event channels"));
    }
    let rx = app.event_bus.subscribe();
    let stream = Subscription {
        app,
        session,
        shutdown,
        rx,
        seq: 0,
        idle_at: Instant::now() + IDLE_RECHECK,
    };
    Ok(
        Sse::new(futures_util::stream::unfold(stream, Subscription::next))
            .keep_alive(
                KeepAlive::new()
                    .interval(Duration::from_secs(15))
                    .text("keepalive"),
            )
            .into_response(),
    )
}

async fn allowed(
    app: &AppState,
    s: &AuthSubject,
    resource: AuthResource,
    owner: Option<Uuid>,
) -> bool {
    app.authorizer
        .authorize(s, AuthAction::Read, resource, owner)
        .await
        .is_ok()
}

async fn site_operator(app: &AppState, s: &AuthSubject) -> bool {
    s.role == ROLE_SUPER_ADMIN
        && app
            .authorizer
            .authorize(s, AuthAction::Admin, AuthResource::System, None)
            .await
            .is_ok()
}

async fn can_connect(app: &AppState, s: &AuthSubject) -> bool {
    ((s.tenant_id.is_some() || s.role == ROLE_SUPER_ADMIN)
        && allowed(app, s, AuthResource::Route, s.tenant_id).await)
        || (s.scopes.iter().any(|scope| scope == SCOPE_DIAG_RUN)
            && allowed(app, s, AuthResource::Diag, None).await)
        || (s.tenant_id.is_some() && allowed(app, s, AuthResource::Quota, s.tenant_id).await)
        || site_operator(app, s).await
}

struct Subscription {
    app: AppState,
    session: LiveSession,
    shutdown: watch::Receiver<bool>,
    rx: broadcast::Receiver<PanelEvent>,
    seq: u64,
    idle_at: Instant,
}

impl Subscription {
    async fn next(mut self) -> Option<(Result<Event, Infallible>, Self)> {
        loop {
            if *self.shutdown.borrow() {
                return None;
            }
            let time_left = (self.session.expires_at - Utc::now()).to_std().ok()?;
            let deadline = self.idle_at.min(Instant::now() + time_left);
            let msg = tokio::select! {
                biased;
                _ = self.shutdown.changed() => return None,
                () = self.session.changed() => None,
                () = sleep_until(deadline) => None,
                msg = self.rx.recv() => Some(msg),
            };
            let Some(msg) = msg else {
                if !self.session.refresh().await
                    || !can_connect(&self.app, &self.session.subject).await
                {
                    return None;
                }
                self.idle_at = Instant::now() + IDLE_RECHECK;
                continue;
            };
            let event = match msg {
                Err(broadcast::error::RecvError::Closed) => return None,
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // The bus is shared: never expose a dropped count or ids.
                    if !self.session.refresh().await
                        || !can_connect(&self.app, &self.session.subject).await
                    {
                        return None;
                    }
                    Event::default().event("resync.required").data("{}")
                }
                Ok(event) => {
                    let Some(audience) = Audience::parse(&event) else {
                        continue;
                    };
                    if !audience.candidate(&self.session.subject) {
                        continue;
                    }
                    let permitted = audience.permits(&self.app, &self.session.subject).await;
                    // Resource and policy lookups can await I/O. Check session
                    // revocation LAST so signout during those queries cannot
                    // release a cached frame. Re-login for changed claims.
                    if !self.session.refresh().await {
                        return None;
                    }
                    if !permitted {
                        continue;
                    }
                    let projected = project(&event, self.seq.saturating_add(1));
                    Event::default()
                        .event(projected.event_type)
                        .json_data(projected.payload)
                        .ok()?
                }
            };
            self.seq = self.seq.checked_add(1)?;
            self.idle_at = Instant::now() + IDLE_RECHECK;
            return Some((Ok(event.id(self.seq.to_string())), self));
        }
    }
}
