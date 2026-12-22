//! Bind a browser write to an authenticated actor and a generated request ID.
//! A task-local scope also covers a transactional service invoked several
//! layers below the router, without process-global or header-derived identity.
use uuid::Uuid;

#[derive(Clone)]
pub struct Operation {
    pub request: Uuid,
    pub user: Uuid,
    pub workspace: Option<Uuid>,
    pub action: String,
}

tokio::task_local! {
    static CURRENT: Operation;
}

impl Operation {
    /// Accept the router's registered path template only. The deployment
    /// prefix, path parameters, query, headers and body are never recorded.
    #[must_use]
    pub fn new(subject: &crate::traits::AuthSubject, method: &str, template: &str) -> Option<Self> {
        if subject.auth_method != crate::services::auth::AUTH_METHOD_COOKIE
            || !matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
        {
            return None;
        }
        let (_, suffix) = template.rsplit_once("/api/v1/")?;
        if suffix.is_empty()
            || suffix.len() > 160
            || !suffix
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/-_{}.".contains(&c))
        {
            return None;
        }
        Some(Self {
            request: Uuid::new_v4(),
            user: subject.user_id,
            workspace: subject.tenant_id,
            action: format!("{method} /{suffix}"),
        })
    }

    #[must_use]
    pub fn current() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }

    pub async fn scope<T>(&self, future: impl Future<Output = T>) -> T {
        CURRENT.scope(self.clone(), future).await
    }
}
