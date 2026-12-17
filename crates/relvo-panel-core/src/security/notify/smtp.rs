//! TLS-only submission to an operator-configured relay.

use std::net::SocketAddr;
use std::time::Duration;

use lettre::Message;
use lettre::message::header::ContentType;
use lettre::transport::smtp::client::{AsyncSmtpConnection, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::transport::smtp::{Error, SUBMISSIONS_PORT};
use relvo_core::guard::validate_resolved_endpoint;
use tokio::net::lookup_host;
use tokio::time::{Instant, timeout_at};

use super::{ALERT_TIMEOUT_SECS, AlertEvent, MAX_MESSAGE_CHARS};
use crate::error::{ApiError, ErrorCode};
use crate::security::notify_config::{Relay, ssrf_blocked};

pub(super) async fn send(relay: Relay, event: &AlertEvent) -> Result<(), ApiError> {
    let deadline = Instant::now() + Duration::from_secs(ALERT_TIMEOUT_SECS);
    let mail = message(&relay, event)?;
    let tls = TlsParameters::new_rustls(relay.host.clone())
        .map_err(|err| failure("TLS configuration", &err))?;
    let answers = timeout_at(deadline, lookup_host((relay.host.as_str(), relay.port)))
        .await
        .map_err(|_| timed_out())?
        .map_err(|err| {
            tracing::warn!(kind = ?err.kind(), "SMTP relay DNS lookup failed");
            ApiError::internal("relay DNS lookup failed")
        })?;
    let addresses = checked_addresses(answers)?;
    submit(&mail, &addresses, relay.port, tls, deadline).await
}

fn message(relay: &Relay, event: &AlertEvent) -> Result<Message, ApiError> {
    if event.title.len() > 512
        || event.title.trim().is_empty()
        || event.title.contains(char::is_control)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "invalid SMTP subject",
        ));
    }
    let body: String = event.message.chars().take(MAX_MESSAGE_CHARS).collect();
    Message::builder()
        .from(relay.from.clone().into())
        .to(relay.to.clone().into())
        .subject(event.title.clone())
        .header(ContentType::TEXT_PLAIN)
        .body(body)
        .map_err(|err| {
            tracing::warn!(error = %err, "could not construct SMTP message");
            ApiError::internal("message construction failed")
        })
}

// Reject a mixed answer set as a whole. Only the returned SocketAddrs reach
// the dialer, while rustls authenticates the configured relay name.
fn checked_addresses(
    answers: impl Iterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, ApiError> {
    let mut addresses = Vec::new();
    for answer in answers {
        if addresses.len() >= 32 {
            return Err(ApiError::internal("too many relay DNS answers"));
        }
        addresses.push(validate_resolved_endpoint(answer, false).map_err(|_| ssrf_blocked())?);
    }
    if addresses.is_empty() {
        return Err(ApiError::internal("relay DNS lookup returned no addresses"));
    }
    Ok(addresses)
}

async fn submit(
    mail: &Message,
    addresses: &[SocketAddr],
    port: u16,
    tls: TlsParameters,
    deadline: Instant,
) -> Result<(), ApiError> {
    // lettre bounds every reply (including an unterminated line) to 100,000
    // bytes. Give the entire exchange the remainder of the DNS deadline.
    let mut connection = timeout_at(deadline, async {
        let hello = ClientId::default();
        let mut connection = if port == SUBMISSIONS_PORT {
            AsyncSmtpConnection::connect_tokio1(addresses, None, &hello, Some(tls), None)
                .await
                .map_err(|err| failure("implicit TLS connection", &err))?
        } else {
            let mut connection =
                AsyncSmtpConnection::connect_tokio1(addresses, None, &hello, None, None)
                    .await
                    .map_err(|err| failure("connection", &err))?;
            if !connection.can_starttls() {
                return Err(ApiError::internal("relay does not offer STARTTLS"));
            }
            connection
                .starttls(tls, &hello)
                .await
                .map_err(|err| failure("STARTTLS", &err))?;
            connection
        };
        if !connection.is_encrypted() {
            return Err(ApiError::internal("relay TLS required"));
        }
        let reply = connection
            .send(mail.envelope(), &mail.formatted())
            .await
            .map_err(|err| failure("submission", &err))?;
        if !reply.has_code(250) {
            tracing::warn!(status = %reply.code(), "unexpected SMTP submission response");
            return Err(ApiError::internal("relay did not confirm acceptance"));
        }
        Ok(connection)
    })
    .await
    .map_err(|_| timed_out())??;

    // The final 250 is authoritative. Failure to close the session after
    // acceptance must not encourage a duplicate submission.
    match timeout_at(deadline, connection.quit()).await {
        Ok(Ok(reply)) if reply.has_code(221) => {}
        Ok(Ok(reply)) => tracing::warn!(status = %reply.code(), "unexpected SMTP QUIT reply"),
        Ok(Err(err)) => tracing::warn!(status = ?err.status(), "SMTP QUIT failed"),
        Err(_) => tracing::warn!("SMTP QUIT timed out after acceptance"),
    }
    Ok(())
}

fn timed_out() -> ApiError {
    ApiError::internal("relay delivery timed out")
}

fn failure(stage: &'static str, err: &Error) -> ApiError {
    // SMTP errors may include untrusted response text or recipient addresses.
    tracing::warn!(
        stage,
        status = ?err.status(),
        tls = err.is_tls(),
        malformed = err.is_response(),
        timeout = err.is_timeout(),
        "SMTP delivery failed"
    );
    match err.status() {
        Some(code) => ApiError::internal(format!("relay rejected {stage} ({code})")),
        None => ApiError::internal(format!("relay {stage} failed")),
    }
}

#[cfg(test)]
mod tests;
