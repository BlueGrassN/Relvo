//! Tiny synthetic relay. The private transport accepts checked socket
//! addresses, so these tests need no production exception for loopback.

use std::sync::Arc;

use lettre::transport::smtp::client::{Certificate, CertificateStore};
use rustls::ServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::security::SmtpConfig;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Accept,
    DropAfterAcceptance,
    NoStartTls,
    WrongName,
    RejectRecipient,
    RejectMessage,
    NoConfirmation,
    WrongConfirmation,
}

fn fixture(host: &str, outcome: Outcome) -> anyhow::Result<(TlsParameters, TlsAcceptor)> {
    #[expect(deprecated, reason = "Relvo selects the ring provider")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rcgen::KeyPair::generate()?;
    let name = if outcome == Outcome::WrongName {
        "other.invalid"
    } else {
        host
    };
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])?.self_signed(&key)?;
    let client = TlsParameters::builder(host.to_owned())
        .certificate_store(CertificateStore::None)
        .add_root_certificate(Certificate::from_der(cert.der().to_vec())?)
        .build_rustls()?;
    let server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    Ok((client, TlsAcceptor::from(Arc::new(server))))
}

fn alert() -> AlertEvent {
    AlertEvent {
        event_type: "quota_alert".into(),
        title: "Relvo alert: quota_alert".into(),
        message: "Alert details\n.\nLast line".into(),
        occurred_at_unix: 123,
    }
}

fn relay(port: u16) -> Result<Relay, ApiError> {
    SmtpConfig {
        host: "Relay.Example.Invalid.".into(),
        port,
        from: "panel+test@example.invalid".into(),
        to: "ops@example.invalid".into(),
    }
    .relay()
}

async fn reply<S: AsyncWrite + Unpin>(stream: &mut S, response: &str) -> std::io::Result<()> {
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

async fn line<S: AsyncRead + Unpin>(stream: &mut BufReader<S>) -> std::io::Result<String> {
    let mut line = String::new();
    stream.take(1025).read_line(&mut line).await?;
    assert!(line.ends_with("\r\n"));
    Ok(line)
}

async fn upgrade(stream: TcpStream, outcome: Outcome) -> std::io::Result<Option<TcpStream>> {
    let mut plain = BufReader::new(stream);
    reply(&mut plain, "220 relay.example.invalid\r\n").await?;
    assert!(line(&mut plain).await?.starts_with("EHLO "));
    if outcome == Outcome::NoStartTls {
        reply(&mut plain, "250 relay.example.invalid\r\n").await?;
        let mut buf = [0; 32];
        assert_eq!(plain.read(&mut buf).await?, 0);
        return Ok(None);
    }
    reply(&mut plain, "250-relay.example.invalid\r\n250 STARTTLS\r\n").await?;
    assert_eq!(line(&mut plain).await?, "STARTTLS\r\n");
    assert_eq!(plain.buffer(), b"");
    reply(&mut plain, "220 Ready\r\n").await?;
    Ok(Some(plain.into_inner()))
}

async fn serve(
    listener: TcpListener,
    port: u16,
    tls: TlsAcceptor,
    outcome: Outcome,
) -> std::io::Result<()> {
    let (stream, _) = listener.accept().await?;
    stream.set_nodelay(true)?;
    let stream = if port == 465 {
        stream
    } else if let Some(tcp) = upgrade(stream, outcome).await? {
        tcp
    } else {
        return Ok(());
    };
    let stream = tls.accept(stream).await;
    if outcome == Outcome::WrongName {
        assert!(
            stream.is_err(),
            "wrong name should prevent TLS establishment"
        );
        return Ok(());
    }
    let mut secure = BufReader::new(stream?);
    assert_eq!(
        secure.get_ref().get_ref().1.server_name(),
        Some("relay.example.invalid")
    );
    if port == 465 {
        reply(&mut secure, "220 relay.example.invalid\r\n").await?;
    }
    assert!(line(&mut secure).await?.starts_with("EHLO "));
    reply(&mut secure, "250 relay.example.invalid\r\n").await?;
    assert_eq!(
        line(&mut secure).await?,
        "MAIL FROM:<panel+test@example.invalid>\r\n"
    );
    reply(&mut secure, "250 sender accepted\r\n").await?;
    assert_eq!(
        line(&mut secure).await?,
        "RCPT TO:<ops@example.invalid>\r\n"
    );
    if outcome == Outcome::RejectRecipient {
        reply(&mut secure, "550 private details ops@example.invalid\r\n").await?;
    } else {
        reply(&mut secure, "250 recipient accepted\r\n").await?;
        assert_eq!(line(&mut secure).await?, "DATA\r\n");
        reply(&mut secure, "354 submit\r\n").await?;
        let mut data = String::new();
        loop {
            let next = line(&mut secure).await?;
            if next == ".\r\n" {
                break;
            }
            data.push_str(&next);
            assert!(data.len() <= 4096);
        }
        assert!(data.contains("From: panel+test@example.invalid\r\n"));
        assert!(data.contains("To: ops@example.invalid\r\n"));
        assert!(data.contains("Subject: Relvo alert: quota_alert\r\n"));
        assert!(data.ends_with("\r\n\r\nAlert details\r\n..\r\nLast line\r\n"));
        match outcome {
            Outcome::RejectMessage => reply(&mut secure, "451 private details\r\n").await?,
            Outcome::NoConfirmation => return Ok(()),
            Outcome::WrongConfirmation => {
                reply(&mut secure, "220 wrong phase\r\n").await?;
                return Ok(());
            }
            _ => reply(&mut secure, "250 accepted\r\n").await?,
        }
    }
    assert_eq!(line(&mut secure).await?, "QUIT\r\n");
    if outcome != Outcome::DropAfterAcceptance {
        reply(&mut secure, "221 bye\r\n").await?;
    }
    Ok(())
}

async fn exchange(port: u16, outcome: Outcome) -> anyhow::Result<Result<(), ApiError>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addresses = [listener.local_addr()?];
    let relay = relay(port)?;
    let (client, server) = fixture(&relay.host, outcome)?;
    let mail = message(&relay, &alert())?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let (result, server_result) = timeout(Duration::from_secs(4), async {
        tokio::join!(
            submit(&mail, &addresses, relay.port, client, deadline),
            serve(listener, port, server, outcome)
        )
    })
    .await?;
    server_result?;
    Ok(result)
}

#[tokio::test]
async fn confirms_tls_submission_and_does_not_undo_acceptance_on_quit_failure() -> anyhow::Result<()>
{
    exchange(465, Outcome::Accept).await??;
    exchange(587, Outcome::Accept).await??;
    exchange(2525, Outcome::DropAfterAcceptance).await??;
    Ok(())
}

#[tokio::test]
async fn requires_tls_and_verifies_the_configured_host() -> anyhow::Result<()> {
    let err = exchange(587, Outcome::NoStartTls)
        .await?
        .expect_err("plaintext");
    assert_eq!(err.message, "relay does not offer STARTTLS");
    for port in [465, 587] {
        exchange(port, Outcome::WrongName)
            .await?
            .expect_err("wrong name");
    }
    Ok(())
}

#[tokio::test]
async fn rejects_unconfirmed_delivery_and_redacts_server_replies() -> anyhow::Result<()> {
    for (outcome, code) in [
        (Outcome::RejectRecipient, 550),
        (Outcome::RejectMessage, 451),
    ] {
        let err = exchange(587, outcome).await?.expect_err("rejected");
        assert_eq!(err.message, format!("relay rejected submission ({code})"));
    }
    for outcome in [Outcome::NoConfirmation, Outcome::WrongConfirmation] {
        exchange(465, outcome)
            .await?
            .expect_err("unconfirmed submission");
    }
    Ok(())
}

#[test]
fn post_resolution_policy_is_applied_to_every_dns_answer() -> anyhow::Result<()> {
    let valid: SocketAddr = "1.1.1.1:587".parse()?;
    let mapped = "[::ffff:1.1.1.1]:587".parse()?;
    assert_eq!(checked_addresses([mapped].into_iter())?, [valid]);
    for denied in [
        "[::ffff:127.0.0.1]:587",
        "10.0.0.1:587",
        "1.1.1.1:25",
        "1.1.1.1:0",
    ] {
        let answers = [valid, denied.parse()?];
        let err = checked_addresses(answers.into_iter()).expect_err("mixed");
        assert_eq!(err.code, ErrorCode::SsrfBlocked);
    }
    assert!(checked_addresses(std::iter::empty()).is_err());
    assert!(checked_addresses(std::iter::repeat_n(valid, 33)).is_err());
    Ok(())
}

#[tokio::test]
async fn stalled_and_oversized_greetings_are_bounded() -> anyhow::Result<()> {
    for oversized in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addresses = [listener.local_addr()?];
        let relay = relay(587)?;
        let (tls, _) = fixture(&relay.host, Outcome::Accept)?;
        let mail = message(&relay, &alert())?;
        let deadline = Instant::now() + Duration::from_millis(if oversized { 2000 } else { 100 });
        let (result, server_result) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                submit(&mail, &addresses, relay.port, tls, deadline),
                async {
                    let (mut stream, _) = listener.accept().await?;
                    if oversized {
                        stream.write_all(&vec![b'a'; 100_000]).await?;
                    }
                    assert_eq!(stream.read(&mut [0; 1]).await?, 0);
                    Ok::<_, std::io::Error>(())
                }
            )
        })
        .await?;
        server_result?;
        let err = result.expect_err("unusable greeting");
        assert_eq!(
            err.message,
            if oversized {
                "relay connection failed"
            } else {
                "relay delivery timed out"
            }
        );
    }
    Ok(())
}
