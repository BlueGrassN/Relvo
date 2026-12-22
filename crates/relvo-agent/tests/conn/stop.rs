//! The supervisor must be able to drain the WAL without waiting out a
//! disconnected endpoint's dial deadline, handshake timeout or backoff.
use std::future::{Future, pending};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use relvo_agent::conn::{
    Backoff, ConnConfig, ControlLink, ControlLoop, ResumeState, StaticResumeState,
};
use relvo_agent::proxy_dial::{
    BoxedControlStream, ControlDialer, Endpoint, ProxyDialError, TcpControlDialer,
};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::timeout;

use super::{CollectingHandler, EPOCH, test_identity};

const LIMIT: Duration = Duration::from_secs(2);

fn controller(
    endpoint: &str,
    dialer: Arc<dyn ControlDialer>,
    jitter: Arc<dyn Fn() -> f64 + Send + Sync>,
) -> Arc<ControlLoop> {
    Arc::new(ControlLoop::with_jitter(
        test_identity(),
        ConnConfig {
            backoff: Backoff {
                base: Duration::from_secs(60),
                cap: Duration::from_secs(60),
            },
            ..ConnConfig::default()
        },
        dialer,
        Arc::new(CollectingHandler::default()),
        Arc::new(StaticResumeState(ResumeState::default())),
        jitter,
        vec![Endpoint::parse(endpoint).unwrap()],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ))
}

#[derive(Default)]
struct Dial {
    started: Notify,
    dropped: Notify,
    refuse: bool,
}

struct Guard<'a>(&'a Notify);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl ControlDialer for Dial {
    fn dial<'a>(
        &'a self,
        _: &'a Endpoint,
        _: &'a [[u8; 32]],
    ) -> Pin<Box<dyn Future<Output = Result<BoxedControlStream, ProxyDialError>> + Send + 'a>> {
        Box::pin(async move {
            if self.refuse {
                return Err(ProxyDialError::Timeout);
            }
            let _active = Guard(&self.dropped);
            self.started.notify_one();
            pending().await
        })
    }
}

#[tokio::test]
async fn stop_drops_stalled_dial_before_returning() {
    let dial = Arc::new(Dial::default());
    let control = controller("wss://127.0.0.1:443", dial.clone(), Arc::new(|| 0.5));
    let link = control.link();
    let task = tokio::spawn(control.run());
    timeout(LIMIT, dial.started.notified()).await.unwrap();
    link.stop();
    timeout(LIMIT, task).await.unwrap().unwrap().unwrap();
    timeout(LIMIT, dial.dropped.notified()).await.unwrap();
}

#[tokio::test]
async fn stop_closes_half_open_websocket_before_handshake_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = controller(
        &format!("ws://{}", listener.local_addr().unwrap()),
        Arc::new(TcpControlDialer::direct()),
        Arc::new(|| 0.5),
    );
    let link = control.link();
    let task = tokio::spawn(control.run());
    timeout(LIMIT, async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = [0; 4];
        socket.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"GET ");
        link.stop();
        task.await.unwrap().unwrap();
        let mut body = Vec::new();
        socket.read_to_end(&mut body).await.unwrap();
        assert!(body.ends_with(b"\r\n\r\n"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stop_just_before_backoff_subscription_is_not_lost() {
    let handoff = Arc::new(OnceLock::<ControlLink>::new());
    let captured = handoff.clone();
    let control = controller(
        "wss://127.0.0.1:443",
        Arc::new(Dial {
            refuse: true,
            ..Dial::default()
        }),
        Arc::new(move || {
            captured.get().unwrap().stop();
            0.5
        }),
    );
    assert!(handoff.set(control.link()).is_ok());
    timeout(LIMIT, control.run()).await.unwrap().unwrap();
}
