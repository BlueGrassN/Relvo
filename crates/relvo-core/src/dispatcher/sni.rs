//! A socket holds one immutable TCP routing table. Shared sockets dispatch
//! only after parsing a complete outer `ClientHello`. There is no default name.
use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use arc_swap::ArcSwap;
use bytes::Bytes;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{
    Change, Handler, ListenerKey, Publication, RuleManager, SocketOptions, prepare_tcp, serve,
    start,
};
use crate::peek::{PeekDecision, TLS_HELLO_TIMEOUT, peek_complete_sni};

// The rule guard is unknown until the name is parsed. Bound pre-routing work
// independently per socket, in addition to the parser's byte and time caps.
pub(super) const MAX_PENDING: usize = 1024;

pub(crate) type TcpBind = Box<dyn FnOnce(TcpRoutes) -> Change + Send>;

pub(crate) enum TcpRoutes {
    Single(Arc<Handler>),
    Shared(HashMap<String, Arc<Handler>>),
}

impl TcpRoutes {
    pub(crate) fn from_sni(handlers: HashMap<String, Arc<Handler>>) -> Self {
        // One name can use the normal handler's guard before peeking.
        if handlers.len() == 1
            && let Some(handler) = handlers.values().next()
        {
            return Self::Single(handler.clone());
        }
        Self::Shared(handlers)
    }

    fn still_serves(&self, name: &str, selected: &Arc<Handler>) -> bool {
        match self {
            Self::Single(handler) => Arc::ptr_eq(handler, selected),
            Self::Shared(routes) => routes.get(name).is_some_and(|h| Arc::ptr_eq(h, selected)),
        }
    }

    pub(super) fn record_accept(&self, kind: io::ErrorKind) {
        match self {
            Self::Single(handler) => super::record_accept(&handler.log, kind),
            Self::Shared(routes) => {
                for handler in routes.values() {
                    super::record_accept(&handler.log, kind);
                }
            }
        }
    }
}

impl RuleManager {
    /// Reserve a descriptor now. The final table is assembled only after the
    /// whole view is checked, so adding a sibling never binds a second socket.
    pub(crate) fn bind_tcp(
        &self,
        key: ListenerKey,
        adapter: Option<&dyn crate::guard::ListenerAdapter>,
    ) -> io::Result<TcpBind> {
        if let Some(listener) = self.listeners.get(&key)
            && listener.is_serving()
            && let Publication::Tcp(slot) = &listener.slot
        {
            let uses_adapter = matches!(slot.load().as_ref(),TcpRoutes::Single(h) if h.tcp.interceptor.listener().is_some());
            if uses_adapter != adapter.is_some() {
                return Err(io::Error::other(
                    "listener backend change requires withdrawal",
                ));
            }
            let slot = slot.clone();
            return Ok(Box::new(move |routes| {
                Change::Update(Box::new(move || {
                    slot.store(Arc::new(routes));
                }))
            }));
        }
        let listener = prepare_tcp(
            key.0,
            &SocketOptions {
                recv_buffer_size: self.socket_buffer,
                send_buffer_size: self.socket_buffer,
                ..Default::default()
            },
            adapter,
        )?;
        let stop = self.root.child_token();
        let tasks = self.tasks.clone();
        Ok(Box::new(move |routes| {
            let slot = Arc::new(ArcSwap::from_pointee(routes));
            let accept = serve(listener, slot.clone(), stop.clone(), tasks);
            start(Publication::Tcp(slot), None, stop, None, accept)
        }))
    }
}

pub(super) fn dispatch(
    slot: &Arc<ArcSwap<TcpRoutes>>,
    stop: &CancellationToken,
    tasks: &TaskTracker,
    pending: &Arc<Semaphore>,
    mut client: TcpStream,
) {
    let table = slot.load_full();
    if let TcpRoutes::Single(handler) = table.as_ref() {
        tasks.spawn(forward(handler.clone(), client, None));
        return;
    }
    let Ok(permit) = pending.clone().try_acquire_owned() else {
        return;
    };
    let slot = slot.clone();
    let stop = stop.clone();
    tasks.spawn(async move {
        let start = Instant::now();
        let hello = tokio::select! {
            biased;
            () = stop.cancelled() => return,
            hello = peek_complete_sni(&mut client, TLS_HELLO_TIMEOUT) => hello,
        };
        let Ok((PeekDecision::Allow { sni: Some(host) }, stream)) = hello else {
            return;
        };
        let (prefix, _) = stream.into_parts();
        let TcpRoutes::Shared(routes) = table.as_ref() else {
            return;
        };
        let key = host.to_ascii_lowercase();
        let Some(handler) = routes.get(&key).cloned() else {
            return;
        };
        // Never admit a slow handshake to a withdrawn/reassigned name, even
        // under keep-existing. Existing established connections drain normally.
        if start.elapsed() > handler.tcp.config.peek_timeout()
            || !slot.load().still_serves(&key, &handler)
        {
            return;
        }
        drop(permit);
        drop(table);
        drop(slot);
        forward(handler, client, Some((prefix, host))).await;
    });
}

async fn forward(handler: Arc<Handler>, client: TcpStream, hello: Option<(Bytes, String)>) {
    if let Err(error) = handler
        .tcp
        .forward_prefetched(client, &handler.sessions, hello)
        .await
    {
        tracing::debug!(kind = ?super::error_kind(&error), %error, "TCP forwarding failed");
        super::record_forward(&handler.log, &error);
    }
}
