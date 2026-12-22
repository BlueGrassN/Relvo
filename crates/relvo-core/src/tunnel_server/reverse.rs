//! A signed local exit behind NAT calls its assigned public ingress.
//! Share warm mTLS sockets only between the same pair of node identities.
//! Each use requires a second, exact, current rule authorization on both ends.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use super::{TunnelServerModule, TunnelStream, denied, diagnostic::AcceptedSource};
use crate::prefixed_io::PrefixedStream;
use crate::{BoxedStream, CoreError, TransportError, TunnelEndpoint, TunnelSession};
use relvo_transport::frame::{
    FLAG_PROXY_PROTO, FLAG_REVERSE_DIR, FrameCmd, RvFrameHeader, proxy::Origin, read_header,
    write_header,
};
use relvo_transport::reverse::{ReturnPeer, ReversePool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use uuid::Uuid;

const REGISTRATION: &str = "relvo-return-v1";
/// Internal names include a delimiter excluded by the wire scheme grammar.
#[must_use]
pub fn return_scheme(transport: &str) -> String {
    format!("return+{transport}")
}
#[must_use]
pub fn return_transport(scheme: &str) -> Option<&str> {
    scheme.strip_prefix("return+")
}

const DIAL: Duration = Duration::from_secs(8);

#[derive(Default)]
pub(crate) struct Returns {
    pool: ReversePool,
    peers: HashSet<ReturnPeer>,
    entries: HashMap<Uuid, ReturnPeer>,
}

impl TunnelServerModule {
    /// Install only edges derived from validated, currently active assignments.
    /// A rotating admission stamp closes idle connections and retry loops.
    #[must_use]
    pub fn with_reverse_paths(
        mut self,
        pool: ReversePool,
        entries: HashMap<Uuid, ReturnPeer>,
        exits: HashMap<ReturnPeer, (Uuid, TunnelEndpoint)>,
    ) -> Self {
        let peers = entries.values().cloned().collect();
        self.returns = Arc::new(Returns {
            pool,
            peers,
            entries,
        });
        for (ingress, (rule, endpoint)) in exits {
            let slots = self.inner.transports.return_capacity(&endpoint.scheme);
            if ingress.scheme != endpoint.scheme || ingress.node.is_nil() {
                continue;
            }
            let ingress = ingress.node;
            let endpoint = Arc::new(endpoint);
            for slot in 0..slots {
                let server = self.clone();
                let target = endpoint.clone();
                tokio::spawn(async move {
                    let _ = server
                        .admission
                        .while_current(async {
                            // Stagger idle renewal so at least one socket stays available.
                            if slot != 0 {
                                sleep(Duration::from_millis(
                                    750 * u64::try_from(slot).unwrap_or(8),
                                ))
                                .await;
                            }
                            server.replenish(ingress, rule, &target).await
                        })
                        .await;
                });
            }
        }
        self
    }

    pub(super) async fn park(
        &self,
        stream: TunnelStream,
        session: Option<Arc<dyn TunnelSession>>,
        peer: Option<Uuid>,
        source: &AcceptedSource,
        header: &RvFrameHeader,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(), CoreError> {
        let (TunnelStream::Boxed(mut stream), Some(session), Some(peer)) = (stream, session, peer)
        else {
            return Err(denied("return connection requires authenticated transport"));
        };
        // Quota filtering may hide the registration's rule ID on this ingress.
        // Only the authenticated pair can park. Check the exact rule at handoff.
        let key = ReturnPeer::new(peer, &source.scheme);
        if self.inner.transports.return_capacity(&source.scheme) == 0
            || session.peer_node_id() != Some(peer)
            || peer.is_nil()
            || header.flags != FLAG_REVERSE_DIR
            || header.cmd != FrameCmd::TcpConnect
            || header.plan.is_some()
            || header.hop_ttl != 1
            || header.target != REGISTRATION
            || !self.returns.peers.contains(&key)
        {
            return Err(denied("unassigned return connection"));
        }
        // The pool has its own nonblocking idle budget shared across generations.
        drop(permit);
        self.admission
            .while_current(async {
                let mut byte = [0u8; 1];
                let request = tokio::select! {
                    biased;
                    _ = stream.read(&mut byte) => return Err(denied("closed or invalid parked connection")),
                    () = sleep(Duration::from_secs(24)) => return Ok(()),
                    ()=withdrawn(&*session)=>return Err(denied("return authorization withdrawn")),
                    request = self.returns.pool.offer(key.clone()) => request.ok_or_else(|| denied("return queue full"))?,
                };
                if self.returns.entries.get(&request.rule) != Some(&key) || !session.return_valid().await {
                    return Err(denied("return edge has changed"));
                }
                let _ = request.reply.send((stream, session));
                Ok(())
            })
            .await
    }

    async fn replenish(
        &self,
        ingress: Uuid,
        rule: Uuid,
        endpoint: &TunnelEndpoint,
    ) -> Result<(), CoreError> {
        let mut delay = Duration::from_millis(250);
        loop {
            let started = Instant::now();
            match self.wait_request(ingress, rule, endpoint).await {
                Ok((io, session, frame)) => {
                    let deadline = Instant::now() + DIAL;
                    delay = Duration::from_millis(250);
                    let Some(peer) = session.remote_addr() else {
                        continue;
                    };
                    let scheme = return_scheme(&endpoint.scheme);
                    let source = AcceptedSource {
                        endpoint: None,
                        scheme: scheme.clone(),
                    };
                    if self
                        .inner
                        .policy
                        .egress_on(&scheme, peer, Some(ingress), &frame)
                        .is_none()
                    {
                        tracing::debug!(rule_id=%frame.rule_id,"stale reverse request");
                        continue;
                    }
                    // Waiting for capacity is still part of the handshake. Keep
                    // it on this registration task so the pool bounds waiters
                    // and retiring the epoch cancels them along with idle slots.
                    let pending = reserve(io, &*session, &frame, self.semaphore());
                    let (mut io, permit) = match timeout_at(deadline, pending).await {
                        Ok(Ok(ready)) => ready,
                        Ok(Err(error @ CoreError::Transport(TransportError::Closed))) => {
                            return Err(error);
                        }
                        Ok(Err(error)) => {
                            tracing::debug!(rule_id=%frame.rule_id, %error, "return request cancelled");
                            continue;
                        }
                        Err(_) => {
                            tracing::debug!(rule_id=%frame.rule_id, "return admission timed out");
                            continue;
                        }
                    };
                    let use_adapter = frame.cmd == FrameCmd::UdpMux
                        && self.inner.transports.is_assigned_udp(&endpoint.scheme);
                    let server = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let id = frame.rule_id;
                        let result = server
                            .admission
                            .run(id, async {
                                timeout_at(deadline, async {
                                    if !session.return_valid().await {
                                        return Err(denied("return authorization withdrawn"));
                                    }
                                    if Instant::now() >= deadline {
                                        return Err(TransportError::Timeout.into());
                                    }
                                    io.write_all(b"RV2").await?;
                                    io.flush().await?;
                                    Ok::<_, CoreError>(())
                                })
                                .await
                                .map_err(|_| TransportError::Timeout)??;
                                if use_adapter {
                                    io = session.clone().udp_mux(io, false)?;
                                }
                                server
                                    .dispatch(
                                        TunnelStream::Boxed(io),
                                        peer,
                                        Some(ingress),
                                        source,
                                        frame,
                                        None,
                                    )
                                    .await
                            })
                            .await;
                        if let Err(error) = result {
                            tracing::debug!(rule_id=%id,%error,"reverse flow closed");
                        }
                    });
                }
                Err(error) => {
                    tracing::debug!(%ingress,%error,"reconnecting return transport");
                    // Periodic idle expiry is healthy and must not accumulate backoff.
                    if started.elapsed() >= Duration::from_secs(20) {
                        delay = Duration::from_millis(250);
                    }
                    sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
            }
        }
    }

    async fn wait_request(
        &self,
        ingress: Uuid,
        rule: Uuid,
        endpoint: &TunnelEndpoint,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>, RvFrameHeader), CoreError> {
        let (mut stream, session) = timeout(DIAL, async {
            let session = self.inner.transports.connect_hop(endpoint, ingress).await?;
            let mut io = session.open_stream().await?;
            if self.inner.transports.return_capacity(&endpoint.scheme) == 0
                || session.peer_node_id() != Some(ingress)
            {
                return Err(denied("reverse ingress identity mismatch"));
            }
            write_header(
                &mut io,
                &RvFrameHeader {
                    cmd: FrameCmd::TcpConnect,
                    flags: FLAG_REVERSE_DIR,
                    rule_id: rule,
                    hop_ttl: 1,
                    target: REGISTRATION.into(),
                    plan: None,
                    grant: None,
                },
            )
            .await
            .map_err(std::io::Error::other)?;
            io.flush().await?;
            Ok::<_, CoreError>((io, session))
        })
        .await
        .map_err(|_| TransportError::Timeout)??;
        let frame = tokio::select! {
            result=timeout(Duration::from_secs(32), read_header(&mut stream))=>result,
            ()=withdrawn(&*session)=>return Err(denied("return authorization withdrawn")),
        }
        .map_err(|_| TransportError::Timeout)?
        .map_err(std::io::Error::other)?;
        if !matches!(frame.cmd, FrameCmd::TcpConnect | FrameCmd::UdpMux)
            || !session.return_valid().await
            || !matches!(frame.flags, 0 | FLAG_PROXY_PROTO)
            || frame.plan.is_some()
            || frame.grant.is_some()
        {
            return Err(denied("invalid return request"));
        }
        Ok((stream, session, frame))
    }
}

async fn reserve(
    mut io: BoxedStream,
    session: &dyn TunnelSession,
    frame: &RvFrameHeader,
    slots: Option<Arc<Semaphore>>,
) -> Result<(BoxedStream, Option<OwnedSemaphorePermit>), CoreError> {
    let Some(slots) = slots else {
        return Ok((io, None));
    };
    match slots.clone().try_acquire_owned() {
        Ok(permit) => return Ok((io, Some(permit))),
        Err(TryAcquireError::Closed) => return Err(TransportError::Closed.into()),
        Err(TryAcquireError::NoPermits) => {}
    }
    // Before RV2 the only remaining request bytes are an optional TCP
    // origin. Read it before watching for EOF and replay it for the usual
    // egress checks. UDP origins arrive later in the per-client OPEN.
    let origin = if frame.cmd == FrameCmd::TcpConnect && frame.flags == FLAG_PROXY_PROTO {
        tokio::select! {
            origin = Origin::read(&mut io) => Some(origin?),
            () = withdrawn(session) => return Err(denied("return authorization withdrawn")),
        }
    } else {
        None
    };
    let mut byte = [0];
    let permit = tokio::select! {
        biased;
        _ = io.read(&mut byte) => return Err(denied("closed or invalid return request")),
        () = withdrawn(session) => return Err(denied("return authorization withdrawn")),
        permit = slots.acquire_owned() => permit.map_err(|_| TransportError::Closed)?,
    };
    if let Some(origin) = origin {
        let mut prefix = Vec::with_capacity(19);
        origin.write(&mut prefix).await?;
        io = Box::new(PrefixedStream::with_prefix(io, prefix.into()));
    }
    Ok((io, Some(permit)))
}

async fn withdrawn(session: &dyn TunnelSession) {
    while session.return_valid().await {
        sleep(Duration::from_millis(500)).await;
    }
}
