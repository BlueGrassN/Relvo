//! A signed local exit behind NAT calls its assigned public ingress.
//! Share warm mTLS sockets only between the same pair of node identities.
//! Each use requires a second, exact, current rule authorization on both ends.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use super::{TunnelServerModule, TunnelStream, denied, diagnostic::AcceptedSource};
use crate::{BoxedStream, CoreError, TransportError, TunnelEndpoint, TunnelSession};
use relvo_transport::frame::{
    FLAG_REVERSE_DIR, FrameCmd, RvFrameHeader, read_header, write_header,
};
use relvo_transport::reverse::ReversePool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

const REGISTRATION: &str = "relvo-return-v1";
pub const RETURN_TLS: &str = "reverse_tls";
const DIAL: Duration = Duration::from_secs(8);

#[derive(Default)]
pub(crate) struct Returns {
    pool: ReversePool,
    peers: HashSet<Uuid>,
    entries: HashMap<Uuid, Uuid>,
}

impl TunnelServerModule {
    /// Install only edges derived from validated, currently active assignments.
    /// A rotating admission stamp closes idle connections and retry loops.
    #[must_use]
    pub fn with_reverse_paths(
        mut self,
        pool: ReversePool,
        entries: HashMap<Uuid, Uuid>,
        exits: HashMap<Uuid, (Uuid, TunnelEndpoint)>,
    ) -> Self {
        let peers = entries.values().copied().collect();
        self.returns = Arc::new(Returns {
            pool,
            peers,
            entries,
        });
        for (ingress, (rule, endpoint)) in exits {
            let endpoint = Arc::new(endpoint);
            for slot in 0..2 {
                let server = self.clone();
                let target = endpoint.clone();
                tokio::spawn(async move {
                    let _ = server
                        .admission
                        .while_current(async {
                            // Stagger idle renewal so at least one socket stays available.
                            if slot != 0 {
                                sleep(Duration::from_millis(750)).await;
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
        if source.scheme != "tls"
            || session.peer_node_id() != Some(peer)
            || peer.is_nil()
            || header.flags != FLAG_REVERSE_DIR
            || header.cmd != FrameCmd::TcpConnect
            || !header.remaining_hops.is_empty()
            || header.hop_ttl != 1
            || header.target != REGISTRATION
            || !self.returns.peers.contains(&peer)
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
                    request = self.returns.pool.offer(peer) => request.ok_or_else(|| denied("return queue full"))?,
                };
                if self.returns.entries.get(&request.rule) != Some(&peer) {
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
            let started = tokio::time::Instant::now();
            match self.wait_request(ingress, rule, endpoint).await {
                Ok((mut io, session, frame)) => {
                    delay = Duration::from_millis(250);
                    let Some(peer) = session.remote_addr() else {
                        continue;
                    };
                    let source = AcceptedSource {
                        endpoint: None,
                        scheme: RETURN_TLS.into(),
                    };
                    if self
                        .inner
                        .policy
                        .egress_on(RETURN_TLS, peer, Some(ingress), &frame)
                        .is_none()
                    {
                        tracing::debug!(rule_id=%frame.rule_id,"stale reverse request");
                        continue;
                    }
                    let permit = match self.semaphore() {
                        Some(slots) => Some(
                            slots
                                .acquire_owned()
                                .await
                                .map_err(|_| TransportError::Closed)?,
                        ),
                        None => None,
                    };
                    let server = self.clone();
                    tokio::spawn(async move {
                        let _session = session;
                        let _permit = permit;
                        let id = frame.rule_id;
                        let result = server
                            .admission
                            .run(id, async {
                                timeout(DIAL, async {
                                    io.write_all(b"RV1").await?;
                                    io.flush().await
                                })
                                .await
                                .map_err(|_| TransportError::Timeout)??;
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
                    tracing::debug!(%ingress,%error,"reconnecting reverse TLS");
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
            if endpoint.scheme != "tls" || session.peer_node_id() != Some(ingress) {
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
                    remaining_hops: Vec::new(),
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
        let frame = timeout(Duration::from_secs(32), read_header(&mut stream))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(std::io::Error::other)?;
        if !matches!(frame.cmd, FrameCmd::TcpConnect | FrameCmd::UdpMux)
            || frame.flags != 0
            || !frame.remaining_hops.is_empty()
            || frame.grant.is_some()
        {
            return Err(denied("invalid return request"));
        }
        Ok((stream, session, frame))
    }
}
