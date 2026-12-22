mod budget;
mod datagram;
mod window;
pub use budget::{Receipt, Window};
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::Duration;
pub use window::Continuation;

use relvo_core::metrics::RuleMetrics;
use relvo_core::tunnel_server::diagnostic::{AcceptedDiag, ConnectedLeg};
use relvo_core::{CoreError, ResolvedHop, RouteDecision, TargetEndpoint};
use relvo_proto::v1::DiagThroughputRequest;
use relvo_transport::AsyncStream;
use relvo_transport::frame::{FrameCmd, RvFrameHeader, write_header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::reachability::{DiagnosticPermit, DiagnosticScope, denied, require, require_valid_id};
use crate::tcping::within;

#[cfg(test)]
#[path = "../tests/throughput/wire.rs"]
mod wire_tests;

const MAX_TIME: Duration = Duration::from_secs(15);
// Reserve 1 KiB of the aggregate cap for the single-hop RV header and diagnostic controls.
const MAX_PAYLOAD: u32 = 1024 * 1024 - 1024;
const CHUNK: usize = 4096;
// Deterministic SplitMix64 seed for the throughput filler. A fixed seed keeps the
// payload reproducible without reusing a compressible (e.g. all-zero) pattern.
const PAYLOAD_SEED: u64 = 0x243f_6a88_85a3_08d3;
const READY: u8 = 0xb1;

/// Fill `buf` with incompressible pseudo-random bytes derived from `state`
/// (`SplitMix64`). Successive fills advance `state`, so chunks never repeat.
/// The receiver discards payload contents, so determinism only affects
/// compressibility on the wire, not correctness.
fn fill_payload(buf: &mut [u8], state: &mut u64) {
    for byte in buf.iter_mut() {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        *byte = ((z ^ (z >> 31)) >> 56) as u8;
    }
}

/// One local administrator's authorization for one task on one directed, enrolled leg.
/// Issue independently on each node from authenticated control-plane state before setup.
/// Use the same local route snapshot as `DiagnosticScope::bind_with_gate`. Each grant is consumed once.
pub struct ThroughputGrant<'a> {
    task_id: &'a str,
    target: &'a TargetEndpoint,
    from: String,
    hop: &'a ResolvedHop,
    bytes: u32,
    expires: Instant,
}

impl<'a> ThroughputGrant<'a> {
    pub fn new(
        task_id: &'a str,
        route: &'a RouteDecision,
        ingress: &str,
        hop_index: usize,
    ) -> Result<Self, CoreError> {
        let expires = Instant::now() + MAX_TIME;
        require_valid_id(task_id)?;
        let hop = route.hops.get(hop_index).ok_or_else(denied)?;
        let from = match hop_index.checked_sub(1) {
            Some(i) => route.hops[i].node_id,
            None => ingress.parse().map_err(|_| denied())?,
        };
        require(!hop.endpoint.is_empty() && !hop.scheme.is_empty())?;
        Ok(Self {
            task_id,
            target: route.target.as_ref().ok_or_else(denied)?,
            from: from.to_string(),
            hop,
            bytes: 32 * 1024,
            expires,
        })
    }

    /// Set the upload size on the sender or the maximum accepted payload on the receiver.
    pub fn with_payload_bytes(mut self, bytes: u32) -> Result<Self, CoreError> {
        require((1..=MAX_PAYLOAD).contains(&bytes))?;
        self.bytes = bytes;
        Ok(self)
    }

    fn authorize_leg(&self, endpoint: &str, scheme: &str) -> Result<(), CoreError> {
        require(endpoint == self.hop.endpoint && scheme == self.hop.scheme)
    }

    fn authorize(&self, scope: &DiagnosticScope<'_>) -> Result<(), CoreError> {
        // Value equality, not pointer identity: a cloned route snapshot with the
        // same target must authorize exactly like the original snapshot.
        require(
            self.target.host == scope.target.host
                && self.target.port == scope.target.port
                && self.target.weight == scope.target.weight
                && self.target.allow_private_lan == scope.target.allow_private_lan
                && std::mem::discriminant(&self.target.dns_policy)
                    == std::mem::discriminant(&scope.target.dns_policy),
        )?;
        require(self.from == scope.segment.from_node_id)?;
        require(scope.segment.to_label.parse().ok() == Some(self.hop.node_id))
    }
}

// Only diagnostic control and payload bytes enter diag_bytes, matching the Echo accounting.
struct Transfer<'a> {
    deadline: Instant,
    metrics: &'a RuleMetrics,
}

impl Transfer<'_> {
    async fn count(
        &self,
        operation: impl Future<Output = io::Result<usize>>,
        zero: ErrorKind,
    ) -> Result<usize, CoreError> {
        let (result, _) = within(self.deadline, async {
            let n = operation.await?;
            if n == 0 {
                return Err(io::Error::from(zero));
            }
            self.metrics.diag_bytes.add(n as u64);
            Ok(n)
        })
        .await?;
        Ok(result?)
    }

    async fn read(&self, io: &mut dyn AsyncStream, mut buf: &mut [u8]) -> Result<(), CoreError> {
        while !buf.is_empty() {
            let n = self.count(io.read(buf), ErrorKind::UnexpectedEof).await?;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    async fn write(&self, io: &mut dyn AsyncStream, mut buf: &[u8]) -> Result<(), CoreError> {
        while !buf.is_empty() {
            let n = self.count(io.write(buf), ErrorKind::WriteZero).await?;
            buf = &buf[n..];
        }
        Ok(())
    }
}

fn duration(seconds: u32) -> Result<Duration, CoreError> {
    require((1..=15).contains(&seconds))?;
    Ok(Duration::from_secs(seconds.into()))
}

/// One acknowledged, single-stream upload between adjacent authenticated nodes.
#[derive(Debug)]
pub struct ThroughputProbe {
    pub task_id: String,
    pub rule_id: String,
    pub from_node_id: String,
    pub to_node_id: String,
    pub delivered_bytes: u32,
    pub elapsed: Duration,
}

impl ThroughputProbe {
    /// Decimal megabits per second over setup, upload, flush and acknowledgment.
    #[must_use]
    pub fn mbps(&self) -> f64 {
        if self.elapsed.is_zero() {
            return 0.0;
        }
        f64::from(self.delivered_bytes) * 8.0 / (self.elapsed.as_secs_f64() * 1e6)
    }
}

impl DiagnosticScope<'_> {
    /// Upload only on the same session for which the application authenticated the peer
    /// when binding this scope. Validate its logical destination before opening a stream;
    /// the physical address of a CDN or other via hop is not the destination identity.
    pub async fn throughput(
        &self,
        req: &DiagThroughputRequest,
        grant: ThroughputGrant<'_>,
        leg: &ConnectedLeg,
    ) -> Result<ThroughputProbe, CoreError> {
        grant.authorize_leg(leg.endpoint(), leg.scheme())?;
        require(std::ptr::addr_eq(self.outgoing()?, leg.session()))?;
        self.upload(req, grant).await
    }

    async fn upload(
        &self,
        req: &DiagThroughputRequest,
        grant: ThroughputGrant<'_>,
    ) -> Result<ThroughputProbe, CoreError> {
        let start = Instant::now();
        let deadline = grant.expires.min(start + duration(req.duration_secs)?);
        grant.authorize(self)?;
        require(req.task_id == grant.task_id)?;
        require(req.target_node_id.parse().ok() == Some(grant.hop.node_id))?;
        require(req.endpoint == grant.hop.endpoint && req.scheme == grant.hop.scheme)?;
        if req.streams != 1 {
            return Err(CoreError::PolicyDenied(
                "throughput requires one approved stream".into(),
            ));
        }
        let header = self.header(FrameCmd::DiagThroughput)?;
        let session = self.outgoing()?;
        let _permit = self.acquire()?;
        let transfer = Transfer {
            deadline,
            metrics: self.metrics,
        };
        let (result, at) = within(deadline, async {
            let mut stream = within(deadline, session.open_stream()).await?.0?;
            within(deadline, write_header(&mut stream, &header))
                .await?
                .0
                .map_err(io::Error::other)?;
            let io = stream.as_mut();
            let seconds = u8::try_from(req.duration_secs).map_err(|_| denied())?;
            let id_len = u8::try_from(grant.task_id.len()).map_err(|_| denied())?;
            transfer.write(io, &[seconds, id_len]).await?;
            transfer.write(io, &grant.bytes.to_be_bytes()).await?;
            transfer.write(io, grant.task_id.as_bytes()).await?;
            io.flush().await?;
            let mut ready = [0];
            transfer.read(io, &mut ready).await?;
            require(ready == [READY])?;
            let mut buf = [0; CHUNK];
            let mut payload_state = PAYLOAD_SEED;
            let mut remaining = grant.bytes as usize;
            while remaining > 0 {
                let n = remaining.min(buf.len());
                fill_payload(&mut buf[..n], &mut payload_state);
                transfer.write(io, &buf[..n]).await?;
                remaining -= n;
            }
            io.flush().await?;
            let mut ack = [0; 4];
            transfer.read(io, &mut ack).await?;
            require(u32::from_be_bytes(ack) == grant.bytes)
        })
        .await?;
        result?;
        require(at > start)?;
        Ok(ThroughputProbe {
            task_id: req.task_id.clone(),
            rule_id: header.rule_id.to_string(),
            from_node_id: self.segment.from_node_id.clone(),
            to_node_id: self.segment.to_label.clone(),
            delivered_bytes: grant.bytes,
            elapsed: at - start,
        })
    }

    /// Accept only the registered listener and stream delivered by the dispatcher.
    /// `verified_peer` is a trusted, nonblocking lookup of the canonical node UUID
    /// authenticated on **this connection**. Return an error without session-bound
    /// proof. In particular, neither a CDN address nor the grant is proof of identity.
    pub async fn serve_throughput(
        &self,
        grant: ThroughputGrant<'_>,
        mut leg: AcceptedDiag<'_>,
        verified_peer: impl FnOnce(&mut AcceptedDiag<'_>) -> Result<String, CoreError>,
    ) -> Result<(), CoreError> {
        let start = Instant::now();
        grant.authorize_leg(leg.endpoint(), leg.scheme())?;
        let _permit = self.admit_incoming(&grant, leg.peer(), leg.header())?;
        let (id, _) = within(grant.expires, async { verified_peer(&mut leg) }).await?;
        require(id? == grant.from)?;
        self.receive(grant, leg.stream(), start).await
    }

    fn admit_incoming(
        &self,
        grant: &ThroughputGrant<'_>,
        peer: SocketAddr,
        frame: &RvFrameHeader,
    ) -> Result<DiagnosticPermit, CoreError> {
        self.authorize_frame(peer, frame, FrameCmd::DiagThroughput)?;
        grant.authorize(self)?;
        self.acquire()
    }

    #[cfg(test)]
    async fn receive_checked(
        &self,
        grant: ThroughputGrant<'_>,
        peer: SocketAddr,
        frame: &RvFrameHeader,
        io: &mut dyn AsyncStream,
    ) -> Result<(), CoreError> {
        let start = Instant::now();
        let _permit = self.admit_incoming(&grant, peer, frame)?;
        self.receive(grant, io, start).await
    }

    async fn receive(
        &self,
        grant: ThroughputGrant<'_>,
        io: &mut dyn AsyncStream,
        start: Instant,
    ) -> Result<(), CoreError> {
        let mut transfer = Transfer {
            deadline: grant.expires,
            metrics: self.metrics,
        };
        let mut seconds = [0];
        transfer.read(io, &mut seconds).await?;
        transfer.deadline = grant.expires.min(start + duration(seconds[0].into())?);
        let mut prefix = [0; 5];
        transfer.read(io, &mut prefix).await?;
        let [id_len, length @ ..] = prefix;
        let size = u32::from_be_bytes(length);
        require((1..=grant.bytes).contains(&size) && usize::from(id_len) == grant.task_id.len())?;
        within(transfer.deadline, async {
            let mut buf = [0; CHUNK];
            let id = &mut buf[..usize::from(id_len)];
            transfer.read(io, id).await?;
            require(id == grant.task_id.as_bytes())?;
            transfer.write(io, &[READY]).await?;
            io.flush().await?;
            let mut remaining = size as usize;
            while remaining > 0 {
                let n = remaining.min(buf.len());
                transfer.read(io, &mut buf[..n]).await?;
                remaining -= n;
            }
            transfer.write(io, &size.to_be_bytes()).await?;
            Ok(io.flush().await?)
        })
        .await?
        .0
    }
}
