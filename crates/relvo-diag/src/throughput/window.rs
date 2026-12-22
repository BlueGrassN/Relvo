//! The signed control command authorizes one or more independent sessions.
//! Every stream presents the exact offer before a single payload byte flows.
use super::{
    DiagnosticScope, PAYLOAD_SEED, READY, ThroughputGrant, Transfer,
    budget::{DRAIN, Lane, Receipt, Window},
    datagram, denied, fill_payload, require, within,
};
use relvo_core::{
    CoreError,
    tunnel_server::diagnostic::{AcceptedDiag, ConnectedLeg},
};
use relvo_transport::{
    AsyncStream,
    frame::{FrameCmd, write_header},
};
use std::net::SocketAddr;
use tokio::{io::AsyncWriteExt, time::Instant};

/// An authorized local successor. Dialing is deferred until the incoming
/// leg proves its exact job nonce, limits and single-use stream ordinal.
pub struct Continuation<'a> {
    pub local: &'a str,
    pub route: &'a relvo_core::RouteDecision,
    pub dial: std::pin::Pin<Box<dyn Future<Output = Result<ConnectedLeg, CoreError>> + Send>>,
}

const MARKER: u8 = 0xe1;

fn offer(window: &Window) -> Result<Vec<u8>, CoreError> {
    let mut offer = vec![
        MARKER,
        u8::from(window.udp),
        u8::try_from(window.streams).map_err(|_| denied())?,
        u8::try_from(window.seconds).map_err(|_| denied())?,
        u8::try_from(window.nonce.len()).map_err(|_| denied())?,
    ];
    offer.extend_from_slice(&window.bytes.to_be_bytes());
    offer.extend_from_slice(&window.bps.to_be_bytes());
    offer.extend_from_slice(window.nonce.as_bytes());
    Ok(offer)
}

impl DiagnosticScope<'_> {
    pub async fn upload_window(
        &self,
        grant: ThroughputGrant<'_>,
        leg: &ConnectedLeg,
        window: &Window,
        ordinal: u8,
    ) -> Result<Receipt, CoreError> {
        grant.authorize_leg(leg.endpoint(), leg.scheme())?;
        window.admit(self, &grant)?;
        let session = self.outgoing()?;
        require(std::ptr::addr_eq(session, leg.session()))?;
        let header = self.header(FrameCmd::DiagThroughput)?;
        let mut request = offer(window)?;
        request.push(ordinal);
        let lane = window.claim(ordinal)?;
        let transfer = Transfer {
            deadline: window.until() + DRAIN,
            metrics: self.metrics,
        };
        within(transfer.deadline, async {
            let mut stream = session.open_stream().await?;
            write_header(&mut stream, &header)
                .await
                .map_err(std::io::Error::other)?;
            let io = stream.as_mut();
            transfer.write(io, &request).await?;
            io.flush().await?;
            let mut ready = [0];
            transfer.read(io, &mut ready).await?;
            require(ready == [READY])?;
            if window.udp {
                let peer = session.remote_addr().ok_or_else(denied)?;
                datagram::send(&transfer, io, &lane, peer).await
            } else {
                upload(&transfer, io, &lane).await
            }
        })
        .await?
        .0
    }

    /// Listener binding comes only from the agent's registered local endpoint.
    pub async fn serve_window(
        &self,
        grant: ThroughputGrant<'_>,
        mut leg: AcceptedDiag<'_>,
        window: &Window,
        listener: Option<SocketAddr>,
        next: Option<Continuation<'_>>,
    ) -> Result<u32, CoreError> {
        grant.authorize_leg(leg.endpoint(), leg.scheme())?;
        let peer = leg.peer_node_id().ok_or_else(denied)?;
        require(peer.to_string() == grant.from)?;
        self.authorize_frame(leg.peer(), leg.header(), FrameCmd::DiagThroughput)?;
        window.admit(self, &grant)?;
        let request = offer(window)?;
        let transfer = Transfer {
            deadline: window.until() + DRAIN,
            metrics: self.metrics,
        };
        let peer_ip = leg.peer().ip();
        let io = leg.stream();
        within(transfer.deadline, async {
            let lane = accept(&transfer, io, &request, window).await?;
            let onward = if let Some(continuation) = next {
                Some(continuation.connect(&transfer, &lane).await?)
            } else {
                None
            };
            if window.udp {
                Box::pin(datagram::receive(
                    &transfer,
                    io,
                    &lane,
                    peer_ip,
                    listener.ok_or_else(denied)?,
                    onward,
                ))
                .await
            } else {
                let stream = onward.map(|(control, _)| control);
                receive(&transfer, io, &lane, stream).await
            }
        })
        .await?
        .0
    }
}

impl Continuation<'_> {
    async fn connect(
        self,
        transfer: &Transfer<'_>,
        lane: &Lane<'_>,
    ) -> Result<(Box<dyn AsyncStream>, SocketAddr), CoreError> {
        let [hop] = self.route.hops.as_slice() else {
            return Err(denied());
        };
        let leg = self.dial.await?;
        let session = leg.session();
        require(session.peer_node_id() == Some(hop.node_id))?;
        let remote = session.remote_addr().ok_or_else(denied)?;
        let next = hop.node_id.to_string();
        let scope = DiagnosticScope::bind_with_gate(
            self.route,
            self.local,
            self.local,
            &next,
            crate::reachability::AuthenticatedLeg::Outgoing(session),
            lane.window.gate(),
            transfer.metrics,
        )?;
        let grant = ThroughputGrant::new(&lane.window.nonce, self.route, self.local, 0)?;
        grant.authorize_leg(leg.endpoint(), leg.scheme())?;
        lane.window.admit(&scope, &grant)?;
        let header = scope.header(FrameCmd::DiagThroughput)?;
        let mut io = session.open_stream().await?;
        write_header(&mut io, &header)
            .await
            .map_err(std::io::Error::other)?;
        let mut request = offer(lane.window)?;
        request.push(lane.ordinal);
        transfer.write(io.as_mut(), &request).await?;
        io.flush().await?;
        let mut ready = [0];
        transfer.read(io.as_mut(), &mut ready).await?;
        require(ready == [READY])?;
        Ok((io, remote))
    }
}

async fn accept<'a>(
    transfer: &Transfer<'_>,
    io: &mut dyn AsyncStream,
    request: &[u8],
    window: &'a Window,
) -> Result<Lane<'a>, CoreError> {
    let mut offered = vec![0; request.len() + 1];
    transfer.read(io, &mut offered).await?;
    let ordinal = offered.pop().ok_or_else(denied)?;
    require(request == offered)?;
    window.claim(ordinal)
}

async fn upload(
    transfer: &Transfer<'_>,
    io: &mut dyn AsyncStream,
    lane: &Lane<'_>,
) -> Result<Receipt, CoreError> {
    let mut block = vec![0; 32 * 1024 + 2];
    let mut seed = PAYLOAD_SEED;
    fill_payload(&mut block[2..], &mut seed);
    let mut sent = 0;
    while sent < lane.bytes {
        lane.pace(sent).await;
        if Instant::now() >= lane.window.until() {
            break;
        }
        let n = lane.next(sent);
        let len = u16::try_from(n).map_err(|_| denied())?;
        block[..2].copy_from_slice(&len.to_be_bytes());
        transfer.write(io, &block[..2 + usize::from(len)]).await?;
        sent += n;
        lane.window.add(n);
    }
    lane.pace(sent).await;
    transfer.write(io, &0u16.to_be_bytes()).await?;
    io.flush().await?;
    let mut ack = [0; 4];
    transfer.read(io, &mut ack).await?;
    require(sent > 0 && u32::from_be_bytes(ack) == sent)?;
    Ok(Receipt {
        delivered_bytes: sent,
        ..Receipt::default()
    })
}

async fn receive(
    transfer: &Transfer<'_>,
    io: &mut dyn AsyncStream,
    lane: &Lane<'_>,
    mut next: Option<Box<dyn AsyncStream>>,
) -> Result<u32, CoreError> {
    let mut buf = vec![0; 32 * 1024];
    transfer.write(io, &[READY]).await?;
    io.flush().await?;
    let mut received = 0;
    loop {
        let mut length = [0; 2];
        transfer.read(io, &mut length).await?;
        let n = u16::from_be_bytes(length);
        if n == 0 {
            break;
        }
        require(u32::from(n) == lane.next(received))?;
        lane.pace(received).await;
        transfer.read(io, &mut buf[..usize::from(n)]).await?;
        if let Some(stream) = next.as_deref_mut() {
            transfer.write(stream, &length).await?;
            transfer.write(stream, &buf[..usize::from(n)]).await?;
        }
        received += u32::from(n);
    }
    require(received > 0)?;
    lane.pace(received).await;
    if let Some(stream) = next.as_deref_mut() {
        transfer.write(stream, &0_u16.to_be_bytes()).await?;
        stream.flush().await?;
        let mut receipt = [0; 4];
        transfer.read(stream, &mut receipt).await?;
        require(u32::from_be_bytes(receipt) == received)?;
    }
    transfer.write(io, &received.to_be_bytes()).await?;
    io.flush().await?;
    Ok(received)
}

#[cfg(test)]
#[path = "../../tests/throughput/window.rs"]
mod tests;
