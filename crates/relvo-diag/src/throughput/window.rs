//! Signed, one-stream measurements. The marker is distinct from the 1..=15
//! duration byte in fixed-size transfers. Full blocks, except for the final
//! block, bound header overhead. Zero terminates the upload.
//! No data is sent before the receiver confirms the exact authorization.
use super::{
    DiagnosticScope, PAYLOAD_SEED, READY, ThroughputGrant, ThroughputProbe, Transfer, denied,
    duration, fill_payload, require, within,
};
use relvo_core::{
    CoreError,
    tunnel_server::diagnostic::{AcceptedDiag, ConnectedLeg},
};
use relvo_transport::{
    AsyncStream,
    frame::{FrameCmd, write_header},
};
use tokio::{io::AsyncWriteExt, time::Instant};

const MARKER: u8 = 0xe1;
const BLOCK: usize = 32 * 1024;
// Never start another block after the send window. The final already-started
// write and the authenticated receipt share this bounded allowance under the
// original grant and control deadlines.
const DRAIN: std::time::Duration = std::time::Duration::from_millis(500);

fn offer(grant: &ThroughputGrant<'_>, seconds: u32) -> Result<Vec<u8>, CoreError> {
    duration(seconds)?;
    let mut offer = vec![
        MARKER,
        u8::try_from(seconds).map_err(|_| denied())?,
        u8::try_from(grant.task_id.len()).map_err(|_| denied())?,
    ];
    offer.extend_from_slice(&grant.bytes.to_be_bytes());
    offer.extend_from_slice(grant.task_id.as_bytes());
    Ok(offer)
}

impl DiagnosticScope<'_> {
    /// Measure continuously up to the authorized time or byte limit.
    /// Include stream setup, all writes and the final receipt in elapsed time.
    pub async fn upload_window(
        &self,
        grant: ThroughputGrant<'_>,
        leg: &ConnectedLeg,
        seconds: u32,
    ) -> Result<ThroughputProbe, CoreError> {
        grant.authorize_leg(leg.endpoint(), leg.scheme())?;
        grant.authorize(self)?;
        let session = self.outgoing()?;
        require(std::ptr::addr_eq(session, leg.session()))?;
        let header = self.header(FrameCmd::DiagThroughput)?;
        let request = offer(&grant, seconds)?;
        let window = duration(seconds)?;
        let _permit = self.acquire()?;
        // One incompressible block, allocated and filled before the timer.
        // Native TLS/WSS transports have no per-message compression.
        let mut block = vec![0; BLOCK + 2];
        let mut seed = PAYLOAD_SEED;
        fill_payload(&mut block[2..], &mut seed);
        let start = Instant::now();
        let until = (grant.expires - DRAIN).min(start + window);
        let transfer = Transfer {
            deadline: until + DRAIN,
            metrics: self.metrics,
        };
        let (result, finish) = within(transfer.deadline, async {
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
            let mut sent = 0;
            while sent < grant.bytes && Instant::now() < until {
                let n = (grant.bytes - sent).min(32 * 1024);
                let len = u16::try_from(n).map_err(|_| denied())?;
                block[..2].copy_from_slice(&len.to_be_bytes());
                transfer.write(io, &block[..2 + usize::from(len)]).await?;
                sent += n;
            }
            transfer.write(io, &0u16.to_be_bytes()).await?;
            io.flush().await?;
            let mut ack = [0; 4];
            transfer.read(io, &mut ack).await?;
            require(sent > 0 && u32::from_be_bytes(ack) == sent)?;
            Ok::<_, CoreError>(sent)
        })
        .await?;
        let delivered_bytes = result?;
        require(finish > start)?;
        Ok(ThroughputProbe {
            task_id: grant.task_id.into(),
            rule_id: header.rule_id.to_string(),
            from_node_id: self.segment.from_node_id.clone(),
            to_node_id: self.segment.to_label.clone(),
            delivered_bytes,
            elapsed: finish - start,
        })
    }

    /// The authenticated connection, signed listener, request prefix and
    /// independently authorized byte/time limits must all agree before READY.
    pub async fn serve_window(
        &self,
        grant: ThroughputGrant<'_>,
        mut leg: AcceptedDiag<'_>,
        seconds: u32,
    ) -> Result<u32, CoreError> {
        grant.authorize_leg(leg.endpoint(), leg.scheme())?;
        let peer = leg.peer_node_id().ok_or_else(denied)?;
        require(peer.to_string() == grant.from)?;
        let _permit = self.admit_incoming(&grant, leg.peer(), leg.header())?;
        let request = offer(&grant, seconds)?;
        let transfer = Transfer {
            deadline: grant
                .expires
                .min(Instant::now() + duration(seconds)? + DRAIN),
            metrics: self.metrics,
        };
        within(
            transfer.deadline,
            receive(&transfer, leg.stream(), &request, grant.bytes),
        )
        .await?
        .0
    }
}

async fn receive(
    transfer: &Transfer<'_>,
    io: &mut dyn AsyncStream,
    request: &[u8],
    budget: u32,
) -> Result<u32, CoreError> {
    let mut buf = vec![0; BLOCK];
    transfer.read(io, &mut buf[..request.len()]).await?;
    require(request == &buf[..request.len()])?;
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
        require(u32::from(n) == (budget - received).min(32 * 1024))?;
        transfer.read(io, &mut buf[..usize::from(n)]).await?;
        received += u32::from(n);
    }
    require(received > 0)?;
    transfer.write(io, &received.to_be_bytes()).await?;
    io.flush().await?;
    Ok(received)
}

#[cfg(test)]
#[path = "../../tests/throughput/window.rs"]
mod tests;
