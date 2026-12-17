//! Bound the relay's lead over the wire while leaving network windows autotuned.
use super::{SocketOptions, TcpStream, io};
use socket2::SockRef;

// Two 64 KiB relay batches. This is a wakeup threshold, not a hard quota.
const QUEUE_BYTES: u32 = 128 * 1024;

pub(super) fn configure(a: &TcpStream, b: &TcpStream, options: &SocketOptions) {
    for (source, destination) in [(a, b), (b, a)] {
        // Queue hints are optional on older kernels. Keep the original TCP
        // semantics if unavailable and still tune the opposite direction.
        if let Err(error) = tune(source, destination, options) {
            tracing::debug!(%error, "TCP relay queue tuning unavailable");
        }
    }
}

fn tune(source: &TcpStream, destination: &TcpStream, options: &SocketOptions) -> io::Result<()> {
    if destination.peer_addr()?.ip().to_canonical().is_loopback() {
        return Ok(());
    }
    // A local writer gets ACKs immediately. Autotuning its receive queue
    // can absorb several MiB before the slow leg exerts pressure. Never
    // lock a network receiver's window or enlarge a small buffer.
    if options.recv_buffer_size.is_none() && source.peer_addr()?.ip().to_canonical().is_loopback() {
        let input = SockRef::from(source);
        if input.recv_buffer_size()? >= QUEUE_BYTES as usize {
            // Linux doubles SO_RCVBUF, including bookkeeping space.
            input.set_recv_buffer_size(QUEUE_BYTES as usize / 2)?;
        }
    }
    // Throttle only data the kernel has not sent. SO_SNDBUF would also
    // cap unacknowledged data, starving high bandwidth-delay paths.
    let output = SockRef::from(destination);
    if options.send_buffer_size.is_none() && output.tcp_notsent_lowat()? == 0 {
        output.set_tcp_notsent_lowat(QUEUE_BYTES)?;
    }
    Ok(())
}
