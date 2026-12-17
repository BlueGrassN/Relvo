//! Keep the TLS writer from queuing megabytes ahead of a slow network leg.
use std::net::IpAddr;

use socket2::SockRef;
use tokio::net::TcpStream;

// Match the direct TCP relay. This is a write wakeup threshold, not a cap
// on unacknowledged bytes. Leave both TCP windows under kernel control.
const UNSENT_LOWAT: u32 = 128 * 1024;

pub(super) fn configure(stream: &TcpStream, peer: IpAddr) {
    if peer.to_canonical().is_loopback() {
        return;
    }
    let socket = SockRef::from(stream);
    // Respect existing per-socket settings. This hint is optional on older
    // kernels and must not turn a successful TLS handshake into a dial error.
    if matches!(socket.tcp_notsent_lowat(), Ok(0)) {
        let _ = socket.set_tcp_notsent_lowat(UNSENT_LOWAT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn hint_preserves_loopback_explicit_thresholds_and_buffer_sizes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        for stream in [&client, &server] {
            let sock = SockRef::from(stream);
            let before = (
                sock.send_buffer_size().unwrap(),
                sock.recv_buffer_size().unwrap(),
            );
            for local in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
                configure(stream, local.parse().unwrap());
                assert_eq!(sock.tcp_notsent_lowat().unwrap(), 0);
            }
            configure(stream, "198.18.0.1".parse().unwrap());
            assert_eq!(sock.tcp_notsent_lowat().unwrap(), UNSENT_LOWAT);
            sock.set_tcp_notsent_lowat(4096).unwrap();
            configure(stream, "2001:db8::1".parse().unwrap());
            assert_eq!(sock.tcp_notsent_lowat().unwrap(), 4096);
            assert_eq!(
                (
                    sock.send_buffer_size().unwrap(),
                    sock.recv_buffer_size().unwrap()
                ),
                before
            );
        }
    }
}
