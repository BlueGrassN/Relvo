//! A duplicated UDP descriptor refers to the same socket. If a later bind in
//! the transaction fails, undo Linux queue options on the live old listener.
use socket2::SockRef;
use std::{io, net::UdpSocket};

pub(super) struct Rollback {
    socket: UdpSocket,
    reuse: bool,
    receive: usize,
    committed: bool,
}

impl Rollback {
    pub(super) fn stage(socket: &UdpSocket) -> io::Result<Self> {
        let view = SockRef::from(socket);
        Ok(Self {
            socket: socket.try_clone()?,
            reuse: view.reuse_port()?,
            receive: view.recv_buffer_size()?,
            committed: false,
        })
    }

    pub(super) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for Rollback {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let view = SockRef::from(&self.socket);
        if !self.reuse
            && let Err(error) = view.set_reuse_port(false)
        {
            tracing::error!(%error, "could not restore UDP listener exclusivity");
        }
        // Linux reports twice the requested SO_RCVBUF.
        if let Err(error) = view.recv_buffer_size().and_then(|current| {
            if current == self.receive {
                Ok(())
            } else {
                view.set_recv_buffer_size(self.receive / 2)
            }
        }) {
            tracing::error!(%error, "could not restore UDP listener buffer");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aborted_multi_queue_stage_restores_socket_options() {
        let base = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let old = SockRef::from(&base);
        let receive = old.recv_buffer_size().unwrap();
        let candidate = base.try_clone().unwrap();
        let guard = Rollback::stage(&candidate).unwrap();
        let socket = SockRef::from(&candidate);
        socket.set_reuse_port(true).unwrap();
        socket.set_recv_buffer_size(16384).unwrap();
        assert!(old.reuse_port().unwrap());
        drop(guard);
        assert!(!old.reuse_port().unwrap());
        assert_eq!(old.recv_buffer_size().unwrap(), receive);
    }
}
