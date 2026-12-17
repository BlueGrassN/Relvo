#![forbid(unsafe_code)]
//! Stage B3a: the concrete, socket-independent inner TLS endpoints. There is
//! deliberately no public API. Only an in-crate fixture owns transport and
//! credentials. Both TLS roles run rustls certificate, possession and Finished
//! checks. An inner TLS handshake is *not* the four-record identity protocol.

mod handshake;
mod material;
mod verify;
