//! Process I/O setup and readiness-driven TCP forwarding.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod pipe_pool;
pub mod rlimit;
pub mod signal;
pub mod splice;

pub use pipe_pool::{PipeLease, PipePair, PipePool};
pub use rlimit::{NofileStatus, raise_nofile_limit};
pub use signal::ignore_sigpipe;
pub use splice::{
    IdleWindow, RelayDirection, RelayGrant, SpliceStats, splice_bidirectional_tcp,
    splice_bidirectional_tcp_paced,
};
