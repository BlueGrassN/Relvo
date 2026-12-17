#![forbid(unsafe_code)]

//! Diagnostic probes (reachability, TCP echo ping, throughput, matrix) for
//! Relvo nodes.
//!
//! # One shared [`reachability::DiagnosticGate`] per node
//!
//! The tunnel server or `TunnelPolicy` owns a single gate and passes it to
//! every [`reachability::DiagnosticScope::bind_with_gate`] call on the node.
//! The gate admits one probe at a time and starts the cooldown when that
//! probe finishes or is cancelled.
//!
//! # Serving probes on accepted streams
//!
//! Echo and throughput are served only on streams delivered by the
//! dispatcher as `relvo_core::tunnel_server::diagnostic::AcceptedDiag`:
//! [`tcping::DiagnosticScope::serve_echo_accepted`] and
//! `throughput::DiagnosticScope::serve_throughput`. Their `verified_peer`
//! callback must perform a trusted lookup of the node authenticated on this
//! connection (transport-verified identity or enrollment proof) and return
//! the segment's sender. A socket address or RV header fields alone never
//! prove node identity.

pub mod matrix;
pub mod reachability;
pub mod tcping;
pub mod throughput;
