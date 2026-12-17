#![forbid(unsafe_code)]

pub mod dispatcher;
pub mod dns;
pub mod engine;
pub mod guard;
pub mod metrics;
pub mod peek;
pub mod port_range;
pub mod prefixed_io;
pub mod ratelimit;
pub mod ringlog;
pub mod sockopt;
pub mod tcp;
pub mod traits;
pub mod tunnel_server;
pub mod types;
pub mod udp;

pub use traits::{
    BoxedSessionAcceptor, BoxedStream, ConnPermit, ListenerConfig, PeerGrantVerifier,
    RateCalculator, RouteMatcher, SessionAcceptor, TargetSelector, TrafficInterceptor,
    TransportError, TransportFactory, TunnelEndpoint, TunnelSession,
};
pub use types::{
    BillingUsageInput, ConnectionContext, CoreError, ResolvedHop, RouteDecision, TargetEndpoint,
    VerifiedPeerGrant,
};
