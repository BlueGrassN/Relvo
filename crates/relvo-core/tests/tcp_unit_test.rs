use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use relvo_core::dns::{DnsPolicy, DnsResolver};
use relvo_core::guard::{GuardError, GuardModule, SourceIpPolicy, validate_resolved_endpoint};
use relvo_core::tcp::{TcpConfig, TcpModule};
use relvo_core::{
    ConnectionContext, CoreError, ResolvedHop, RouteDecision, TargetEndpoint, TargetSelector,
    TrafficInterceptor,
};
use relvo_sys_io::{PipePool, SpliceStats};
use relvo_transport::frame::{DEFAULT_HOP_TTL, FrameCmd, read_header};
use relvo_transport::proxy_proto::ProxyProtoMode;
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

include!("tcp_unit/support.rs");
include!("tcp_unit/policy.rs");
include!("tcp_unit/relay.rs");
