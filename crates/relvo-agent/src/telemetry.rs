//! Dual-track telemetry sampler (`leg_role`) and system metrics
//! collector.

mod buckets;
pub mod sampler;
pub mod system;

pub(crate) use buckets::sample_bytes;
pub use sampler::{MetricsResolver, RuleMetricsRegistry, TrafficSampler, floor_hour};
pub use system::SystemCollector;
