//! Bounded in-memory tracing ring buffer (`RingLog` serving).
//!
//! A `tracing::Layer` capturing each event into a bounded FIFO
//! (cap [`RING_CAPACITY`]) shared process-wide via [`global`]. The
//! layer is installed once at subscriber assembly (see `main.rs`
//! runpath): a global subscriber cannot be re-set after init, so
//! capture is wired at construction, not post-hoc.
//!
//! Redaction: fields whose names contain `token`, `secret`, `key`,
//! or `password` (case-insensitive) are dropped entirely, and the
//! captured message is truncated to [`MAX_MESSAGE_CHARS`] chars.
//! Secret-shaped *values* inside the free-form message are the
//! caller's responsibility (codebase style never formats secrets
//! into log messages); truncation bounds blast radius only.
//! Span fields are not captured (events only).

use std::collections::VecDeque;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::Level;
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

/// Maximum retained ring entries (oldest evicted FIFO).
pub const RING_CAPACITY: usize = 512;
/// Maximum captured message length in chars.
pub const MAX_MESSAGE_CHARS: usize = 512;

/// One captured log record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingLogRecord {
    pub timestamp_unix: i64,
    pub route_id: Option<uuid::Uuid>,
    pub level: Level,
    pub target: String,
    pub message: String,
}

/// Bounded FIFO ring of captured records.
#[derive(Debug)]
pub struct RingBuffer {
    inner: Mutex<VecDeque<RingLogRecord>>,
    capacity: usize,
}

impl Default for RingBuffer {
    fn default() -> Self {
        Self::new(RING_CAPACITY)
    }
}

impl RingBuffer {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::new()),
            capacity: capacity.max(1),
        }
    }

    /// Push one record, evicting oldest beyond capacity.
    pub fn push(&self, record: RingLogRecord) {
        if let Ok(mut deque) = self.inner.lock() {
            while deque.len() >= self.capacity {
                deque.pop_front();
            }
            deque.push_back(record);
        }
    }

    /// Retained records at/after `since_unix` (when given) and at or
    /// above `min_level` (when given), most-recent `max` of them in
    /// chronological order. `max == 0` returns all matching.
    #[must_use]
    pub fn entries_since(
        &self,
        since_unix: Option<i64>,
        min_level: Option<Level>,
        max: usize,
    ) -> Vec<RingLogRecord> {
        self.filtered_entries(since_unix, min_level, max, None)
    }

    /// Filter on validated structured fields before selecting the tail.
    /// A free-form message containing another rule's UUID is never a match.
    #[must_use]
    pub fn filtered_entries(
        &self,
        since_unix: Option<i64>,
        min_level: Option<Level>,
        max: usize,
        route_id: Option<uuid::Uuid>,
    ) -> Vec<RingLogRecord> {
        let Ok(deque) = self.inner.lock() else {
            return Vec::new();
        };
        let mut matching: Vec<RingLogRecord> = deque
            .iter()
            .filter(|r| route_id.is_none() || r.route_id == route_id)
            .filter(|r| since_unix.is_none_or(|since| r.timestamp_unix >= since))
            .filter(|r| min_level.is_none_or(|min| r.level <= min))
            .cloned()
            .collect();
        if max > 0 && matching.len() > max {
            matching.drain(..matching.len() - max);
        }
        matching
    }

    /// Current retained count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |deque| deque.len())
    }

    /// True when no records are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

static GLOBAL_RING: LazyLock<Arc<RingBuffer>> = LazyLock::new(|| Arc::new(RingBuffer::default()));

/// The process-wide ring buffer every [`RingLogLayer`] writes to.
#[must_use]
pub fn global() -> &'static Arc<RingBuffer> {
    &GLOBAL_RING
}
/// Layer capturing events into [`global`]'s buffer. Install once at
/// subscriber assembly (`tracing_subscriber::registry().with(..)`).
#[derive(Clone, Debug, Default)]
pub struct RingLogLayer {
    buffer: Option<Arc<RingBuffer>>,
}

impl RingLogLayer {
    /// Layer writing into the process-wide [`global`] buffer.
    #[must_use]
    pub fn global() -> Self {
        Self {
            buffer: Some(global().clone()),
        }
    }

    /// Layer writing into a caller-owned buffer (tests).
    #[must_use]
    pub fn with_buffer(buffer: Arc<RingBuffer>) -> Self {
        Self {
            buffer: Some(buffer),
        }
    }
}

/// Convenience for subscriber assembly: the global ring layer.
#[must_use]
pub fn global_layer() -> RingLogLayer {
    RingLogLayer::global()
}

fn is_secret_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("secret")
        || lower.contains("key")
        || lower.contains("password")
}

fn truncate_message(message: &str) -> String {
    message.chars().take(MAX_MESSAGE_CHARS).collect()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Field collector: captures the `message` field as the record
/// message and appends other non-secret fields as `key=value`
/// fragments. Values written via `record_debug` (the fallback for
/// non-primitive types) are formatted with `Debug`, bounded by the
/// message truncation at push time.
#[derive(Default)]
struct Collector {
    route_id: Option<uuid::Uuid>,
    ambiguous: bool,
    message: String,
    extras: Vec<String>,
}

impl Collector {
    fn note(&mut self, field: &Field, rendered: String) {
        if is_secret_field(field.name()) {
            return;
        }
        if matches!(field.name(), "rule_id" | "route_id") {
            let id = uuid::Uuid::parse_str(&rendered)
                .ok()
                .filter(|id| !id.is_nil());
            if id.is_none() || (self.route_id.is_some() && self.route_id != id) {
                self.ambiguous = true;
            }
            self.route_id = id;
        }
        if field.name() == "message" {
            self.message = rendered;
        } else {
            self.extras.push(format!("{}={}", field.name(), rendered));
        }
    }

    fn finish(self) -> String {
        if self.extras.is_empty() {
            truncate_message(&self.message)
        } else {
            truncate_message(&format!("{} {}", self.message, self.extras.join(" ")))
        }
    }
}

impl Visit for Collector {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.note(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.note(field, value.to_owned());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.note(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.note(field, value.to_string());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.note(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.note(field, value.to_string());
    }
}

impl<S> Layer<S> for RingLogLayer
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let Some(buffer) = &self.buffer else {
            return;
        };
        let mut collector = Collector::default();
        event.record(&mut collector);
        let metadata = event.metadata();
        buffer.push(RingLogRecord {
            timestamp_unix: now_unix(),
            route_id: if collector.ambiguous {
                None
            } else {
                collector.route_id
            },
            level: *metadata.level(),
            target: metadata.target().to_owned(),
            message: collector.finish(),
        });
    }
}
