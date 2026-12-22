//! Ring-log buffer tests: capture via a real tracing subscriber,
//! secret-field redaction, truncation, since/level/max filtering,
//! and bounded FIFO eviction.

use std::sync::Arc;

use relvo_agent::diag::ring::{RingBuffer, RingLogLayer, RingLogRecord};
use tracing::Level;
use tracing_subscriber::layer::SubscriberExt as _;

fn record(ts: i64, level: Level, message: &str) -> RingLogRecord {
    RingLogRecord {
        timestamp_unix: ts,
        route_id: None,
        level,
        target: "ringlog_test".to_owned(),
        message: message.to_owned(),
    }
}

#[test]
fn layer_captures_events_and_drops_secret_fields() {
    let buffer = Arc::new(RingBuffer::default());
    let layer = RingLogLayer::with_buffer(buffer.clone());
    let subscriber = tracing_subscriber::registry().with(layer);
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(target: "ringlog_test", "hello {}", 42);
        tracing::info!(
            target: "ringlog_test",
            token = "s3cr3t-value",
            api_key = "key-value",
            password = "pw-value",
            "second message"
        );
        tracing::warn!(target: "ringlog_test", "careful now");
    });
    let entries = buffer.entries_since(None, None, 0);
    assert_eq!(entries.len(), 3, "{entries:?}");
    assert_eq!(entries[0].level, Level::INFO);
    assert!(
        entries[0].message.contains("hello"),
        "{}",
        entries[0].message
    );
    assert_eq!(entries[0].target, "ringlog_test");
    assert!(entries[0].timestamp_unix > 0);
    // Secret-named fields are dropped entirely: neither names nor
    // values reach the captured message.
    assert_eq!(entries[1].message, "second message");
    for secret in ["s3cr3t-value", "key-value", "pw-value", "token", "password"] {
        assert!(
            !entries[1].message.contains(secret),
            "redaction failed for {secret}: {}",
            entries[1].message
        );
    }
    assert_eq!(entries[2].level, Level::WARN);
    assert!(entries[2].message.contains("careful"));
}

#[test]
fn layer_truncates_long_messages() {
    let buffer = Arc::new(RingBuffer::default());
    let subscriber = tracing_subscriber::registry().with(RingLogLayer::with_buffer(buffer.clone()));
    let long = "x".repeat(1000);
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(target: "ringlog_test", "{}", long);
    });
    let entries = buffer.entries_since(None, None, 0);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].message.chars().count(), 512);
}

#[test]
fn entries_since_filters_by_time_level_and_caps_tail() {
    let buffer = RingBuffer::new(512);
    buffer.push(record(100, Level::INFO, "a"));
    buffer.push(record(200, Level::WARN, "b"));
    buffer.push(record(300, Level::ERROR, "c"));

    let since = buffer.entries_since(Some(200), None, 0);
    assert_eq!(
        since.iter().map(|r| r.message.as_str()).collect::<Vec<_>>(),
        vec!["b", "c"]
    );
    let warn_up = buffer.entries_since(None, Some(Level::WARN), 0);
    assert_eq!(
        warn_up
            .iter()
            .map(|r| r.message.as_str())
            .collect::<Vec<_>>(),
        vec!["b", "c"]
    );
    let tail = buffer.entries_since(None, None, 1);
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].message, "c", "max keeps the most recent tail");
    let empty = buffer.entries_since(Some(999), None, 0);
    assert_eq!(empty, Vec::new());
}

#[test]
fn ring_buffer_evicts_oldest_beyond_capacity() {
    let buffer = RingBuffer::new(2);
    buffer.push(record(1, Level::INFO, "one"));
    buffer.push(record(2, Level::INFO, "two"));
    buffer.push(record(3, Level::INFO, "three"));
    assert_eq!(buffer.len(), 2);
    let entries = buffer.entries_since(None, None, 0);
    assert_eq!(
        entries
            .iter()
            .map(|r| r.message.as_str())
            .collect::<Vec<_>>(),
        vec!["two", "three"]
    );
}

#[test]
fn global_buffer_is_shared_and_bounded() {
    let global = relvo_agent::diag::ring::global();
    // Default capacity constant is the documented bound.
    assert_eq!(relvo_agent::diag::ring::RING_CAPACITY, 512);
    let before = global.len();
    global.push(record(1, Level::INFO, "global-probe"));
    assert!(global.len() > before || global.len() == 512);
    let hits = global.entries_since(Some(1), Some(Level::INFO), 0);
    assert!(hits.iter().any(|r| r.message == "global-probe"));
}

#[test]
fn structured_route_filter_precedes_tail_and_ignores_forged_message() {
    let buffer = Arc::new(RingBuffer::default());
    let subscriber = tracing_subscriber::registry().with(RingLogLayer::with_buffer(buffer.clone()));
    let route = uuid::Uuid::new_v4();
    let other = uuid::Uuid::new_v4();
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(route_id = %route, "earlier");
        tracing::error!(rule_id = %route, "latest");
        tracing::error!("forged rule_id={route}");
        tracing::error!(rule_id = %route, route_id = %other, "ambiguous");
        tracing::warn!(rule_id = %other, "different");
    });
    let entries = buffer.filtered_entries(None, Some(Level::WARN), 1, Some(route));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].route_id, Some(route));
    assert!(entries[0].message.starts_with("latest"));
    assert_eq!(buffer.filtered_entries(None, None, 0, Some(other)).len(), 1);
}
