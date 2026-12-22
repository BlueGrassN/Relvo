#![cfg(test)]
use std::future::{pending, ready};

use futures_util::poll;
use relvo_proto::v1::{Heartbeat, ResumeCheck, RouteNodeStatusReport, SyncState};
use tokio::sync::oneshot;

use super::*;

fn status(id: u128, version: u64) -> ControlEnvelope {
    ControlEnvelope {
        payload: Some(Payload::RouteStatusReport(RouteNodeStatusReport {
            rule_id: Uuid::from_u128(id).to_string(),
            sync_state: SyncState::Applied.into(),
            version,
            actual_listen_port: 8080,
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn capture(envelope: ControlEnvelope) -> Message {
    let validated = match &envelope.payload {
        Some(Payload::RouteStatusReport(report)) => {
            Some(super::super::validate(Uuid::nil(), report))
        }
        _ => None,
    };
    Message {
        envelope,
        validated,
        confirmation: None,
    }
}

#[tokio::test]
async fn ready_write_takes_priority_even_if_more_reports_are_ready() {
    for result in [true, false] {
        let mut buffer = Buffer::default();
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(status(2, 1)).unwrap();
        assert_eq!(
            buffer
                .during_write(ready(result), &mut rx, Some(1), capture)
                .await,
            result
        );
        assert!(buffer.0.is_empty());
        assert_eq!(rx.try_recv().unwrap(), status(2, 1));
    }
}

#[tokio::test]
async fn fifo_stops_at_control_version_duplicate_invalid_or_large_frame() {
    let mut oversized = status(3, 1);
    oversized.msg_id = "x".repeat(MAX_BYTES);
    let mut invalid = status(4, 1);
    let Some(Payload::RouteStatusReport(ref mut report)) = invalid.payload else {
        unreachable!()
    };
    report.actual_listen_port = u32::MAX;
    for barrier in [
        ControlEnvelope {
            payload: Some(Payload::Heartbeat(Heartbeat::default())),
            ..Default::default()
        },
        ControlEnvelope {
            payload: Some(Payload::ResumeCheck(ResumeCheck::default())),
            ..Default::default()
        },
        ControlEnvelope::default(),
        status(2, 2),
        status(1, 1),
        invalid,
        oversized,
    ] {
        let mut buffer = Buffer::default();
        let (tx, mut rx) = mpsc::channel(3);
        let frames = [status(1, 1), barrier, status(5, 1)];
        for item in &frames {
            tx.try_send(item.clone()).unwrap();
        }
        let (commit, done) = oneshot::channel::<bool>();
        {
            let collect =
                buffer.during_write(async { done.await.unwrap() }, &mut rx, Some(1), capture);
            tokio::pin!(collect);
            assert!(poll!(&mut collect).is_pending());
            commit.send(true).unwrap();
            assert!(collect.await);
        }
        assert_eq!(buffer.0.len(), 2);
        assert_eq!(rx.len(), 1);
        for expected in frames {
            assert_eq!(
                buffer.recv(&mut rx, capture).await.unwrap().envelope,
                expected
            );
        }
    }
}

#[tokio::test]
async fn cancelled_write_does_not_detach_a_reader_or_publish_later_frames() {
    let mut buffer = Buffer::default();
    let (tx, mut rx) = mpsc::channel(2);
    tx.try_send(status(3, 1)).unwrap();
    let (commit, done) = oneshot::channel::<bool>();
    {
        let collect = buffer.during_write(async { done.await.unwrap() }, &mut rx, Some(1), capture);
        tokio::pin!(collect);
        assert!(poll!(&mut collect).is_pending());
    }
    assert!(commit.send(true).is_err());
    drop(buffer);
    tx.try_send(status(4, 1)).unwrap();
    assert_eq!(rx.try_recv().unwrap(), status(4, 1));
}

#[tokio::test]
async fn bounded_when_writes_stall_and_closed_stream_still_awaits_commit() {
    let mut buffer = Buffer::default();
    let (tx, mut rx) = mpsc::channel(AHEAD + 1);
    for id in 0..=AHEAD {
        tx.try_send(status(id as u128, 1)).unwrap();
    }
    {
        let collect = buffer.during_write(pending(), &mut rx, Some(1), capture);
        tokio::pin!(collect);
        assert!(poll!(&mut collect).is_pending());
    }
    assert_eq!(buffer.0.len(), AHEAD);
    assert_eq!(rx.len(), 1);
    drop(tx);
    let mut buffer = Buffer::default();
    let (commit, done) = oneshot::channel::<bool>();
    {
        let collect = buffer.during_write(async { done.await.unwrap() }, &mut rx, Some(1), capture);
        tokio::pin!(collect);
        assert!(poll!(&mut collect).is_pending());
        commit.send(false).unwrap();
        assert!(!collect.await);
    }
    assert_eq!(buffer.0.len(), 1);
}
