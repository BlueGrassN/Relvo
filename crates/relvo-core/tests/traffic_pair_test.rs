use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::thread;
use std::time::Duration;

use relvo_core::metrics::RuleMetrics;

#[test]
fn concurrent_forwarding_keeps_max_direction_charges_exact_across_drains() {
    const BLOCK: u64 = 4096;
    const BURSTS: u64 = 32;
    const WRITES_PER_BURST: u64 = 62_500;
    const EXPECTED: u64 = BLOCK * BURSTS * WRITES_PER_BURST;

    let metrics = RuleMetrics::default();
    // The writer may run ahead across one checkpoint but cannot finish
    // without the reader sampling repeatedly, even on a single CPU. No
    // handshake synchronizes a particular write with the following drain.
    let mut samples = 0;
    let mut by_tx = 0;
    let mut by_max = 0;
    let mut bidirectional = 0;
    thread::scope(|scope| {
        let (sent, checkpoints) = sync_channel(1);
        let sink = &metrics;
        scope.spawn(move || {
            for _ in 0..BURSTS {
                for _ in 0..WRITES_PER_BURST {
                    sink.add_forwarded(BLOCK);
                }
                if sent.send(()).is_err() {
                    return;
                }
            }
        });
        loop {
            let event = checkpoints.recv_timeout(Duration::from_micros(50));
            let (rx, tx) = metrics.wire_totals();
            assert_eq!(rx, tx);
            let delta = metrics.drain_delta();
            assert_eq!(delta.wire_rx, delta.wire_tx);
            assert_eq!((delta.raw_in, delta.raw_out), (0, 0));
            if delta.wire_rx > 0 {
                samples += 1;
            }
            by_tx += delta.wire_tx;
            by_max += delta.wire_rx.max(delta.wire_tx);
            bidirectional += delta.wire_rx + delta.wire_tx;
            if event == Err(RecvTimeoutError::Disconnected) {
                break;
            }
        }
    });
    assert!(samples >= 10, "insufficient live drains: {samples}");
    assert_eq!(by_tx, EXPECTED);
    assert_eq!(by_max, EXPECTED);
    assert_eq!(bidirectional, 2 * EXPECTED);
    assert_eq!(metrics.wire_totals(), (0, 0));
}

#[test]
fn directional_contributions_combine_once_with_shared_payload() {
    let metrics = RuleMetrics::default();
    metrics.add_forwarded(123);
    metrics.wire_rx.add(3);
    metrics.wire_tx.add(8);
    metrics.add_forwarded(12);
    assert_eq!(metrics.wire_totals(), (138, 143));
    let first = metrics.drain_delta();
    assert_eq!((first.wire_rx, first.wire_tx), (138, 143));
    assert_eq!(metrics.wire_totals(), (0, 0));
    metrics.wire_rx.add(6);
    let second = metrics.drain_delta();
    assert_eq!((second.wire_rx, second.wire_tx), (6, 0));
}
