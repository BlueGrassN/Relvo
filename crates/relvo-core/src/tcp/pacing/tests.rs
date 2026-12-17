//! Local byte-count checks for the existing copy loop; no clock or socket.

use std::cell::RefCell;
use std::future::Future;
use std::io::ErrorKind::{BrokenPipe, NotConnected};
use std::io::{self, Write};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};

use super::copy_direction;
use crate::CoreError;

const INPUT: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
const FIRST: [u8; 3] = [1, 2, 3];
const REST: [u8; 5] = [4, 5, 6, 7, 8];
const EMPTY: &[u8] = &[];

enum WhenFull {
    Pending,
    Zero,
    Error,
}

struct MemoryWriter<'a> {
    slots: [&'a mut [u8]; 2],
    when_full: WhenFull,
    full_polls: usize,
    flushes: usize,
    closes: usize,
}

impl<'a> MemoryWriter<'a> {
    fn new(slots: [&'a mut [u8]; 2], when_full: WhenFull) -> Self {
        Self {
            slots,
            when_full,
            full_polls: 0,
            flushes: 0,
            closes: 0,
        }
    }
}

impl AsyncWrite for MemoryWriter<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(slot) = self.slots.iter_mut().find(|slot| !slot.is_empty()) {
            // The standard slice writer both copies into storage and
            // returns the number it accepted. No shadow counter.
            return Poll::Ready(slot.write(input));
        }
        self.full_polls += 1;
        match self.when_full {
            // No readiness event is expected: this test drops after one poll.
            WhenFull::Pending => Poll::Pending,
            WhenFull::Zero => Poll::Ready(Ok(0)),
            WhenFull::Error => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closes += 1;
        Poll::Ready(Ok(()))
    }
}

fn poll_copy_once(
    source: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    total: &mut u64,
) -> Poll<Result<(), CoreError>> {
    let mut copy = pin!(copy_direction(source, writer, None, total, None));
    // Any pending future is dropped here, never driven by a timer or runtime.
    copy.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn short_writes_count_only_the_finished_memory_writes() {
    let mut source = INPUT;
    let mut first = [0; 3];
    let mut rest = [0; 5];
    let mut total = 0;
    let mut writer = MemoryWriter::new([&mut first, &mut rest], WhenFull::Pending);

    assert!(matches!(
        poll_copy_once(&mut source, &mut writer, &mut total),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        (writer.full_polls, writer.flushes, writer.closes),
        (0, 1, 1)
    );
    assert_eq!(source, EMPTY);
    assert_eq!(first, FIRST);
    assert_eq!(rest, REST);
    assert_eq!(total, 8);
}

#[test]
fn dropping_at_pending_keeps_three_and_a_separate_call_counts_five() {
    let mut source = INPUT;
    let mut first = [0; 3];
    let mut empty = [];
    let mut total = 0;
    let mut blocked = MemoryWriter::new([&mut first, &mut empty], WhenFull::Pending);

    assert!(matches!(
        poll_copy_once(&mut source, &mut blocked, &mut total),
        Poll::Pending
    ));
    assert_eq!(
        (blocked.full_polls, blocked.flushes, blocked.closes),
        (1, 0, 0)
    );
    assert_eq!(source, REST.as_slice());
    assert_eq!(first, FIRST);
    assert_eq!(total, 3);

    // A new call made by this test, not a resume of the dropped future.
    let mut rest = [0; 5];
    let mut writer = MemoryWriter::new([&mut rest, &mut empty], WhenFull::Pending);
    assert!(matches!(
        poll_copy_once(&mut source, &mut writer, &mut total),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        (writer.full_polls, writer.flushes, writer.closes),
        (0, 1, 1)
    );
    assert_eq!(source, EMPTY);
    assert_eq!(rest, REST);
    assert_eq!(total, 8);
}

fn assert_failed_after_prefix(when_full: WhenFull, kind: io::ErrorKind) {
    let mut source = INPUT;
    let mut first = [0; 3];
    let mut empty = [];
    let mut total = 0;
    let mut writer = MemoryWriter::new([&mut first, &mut empty], when_full);

    let result = poll_copy_once(&mut source, &mut writer, &mut total);
    assert!(
        matches!(&result, Poll::Ready(Err(CoreError::Io(error))) if error.kind() == kind),
        "expected {kind:?} after the prefix, got {result:?}"
    );
    assert_eq!(
        (writer.full_polls, writer.flushes, writer.closes),
        (1, 0, 0)
    );
    assert_eq!(source, REST.as_slice());
    assert_eq!(first, FIRST);
    assert_eq!(total, 3);
}

#[test]
fn a_zero_write_after_three_changes_neither_total_nor_remaining_input() {
    assert_failed_after_prefix(WhenFull::Zero, io::ErrorKind::WriteZero);
}

#[test]
fn a_write_error_after_three_changes_neither_total_nor_remaining_input() {
    assert_failed_after_prefix(WhenFull::Error, io::ErrorKind::BrokenPipe);
}

// The trace stays observable while the pinned copy owns the mutable borrows.
// Offers include bytes refused by a pending write; only the cursor stores
// accepted bytes.
#[derive(Debug, Eq, PartialEq)]
enum Call {
    Offer(Vec<u8>),
    ReadPending,
    Eof,
    Flush,
    Shutdown,
}

use Call::{Eof, Flush, ReadPending, Shutdown};

fn offer(bytes: impl Into<Vec<u8>>) -> Call {
    Call::Offer(bytes.into())
}

#[derive(Default)]
struct Trace {
    calls: Vec<Call>,
    received: io::Cursor<[u8; 8]>,
    block_tail: bool,
    waiter: Option<Waker>,
}

struct ScriptedReader<'a> {
    unread: &'static [u8],
    trace: &'a RefCell<Trace>,
}

impl AsyncRead for ScriptedReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.unread == REST.as_slice() {
            let mut trace = self.trace.borrow_mut();
            trace.calls.push(ReadPending);
            trace.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if self.unread.is_empty() {
            self.trace.borrow_mut().calls.push(Eof);
        }
        Pin::new(&mut self.unread).poll_read(cx, buf)
    }
}

fn buffered_input(trace: &RefCell<Trace>, capacity: usize) -> BufReader<ScriptedReader<'_>> {
    // A three-byte buffer makes the second read stall at REST. With eight
    // bytes the tail is already buffered when the writer stalls instead.
    let reader = ScriptedReader {
        unread: INPUT,
        trace,
    };
    BufReader::with_capacity(capacity, reader)
}

struct ScriptedWriter<'a> {
    trace: &'a RefCell<Trace>,
    fail_at: Option<Call>,
}

impl AsyncWrite for ScriptedWriter<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut trace = self.trace.borrow_mut();
        trace.calls.push(offer(input));
        if trace.received.position() == 0 {
            return Poll::Ready(trace.received.write(&input[..FIRST.len().min(input.len())]));
        }
        if trace.block_tail {
            trace.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(trace.received.write(input))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.trace.borrow_mut().calls.push(Flush);
        if self.fail_at == Some(Flush) {
            return Poll::Ready(Err(io::Error::new(BrokenPipe, "flush failed")));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.trace.borrow_mut().calls.push(Shutdown);
        if self.fail_at == Some(Shutdown) {
            return Poll::Ready(Err(io::Error::new(NotConnected, "shutdown failed")));
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct Notified(AtomicBool);

impl Wake for Notified {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn resuming_the_same_copy_retries_only_the_pending_tail() {
    let trace = RefCell::new(Trace::default());
    trace.borrow_mut().block_tail = true;
    let mut source = buffered_input(&trace, INPUT.len());
    let mut writer = ScriptedWriter {
        trace: &trace,
        fail_at: None,
    };
    let mut total = 0;
    {
        let notified = Arc::new(Notified::default());
        let waker = Waker::from(notified.clone());
        let mut cx = Context::from_waker(&waker);
        let future = copy_direction(&mut source, &mut writer, None, &mut total, None);
        let mut copy = pin!(future);

        assert!(copy.as_mut().poll(&mut cx).is_pending());
        let waiter = {
            let mut log = trace.borrow_mut();
            assert_eq!(log.calls, [offer(INPUT), offer(REST)]);
            assert_eq!(log.received.position(), 3);
            assert_eq!(log.received.get_ref(), &[1, 2, 3, 0, 0, 0, 0, 0]);
            assert!(!notified.0.load(Ordering::Relaxed));
            log.block_tail = false;
            log.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
        assert!(notified.0.load(Ordering::Relaxed));
        assert!(matches!(copy.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    }
    let log = trace.borrow();
    assert_eq!(
        log.calls,
        [offer(INPUT), offer(REST), offer(REST), Eof, Flush, Shutdown]
    );
    assert_eq!(log.received.position(), 8);
    assert_eq!(log.received.get_ref().as_slice(), INPUT);
    assert_eq!(source.buffer(), EMPTY);
    assert_eq!(source.get_ref().unread, EMPTY);
    assert_eq!(total, 8);
}

fn assert_finish_error(
    capacity: usize,
    fail_at: Call,
    kind: io::ErrorKind,
    message: &str,
    expected_calls: &[Call],
) {
    let trace = RefCell::new(Trace::default());
    let mut source = buffered_input(&trace, capacity);
    let mut writer = ScriptedWriter {
        trace: &trace,
        fail_at: Some(fail_at),
    };
    let mut total = 0;
    let result = poll_copy_once(&mut source, &mut writer, &mut total);
    assert!(
        matches!(&result, Poll::Ready(Err(CoreError::Io(error))) if error.kind() == kind && error.to_string() == message),
        "expected {kind:?}: {message}, got {result:?}"
    );
    let log = trace.borrow();
    assert_eq!(log.calls, expected_calls);
    assert_eq!(source.buffer(), EMPTY);
    if capacity == FIRST.len() {
        assert_eq!(source.get_ref().unread, REST.as_slice());
        assert_eq!(log.received.position(), 3);
        assert_eq!(log.received.get_ref(), &[1, 2, 3, 0, 0, 0, 0, 0]);
        assert_eq!(total, 3);
    } else {
        assert_eq!(source.get_ref().unread, EMPTY);
        assert_eq!(log.received.position(), 8);
        assert_eq!(log.received.get_ref().as_slice(), INPUT);
        assert_eq!(total, 8);
    }
}

#[test]
fn eof_flush_error_keeps_all_eight_and_skips_shutdown() {
    assert_finish_error(
        INPUT.len(),
        Flush,
        BrokenPipe,
        "flush failed",
        &[offer(INPUT), offer(REST), Eof, Flush],
    );
}

#[test]
fn eof_shutdown_error_after_flush_keeps_all_eight() {
    assert_finish_error(
        INPUT.len(),
        Shutdown,
        NotConnected,
        "shutdown failed",
        &[offer(INPUT), offer(REST), Eof, Flush, Shutdown],
    );
}

#[test]
fn dirty_flush_error_on_read_pending_leaves_the_tail_unread() {
    assert_finish_error(
        FIRST.len(),
        Flush,
        BrokenPipe,
        "flush failed",
        &[offer(FIRST), ReadPending, Flush],
    );
}
