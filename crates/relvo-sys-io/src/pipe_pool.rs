use std::io;

#[cfg(target_os = "linux")]
use std::{
    os::fd::{AsRawFd, RawFd},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};

pub(crate) const DEFAULT_PIPE_BYTES: usize = 256 * 1024;

/// Owned OS pipe descriptor pair for zero-copy forwarding.
#[derive(Debug)]
pub struct PipePair {
    #[cfg(target_os = "linux")]
    read_fd: RawFd,
    #[cfg(target_os = "linux")]
    write_fd: RawFd,
    #[cfg(not(target_os = "linux"))]
    _unavailable: (),
}

#[cfg(target_os = "linux")]
impl PipePair {
    #[allow(unsafe_code)]
    fn new(pipe_bytes: usize) -> io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 writes at most two descriptors into this array.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        let pair = Self {
            read_fd: fds[0],
            write_fd: fds[1],
        };
        let requested = if pipe_bytes == 0 {
            DEFAULT_PIPE_BYTES
        } else {
            // splice_ready transfers at most DEFAULT_PIPE_BYTES per chunk, so
            // a larger pipe only consumes kernel quota without speeding up
            // the relay. Clamp to the actual splice chunk limit.
            pipe_bytes.min(DEFAULT_PIPE_BYTES)
        };
        if let Ok(bytes) = libc::c_int::try_from(requested) {
            // SAFETY: the descriptor is live and F_SETPIPE_SZ expects an int.
            // Sizing is best effort. The kernel default also supports splice.
            unsafe { libc::fcntl(pair.write_fd, libc::F_SETPIPE_SZ, bytes) };
        }
        Ok(pair)
    }

    #[must_use]
    pub fn read_fd(&self) -> RawFd {
        self.read_fd
    }

    #[must_use]
    pub fn write_fd(&self) -> RawFd {
        self.write_fd
    }
}

#[cfg(target_os = "linux")]
impl AsRawFd for PipePair {
    fn as_raw_fd(&self) -> RawFd {
        self.read_fd()
    }
}

#[cfg(target_os = "linux")]
impl Drop for PipePair {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: this pair uniquely owns both descriptors. Linux releases them
        // even if close reports EINTR, so retrying could close a reused fd.
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

#[cfg(target_os = "linux")]
const SHARDS: usize = 8;

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct Shard {
    idle: Vec<PipePair>,
    leased: usize,
}

/// On-demand pipe pool. The budget bounds cached and leased pairs combined.
#[derive(Debug)]
pub struct PipePool {
    max_cached: usize,
    pipe_bytes: usize,
    #[cfg(target_os = "linux")]
    shards: [Mutex<Shard>; SHARDS],
    #[cfg(target_os = "linux")]
    total_created: AtomicUsize,
}

impl PipePool {
    /// Creates an empty pool. A zero budget disables Linux splice. On Linux,
    /// `pipe_bytes` is the requested size (zero selects 256 KiB), clamped to
    /// 256 KiB because `splice_ready` never moves larger chunks than that.
    #[must_use]
    pub fn new(max_cached: usize, pipe_bytes: usize) -> Self {
        Self {
            max_cached,
            pipe_bytes: pipe_bytes.min(DEFAULT_PIPE_BYTES),
            #[cfg(target_os = "linux")]
            shards: std::array::from_fn(|_| Mutex::default()),
            #[cfg(target_os = "linux")]
            total_created: AtomicUsize::new(0),
        }
    }

    #[must_use]
    pub fn max_cached(&self) -> usize {
        self.max_cached
    }

    #[must_use]
    pub fn pipe_bytes(&self) -> usize {
        self.pipe_bytes
    }

    /// Total number of pipe pairs allocated successfully since construction.
    #[must_use]
    pub fn total_created(&self) -> usize {
        #[cfg(target_os = "linux")]
        return self.total_created.load(Relaxed);
        #[cfg(not(target_os = "linux"))]
        0
    }

    /// Snapshot of the number of leased or reserved pipes across shards.
    #[must_use]
    pub fn in_use(&self) -> usize {
        #[cfg(target_os = "linux")]
        return self
            .shards
            .iter()
            .map(|shard| shard.lock().unwrap_or_else(PoisonError::into_inner).leased)
            .sum();
        #[cfg(not(target_os = "linux"))]
        0
    }

    /// Reserves a clean pipe, or returns `None` when the budget is full or
    /// Linux pipes are unavailable on this target.
    pub fn try_lease(&self) -> io::Result<Option<PipeLease<'_>>> {
        #[cfg(target_os = "linux")]
        {
            static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
            thread_local! { static HOME_SHARD: usize = NEXT_SHARD.fetch_add(1, Relaxed); }

            let count = self.max_cached.min(SHARDS);
            let start = HOME_SHARD.try_with(|&index| index).unwrap_or_default();
            for offset in 0..count {
                let index = start.wrapping_add(offset) % count;
                let limit = self.max_cached / count + usize::from(index < self.max_cached % count);
                let mut shard = self.shards[index]
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if shard.leased == limit {
                    continue;
                }
                let pipe = shard.idle.pop();
                shard.leased += 1;
                drop(shard);

                let mut lease = PipeLease {
                    pool: self,
                    index,
                    pipe,
                    pending: 0,
                    poisoned: false,
                };
                if lease.pipe.is_none() {
                    lease.pipe = Some(PipePair::new(self.pipe_bytes)?);
                    self.total_created.fetch_add(1, Relaxed);
                }
                return Ok(Some(lease));
            }
        }
        Ok(None)
    }
}

/// Returns clean pipes to their shard and closes poisoned or undrained pipes.
#[derive(Debug)]
pub struct PipeLease<'a> {
    #[cfg(target_os = "linux")]
    pool: &'a PipePool,
    #[cfg(not(target_os = "linux"))]
    _pool: &'a PipePool,
    #[cfg(target_os = "linux")]
    index: usize,
    #[cfg(target_os = "linux")]
    pipe: Option<PipePair>,
    #[cfg(target_os = "linux")]
    pending: usize,
    poisoned: bool,
}

impl PipeLease<'_> {
    pub fn mark_poisoned(&mut self) {
        self.poisoned = true;
    }

    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn fds(&self) -> io::Result<(RawFd, RawFd)> {
        self.pipe
            .as_ref()
            .map(|p| (p.read_fd(), p.write_fd()))
            .ok_or_else(|| io::Error::other("pipe lease has no descriptors"))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn set_pending(&mut self, bytes: usize) {
        self.pending = bytes;
    }
}

#[cfg(target_os = "linux")]
impl Drop for PipeLease<'_> {
    fn drop(&mut self) {
        let mut pipe = self.pipe.take();
        if self.poisoned || self.pending != 0 {
            // Free both descriptors before making their budget slot available.
            drop(pipe.take());
        }
        let mut shard = self.pool.shards[self.index]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(pipe) = pipe {
            shard.idle.push(pipe);
        }
        shard.leased -= 1;
    }
}
