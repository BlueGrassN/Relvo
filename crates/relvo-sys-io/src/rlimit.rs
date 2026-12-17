use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NofileStatus {
    pub soft: u64,
    pub hard: u64,
}

/// Raises the Unix process soft descriptor limit toward `desired`, capped at
/// the hard limit. A lower request leaves the limit unchanged. On non-Unix
/// targets both fields are zero because the limit is unavailable.
#[cfg(unix)]
#[allow(unsafe_code, clippy::useless_conversion)] // rlim_t width varies by target.
pub fn raise_nofile_limit(desired: u64) -> io::Result<NofileStatus> {
    use std::sync::{Mutex, PoisonError};

    static UPDATE: Mutex<()> = Mutex::new(());
    let _update = UPDATE.lock().unwrap_or_else(PoisonError::into_inner);
    let mut limits = get_nofile_limit()?;
    let target = libc::rlim_t::try_from(desired)
        .unwrap_or(limits.rlim_max)
        .min(limits.rlim_max);
    if target > limits.rlim_cur {
        limits.rlim_cur = target;
        // SAFETY: limits is initialized and remains valid for this call.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limits) } == -1 {
            let error = io::Error::last_os_error();
            let errno = error.raw_os_error();
            let tolerated = errno == Some(libc::EPERM)
                // macOS rejects raising RLIMIT_NOFILE to RLIM_INFINITY.
                || (errno == Some(libc::EINVAL) && target == libc::RLIM_INFINITY);
            #[cfg(target_os = "macos")]
            let tolerated = tolerated || errno == Some(libc::EINVAL);
            if !tolerated {
                return Err(error);
            }
            limits = get_nofile_limit()?;
        }
    }
    Ok(NofileStatus {
        soft: rlim_to_u64(limits.rlim_cur),
        hard: rlim_to_u64(limits.rlim_max),
    })
}

/// Converts an `rlim_t` of any signedness or width into a `u64` without
/// assuming `u64::from` exists. `RLIM_INFINITY` maps to `u64::MAX`, and any
/// other value that cannot be represented (a negative sentinel) clamps to 0.
#[cfg(unix)]
#[allow(clippy::useless_conversion)] // rlim_t is u64 on Linux, signed elsewhere.
fn rlim_to_u64(value: libc::rlim_t) -> u64 {
    if value == libc::RLIM_INFINITY {
        return u64::MAX;
    }
    u64::try_from(value).unwrap_or(0)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn get_nofile_limit() -> io::Result<libc::rlimit> {
    let mut limits = std::mem::MaybeUninit::uninit();
    // SAFETY: the pointer refers to writable storage for one rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limits.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful getrlimit initialized the structure.
    Ok(unsafe { limits.assume_init() })
}

/// Returns zero for both limits because `RLIMIT_NOFILE` is unavailable.
#[cfg(not(unix))]
pub fn raise_nofile_limit(_desired: u64) -> io::Result<NofileStatus> {
    Ok(NofileStatus { soft: 0, hard: 0 })
}

#[cfg(all(test, unix))]
mod tests {
    use super::rlim_to_u64;

    #[test]
    fn rlim_values_convert_without_assuming_unsigned() {
        assert_eq!(rlim_to_u64(0), 0);
        assert_eq!(rlim_to_u64(42), 42);
        assert_eq!(rlim_to_u64(libc::RLIM_INFINITY), u64::MAX);
        // Ordinary finite limits below the signed maximum round-trip.
        let finite = libc::rlim_t::try_from(65_536_u64).unwrap();
        assert_eq!(rlim_to_u64(finite), 65_536);
    }

    #[test]
    fn raising_to_infinity_request_is_tolerated() {
        // Requesting u64::MAX must not error on targets whose hard limit is
        // RLIM_INFINITY (macOS rejects setting it); the status reports the
        // effective limits instead.
        let status = super::raise_nofile_limit(u64::MAX).unwrap();
        assert!(status.hard >= status.soft);
        assert!(status.soft > 0);
    }
}
