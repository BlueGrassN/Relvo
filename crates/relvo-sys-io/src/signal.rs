use std::io;

/// Ignores `SIGPIPE` on Unix platforms so broken peer sockets return `EPIPE`.
#[cfg_attr(unix, allow(unsafe_code))]
pub fn ignore_sigpipe() -> io::Result<()> {
    #[cfg(unix)]
    {
        // SAFETY: SIG_IGN is the libc-defined disposition for ignoring this signal.
        if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
