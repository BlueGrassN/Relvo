//! Bound startup reads and walk only the process's visible cgroup v2 hierarchy.

use std::{
    fs::{File, OpenOptions},
    io::{self, ErrorKind, Read},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

use super::{MemoryProfile, cap_bytes, meminfo_total_bytes};

#[cfg(test)]
mod tests;

/// Sparse allocations can otherwise cost several full huge pages on hosts
/// configured for automatic transparent huge pages. This applies only to
/// this process and its future children, leaving system settings untouched.
#[allow(unsafe_code)]
pub(super) fn prefer_small_pages() -> io::Result<()> {
    let disable: libc::c_ulong = 1;
    let reserved: libc::c_ulong = 0;
    // SAFETY: PR_SET_THP_DISABLE takes four unsigned long values, with
    // no pointers and all reserved arguments zero.
    let result = unsafe {
        libc::prctl(
            libc::PR_SET_THP_DISABLE,
            disable,
            reserved,
            reserved,
            reserved,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn profile() -> Option<MemoryProfile> {
    let report = bounded(File::open("/proc/meminfo").ok()?, 64 * 1024).ok()?;
    let total = meminfo_total_bytes(&report)?;
    let root = Path::new("/sys/fs/cgroup");
    let membership = if root.join("cgroup.controllers").try_exists().ok()? {
        let groups = bounded(File::open("/proc/self/cgroup").ok()?, 64 * 1024).ok()?;
        if groups.is_empty() {
            return None;
        }
        groups
    } else {
        // No unified mount here. Preserve root-only detection on v1 hosts.
        String::new()
    };
    Some(MemoryProfile::from_bytes(
        effective(root, &membership, total).ok(),
    ))
}

fn bounded(file: File, bytes: u64) -> io::Result<String> {
    // Read one extra byte so a truncated report is never accepted.
    let mut input = file.take(bytes + 1);
    let mut text = String::new();
    input.read_to_string(&mut text)?;
    if input.limit() == 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(text)
}

fn effective(root: &Path, membership: &str, mut total: u64) -> io::Result<u64> {
    let mut paths = membership.lines().filter(|line| line.starts_with("0:"));
    let path = match (paths.next(), paths.next()) {
        (None, _) => "",
        (Some(line), None) => line.strip_prefix("0::/").ok_or(ErrorKind::InvalidData)?,
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    let mut directory = match open(root, true) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound && membership.is_empty() => return Ok(total),
        Err(e) => return Err(e),
    };
    total = capped(&directory, total)?;
    if path.is_empty() {
        return Ok(total);
    }
    for (depth, name) in path.split('/').enumerate() {
        if depth >= 128 {
            return Err(ErrorKind::InvalidData.into());
        }
        directory = child(&directory, name, true)?;
        total = capped(&directory, total)?;
    }
    Ok(total)
}

// Pin the parent with its open descriptor. Only a single validated component
// is resolved below it, and O_NOFOLLOW refuses links at every step.
fn child(parent: &File, name: &str, directory: bool) -> io::Result<File> {
    if matches!(name, "" | "." | "..") || name.contains('/') || name.len() > 255 {
        return Err(ErrorKind::InvalidData.into());
    }
    let path = format!("/proc/self/fd/{}/{name}", parent.as_raw_fd());
    open(Path::new(&path), directory)
}

fn open(path: &Path, directory: bool) -> io::Result<File> {
    let flags = if directory {
        libc::O_DIRECTORY | libc::O_PATH
    } else {
        libc::O_NONBLOCK
    };
    OpenOptions::new()
        .read(true)
        .custom_flags(flags | libc::O_NOFOLLOW)
        .open(path)
}

fn capped(directory: &File, total: u64) -> io::Result<u64> {
    match child(directory, "memory.max", false) {
        Ok(file) if file.metadata()?.is_file() => {
            cap_bytes(total, &bounded(file, 64)?).ok_or_else(|| ErrorKind::InvalidData.into())
        }
        // The root and levels with no memory controller can lack this file.
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // An unavailable descriptor path is not an absent controller.
            std::fs::metadata(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
            Ok(total)
        }
        Ok(_) => Err(ErrorKind::InvalidData.into()),
        Err(e) => Err(e),
    }
}
