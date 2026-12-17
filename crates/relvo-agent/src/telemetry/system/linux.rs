//! Linux sysfs can belong to the parent network namespace even when the agent
//! has its own network stack. Read the calling thread's kernel counters instead.
use std::fs::File;
use std::io::{self, Read};

const MAX_TABLE: u64 = 1024 * 1024;

pub(super) fn nic_totals() -> io::Result<(u64, u64)> {
    counters(File::open("/proc/thread-self/net/dev")?)
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid network counter table")
}

fn counters(reader: impl Read) -> io::Result<(u64, u64)> {
    let mut table = Vec::new();
    reader.take(MAX_TABLE + 1).read_to_end(&mut table)?;
    if table.len() as u64 > MAX_TABLE {
        return Err(malformed());
    }
    let mut lines = table.split(|byte| *byte == b'\n');
    lines.next().ok_or_else(malformed)?;
    lines.next().ok_or_else(malformed)?;
    let (mut rx, mut tx) = (0_u64, 0_u64);
    for line in lines.filter(|line| !line.is_empty()) {
        // An interface name need not be UTF-8. Only the counters are ASCII.
        let sep = line
            .iter()
            .rposition(|b| *b == b':')
            .ok_or_else(malformed)?;
        if line[..sep].trim_ascii() == b"lo" {
            continue;
        }
        let fields = str::from_utf8(&line[sep + 1..]).map_err(|_| malformed())?;
        let mut values = fields.split_ascii_whitespace();
        let bytes = |field: Option<&str>| {
            field
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(malformed)
        };
        rx = rx.saturating_add(bytes(values.next())?);
        tx = tx.saturating_add(bytes(values.nth(7))?);
    }
    Ok((rx, tx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_loopback_and_reads_both_byte_columns() {
        let data = b"headers\ncolumns\n lo: 200 1 2 3 4 5 6 7 100 1 2 3 4 5 6 7\n\
            veth0: 40 7 6 5 4 3 2 1 50 1 2 3 4 5 6 7\n\
            \xffeth1: 3 9 8 7 6 5 4 3 7 8 9 0 1 2 3 4\n";
        assert_eq!(counters(data.as_slice()).unwrap(), (43, 57));
    }

    #[test]
    fn incomplete_or_oversize_samples_are_never_partial_totals() {
        let data = b"headers\ncolumns\n eth0: 1 2 3 4 5 6 7 8 9\n eth1: 2 3\n";
        assert!(counters(data.as_slice()).is_err());
        assert!(counters(io::repeat(0)).is_err());
    }
}
