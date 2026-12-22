//! Linux sysfs can belong to the parent network namespace even when the agent
//! has its own network stack. Read the calling thread's kernel counters instead.
use super::Counters;
use std::fs::File;
use std::io::{self, Read};

const MAX_TABLE: u64 = 1024 * 1024;

pub(super) fn nic_totals() -> io::Result<Counters> {
    counters(File::open("/proc/thread-self/net/dev")?)
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid network counter table")
}

fn counters(reader: impl Read) -> io::Result<Counters> {
    let mut table = Vec::new();
    reader.take(MAX_TABLE + 1).read_to_end(&mut table)?;
    if table.len() as u64 > MAX_TABLE {
        return Err(malformed());
    }
    let mut lines = table.split(|byte| *byte == b'\n');
    lines.next().ok_or_else(malformed)?;
    lines.next().ok_or_else(malformed)?;
    let mut totals = Counters::default();
    let mut any = false;
    for line in lines.filter(|line| !line.is_empty()) {
        // An interface name need not be UTF-8. Only the counters are ASCII.
        let sep = line
            .iter()
            .rposition(|b| *b == b':')
            .ok_or_else(malformed)?;
        let name = line[..sep].trim_ascii();
        any = true;
        if name == b"lo" {
            continue;
        }
        let fields = str::from_utf8(&line[sep + 1..]).map_err(|_| malformed())?;
        let mut values = fields.split_ascii_whitespace();
        let bytes = |field: Option<&str>| {
            field
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(malformed)
        };
        totals.observe(name, bytes(values.next())?, bytes(values.nth(7))?)?;
    }
    any.then_some(totals).ok_or_else(malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_loopback_and_reads_both_byte_columns() {
        let data = b"headers\ncolumns\n lo: 200 1 2 3 4 5 6 7 100 1 2 3 4 5 6 7\n\
            veth0: 40 7 6 5 4 3 2 1 50 1 2 3 4 5 6 7\n\
            \xffeth1: 3 9 8 7 6 5 4 3 7 8 9 0 1 2 3 4\n";
        let sample = counters(data.as_slice()).unwrap();
        assert_eq!((sample.rx, sample.tx), (43, 57));
    }

    #[test]
    fn incomplete_or_oversize_samples_are_never_partial_totals() {
        let data = b"headers\ncolumns\n eth0: 1 2 3 4 5 6 7 8 9\n eth1: 2 3\n";
        assert!(counters(data.as_slice()).is_err());
        assert!(counters(&b"headers\ncolumns\n"[..]).is_err());
        let mut totals = Counters::default();
        totals.observe(b"eth0", u64::MAX, 50).unwrap();
        assert!(totals.observe(b"eth1", 1, 0).is_err());
        assert!(totals.observe(b"eth0", 0, 1).is_err());
        assert!(counters(io::repeat(0)).is_err());
    }

    #[test]
    fn new_epoch_for_hotplug_or_a_reset_masked_by_another_interface() {
        use super::super::SystemCollector;
        use relvo_proto::v1::NodeMetrics;

        let collector = SystemCollector::new("test");
        let sample = |entries: &[(&str, u64, u64)]| {
            let mut totals = Counters::default();
            for (name, rx, tx) in entries {
                totals.observe(name.as_bytes(), *rx, *tx).unwrap();
            }
            let mut reading = NodeMetrics::default();
            collector.update_nic(Ok(totals), &mut reading);
            assert!(reading.interface_counters_valid);
            reading
        };
        let first = sample(&[("a", 100, 5), ("b", 120, 6)]);
        assert_eq!(first.interface_counter_epoch, 1);
        let reorder = sample(&[("b", 130, 7), ("a", 100, 6)]);
        assert_eq!(reorder.interface_counter_epoch, 1);
        let reset = sample(&[("a", 1, 6), ("b", 300, 8)]);
        assert!(reset.nic_rx_bytes_total > reorder.nic_rx_bytes_total);
        assert_eq!(reset.interface_counter_epoch, 2);
        assert_eq!((reset.nic_rx_bps, reset.nic_tx_bps), (0, 0));
        let changed = sample(&[("a", 2, 6), ("c", 350, 9)]);
        assert_eq!(changed.interface_counter_epoch, 3);
        assert_eq!(sample(&[("a", 400, 100)]).interface_counter_epoch, 4);
        let added = sample(&[("a", 401, 100), ("c", 90, 80)]);
        assert_eq!(added.interface_counter_epoch, 5);
        assert_eq!(
            sample(&[("a", 401, 100), ("c", 90, 80)]).interface_counter_epoch,
            5
        );
        let mut missing = NodeMetrics::default();
        collector.update_nic(Err(malformed()), &mut missing);
        assert!(!missing.interface_counters_valid);
        let recovered = sample(&[("a", 500, 200), ("c", 200, 200)]);
        assert_eq!(recovered.interface_counter_epoch, 6);
        assert_eq!((recovered.nic_rx_bps, recovered.nic_tx_bps), (0, 0));
        assert_eq!(
            sample(&[("a", 501, 201), ("c", 201, 201)]).interface_counter_epoch,
            6
        );
    }
}
