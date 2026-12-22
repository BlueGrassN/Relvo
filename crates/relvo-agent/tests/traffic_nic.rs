//! Read-only check on the current network stack. Also run in an unshared
//! network namespace with the host sysfs still mounted to catch leakage.
#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

use relvo_agent::telemetry::SystemCollector;
use std::fs::File;
use std::io::Read;

fn kernel() -> [u64; 2] {
    let mut buf = Vec::new();
    File::open("/proc/net/dev")
        .unwrap()
        .take(1_048_577)
        .read_to_end(&mut buf)
        .unwrap();
    assert!(buf.len() <= 1_048_576);
    let mut totals = [0_u64; 2];
    for row in String::from_utf8_lossy(&buf).lines().skip(2) {
        let (name, fields) = row.rsplit_once(':').unwrap();
        if name.trim() != "lo" {
            let fields = fields.split_ascii_whitespace().collect::<Vec<_>>();
            for (total, index) in totals.iter_mut().zip([0, 8]) {
                *total = total.saturating_add(fields[index].parse().unwrap());
            }
        }
    }
    totals
}

#[test]
fn counters_belong_to_this_network_stack() {
    let sample = SystemCollector::new("fixture");
    let before = kernel();
    let actual = sample.collect("isolated", 0, 1);
    let after = kernel();
    let totals = [actual.nic_rx_bytes_total, actual.nic_tx_bytes_total];
    assert!(actual.interface_counters_valid);
    assert_eq!(actual.interface_counter_epoch, 1);
    for i in 0..2 {
        assert!((before[i]..=after[i]).contains(&totals[i]));
    }
    assert_eq!((actual.nic_rx_bps, actual.nic_tx_bps), (0, 0));
}
