use std::io::ErrorKind;

use relvo_core::port_range::expand_rule_ports;
use relvo_core::ringlog::RuleErrorLog;
use relvo_proto::v1::{PortMapMode, RuleSpec};

fn rule(start: u32, end: u32, mode: PortMapMode) -> RuleSpec {
    RuleSpec {
        listen_port_start: start,
        listen_port_end: end,
        port_map_mode: mode as i32,
        ..Default::default()
    }
}

#[test]
fn both_mapping_modes_reach_the_last_valid_port() {
    let one_to_one = rule(65533, 65535, PortMapMode::Range1To1);
    assert_eq!(
        expand_rule_ports(&one_to_one, 65533, 3).unwrap(),
        [(65533, 65533), (65534, 65534), (65535, 65535)]
    );
    let many_to_one = rule(100, 102, PortMapMode::PortToPort);
    assert_eq!(
        expand_rule_ports(&many_to_one, 65535, 3).unwrap(),
        [(100, 65535), (101, 65535), (102, 65535)]
    );
}

#[test]
fn rule_and_plan_caps_are_inclusive() {
    let full = rule(1, 256, PortMapMode::Range1To1);
    let pairs = expand_rule_ports(&full, 65280, 256).unwrap();
    assert_eq!(pairs.len(), 256);
    assert_eq!(pairs.first(), Some(&(1, 65280)));
    assert_eq!(pairs.last(), Some(&(256, 65535)));
    for (end, limit) in [(257, usize::MAX), (256, 255), (1, 0)] {
        let spec = rule(1, end, PortMapMode::Range1To1);
        assert_eq!(
            expand_rule_ports(&spec, 1, limit).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
}

#[test]
fn invalid_wire_ports_and_target_overflow_are_rejected() {
    for (start, end, target) in [
        (0, 1, 1),
        (1, 0, 1),
        (2, 1, 1),
        (65537, 2, 1),
        (65537, 65538, 1),
        (1, 65537, 1),
        (1, 1, 65537),
        (1, 1, 0),
        (1, 2, 65535),
        (u32::MAX, u32::MAX, 1),
    ] {
        let spec = rule(start, end, PortMapMode::Range1To1);
        assert_eq!(
            expand_rule_ports(&spec, target, 2).unwrap_err().kind(),
            ErrorKind::InvalidInput,
            "listen {start}..={end}, target {target}"
        );
    }
}

#[test]
fn missing_and_unknown_mapping_modes_are_rejected() {
    let mut spec = rule(1, 1, PortMapMode::Unspecified);
    for raw in [0, -1, i32::MAX] {
        spec.port_map_mode = raw;
        assert_eq!(
            expand_rule_ports(&spec, 1, 1).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
}

#[test]
fn each_rule_retains_its_own_last_twenty_errors_in_order() {
    let mut first = RuleErrorLog::default();
    let mut second = RuleErrorLog::default();
    let labels = ["bind failed", "target unavailable", "listener stopped"];
    second.record("reload rejected");
    assert_eq!(first.entries().len(), 0);
    first.record("initial bind failed");
    for label in labels.into_iter().cycle().take(54) {
        first.record(label);
    }
    let expected = labels.into_iter().cycle().skip(34).take(20);
    assert_eq!(first.entries().len(), 20);
    assert!(first.entries().eq(expected));
    assert!(second.entries().eq(["reload rejected"]));
}

#[test]
fn error_messages_end_at_the_last_complete_utf8_character() {
    // Each digit occupies three UTF-8 bytes, so byte 256 splits a character.
    const LONG_MESSAGE: &str = concat!(
        "０１２３４５６７８９０１２３４５６７８９０１２３４５６７８９",
        "０１２３４５６７８９０１２３４５６７８９０１２３４５６７８９",
        "０１２３４５６７８９０１２３４５６７８９０１２３４５６７８９",
    );
    let mut log = RuleErrorLog::default();
    log.record(LONG_MESSAGE);
    log.record("é");
    assert!(log.entries().eq([&LONG_MESSAGE[..255], "é"]));
}
