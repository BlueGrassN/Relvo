use std::io;

use relvo_proto::v1::{PortMapMode, RuleSpec};

use crate::udp::{PortMapping, expand_udp_ports};

/// Returns `(listen, target)` port pairs in ascending listen order for one rule target.
/// `PortToPort` sends every listen port to `target_port`. `Range1To1` uses it as the
/// base of a consecutive target range. The caller supplies the remaining port allowance.
///
/// Returns `InvalidInput` for an unknown or unspecified mode, an empty range, a port
/// outside `1..=65535`, or a range wider than `min(port_limit, 256)`.
pub fn expand_rule_ports(
    rule: &RuleSpec,
    target_port: u32,
    port_limit: usize,
) -> io::Result<Vec<(u16, u16)>> {
    let start = checked_port(rule.listen_port_start)?;
    let end = checked_port(rule.listen_port_end)?;
    let target = checked_port(target_port)?;
    let mapping = match PortMapMode::try_from(rule.port_map_mode) {
        Ok(PortMapMode::PortToPort) => PortMapping::ManyToOne(target),
        Ok(PortMapMode::Range1To1) => PortMapping::OneToOne(target),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid port mapping mode",
            ));
        }
    };
    expand_udp_ports(start..=end, mapping, port_limit)
}

fn checked_port(port: u32) -> io::Result<u16> {
    u16::try_from(port).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "port overflow"))
}
