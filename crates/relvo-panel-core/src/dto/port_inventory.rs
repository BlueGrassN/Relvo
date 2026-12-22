//! Availability of ordinary, unpinned port listeners in an ingress group.
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::enums::Protocol;

#[derive(Clone, Debug, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeGroupPortsQuery {
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_ip: Option<String>,
}

/// Inclusive interval. Adjacent ports are returned in one interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PortInterval {
    #[schema(minimum = 1, maximum = 65535)]
    pub start: u32,
    #[schema(minimum = 1, maximum = 65535)]
    pub end: u32,
}

/// Reservation snapshot for the whole group. Offline members keep their
/// allocations. This response never probes sockets or reserves a new port.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeGroupPortsResponse {
    pub group_id: Uuid,
    pub protocol: Protocol,
    pub listen_ip: String,
    pub members: u32,
    /// Members in drain or suspended by their node quota.
    pub maintenance: u32,
    /// Disconnected members, excluding maintenance.
    pub offline: u32,
    /// Intersection across all members, including standby members.
    pub pool: Vec<PortInterval>,
    /// Reserved by a member or its tunnel endpoint, clipped to the pool.
    pub reserved: Vec<PortInterval>,
    /// Conflicting listeners inside the pool, possibly also reserved.
    pub occupied: Vec<PortInterval>,
    /// Free for explicit selection at the requested IP and protocol.
    pub available: Vec<PortInterval>,
    /// Free for automatic allocation, excluding low and ephemeral ports.
    pub automatic: Vec<PortInterval>,
}
