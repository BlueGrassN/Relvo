//! ER stored-string <-> DTO enum mappings for node/group fields.
//! Unknown stored values surface as a redacted internal error (the
//! row is corrupt); they are never leaked back as validation text.

use crate::dto::{
    NodeBillingDirection, NodeGroupBillingDirection, NodeGroupMultiplierMode, NodeGroupRole,
    NodeOrigin, NodeStatus, OverLimitAction,
};
use crate::error::ApiError;

// Define both directions together so the persisted values always round-trip.
macro_rules! stored_enum {
    ($ty:ident, $label:literal, $write:ident, $read:ident;
        $($variant:ident => $value:literal),+ $(,)?
    ) => {
        #[must_use]
        pub fn $write(value: $ty) -> &'static str {
            match value {
                $($ty::$variant => $value,)+
            }
        }

        pub fn $read(text: &str) -> Result<$ty, ApiError> {
            match text {
                $($value => Ok($ty::$variant),)+
                _ => Err(ApiError::internal(concat!("stored ", $label, " value is invalid"))),
            }
        }
    };
}

stored_enum!(
    NodeStatus, "node status",
    status_to_str, status_from_str;
    Online => "online",
    Offline => "offline",
    Drain => "drain",
    PausedQuota => "paused_quota",
);

stored_enum!(
    NodeOrigin, "node origin",
    origin_to_str, origin_from_str;
    Local => "local",
    Peer => "peer",
);

stored_enum!(
    OverLimitAction, "over-limit action",
    over_limit_action_to_str, over_limit_action_from_str;
    Alert => "alert",
    NoNew => "no_new",
    Drain => "drain",
    Pause => "pause",
);

stored_enum!(
    NodeGroupRole, "node group role",
    group_role_to_str, group_role_from_str;
    Ingress => "ingress",
    Egress => "egress",
    Relay => "relay",
    Hybrid => "hybrid",
);

#[must_use]
pub fn billing_direction_to_str(value: NodeBillingDirection) -> &'static str {
    value.as_stored_str()
}

pub fn billing_direction_from_str(text: &str) -> Result<NodeBillingDirection, ApiError> {
    NodeBillingDirection::parse_stored_str(text)
        .ok_or_else(|| ApiError::internal("stored node billing direction value is invalid"))
}

#[must_use]
pub fn group_billing_direction_to_str(value: NodeGroupBillingDirection) -> &'static str {
    value.as_stored_str()
}

pub fn group_billing_direction_from_str(text: &str) -> Result<NodeGroupBillingDirection, ApiError> {
    NodeGroupBillingDirection::parse_stored_str(text)
        .ok_or_else(|| ApiError::internal("stored node group billing direction value is invalid"))
}

#[must_use]
pub fn group_multiplier_mode_to_str(value: NodeGroupMultiplierMode) -> &'static str {
    value.as_stored_str()
}

pub fn group_multiplier_mode_from_str(text: &str) -> Result<NodeGroupMultiplierMode, ApiError> {
    NodeGroupMultiplierMode::parse_stored_str(text)
        .ok_or_else(|| ApiError::internal("stored node group multiplier mode value is invalid"))
}
