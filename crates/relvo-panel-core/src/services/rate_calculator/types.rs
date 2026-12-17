//! Billing enum vocabulary for the rate calculator.
//!
//! The DTO enums in `dto::enums` match the stored database strings.
//! This module re-exports them under calculator-facing names and
//! adds string and protobuf conversions.

use std::fmt;
use std::str::FromStr;

use crate::dto::enums::{NodeBillingDirection, NodeGroupBillingDirection, NodeGroupMultiplierMode};

/// User-payload billing direction (`both_sum|max_inout|egress_only`).
pub type BillingDirection = NodeGroupBillingDirection;
/// Multiplier combination mode (`ingress_only|sum|product`).
///
/// Distinct from proto `MultiplierMode` (rate-curve selection), which
/// is not surfaced in REST and plays no part in billing arithmetic.
pub type MultiplierMode = NodeGroupMultiplierMode;

// Keep storage, Display and FromStr on the same wire vocabulary.
macro_rules! billing_enum {
    ($ty:ident, $($variant:ident => $value:literal),+ $(,)?) => {
        impl $ty {
            pub(crate) fn as_stored_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $value,)+
                }
            }

            pub(crate) fn parse_stored_str(text: &str) -> Option<Self> {
                match text {
                    $($value => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_stored_str())
            }
        }

        impl FromStr for $ty {
            type Err = super::CalcError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse_stored_str(s)
                    .ok_or_else(|| super::CalcError::UnknownEnumValue(s.to_owned()))
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = super::CalcError;

            fn try_from(s: &str) -> Result<Self, Self::Error> {
                s.parse()
            }
        }
    };
}

billing_enum!(
    NodeBillingDirection,
    NicTxOnly => "nic_tx_only",
    NicMaxRxTx => "nic_max_rx_tx",
    NicBidirRxPlusTx => "nic_bidir_rx_plus_tx",
);

billing_enum!(
    NodeGroupBillingDirection,
    BothSum => "both_sum",
    MaxInout => "max_inout",
    EgressOnly => "egress_only",
);

billing_enum!(
    NodeGroupMultiplierMode,
    IngressOnly => "ingress_only",
    Sum => "sum",
    Product => "product",
);

impl TryFrom<relvo_proto::v1::NodeBillingDirection> for NodeBillingDirection {
    type Error = super::CalcError;

    fn try_from(v: relvo_proto::v1::NodeBillingDirection) -> Result<Self, Self::Error> {
        match v {
            relvo_proto::v1::NodeBillingDirection::NicTxOnly => Ok(Self::NicTxOnly),
            relvo_proto::v1::NodeBillingDirection::NicMaxRxTx => Ok(Self::NicMaxRxTx),
            relvo_proto::v1::NodeBillingDirection::NicBidirRxPlusTx => Ok(Self::NicBidirRxPlusTx),
            unspecified @ relvo_proto::v1::NodeBillingDirection::Unspecified => Err(
                super::CalcError::UnknownEnumValue(format!("{unspecified:?}")),
            ),
        }
    }
}

impl From<NodeBillingDirection> for relvo_proto::v1::NodeBillingDirection {
    fn from(v: NodeBillingDirection) -> Self {
        match v {
            NodeBillingDirection::NicTxOnly => Self::NicTxOnly,
            NodeBillingDirection::NicMaxRxTx => Self::NicMaxRxTx,
            NodeBillingDirection::NicBidirRxPlusTx => Self::NicBidirRxPlusTx,
        }
    }
}
