#![forbid(unsafe_code)]
//! Local configuration gate shared by the Panel and Agent. Stage A has no
//! public runtime configuration: only the existing private config can leave
//! this parser. It performs no I/O and never interprets a path as evidence.

mod endpoint;

use serde::Deserialize;
use toml::de::{DeTable, Deserializer, ValueDeserializer};

/// Safe to show on the startup/enrollment CLI; never contains input text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicControlError {
    InvalidSection,
    DisabledWithDetails,
    InvalidEndpoint,
    PrivateEndpointCollision,
    MissingPanelIdentity,
    MissingRevocationBaseline,
    ConflictingRecords,
    Unavailable,
}

impl PublicControlError {
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidSection => {
                "invalid public_control configuration: an explicit enabled switch and recognized fields are required"
            }
            Self::DisabledWithDetails => {
                "disabled public_control must not contain endpoint or trust settings"
            }
            Self::InvalidEndpoint => {
                "public_control requires one explicit canonical wss endpoint with a dedicated path"
            }
            Self::PrivateEndpointCollision => {
                "public_control cannot use a private control path or an ambiguous private endpoint"
            }
            Self::MissingPanelIdentity => {
                "public_control requires a local panel_identity_file reference"
            }
            Self::MissingRevocationBaseline => {
                "public_control requires a local revocation_baseline_file reference"
            }
            Self::ConflictingRecords => {
                "public_control identity and revocation records must be distinct"
            }
            Self::Unavailable => {
                "public control is not available in this build; panel identity and authoritative revocation state have not been verified"
            }
        }
    }
}

impl std::fmt::Display for PublicControlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for PublicControlError {}

/// Invalid input is never echoed (including malformed TOML with inline secrets).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoadError {
    InvalidToml,
    PublicControl(PublicControlError),
}

/// These are *unverified declarations*, deliberately not an identity, a CRL,
/// or connection parameters that can be given to a dialer/listener.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    enabled: bool,
    endpoint: Option<String>,
    panel_identity_file: Option<String>,
    revocation_baseline_file: Option<String>,
}

impl Request {
    fn has_details(&self) -> bool {
        self.endpoint.is_some()
            || self.panel_identity_file.is_some()
            || self.revocation_baseline_file.is_some()
    }

    // No success arm. Even complete, noncolliding declarations cannot prove
    // provenance, credential roles, baseline freshness or route isolation.
    fn rejection(&self, document: &DeTable<'_>) -> PublicControlError {
        let Some(public) = self.endpoint.as_deref().and_then(endpoint::parse) else {
            return PublicControlError::InvalidEndpoint;
        };
        if endpoint::private_endpoint_conflict(&public, document) {
            return PublicControlError::PrivateEndpointCollision;
        }
        let Some(identity) = local_record(self.panel_identity_file.as_deref()) else {
            return PublicControlError::MissingPanelIdentity;
        };
        let Some(revocation) = local_record(self.revocation_baseline_file.as_deref()) else {
            return PublicControlError::MissingRevocationBaseline;
        };
        if identity == revocation {
            return PublicControlError::ConflictingRecords;
        }
        PublicControlError::Unavailable
    }
}

// A lexical local file reference only. Do not resolve, open, or canonicalize
// on disk. Distinct strings are NOT proof of two distinct or authentic files.
fn local_record(value: Option<&str>) -> Option<&str> {
    let raw = value?;
    let name = raw.strip_prefix('/').unwrap_or(raw);
    (raw.len() <= 4096
        && raw.trim() == raw
        && !raw.contains([':', '\\'])
        && !raw.chars().any(char::is_control)
        && name.split('/').all(|part| !matches!(part, "" | "." | "..")))
    .then_some(raw)
}

/// Decode a bounded local TOML document into the unchanged private runtime
/// type. Production file loaders enforce their size limits before entering here.
/// Inspect the original TOML parse tree before deserializing the rest; this
/// neither reparses secrets nor relies on the private schema rejecting a key.
pub fn private_config<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, LoadError> {
    let mut doc = DeTable::parse(text).map_err(|_| LoadError::InvalidToml)?;
    if let Some(value) = doc.get_mut().remove("public_control") {
        if !value.get_ref().is_table() {
            return Err(LoadError::PublicControl(PublicControlError::InvalidSection));
        }
        let request = Request::deserialize(ValueDeserializer::from(value))
            .map_err(|_| LoadError::PublicControl(PublicControlError::InvalidSection))?;
        if request.enabled {
            return Err(LoadError::PublicControl(request.rejection(doc.get_ref())));
        }
        if request.has_details() {
            return Err(LoadError::PublicControl(
                PublicControlError::DisabledWithDetails,
            ));
        }
    }
    T::deserialize(Deserializer::from(doc)).map_err(|_| LoadError::InvalidToml)
}
