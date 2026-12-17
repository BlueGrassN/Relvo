//! Aurora admin panel, explicit single-port GraphQL query only.
//! The pinned query and upstream SOCAT implementation are documented in
//! docs/import-examples.md. Never accept a database dump or a response
//! with other selections, users, credentials, GraphQL errors or aliases.

use serde::Deserialize;

use super::{
    ImportContext, ImportFormat, ImportOutcome, ImportParseError, ItemFailure, ItemResult,
    parse_port,
    template::{
        self, Row, Rows,
        json::{self, Object},
    },
};
use crate::dto::Protocol;

const FORMAT: ImportFormat = ImportFormat::Aurora;

/// A response outside the verified field selection needs further evidence.
pub const CONTRACT_CHANGE_REQUEST: &str = "CCR-M3-W1-05-AURORA: only a single Aurora GraphQL port response with the documented fields and an active direct SOCAT rule is supported";

/// GraphQL responses are ambiguous without explicit source selection.
#[must_use]
pub const fn detect(_bytes: &[u8]) -> bool {
    false
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    data: Object<Selection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    port: Object<Port>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Port {
    id: i64,
    server_id: i64,
    num: i64,
    // A nullable field in a required GraphQL selection. Missing would
    // hide a possible external port translation.
    #[serde(deserialize_with = "Option::deserialize")]
    external_num: Option<i64>,
    is_active: bool,
    config: Object<Limits>,
    forward_rule: Object<Rule>,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Limits {
    egress_limit: Option<i64>,
    ingress_limit: Option<i64>,
    valid_until: Option<i64>,
    due_action: Option<i64>,
    quota: Option<i64>,
    quota_action: Option<i64>,
}

impl Limits {
    fn is_unrestricted(&self) -> bool {
        self.egress_limit.is_none()
            && self.ingress_limit.is_none()
            && self.valid_until.is_none()
            && self.quota.is_none()
            && self.due_action.unwrap_or_default() == 0
            && self.quota_action.unwrap_or_default() == 0
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Rule {
    id: i64,
    port_id: i64,
    is_active: bool,
    method: String,
    config: Object<Config>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(rename = "type")]
    protocol: String,
    remote_address: String,
    remote_port: i64,
    remote_ip: Option<String>,
}

impl Port {
    fn route_protocol(&self) -> ItemResult<Protocol> {
        let Object(rule) = &self.forward_rule;
        if self.id <= 0
            || self.server_id <= 0
            || rule.id <= 0
            || rule.port_id != self.id
            || self.external_num.is_some_and(|port| port != self.num)
        {
            return Err(ItemFailure::new(
                "invalid_listener",
                "a matching untranslated port is required",
                "port",
            ));
        }
        if !self.is_active
            || !rule.is_active
            || !self.config.0.is_unrestricted()
            || rule.method != "SOCAT"
            || rule.config.0.remote_ip.is_some()
        {
            return Err(ItemFailure::new(
                "unsupported_policy",
                "an active unrestricted SOCAT rule is required",
                "forwardRule",
            ));
        }
        match rule.config.0.protocol.as_str() {
            "TCP" => Ok(Protocol::Tcp),
            "UDP" => Ok(Protocol::Udp),
            "ALL" => Ok(Protocol::TcpUdp),
            _ => Err(ItemFailure::new(
                "unsupported_protocol",
                "unsupported source protocol",
                "type",
            )),
        }
    }
}

/// Parse the documented port selection. SOCAT controls the protocol,
/// while placement and the private-address ceiling come from the caller.
pub fn parse(bytes: &[u8], ctx: &ImportContext) -> Result<ImportOutcome, ImportParseError> {
    let text = template::document(bytes, FORMAT)?;
    let response: Response = json::decode(text, FORMAT, CONTRACT_CHANGE_REQUEST)?;
    let Object(port) = response.data.0.port;
    let mut placement = *ctx;
    let protocol = port.route_protocol();
    if let Ok(value) = protocol {
        placement.default_protocol = value;
    }
    let mut rows = Rows::new(FORMAT, &placement);
    let name = format!("Aurora {}", port.num);
    let listen = port.num.to_string();
    let config = port.forward_rule.0.config.0;
    rows.push(protocol.and_then(|_| {
        Ok(Row {
            name: &name,
            listen: &listen,
            host: config.remote_address,
            target_port: parse_port(&config.remote_port.to_string())?,
        })
    }))?;
    Ok(rows.finish(
        "Aurora direct routes keep the SOCAT protocol and use the selected placement. Names and references are generated. Verify bind addresses and server access policies separately.",
    ))
}
