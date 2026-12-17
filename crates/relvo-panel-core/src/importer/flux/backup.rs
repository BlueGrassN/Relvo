//! The FLVX 1.0 Go exporter writes `BackupData` directly to `backup.json`.
//! See docs/import-examples.md for the pinned serializers. A full backup
//! can include node secrets. Match the two selected sections strictly,
//! never deserialize users, nodes or configs, and never echo source data
//! in a diagnostic.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

use super::{
    CONTRACT_CHANGE_REQUEST, ImportContext, ImportFormat, ImportOutcome, ImportParseError,
};
use crate::importer::{
    ItemFailure, ItemResult, UnsupportedFormatImport, file_error,
    template::{
        self, Row, Rows,
        json::{self, Object},
    },
};

const FORMAT: ImportFormat = ImportFormat::Flux;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Backup {
    version: String,
    exported_at: i64,
    tunnels: Vec<Object<Tunnel>>,
    forwards: Vec<Object<Forward>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Tunnel {
    id: i64,
    #[serde(rename = "type")]
    mode: i64,
    status: i64,
    protocol: String,
    flow: i64,
    traffic_ratio: u64,
    #[serde(default)]
    relay_auth_mode: String,
    #[serde(default)]
    chain_tunnels: Vec<Object<Chain>>,
    #[serde(default)]
    ip_preference: String,
    // Published entry addresses are not per-forward bind addresses.
    #[serde(rename = "inIp", default)]
    _published: String,
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "createdTime", default)]
    _created: i64,
    #[serde(rename = "updatedTime", default)]
    _updated: i64,
    #[serde(rename = "inx", default)]
    _order: i64,
    #[serde(rename = "probeTargetHost", default)]
    _probe_host: String,
    #[serde(rename = "probeTargetPort", default)]
    _probe_port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Chain {
    id: i64,
    tunnel_id: i64,
    #[serde(rename = "chainType")]
    kind: String,
    node_id: i64,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    strategy: String,
    #[serde(default)]
    inx: i64,
    #[serde(default)]
    port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Forward {
    id: i64,
    name: String,
    tunnel_id: i64,
    remote_addr: String,
    strategy: String,
    status: i64,
    #[serde(rename = "forwardPorts")]
    ports: Option<Vec<Object<Port>>>,
    proxy_protocol: i64,
    #[serde(default)]
    proxy_protocol_receive: i64,
    #[serde(default)]
    proxy_protocol_send: i64,
    #[serde(default)]
    speed_id: i64,
    #[serde(default)]
    ip_speed_id: i64,
    #[serde(default)]
    ip_max_conn: i64,
    // The upstream exporter always emits these owner and bookkeeping
    // fields. The operator can remove them locally before preview.
    #[serde(rename = "userName", default)]
    _owner: String,
    #[serde(rename = "userId", default)]
    _owner_id: i64,
    #[serde(rename = "inFlow", default)]
    _in_flow: i64,
    #[serde(rename = "outFlow", default)]
    _out_flow: i64,
    #[serde(rename = "createdTime", default)]
    _created: i64,
    #[serde(rename = "updatedTime", default)]
    _updated: i64,
    #[serde(rename = "inx", default)]
    _order: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Port {
    node_id: i64,
    port: i64,
}

impl Tunnel {
    fn direct_entry(&self) -> Option<i64> {
        let [Object(entry)] = self.chain_tunnels.as_slice() else {
            return None;
        };
        // In direct mode "tls" is the default *relay* setting and
        // there is no relay hop. It does not denote inbound TLS.
        (self.mode == 1
            && self.status == 1
            && self.protocol == "tls"
            && matches!(self.flow, 1 | 2)
            && self.traffic_ratio == 1
            && matches!(self.relay_auth_mode.as_str(), "" | "legacy")
            && self.ip_preference.is_empty()
            && entry.id > 0
            && entry.node_id > 0
            && entry.tunnel_id == self.id
            && entry.kind == "1"
            && matches!(entry.protocol.as_str(), "" | "tls")
            && matches!(entry.strategy.as_str(), "" | "round" | "fifo" | "rand")
            && matches!(entry.inx, 0 | 1)
            && entry.port == 0)
            .then_some(entry.node_id)
    }
}

impl Forward {
    fn listener(&self, tunnels: &HashMap<i64, Option<i64>>) -> ItemResult<String> {
        if self.status != 1
            || !matches!(self.strategy.as_str(), "fifo" | "round" | "rand")
            || self.proxy_protocol != 0
            || self.proxy_protocol_receive != 0
            || self.proxy_protocol_send != 0
            || self.speed_id != 0
            || self.ip_speed_id != 0
            || self.ip_max_conn != 0
        {
            return Err(ItemFailure::new(
                "unsupported_policy",
                "an active direct rule without additional policies is required",
                "forwards",
            ));
        }
        let Some([Object(port)]) = self.ports.as_deref() else {
            return Err(ItemFailure::new(
                "invalid_listener",
                "exactly one assigned entry port is required",
                "forwardPorts",
            ));
        };
        if tunnels.get(&self.tunnel_id) != Some(&Some(port.node_id)) {
            return Err(ItemFailure::new(
                "unsupported_tunnel",
                "an active direct entry matching the assigned port is required",
                "tunnelId",
            ));
        }
        Ok(port.port.to_string())
    }

    fn row<'a>(&'a self, listen: &'a str) -> ItemResult<Row<'a>> {
        template::endpoint(&self.name, listen, &self.remote_addr)
    }
}

pub(super) fn parse(text: &str, ctx: &ImportContext) -> Result<ImportOutcome, ImportParseError> {
    let backup: Backup = json::decode(text, FORMAT, CONTRACT_CHANGE_REQUEST)?;
    if backup.version != "1.0"
        || backup.exported_at <= 0
        || backup.tunnels.is_empty()
        || backup.forwards.is_empty()
    {
        return Err(UnsupportedFormatImport::new(FORMAT, CONTRACT_CHANGE_REQUEST).into());
    }
    template::limit(FORMAT, backup.tunnels.len())?;
    template::limit(FORMAT, backup.forwards.len())?;
    let ambiguous = || {
        file_error(
            FORMAT,
            "invalid_source_id",
            "source identifiers must be positive and unique",
        )
    };
    let mut tunnels = HashMap::new();
    for Object(tunnel) in backup.tunnels {
        if tunnel.id <= 0 || tunnels.insert(tunnel.id, tunnel.direct_entry()).is_some() {
            return Err(ambiguous().into());
        }
    }
    let mut seen = HashSet::new();
    let mut rows = Rows::new(FORMAT, ctx);
    for Object(forward) in backup.forwards {
        if forward.id <= 0 || !seen.insert(forward.id) {
            return Err(ambiguous().into());
        }
        match forward.listener(&tunnels) {
            Ok(listen) => rows.push(forward.row(&listen))?,
            Err(error) => rows.push(Err(error))?,
        }
    }
    Ok(rows.finish(
        "FLVX direct routes use the selected protocol and placement. References are generated. Source owners, published addresses, traffic accounting and probes are not transferred. Verify bind addresses, connection limits and access policies separately.",
    ))
}
