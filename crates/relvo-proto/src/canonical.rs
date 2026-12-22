//! Canonical re-encoding for `snapshot_hash` (`docs/protocol.md` §4.1.6).
//!
//! The hash is never taken over raw protobuf wire bytes (map iteration order
//! and packed-repeated choices are nondeterministic there). It is recomputed
//! from the decoded message values:
//!
//! ```text
//! domain        = ASCII("relvo-v1|snapshot|") || u32be(len(epoch_utf8))
//!                 || epoch_utf8 || ASCII("|") || ASCII(kind) || ASCII("\n")
//! snapshot_hash = SHA256(domain || canonical)
//! ```
//!
//! `kind` is `"delta"` for [`SignedDeltaBatch`] and `"full"` for
//! [`FullSnapshot`]. Every encoded field is written as
//! `u32be(field_number) || value`, with all length prefixes `u32be`:
//! bool = 1 byte, enum/int32/uint32 = 4-byte BE (signed = i32 bits),
//! int64/uint64 = 8-byte BE, string/bytes = `u32be(len) || bytes`,
//! nested message = `u32be(len(canonical)) || canonical`.
//! Implicit-presence fields equal to their proto3 default are omitted;
//! `optional` fields and oneof members retain presence even at default values;
//! a present singular message is encoded even when its canonical form is
//! empty. Repeated fields are `u32be(count) || concat(values)` in wire
//! order, except `required_extensions`, which is sorted + deduplicated
//! first. Maps are `u32be(count)` then entries sorted by key UTF-8 bytes.
//! Top-level fields 5/6/7 (`snapshot_hash`, `panel_signature`,
//! `issued_at_unix`) are always excluded.

use std::collections::HashMap;

use crate::v1::{
    EgressRulePolicy, FullSnapshot, GuardPolicy, HopSpec, RateLimitSpec, RuleDeltaOp, RuleSpec,
    SignedDeltaBatch, TargetSpec,
};

fn len_u32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

fn put_len(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&len_u32(bytes.len()).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn field_u32(out: &mut Vec<u8>, number: u32, value: u32) {
    if value != 0 {
        out.extend_from_slice(&number.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn field_i32(out: &mut Vec<u8>, number: u32, value: i32) {
    if value != 0 {
        out.extend_from_slice(&number.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn field_u64(out: &mut Vec<u8>, number: u32, value: u64) {
    if value != 0 {
        out.extend_from_slice(&number.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn field_bool(out: &mut Vec<u8>, number: u32, value: bool) {
    if value {
        out.extend_from_slice(&number.to_be_bytes());
        out.push(1);
    }
}

fn field_str(out: &mut Vec<u8>, number: u32, value: &str) {
    field_bytes(out, number, value.as_bytes());
}

fn field_bytes(out: &mut Vec<u8>, number: u32, value: &[u8]) {
    if !value.is_empty() {
        out.extend_from_slice(&number.to_be_bytes());
        put_len(out, value);
    }
}

fn field_msg(out: &mut Vec<u8>, number: u32, canonical: &[u8]) {
    out.extend_from_slice(&number.to_be_bytes());
    put_len(out, canonical);
}

fn repeated_str(out: &mut Vec<u8>, number: u32, values: &[String]) {
    if values.is_empty() {
        return;
    }
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(&len_u32(values.len()).to_be_bytes());
    for value in values {
        put_len(out, value.as_bytes());
    }
}

fn repeated_msg<T>(out: &mut Vec<u8>, number: u32, items: &[T], encode: impl Fn(&T) -> Vec<u8>) {
    if items.is_empty() {
        return;
    }
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(&len_u32(items.len()).to_be_bytes());
    for item in items {
        put_len(out, &encode(item));
    }
}

fn field_required_extensions(out: &mut Vec<u8>, values: &[String]) {
    if values.is_empty() {
        return;
    }
    let mut sorted: Vec<&String> = values.iter().collect();
    sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    sorted.dedup();
    out.extend_from_slice(&8_u32.to_be_bytes());
    out.extend_from_slice(&len_u32(sorted.len()).to_be_bytes());
    for value in sorted {
        put_len(out, value.as_bytes());
    }
}

fn map_bytes_field(out: &mut Vec<u8>, number: u32, map: &HashMap<String, Vec<u8>>) {
    if map.is_empty() {
        return;
    }
    // Prost maps are unordered HashMaps; canonical order is key UTF-8 bytes.
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(&len_u32(map.len()).to_be_bytes());
    for key in keys {
        put_len(out, key.as_bytes());
        put_len(out, &map[key]);
    }
}

fn canonical_hop(hop: &HopSpec) -> Vec<u8> {
    let mut out = Vec::new();
    field_u32(&mut out, 1, hop.hop_index);
    field_str(&mut out, 2, &hop.node_id);
    field_str(&mut out, 3, &hop.scheme);
    field_str(&mut out, 4, &hop.endpoint);
    field_str(&mut out, 5, &hop.via_endpoint);
    field_str(&mut out, 6, &hop.server_name);
    field_str(&mut out, 7, &hop.pinned_spki_sha256);
    field_bytes(&mut out, 8, &hop.tunnel_credential);
    field_i32(&mut out, 9, hop.origin);
    if let Some(grant_id) = &hop.grant_id {
        out.extend_from_slice(&10_u32.to_be_bytes());
        put_len(&mut out, grant_id.as_bytes());
    }
    if let Some(proof) = &hop.proof {
        out.extend_from_slice(&11_u32.to_be_bytes());
        put_len(&mut out, proof);
    }
    map_bytes_field(&mut out, 200, &hop.pro_extensions);
    out
}

fn canonical_tunnel_assignment(a: &crate::v1::TunnelAssignment) -> Vec<u8> {
    let mut out = Vec::new();
    field_str(&mut out, 1, &a.recipient_node_id);
    field_i32(&mut out, 2, a.role);
    if let Some(index) = a.hop_index {
        // Optional presence matters, especially for the first hop (zero).
        out.extend_from_slice(&3_u32.to_be_bytes());
        out.extend_from_slice(&index.to_be_bytes());
    }
    // Unlike required_extensions this is a signed array, NOT a set codec.
    // Invalid ordering/duplicates are rejected by the assignment validator.
    repeated_str(&mut out, 4, &a.predecessor_node_ids);
    out
}

fn canonical_target(target: &TargetSpec) -> Vec<u8> {
    let mut out = Vec::new();
    field_str(&mut out, 1, &target.host);
    field_u32(&mut out, 2, target.port);
    field_u32(&mut out, 3, target.weight);
    field_i32(&mut out, 4, target.dns_policy);
    field_bool(&mut out, 5, target.allow_private_lan);
    out
}

fn canonical_guard(guard: &GuardPolicy) -> Vec<u8> {
    let mut out = Vec::new();
    field_bool(&mut out, 1, guard.block_port_25);
    field_bool(&mut out, 2, guard.block_ssrf_private);
    repeated_str(&mut out, 3, &guard.src_allow_cidrs);
    repeated_str(&mut out, 4, &guard.src_deny_cidrs);
    field_bool(&mut out, 5, guard.require_tls);
    field_bool(&mut out, 6, guard.block_plain_http);
    field_u32(&mut out, 7, guard.peek_timeout_ms);
    field_u32(&mut out, 8, guard.max_concurrent_conns);
    field_u32(&mut out, 9, guard.max_concurrent_per_ip);
    repeated_str(&mut out, 10, &guard.sni_whitelist);
    repeated_str(&mut out, 11, &guard.sni_blacklist);
    field_bool(&mut out, 12, guard.block_http_bittorrent);
    field_bool(&mut out, 13, guard.reject_empty_sni);
    field_bool(&mut out, 14, guard.allow_http_websocket);
    map_bytes_field(&mut out, 200, &guard.pro_extensions);
    out
}

fn canonical_rate(rate: &RateLimitSpec) -> Vec<u8> {
    let mut out = Vec::new();
    field_u64(&mut out, 2, rate.burst_bytes);
    field_u32(&mut out, 3, rate.max_conns);
    field_u64(&mut out, 4, rate.upload_bytes_per_sec);
    field_u64(&mut out, 5, rate.download_bytes_per_sec);
    field_u64(&mut out, 6, rate.user_upload_bytes_per_sec);
    field_u64(&mut out, 7, rate.user_download_bytes_per_sec);
    map_bytes_field(&mut out, 200, &rate.pro_extensions);
    out
}

/// Canonical bytes of one [`RuleSpec`] (also used for delta diffing).
#[must_use]
pub fn canonical_rule(rule: &RuleSpec) -> Vec<u8> {
    let mut out = Vec::new();
    field_str(&mut out, 1, &rule.rule_id);
    field_str(&mut out, 2, &rule.user_id);
    field_u64(&mut out, 3, rule.version);
    field_i32(&mut out, 4, rule.lifecycle_state);
    field_i32(&mut out, 5, rule.protocol);
    field_str(&mut out, 6, &rule.listen_addr);
    field_u32(&mut out, 7, rule.listen_port_start);
    field_u32(&mut out, 8, rule.listen_port_end);
    field_i32(&mut out, 9, rule.port_map_mode);
    field_i32(&mut out, 10, rule.matcher_type);
    field_str(&mut out, 11, &rule.match_sni);
    field_i32(&mut out, 12, rule.inbound_proxy_proto);
    field_i32(&mut out, 13, rule.outbound_proxy_proto);
    repeated_str(&mut out, 14, &rule.trusted_proxies);
    field_i32(&mut out, 15, rule.tunnel_direction);
    repeated_msg(&mut out, 16, &rule.hops, canonical_hop);
    repeated_msg(&mut out, 17, &rule.targets, canonical_target);
    if let Some(guard) = &rule.guard {
        field_msg(&mut out, 18, &canonical_guard(guard));
    }
    if let Some(rate) = &rule.rate_limit {
        field_msg(&mut out, 19, &canonical_rate(rate));
    }
    field_i32(&mut out, 20, rule.cutoff_mode);
    field_u32(&mut out, 21, rule.udp_idle_timeout_secs);
    field_u32(&mut out, 22, rule.tcp_idle_timeout_secs);
    if let Some(assignment) = &rule.tunnel_assignment {
        field_msg(&mut out, 23, &canonical_tunnel_assignment(assignment));
    }
    map_bytes_field(&mut out, 200, &rule.pro_extensions);
    out
}

/// Canonical bytes of one [`EgressRulePolicy`] (also used for diffing).
#[must_use]
pub fn canonical_egress(egress: &EgressRulePolicy) -> Vec<u8> {
    let mut out = Vec::new();
    field_str(&mut out, 1, &egress.rule_id);
    field_u64(&mut out, 2, egress.version);
    field_i32(&mut out, 3, egress.lifecycle_state);
    if let Some(guard) = &egress.guard {
        field_msg(&mut out, 4, &canonical_guard(guard));
    }
    if let Some(rate) = &egress.rate_limit {
        field_msg(&mut out, 5, &canonical_rate(rate));
    }
    field_i32(&mut out, 6, egress.default_dns_policy);
    field_i32(&mut out, 7, egress.outbound_proxy_proto);
    if let Some(bind_ip) = &egress.egress_bind_ip {
        out.extend_from_slice(&8_u32.to_be_bytes());
        put_len(&mut out, bind_ip.as_bytes());
    }
    map_bytes_field(&mut out, 200, &egress.pro_extensions);
    out
}

fn canonical_op(op: &RuleDeltaOp) -> Vec<u8> {
    use crate::v1::rule_delta_op::Op;
    let mut out = Vec::new();
    match &op.op {
        Some(Op::Rule(rule)) => field_msg(&mut out, 3, &canonical_rule(rule)),
        Some(Op::EgressPolicy(egress)) => field_msg(&mut out, 4, &canonical_egress(egress)),
        // Like nested messages, selected strings always include their tag and length.
        Some(Op::DeleteRule(id)) => field_msg(&mut out, 5, id.as_bytes()),
        Some(Op::DeleteEgress(id)) => field_msg(&mut out, 6, id.as_bytes()),
        None => {}
    }
    out
}

/// Canonical encoding of a [`SignedDeltaBatch`] (fields 1,2,3,4,8,9).
#[must_use]
pub fn canonical_delta(batch: &SignedDeltaBatch) -> Vec<u8> {
    let mut out = Vec::new();
    field_str(&mut out, 1, &batch.cluster_epoch);
    field_u64(&mut out, 2, batch.base_version);
    field_u64(&mut out, 3, batch.target_version);
    repeated_msg(&mut out, 4, &batch.ops, canonical_op);
    field_required_extensions(&mut out, &batch.required_extensions);
    field_bool(&mut out, 9, batch.advance_row_versions);
    out
}

/// Canonical encoding of a [`FullSnapshot`] (fields 1,2,3,4,8).
#[must_use]
pub fn canonical_full(full: &FullSnapshot) -> Vec<u8> {
    let mut out = Vec::new();
    field_str(&mut out, 1, &full.cluster_epoch);
    field_u64(&mut out, 2, full.config_version);
    repeated_msg(&mut out, 3, &full.rules, canonical_rule);
    repeated_msg(&mut out, 4, &full.egress_policies, canonical_egress);
    field_required_extensions(&mut out, &full.required_extensions);
    out
}

/// Domain prefix for the canonical bytes of a "delta" or "full" snapshot.
#[must_use]
pub fn snapshot_domain(cluster_epoch: &str, kind: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + cluster_epoch.len() + kind.len());
    out.extend_from_slice(b"relvo-v1|snapshot|");
    out.extend_from_slice(&len_u32(cluster_epoch.len()).to_be_bytes());
    out.extend_from_slice(cluster_epoch.as_bytes());
    out.push(b'|');
    out.extend_from_slice(kind.as_bytes());
    out.push(b'\n');
    out
}
