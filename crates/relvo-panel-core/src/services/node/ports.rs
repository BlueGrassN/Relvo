//! Port-pool grammar and range arithmetic (pure, no DB).
//!
//! # Grammar (documented contract)
//!
//! A port spec is a comma-separated list of items; whitespace around
//! items and around `-` is ignored:
//!
//! ```text
//! spec  := "" | item ("," item)*
//! item  := port | port "-" port
//! port  := decimal integer in 1..=65535 (no sign, no leading `+`)
//! ```
//!
//! Rules: no empty items, `start <= end`, bounds in `1..=65535`
//! (mirroring core `parse_ephemeral_port_range`). Parsing
//! canonicalizes (sorted, merged; single ports print without `-`).
//! `reserved_ports` is a blacklist: effective = pool − reserved.
//! Explicit pools may overlap ephemeral, but auto-assignment
//! (`first_available`) always subtracts the ephemeral range.
//!
//! Budget: a spec is at most [`MAX_PORT_SPEC_BYTES`] bytes and
//! [`MAX_PORT_SPEC_ITEMS`] comma items (generous for any legitimate
//! pool, hostile specs rejected before canonicalization).
//!
//! Error mapping: malformed/oversized grammar -> `ValidationFailed`;
//! specific port outside the effective pool -> `Conflict`; no free
//! port left -> `QuotaExceeded`.

use std::ops::RangeInclusive;

use crate::error::{ApiError, ErrorCode};

/// Default pool when `port_pool_spec` is empty (avoids ephemeral).
pub const DEFAULT_PORT_POOL: RangeInclusive<u16> = 20_000..=32_767;
/// Linux default ephemeral range fallback (panel-host `/proc` is a
/// heuristic only; helpers take the range explicitly).
pub const DEFAULT_EPHEMERAL_RANGE: RangeInclusive<u16> = 32_768..=60_999;
/// Parse budget: maximum spec size in bytes (checked before parsing).
pub const MAX_PORT_SPEC_BYTES: usize = 64 * 1024;
/// Parse budget: maximum comma-separated items in one spec.
pub const MAX_PORT_SPEC_ITEMS: usize = 4096;
pub const MIN_PORT: u16 = 1;
pub const MAX_PORT: u16 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    #[must_use]
    pub fn new(start: u16, end: u16) -> Self {
        Self { start, end }
    }

    #[must_use]
    pub fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    #[must_use]
    pub fn width(self) -> u64 {
        u64::from(self.end - self.start) + 1
    }

    #[must_use]
    pub fn contains_port(self, port: u16) -> bool {
        self.start <= port && port <= self.end
    }

    #[must_use]
    pub fn as_range(self) -> RangeInclusive<u16> {
        self.start..=self.end
    }
}

fn validation_error(field: &str, message: impl Into<String>) -> ApiError {
    let mut err = ApiError::new(ErrorCode::ValidationFailed, message.into());
    err.params.insert("field".to_string(), field.to_string());
    err
}

fn parse_port(text: &str, field: &str) -> Result<u16, ApiError> {
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(validation_error(
            field,
            format!("invalid port `{trimmed}` in {field}"),
        ));
    }
    let value: u32 = trimmed
        .parse()
        .map_err(|_| validation_error(field, format!("invalid port `{trimmed}` in {field}")))?;
    if value < u32::from(MIN_PORT) || value > u32::from(MAX_PORT) {
        return Err(validation_error(
            field,
            format!("port {value} out of range 1..=65535 in {field}"),
        ));
    }
    u16::try_from(value).map_err(|_| {
        validation_error(
            field,
            format!("port {value} out of range 1..=65535 in {field}"),
        )
    })
}

/// Parse a port spec into canonical (sorted, merged) ranges.
pub fn parse_port_spec(spec: &str, field: &str) -> Result<Vec<PortRange>, ApiError> {
    if spec.len() > MAX_PORT_SPEC_BYTES {
        return Err(validation_error(
            field,
            format!("{field} exceeds {MAX_PORT_SPEC_BYTES} byte budget"),
        ));
    }
    if spec.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut ranges = Vec::new();
    for item in spec.split(',') {
        if ranges.len() >= MAX_PORT_SPEC_ITEMS {
            return Err(validation_error(
                field,
                format!("{field} exceeds {MAX_PORT_SPEC_ITEMS} item budget"),
            ));
        }
        let item = item.trim();
        if item.is_empty() {
            return Err(validation_error(field, format!("empty item in {field}")));
        }
        let mut parts = item.split('-');
        let first = parts.next().unwrap_or_default();
        match (parts.next(), parts.next()) {
            (None, _) => ranges.push(PortRange::single(parse_port(first, field)?)),
            (Some(second), None) => {
                let start = parse_port(first, field)?;
                let end = parse_port(second, field)?;
                if start > end {
                    return Err(validation_error(
                        field,
                        format!("range start {start} exceeds end {end} in {field}"),
                    ));
                }
                ranges.push(PortRange::new(start, end));
            }
            _ => {
                return Err(validation_error(
                    field,
                    format!("invalid range `{item}` in {field}"),
                ));
            }
        }
    }
    Ok(canonicalize(ranges))
}

/// Sort and merge overlapping/adjacent ranges.
#[must_use]
pub fn canonicalize(mut ranges: Vec<PortRange>) -> Vec<PortRange> {
    ranges.retain(|r| r.start <= r.end);
    ranges.sort_unstable();
    let mut out: Vec<PortRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match out.last_mut() {
            Some(last) if u32::from(range.start) <= u32::from(last.end) + 1 => {
                last.end = last.end.max(range.end);
            }
            _ => out.push(range),
        }
    }
    out
}

/// Format canonical ranges back to spec form (`a-b,c`).
#[must_use]
pub fn format_port_spec(ranges: &[PortRange]) -> String {
    ranges
        .iter()
        .map(|r| {
            if r.start == r.end {
                r.start.to_string()
            } else {
                format!("{}-{}", r.start, r.end)
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// `base - subtract` over canonical ranges (inputs are canonicalized).
#[must_use]
pub fn subtract_ranges(base: &[PortRange], subtract: &[PortRange]) -> Vec<PortRange> {
    // Linear two-pointer sweep over canonical inputs: each cut is
    // visited once, and a cut spanning several base ranges is
    // rescanned only while it overlaps the current base range.
    let base = canonicalize(base.to_vec());
    let sub = canonicalize(subtract.to_vec());
    let mut out = Vec::new();
    let mut first_cut = 0usize;
    for range in &base {
        let mut cursor = u32::from(range.start);
        let end = u32::from(range.end);
        while first_cut < sub.len() && u32::from(sub[first_cut].end) < cursor {
            first_cut += 1;
        }
        let mut cut_idx = first_cut;
        while cut_idx < sub.len() && u32::from(sub[cut_idx].start) <= end {
            let cut = sub[cut_idx];
            if u32::from(cut.start) > cursor {
                let seg_end = (u32::from(cut.start) - 1).min(end);
                if cursor <= seg_end {
                    out.push(PortRange::new(
                        u16::try_from(cursor).unwrap_or(u16::MIN),
                        u16::try_from(seg_end).unwrap_or(u16::MAX),
                    ));
                }
            }
            cursor = cursor.max(u32::from(cut.end) + 1);
            if cursor > end {
                break;
            }
            cut_idx += 1;
        }
        if cursor <= end {
            out.push(PortRange::new(
                u16::try_from(cursor).unwrap_or(u16::MIN),
                range.end,
            ));
        }
    }
    canonicalize(out)
}

/// Intersection of two range sets.
#[must_use]
pub fn intersect_ranges(left: &[PortRange], right: &[PortRange]) -> Vec<PortRange> {
    let left = canonicalize(left.to_vec());
    let right = canonicalize(right.to_vec());
    let mut out = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < left.len() && j < right.len() {
        let start = left[i].start.max(right[j].start);
        let end = left[i].end.min(right[j].end);
        if start <= end {
            out.push(PortRange::new(start, end));
        }
        if left[i].end < right[j].end {
            i += 1;
        } else {
            j += 1;
        }
    }
    canonicalize(out)
}

/// Intersection across many range sets; empty input yields empty.
#[must_use]
pub fn intersect_many(sets: &[Vec<PortRange>]) -> Vec<PortRange> {
    let mut iter = sets.iter();
    let Some(first) = iter.next() else {
        return Vec::new();
    };
    let mut acc = canonicalize(first.clone());
    for set in iter {
        if acc.is_empty() {
            break;
        }
        acc = intersect_ranges(&acc, set);
    }
    acc
}

/// Parse both specs and return the effective pool (`pool - reserved`).
pub fn effective_pool(pool_spec: &str, reserved_spec: &str) -> Result<Vec<PortRange>, ApiError> {
    let pool = parse_port_spec(pool_spec, "port_pool_spec")?;
    let reserved = parse_port_spec(reserved_spec, "reserved_ports")?;
    Ok(subtract_ranges(&pool, &reserved))
}

/// Effective pool with the empty-pool default applied.
pub fn effective_pool_or_default(
    pool_spec: &str,
    reserved_spec: &str,
) -> Result<Vec<PortRange>, ApiError> {
    if pool_spec.trim().is_empty() {
        let reserved = parse_port_spec(reserved_spec, "reserved_ports")?;
        return Ok(subtract_ranges(
            &[PortRange::new(
                *DEFAULT_PORT_POOL.start(),
                *DEFAULT_PORT_POOL.end(),
            )],
            &reserved,
        ));
    }
    effective_pool(pool_spec, reserved_spec)
}

/// First port in `ranges` that is not inside `ephemeral`.
#[must_use]
pub fn first_available(ranges: &[PortRange], ephemeral: &RangeInclusive<u16>) -> Option<u16> {
    let cut = if ephemeral.is_empty() {
        Vec::new()
    } else {
        vec![PortRange::new(*ephemeral.start(), *ephemeral.end())]
    };
    subtract_ranges(ranges, &cut)
        .first()
        .map(|range| range.start)
}

/// Host ephemeral range via the core parser, Linux-default fallback.
#[must_use]
pub fn system_ephemeral_range() -> RangeInclusive<u16> {
    match relvo_core::sockopt::read_ephemeral_port_range() {
        Ok(range) => range,
        Err(_) => DEFAULT_EPHEMERAL_RANGE,
    }
}

/// Reject a specific port that lies outside the effective pool.
pub fn ensure_port_available(
    pool_spec: &str,
    reserved_spec: &str,
    port: u16,
) -> Result<(), ApiError> {
    let pool = effective_pool_or_default(pool_spec, reserved_spec)?;
    if pool.iter().any(|range| range.contains_port(port)) {
        Ok(())
    } else {
        let mut err = ApiError::new(
            ErrorCode::Conflict,
            format!("port {port} is not in the effective port pool"),
        );
        err.params.insert("port".to_string(), port.to_string());
        err.params
            .insert("reason".to_string(), "port_conflict".to_string());
        Err(err)
    }
}

/// Error used when no port can be allocated (`QuotaExceeded`, 402).
#[must_use]
pub fn pool_exhausted_error(context: &str) -> ApiError {
    let mut err = ApiError::new(
        ErrorCode::QuotaExceeded,
        format!("no available port in pool ({context})"),
    );
    err.params
        .insert("reason".to_string(), "port_pool_exhausted".to_string());
    err
}
