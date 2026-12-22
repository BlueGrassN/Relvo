//! Interval set operations for port pools.

use super::model::parse_port_range;

pub(super) type Intervals = Vec<(u32, u32)>;
pub(super) fn normalize(mut intervals: Intervals) -> Intervals {
    intervals.retain(|(s, e)| s <= e && *e >= 1);
    intervals.sort_unstable();
    let mut out: Intervals = Vec::new();
    for (s, e) in intervals {
        if let Some(last) = out.last_mut()
            && s <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(e);
            continue;
        }
        out.push((s, e));
    }
    out
}

/// Parse a pool/reserved spec: comma/semicolon/whitespace separated
/// `a-b` ranges or single ports. Invalid tokens are ignored (specs are
/// admin data owned by node CRUD; allocation stays fail-safe because
/// an all-invalid spec yields an empty pool).
pub(super) fn parse_port_spec(spec: &str) -> Intervals {
    let mut out = Vec::new();
    for token in spec.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((s, e)) = parse_port_range(token)
            && s >= 1
            && e <= 65_535
            && s <= e
        {
            out.push((s, e));
        }
    }
    normalize(out)
}

pub(super) fn intersect(left: &Intervals, right: &Intervals) -> Intervals {
    let mut out = Vec::new();
    let (mut li, mut ri) = (0, 0);
    while li < left.len() && ri < right.len() {
        let start = left[li].0.max(right[ri].0);
        let end = left[li].1.min(right[ri].1);
        if start <= end {
            out.push((start, end));
        }
        if left[li].1 < right[ri].1 {
            li += 1;
        } else {
            ri += 1;
        }
    }
    normalize(out)
}

/// Both operands are normalized port ranges. Advance each cut at most
/// once, even when the pool is fragmented by thousands of individual binds.
pub(super) fn subtract(base: &[(u32, u32)], subs: &[(u32, u32)]) -> Intervals {
    let mut out = Vec::new();
    let mut next = 0;
    for &(start, end) in base {
        let mut cursor = start;
        while let Some(&(lo, hi)) = subs.get(next) {
            if lo > end {
                break;
            }
            if lo > cursor {
                out.push((cursor, lo - 1));
            }
            cursor = cursor.max(hi.saturating_add(1));
            if hi >= end {
                // A single exclusion can also cover the following block.
                break;
            }
            next += 1;
        }
        if cursor <= end {
            out.push((cursor, end));
        }
    }
    out
}

pub(super) fn contains_range(pool: &Intervals, start: u32, end: u32) -> bool {
    let mut cursor = start;
    for &(s, e) in pool {
        if e < cursor {
            continue;
        }
        if s > cursor {
            return false;
        }
        cursor = e.saturating_add(1);
        if cursor > end {
            return true;
        }
    }
    cursor > end
}

#[cfg(test)]
mod tests {
    use super::{Intervals, normalize, subtract};

    #[test]
    fn fragmented_port_sets_match_individual_membership() {
        let ports = |mask: u8| -> Intervals {
            normalize(
                (0..8)
                    .filter(|i| mask & (1 << i) != 0)
                    .map(|i| (65_528 + i, 65_528 + i))
                    .collect(),
            )
        };
        let sets: Vec<_> = (0..=u8::MAX).map(ports).collect();
        for (base, pool) in sets.iter().enumerate() {
            for (excluded, cuts) in sets.iter().enumerate() {
                assert_eq!(subtract(pool, cuts), sets[base & !excluded]);
            }
        }
    }
}
