#![cfg(test)]

use super::*;

fn row(group: u128, at: i64) -> Model {
    Model {
        route_id: Uuid::from_u128(10),
        node_id: Uuid::from_u128(11),
        workspace_id: Uuid::from_u128(12),
        leg_role: "relay".into(),
        group_id: Some(Uuid::from_u128(group)),
        previous_groups: None,
        replaced_at: DateTime::from_timestamp(at, 0).unwrap(),
    }
}

#[test]
fn same_second_replacements_preserve_prior_second_and_last_reporter() {
    let at = 1_800_000_000;
    let first = row(1, at);
    let second = row(2, at);
    let mut final_row = row(3, at);
    let mut history = Timeline {
        rejoined: Some(at),
        ..Timeline::default()
    };
    history.replace(&first, second.replaced_at).unwrap();
    history.rejoined = Some(at);
    history.replace(&second, final_row.replaced_at).unwrap();
    history.encode(&mut final_row).unwrap();
    let history = Timeline::decode(&mut final_row).unwrap();
    assert_eq!(history.closed.len(), 1);
    assert_eq!(
        history.former(&final_row, at - 1, false).unwrap().group,
        first.group_id
    );
    assert_eq!(
        history.former(&final_row, at, false).unwrap().group,
        final_row.group_id
    );
    assert!(history.former(&final_row, at, true).is_none());
}

#[test]
fn retention_is_time_based_and_gaps_keep_the_preceding_deadline() {
    let start = 1_800_000_000;
    let mut history = Timeline::default();
    for i in 1..=600 {
        let at = start + i;
        let old = row(u128::try_from(i).unwrap(), at);
        history.rejoined = Some(at);
        history.replace(&old, old.replaced_at).unwrap();
    }
    let last = row(601, start + 601);
    assert_eq!(history.closed.len(), 600);
    for i in 1..=600 {
        let former = history.former(&last, start + i - 1, false).unwrap();
        assert_eq!(
            former.group,
            Some(Uuid::from_u128(u128::try_from(i).unwrap()))
        );
    }
    let expiry = last.replaced_at + WITHDRAWAL_RETENTION;
    history.rejoined = Some(expiry.timestamp() + 90);
    history
        .replace(&last, expiry + chrono::Duration::seconds(120))
        .unwrap();
    let current = row(602, expiry.timestamp() + 120);
    assert_eq!(history.closed.len(), 1);
    let gap = history
        .former(&current, expiry.timestamp() + 2, false)
        .unwrap();
    assert_eq!(gap.until, last.replaced_at);
    history.trim(expiry + chrono::Duration::seconds(91));
    assert_eq!(history.closed.len(), 0);
}

#[test]
fn impossible_or_overlapping_intervals_fail_closed() {
    let mut bad = row(3, 1_800_000_000);
    for mistake in [
        serde_json::json!({"rejoined":1}),
        serde_json::json!({"since":1_800_000_001}),
        serde_json::json!({"since":1,"closed":[{"since":0,"until":"2025-01-01T00:00:00Z","group":null}]}),
    ] {
        bad.previous_groups = Some(mistake);
        assert!(Timeline::decode(&mut bad).is_err());
    }
}
