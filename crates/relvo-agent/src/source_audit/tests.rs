#![cfg(test)]

use super::*;
use crate::config::AgentConfig;

fn settings(rule: Uuid) -> Settings {
    Settings {
        rule_ids: vec![rule],
        ttl_secs: 1,
        capture_secs: 1,
    }
}

#[test]
fn settings_are_local_explicit_and_bounded() {
    let rule = Uuid::new_v4();
    let base = "[identity]\nstate_dir = 'state'\n";
    assert!(
        AgentConfig::from_toml_str(base)
            .unwrap()
            .source_audit
            .is_none()
    );
    let opt_in =
        format!("{base}[source_audit]\nrule_ids = ['{rule}']\nttl_secs = 12\ncapture_secs = 30\n");
    let config = AgentConfig::from_toml_str(&opt_in).unwrap();
    assert_eq!(config.source_audit.unwrap().rule_ids, vec![rule]);
    assert!(AgentConfig::from_toml_str(&format!("{opt_in}path = 'file.log'\n")).is_err());
    for scope in [
        Vec::new(),
        vec![Uuid::nil()],
        vec![rule, rule],
        (0..9).map(|_| Uuid::new_v4()).collect(),
    ] {
        assert!(
            Settings {
                rule_ids: scope,
                ..settings(rule)
            }
            .validate()
            .is_err()
        );
    }
    for (ttl_secs, capture_secs) in [(0, 10), (301, 1), (1, 0), (1, 3601)] {
        assert!(
            Settings {
                ttl_secs,
                capture_secs,
                ..settings(rule)
            }
            .validate()
            .is_err()
        );
    }
}

#[tokio::test]
async fn disabled_has_no_reader_and_active_log_expires_even_without_reads() {
    let id = Uuid::new_v4();
    let rule = Uuid::new_v4();
    assert!(start(id, None).unwrap().is_none());
    assert!(socket::read(id).await.is_err());
    let log = start(id, Some(&settings(rule))).unwrap().unwrap();
    let mapped: IpAddr = "::ffff:192.0.2.106".parse().unwrap();
    log.admitted(Uuid::new_v4(), mapped, true);
    assert_eq!(socket::read(id).await.unwrap().len(), 0);
    log.admitted(rule, mapped, false);
    let rows = socket::read(id).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].src_ip, mapped.to_canonical());
    assert!(!format!("{log:?}").contains("192.0.2.106"));
    for _ in 0..LIMIT {
        log.admitted(rule, mapped, true);
    }
    let rows = socket::read(id).await.unwrap();
    assert_eq!(rows.len(), LIMIT);
    assert!(rows.iter().all(|row| matches!(row.protocol, Protocol::Udp)));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(log.records.lock().unwrap().len(), 0);
    log.admitted(rule, mapped, false);
    assert_eq!(log.snapshot().len(), 0);
    assert!(socket::read(id).await.is_err());
}
