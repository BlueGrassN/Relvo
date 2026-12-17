use std::collections::HashSet;

use super::*;
use relvo_core::peek::SniPolicy;
use relvo_transport::proxy_proto::ProxyProtoMode;

fn named(id: Uuid, port: u16, name: &str) -> Rule {
    let mut rule = rule(id, port, Protocol::Tcp);
    rule.tcp.sni_policy = SniPolicy::compile(Some(name), &[], &[])
        .unwrap()
        .map(Arc::new);
    rule
}

#[tokio::test]
async fn same_socket_requires_distinct_explicit_names_and_compatible_parsing() {
    let mut manager = RuleManager::new(runtime());
    let port = free().await;
    let left = Arc::new(named(ID, port, "left.example"));
    let right = Arc::new(named(OTHER, port, "right.example"));
    manager.apply(&[left.clone(), right.clone()]).await.unwrap();
    assert_eq!(manager.listeners().count(), 1);
    let mut proxy = named(HOP, port, "new.example");
    proxy.tcp.proxy_mode = ProxyProtoMode::AutoAccept;
    let mut filtered = rule(HOP, port, Protocol::Tcp);
    filtered.tcp.sni_policy = SniPolicy::compile(None, &["new.example".into()], &[])
        .unwrap()
        .map(Arc::new);
    let mut wildcard = named(HOP, port, "new.example");
    wildcard.listen_ip = Ipv4Addr::UNSPECIFIED.into();
    for incompatible in [
        named(HOP, port, "LEFT.example"),
        rule(HOP, port, Protocol::Tcp),
        rule(HOP, port, Protocol::TcpUdp),
        filtered,
        proxy,
        wildcard,
    ] {
        let err = manager
            .apply(&[left.clone(), Arc::new(incompatible)])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(manager.serves(&left) && manager.serves(&right));
        assert_eq!(manager.listeners().count(), 1);
    }
    manager.apply(std::slice::from_ref(&right)).await.unwrap();
    assert_eq!(manager.version(ID), None);
    assert!(manager.serves(&right));
    manager.apply(&[]).await.unwrap();
    assert_eq!(manager.listeners().count(), 0);
    manager.shutdown().await;
}

#[tokio::test]
async fn signed_view_prefers_survivors_and_omits_only_the_colliding_name() {
    let mut manager = RuleManager::new(runtime());
    let port = free().await;
    let a = Arc::new(named(ID, port, "one.test"));
    let b = Arc::new(named(OTHER, port, "two.test"));
    let c = Arc::new(named(HOP, port, "ONE.test"));
    let paths = HashMap::new();
    let hard = HashSet::new();
    manager.apply(std::slice::from_ref(&a)).await.unwrap();
    let rejected = manager
        .apply_verified_view(&[c.clone(), a.clone(), b.clone()], &paths, &hard)
        .await;
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[&HOP].kind(), io::ErrorKind::AddrInUse);
    assert!(manager.serves(&a) && manager.serves(&b));
    assert!(!manager.serves(&c));
    let rejected = manager
        .apply_verified_view(&[b.clone(), c.clone()], &paths, &hard)
        .await;
    assert!(rejected.is_empty());
    assert!(manager.serves(&b) && manager.serves(&c));
    assert!(!manager.serves(&a));
    assert_eq!(manager.listeners().count(), 1);
    manager.shutdown().await;
}
