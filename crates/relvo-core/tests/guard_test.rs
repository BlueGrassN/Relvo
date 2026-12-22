use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::num::NonZeroU32;
use std::sync::{Arc, Barrier};
use std::thread;

use relvo_core::guard::{
    GuardConfig, GuardError, GuardModule, GuardOccupancy, SourceIpPolicy, check_egress_rule,
    check_relay_hop_ttl, decrement_hop_ttl, validate_resolved_endpoint,
};
use relvo_core::{ConnectionContext, CoreError, TrafficInterceptor};
use relvo_proto::v1::{EgressRulePolicy, Protocol, RouteLifecycleState};
use uuid::Uuid;

#[test]
fn final_gate_rejects_special_targets_with_or_without_lan_permission() {
    for allow_lan in [false, true] {
        for raw in [
            "0.0.0.0:443",
            "0.9.8.7:443",
            "127.0.0.8:443",
            "[::1]:443",
            "[::ffff:127.0.0.1]:443",
            "169.254.1.1:443",
            "169.254.169.254:443",
            "[::ffff:169.254.169.254]:443",
            "[fe80::1234%2]:443",
            "[::]:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "[ff02::1]:443",
            "100.100.100.200:443",
            "[::ffff:100.100.100.200]:443",
            "[fd00:ec2::254]:443",
        ] {
            let addr: SocketAddr = raw.parse().unwrap();
            assert_eq!(
                validate_resolved_endpoint(addr, allow_lan),
                Err(GuardError::BlockedAddress(addr.ip().to_canonical())),
                "{raw}, allow_lan={allow_lan}"
            );
        }
    }
}

#[test]
fn final_gate_blocks_gce_metadata_and_eks_credentials_in_both_lan_modes() {
    let endpoints =
        ["[fd20:ce::254]:443", "[fd00:ec2::23]:443"].map(|raw| raw.parse::<SocketAddr>().unwrap());
    for allow_lan in [false, true] {
        assert_eq!(
            endpoints.map(|addr| validate_resolved_endpoint(addr, allow_lan)),
            endpoints.map(|addr| Err(GuardError::BlockedAddress(addr.ip()))),
            "allow_lan={allow_lan}"
        );
    }
}

#[test]
fn final_gate_rechecks_each_candidate_under_the_effective_lan_policy() {
    for raw in [
        "10.0.0.1:443",
        "172.31.255.255:443",
        "192.168.1.10:443",
        "[::ffff:192.168.1.10]:443",
        "100.64.0.1:443",
        "[fc00::1]:443",
    ] {
        let addr: SocketAddr = raw.parse().unwrap();
        let canonical = addr.ip().to_canonical();
        assert_eq!(
            validate_resolved_endpoint(addr, false),
            Err(GuardError::BlockedAddress(canonical)),
            "{raw}"
        );
        assert_eq!(
            validate_resolved_endpoint(addr, true),
            Ok(SocketAddr::new(canonical, 443)),
            "{raw}"
        );
    }
    // 192.0.2.0/24 (TEST-NET-1) is itself a blocked special range now, so the
    // mapped-public case uses a routable address instead.
    let public: SocketAddr = "[::ffff:93.184.216.34]:443".parse().unwrap();
    assert_eq!(
        validate_resolved_endpoint(public, false),
        Ok("93.184.216.34:443".parse().unwrap())
    );
    let native = SocketAddr::V6(SocketAddrV6::new(
        "2606:4700::1111".parse::<Ipv6Addr>().unwrap(),
        443,
        3,
        7,
    ));
    assert_eq!(validate_resolved_endpoint(native, false), Ok(native));
    // 2001:db8::/32 documentation is blocked in both LAN modes.
    let documentation = SocketAddr::new("2001:db8::2".parse().unwrap(), 443);
    assert_eq!(
        validate_resolved_endpoint(documentation, true),
        Err(GuardError::BlockedAddress(documentation.ip()))
    );
}

#[test]
fn final_gate_always_blocks_smtp_and_zero_destination_ports() {
    for allow_lan in [false, true] {
        for host in ["192.0.2.2", "[2001:db8::1]", "[::ffff:10.0.0.1]"] {
            let smtp = format!("{host}:25").parse().unwrap();
            assert_eq!(
                validate_resolved_endpoint(smtp, allow_lan),
                Err(GuardError::Port25Blocked)
            );
        }
        assert_eq!(
            validate_resolved_endpoint("192.0.2.2:0".parse().unwrap(), allow_lan),
            Err(GuardError::ZeroDestinationPort)
        );
    }
}

#[test]
fn source_lists_apply_deny_precedence_and_canonicalize_mapped_ips() {
    let policy = SourceIpPolicy::parse(
        &["192.0.2.0/24", "2001:db8::/32", "::ffff:198.51.100.0/120"],
        &["::ffff:192.0.2.9/128", "2001:db8::9", "198.51.100.128/25"],
    )
    .unwrap();
    for raw in [
        "192.0.2.2",
        "::ffff:192.0.2.2",
        "2001:db8::2",
        "198.51.100.7",
        "::ffff:198.51.100.7",
    ] {
        assert_eq!(policy.check(raw.parse().unwrap()), Ok(()), "{raw}");
    }
    for raw in [
        "192.0.2.9",
        "::ffff:192.0.2.9",
        "2001:db8::9",
        "::ffff:198.51.100.128",
        "198.51.101.2",
        "2001:db9::2",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert_eq!(
            policy.check(ip),
            Err(GuardError::SourceDenied(ip.to_canonical())),
            "{raw}"
        );
    }
}

#[test]
fn source_broad_ipv6_denies_take_precedence_for_native_and_mapped_ipv4() {
    let ipv4 = "192.0.2.9".parse().unwrap();
    let mapped = "::ffff:192.0.2.9".parse().unwrap();
    let native_ipv6 = "::fffe:192.0.2.9".parse().unwrap();

    for deny in ["::fffe:0:0/95", "::/0"] {
        let policy = SourceIpPolicy::parse(&["192.0.2.0/24", "::/0"], &[deny]).unwrap();
        assert_eq!(
            [ipv4, mapped].map(|peer| policy.check(peer)),
            [ipv4; 2].map(|ip| Err(GuardError::SourceDenied(ip))),
            "{deny}"
        );
        assert_eq!(
            policy.check(native_ipv6),
            Err(GuardError::SourceDenied(native_ipv6)),
            "{deny}"
        );
    }
}

#[test]
fn source_ipv6_wildcard_allows_ipv4_only_with_an_explicit_mapped_cidr() {
    let v6_only = SourceIpPolicy::parse(&["::/0"], &[]).unwrap();
    let with_mapped = SourceIpPolicy::parse(&["::/0", "::ffff:0:0/96"], &[]).unwrap();

    let native_ipv6 = "2001:db8::2".parse().unwrap();
    assert_eq!(v6_only.check(native_ipv6), Ok(()));
    assert_eq!(with_mapped.check(native_ipv6), Ok(()));
    for raw in ["192.0.2.9", "::ffff:192.0.2.9"] {
        let peer: IpAddr = raw.parse().unwrap();
        assert_eq!(
            v6_only.check(peer),
            Err(GuardError::SourceDenied(peer.to_canonical())),
            "{raw}"
        );
        assert_eq!(with_mapped.check(peer), Ok(()), "{raw}");
    }
}

#[test]
fn source_policy_accepts_single_ips_and_rejects_invalid_policy() {
    let policy = SourceIpPolicy::parse(&[], &["::ffff:192.0.2.7"]).unwrap();
    assert_eq!(policy.check("192.0.2.2".parse().unwrap()), Ok(()));
    let denied = "192.0.2.7".parse().unwrap();
    assert_eq!(policy.check(denied), Err(GuardError::SourceDenied(denied)));
    let error = policy.check(denied).unwrap_err();
    assert!(!format!("{error} {error:?}").contains("192.0.2.7"));
    for invalid in ["192.0.2.1/33", "::ffff:192.0.2.2/129", "example.invalid"] {
        assert!(matches!(
            SourceIpPolicy::parse(&[invalid], &[]),
            Err(GuardError::InvalidSourceNetwork(raw)) if raw == invalid
        ));
        assert!(matches!(
            SourceIpPolicy::parse(&[], &[invalid]),
            Err(GuardError::InvalidSourceNetwork(raw)) if raw == invalid
        ));
    }
}

#[test]
fn received_zero_hop_ttl_is_rejected_without_wrapping() {
    assert_eq!(decrement_hop_ttl(0), Err(GuardError::HopTtlExhausted));
    assert_eq!(decrement_hop_ttl(8), Ok(7));
    assert_eq!(decrement_hop_ttl(u8::MAX), Ok(u8::MAX - 1));
}

#[test]
fn final_node_can_consume_the_last_hop() {
    assert_eq!(decrement_hop_ttl(1), Ok(0));
}

#[test]
fn relaying_requires_a_hop_after_the_current_node() {
    let exhausted = decrement_hop_ttl(1).unwrap();
    assert_eq!(
        check_relay_hop_ttl(exhausted),
        Err(GuardError::HopTtlExhausted)
    );

    let remaining = decrement_hop_ttl(2).unwrap();
    assert_eq!(remaining, 1);
    assert_eq!(check_relay_hop_ttl(remaining), Ok(()));
}

#[test]
fn egress_rule_requires_a_matching_active_local_policy() {
    let requested = Uuid::from_u128(1);
    let other = Uuid::from_u128(2);
    let mut local = EgressRulePolicy {
        rule_id: requested.to_string(),
        lifecycle_state: RouteLifecycleState::Active.into(),
        ..Default::default()
    };
    assert_eq!(check_egress_rule(requested, Some(&local)), Ok(()));
    assert_eq!(
        check_egress_rule(requested, None),
        Err(GuardError::UnknownEgressRule(requested))
    );
    assert_eq!(
        check_egress_rule(other, Some(&local)),
        Err(GuardError::EgressRuleMismatch(other))
    );
    for inactive in [
        RouteLifecycleState::Paused.into(),
        RouteLifecycleState::SuspendedQuota.into(),
        RouteLifecycleState::Unspecified.into(),
        i32::MAX,
    ] {
        local.lifecycle_state = inactive;
        assert_eq!(
            check_egress_rule(requested, Some(&local)),
            Err(GuardError::InactiveEgressRule(requested))
        );
    }
    local.rule_id = "invalid".into();
    assert_eq!(
        check_egress_rule(requested, Some(&local)),
        Err(GuardError::EgressRuleMismatch(requested))
    );
    local.rule_id = Uuid::nil().to_string();
    local.lifecycle_state = RouteLifecycleState::Active.into();
    assert_eq!(
        check_egress_rule(Uuid::nil(), Some(&local)),
        Err(GuardError::UnknownEgressRule(Uuid::nil()))
    );
}

#[tokio::test]
async fn frozen_interceptor_uses_the_effective_client_and_releases_boxed_permits() {
    let policy = SourceIpPolicy::parse(&["192.0.2.0/24"], &[]).unwrap();
    let guard = GuardModule::new(policy, NonZeroU32::new(1));
    let interceptor: &dyn TrafficInterceptor = &guard;
    let mut ctx = ConnectionContext {
        peer_addr: "127.0.0.1:20000".parse().unwrap(),
        client_addr: "2001:db8::1".parse().unwrap(),
        local_addr: "127.0.0.1:20001".parse().unwrap(),
        rule_id: None,
        sni: None,
        protocol: Protocol::Tcp,
        pro_extensions: HashMap::new(),
    };
    assert!(matches!(
        interceptor.check_and_acquire(&ctx, None).await,
        Err(CoreError::PolicyDenied(_))
    ));
    assert_eq!(guard.active_connections(), 0);

    ctx.client_addr = "::ffff:192.0.2.2".parse().unwrap();
    let permit = interceptor.check_and_acquire(&ctx, None).await.unwrap();
    assert_eq!(guard.active_connections(), 1);
    assert!(matches!(
        interceptor.check_and_acquire(&ctx, Some(b"payload")).await,
        Err(CoreError::PolicyDenied(_))
    ));
    assert_eq!(guard.active_connections(), 1);
    drop(permit);
    assert_eq!(guard.active_connections(), 0);
    assert!(interceptor.check_and_acquire(&ctx, None).await.is_ok());
}

#[test]
fn permits_keep_concurrent_acquisition_within_capacity_and_release_it() {
    const WORKERS: u32 = 8;
    const CAPACITY: u32 = 3;
    let guard = GuardModule::new(SourceIpPolicy::default(), NonZeroU32::new(CAPACITY));
    let barrier = Barrier::new(WORKERS as usize + 1);
    let client = "192.0.2.2".parse().unwrap();

    thread::scope(|scope| {
        let workers = (0..WORKERS)
            .map(|_| {
                let (barrier, guard) = (&barrier, &guard);
                scope.spawn(move || {
                    barrier.wait();
                    let permit = guard.try_acquire_ip(client);
                    barrier.wait();
                    permit
                })
            })
            .collect::<Vec<_>>();

        barrier.wait();
        barrier.wait();
        // The thread handles retain successful permits until they are joined.
        assert_eq!(guard.active_connections(), CAPACITY);
        let mut accepted = 0;
        for worker in workers {
            match worker.join().unwrap() {
                Ok(_permit) => accepted += 1,
                Err(GuardError::ConnectionLimitReached) => {}
                Err(error) => panic!("unexpected rejection: {error}"),
            }
        }
        assert_eq!(accepted, CAPACITY);
    });

    assert_eq!(guard.active_connections(), 0);
    assert!(guard.try_acquire_ip(client).is_ok());
}

#[test]
fn default_guard_counts_permits_until_the_last_one_is_dropped() {
    let guard = GuardModule::default();
    let client = "192.0.2.2".parse().unwrap();
    let first = guard.try_acquire_ip(client).unwrap();
    let second = guard.try_acquire_ip(client).unwrap();
    assert_eq!(guard.active_connections(), 2);
    drop(first);
    assert_eq!(guard.active_connections(), 1);
    drop(second);
    assert_eq!(guard.active_connections(), 0);
}

#[test]
fn final_gate_blocks_every_special_range_in_both_lan_modes() {
    let blocked = [
        "240.0.0.1",
        "192.0.0.9",
        "192.88.99.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "168.63.129.16", // Azure WireServer (unconditional, incl. LAN allowed)
        "100.100.100.200",
        "64:ff9b::1",
        "64:ff9b:1::1",
        "::ffff:0:0:0",     // IPv4-translated ::ffff:0:0:0/96
        "::ffff:0:102:304", // IPv4-translated embedding 1.2.3.4
        "::102:304",        // IPv4-compatible ::/96 embedding 1.2.3.4
        "2002::1",
        "2001::1", // Teredo 2001::/32
        "fec0::1",
        "feff::1",
        "100::1",
        "2001:10::1",
        "2001:1f::1",
        "2001:20::1",
        "2001:2::1",
        "2001:db8::1",
        "3fff::1",
        "3fff:0fff::1", // top of 3fff::/20
        "fd00:ec2::253",
        "fd00:ec2::254",
        "fd00:ec2::23",
        "fd20:ce::254",
    ];
    for allow_lan in [false, true] {
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            let addr = SocketAddr::new(ip, 443);
            assert_eq!(
                validate_resolved_endpoint(addr, allow_lan),
                Err(GuardError::BlockedAddress(ip.to_canonical())),
                "{raw}, allow_lan={allow_lan}"
            );
        }
    }
    // Just outside each special range stays reachable.
    for raw in [
        "223.255.255.1",
        "192.0.3.1",
        "192.88.98.1",
        "203.0.114.1",
        "2001:4860:4860::8888",
        "2001:db9::1",
        "2003::1",
        "3fff:1000::1",
        "2001:30::1",
        "64:ff9b:2::1",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        let addr = SocketAddr::new(ip, 443);
        assert_eq!(
            validate_resolved_endpoint(addr, false),
            Ok(addr),
            "{raw} must stay allowed"
        );
    }
    // 198.18.0.0/15 benchmarking is blocked only with LAN disallowed; with
    // LAN allowed it is treated like other private-LAN space.
    let bench = SocketAddr::new("198.18.0.1".parse().unwrap(), 443);
    assert_eq!(
        validate_resolved_endpoint(bench, false),
        Err(GuardError::BlockedAddress(bench.ip()))
    );
    assert_eq!(validate_resolved_endpoint(bench, true), Ok(bench));
}

#[test]
fn per_ip_limit_counts_canonically_and_releases_on_drop() {
    let guard = GuardModule::with_config(
        SourceIpPolicy::default(),
        GuardConfig {
            max_concurrent: None,
            max_concurrent_per_ip: NonZeroU32::new(2),
        },
    );
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    let mapped: IpAddr = "::ffff:93.184.216.34".parse().unwrap();
    let other: IpAddr = "8.8.8.8".parse().unwrap();
    let first = guard.try_acquire_ip(ip).unwrap();
    let second = guard.try_acquire_ip(mapped).unwrap();
    assert_eq!(guard.active_connections_for_ip(ip), 2);
    assert!(matches!(
        guard.try_acquire_ip(ip),
        Err(GuardError::ConnectionLimitReached)
    ));
    // Legacy try_acquire shares the same per-IP budget, other IPs unaffected.
    let other_permit = guard.try_acquire_ip(other).unwrap();
    let other_second = guard.try_acquire_ip(other).unwrap();
    assert!(matches!(
        guard.try_acquire_ip(other),
        Err(GuardError::ConnectionLimitReached)
    ));
    assert_eq!(guard.active_connections(), 4);
    drop(first);
    assert_eq!(guard.active_connections_for_ip(ip), 1);
    let third = guard.try_acquire_ip(ip).unwrap();
    drop(second);
    drop(third);
    drop(other_permit);
    drop(other_second);
    assert_eq!(guard.active_connections(), 0);
    assert_eq!(guard.active_connections_for_ip(ip), 0);
    assert_eq!(guard.tracked_ips(), 0);

    let builder_guard = GuardModule::default().with_per_ip_limit(NonZeroU32::new(1));
    let _permit = builder_guard.try_acquire_ip(ip).unwrap();
    assert!(matches!(
        builder_guard.try_acquire_ip(ip),
        Err(GuardError::ConnectionLimitReached)
    ));
    assert_eq!(builder_guard.max_concurrent_per_ip(), NonZeroU32::new(1));
}

#[test]
fn tracked_ip_table_fails_closed_past_65536_distinct_ips() {
    let guard = GuardModule::default();
    let mut permits = Vec::with_capacity(65_536);
    for value in 0..65_536u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(value));
        permits.push(guard.try_acquire_ip(ip).unwrap());
    }
    assert_eq!(guard.tracked_ips(), 65_536);
    let new_ip = IpAddr::V4(Ipv4Addr::from(65_536u32));
    assert!(matches!(
        guard.try_acquire_ip(new_ip),
        Err(GuardError::ConnectionLimitReached)
    ));
    // An already-tracked IP needs no new table slot and still acquires.
    permits.push(
        guard
            .try_acquire_ip(IpAddr::V4(Ipv4Addr::from(0u32)))
            .unwrap(),
    );
    drop(permits);
    assert_eq!(guard.tracked_ips(), 0);
    assert_eq!(guard.active_connections(), 0);
    // Table slots are reusable after drops.
    assert!(guard.try_acquire_ip(new_ip).is_ok());
}

#[test]
fn held_permits_keep_both_ledgers_alive_for_a_new_policy() {
    let v4 = "192.0.2.10".parse().unwrap();
    let mapped = "::ffff:192.0.2.10".parse().unwrap();
    let other = "192.0.2.11".parse().unwrap();
    let third = "192.0.2.12".parse().unwrap();
    let occupancy = Arc::new(GuardOccupancy::default());
    let reference = Arc::downgrade(&occupancy);
    let old =
        GuardModule::with_occupancy(SourceIpPolicy::default(), GuardConfig::default(), occupancy);
    let first = old.try_acquire_ip(v4).unwrap();
    let second = old.try_acquire_ip(other).unwrap();
    drop(old);

    let revised = GuardModule::with_occupancy(
        SourceIpPolicy::default(),
        GuardConfig {
            max_concurrent: NonZeroU32::new(2),
            max_concurrent_per_ip: Some(NonZeroU32::MIN),
        },
        reference
            .upgrade()
            .expect("permits retain the shared ledger"),
    );
    assert_eq!(revised.tracked_ips(), 2);
    assert_eq!(revised.active_connections_for_ip(mapped), 1);
    assert_eq!(revised.active_connections(), 2);
    assert_eq!(
        revised.try_acquire_ip(third).unwrap_err(),
        GuardError::ConnectionLimitReached
    );
    drop(second);
    assert_eq!(revised.active_connections(), 1);
    assert_eq!(
        revised.try_acquire_ip(mapped).unwrap_err(),
        GuardError::ConnectionLimitReached
    );
    let third_permit = revised.try_acquire_ip(third).unwrap();
    assert_eq!(revised.active_connections(), 2);
    drop(first);
    let mapped_permit = revised.try_acquire_ip(mapped).unwrap();
    assert_eq!(revised.active_connections_for_ip(v4), 1);
    drop((mapped_permit, third_permit));
    assert_eq!(revised.tracked_ips(), 0);
    drop(revised);
    assert!(
        reference.upgrade().is_none(),
        "a Weak registry does not retain retired rules"
    );
}
