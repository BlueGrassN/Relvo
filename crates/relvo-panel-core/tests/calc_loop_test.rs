//! Deterministic billing arithmetic and static loop checks with fixed
//! UUIDs, no clocks, no randomness and no I/O.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use relvo_core::{BillingUsageInput, RateCalculator, ResolvedHop, RouteDecision};
use relvo_panel_core::services::loop_check::{
    DEFAULT_HOP_TTL, HopEdge, LoopError, check_directed_edges, check_route_decision_with_ingress,
    check_route_hops_with_ingress,
};
use relvo_panel_core::services::rate_calculator::{
    BillingDirection, CalcError, DefaultRateCalculator, MultiplierMode, NodeBillingDirection,
    apply_bps, base_bytes, billed_for_core_input, billed_for_delta, billed_for_delta_i64,
    combine_multiplier_bps, counted_node_bytes, effective_multiplier, parse_billing_timezone,
    validate_billing_reset_day,
};
use relvo_proto::v1::LegRole;
use uuid::Uuid;

fn node(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn hop(n: u128, endpoint: &str) -> HopEdge {
    HopEdge {
        node_id: node(n),
        scheme: "tls".to_owned(),
        endpoint: endpoint.to_owned(),
        via_endpoint: None,
    }
}

fn usage(leg_role: LegRole, raw_in: u64, raw_out: u64) -> BillingUsageInput {
    BillingUsageInput {
        rule_id: node(900),
        user_id: node(901),
        leg_role,
        raw_in,
        raw_out,
        wire_rx: 0,
        wire_tx: 0,
        diag_bytes: 0,
        timestamp_unix: 0,
        tx_multiplier_bps: 10_000,
        rx_multiplier_bps: 10_000,
        header_calib_bps: 10_000,
    }
}

#[test]
fn calc_loop_billing_direction_vectors() {
    // Identity, maximum, egress-only and overhead cases.
    let cases = [
        (BillingDirection::BothSum, 1000, 2000, 10_000, 3000),
        (BillingDirection::MaxInout, 1000, 2000, 10_000, 2000),
        (BillingDirection::EgressOnly, 1000, 2000, 10_000, 2000),
        (BillingDirection::BothSum, 1000, 2000, 10_800, 3240),
    ];
    for (dir, raw_in, raw_out, overhead, expected) in cases {
        let out = billed_for_delta(
            dir,
            &[10_000],
            MultiplierMode::IngressOnly,
            overhead,
            LegRole::Ingress,
            raw_in,
            raw_out,
        )
        .expect("vector");
        assert_eq!(out.billed_bytes, expected, "{dir}");
        assert_eq!(out.applied_multiplier_bps, 10_000);
        assert_eq!(out.applied_overhead_bps, overhead);
    }
}

#[test]
fn calc_loop_rounding_half_up_and_below_half() {
    // 0.5 ties round up; 0.9999 rounds to 1; 0.4999 rounds to 0.
    assert_eq!(apply_bps(1, 5_000, 10_000).expect("tie"), 1);
    assert_eq!(apply_bps(3, 3_333, 10_000).expect("down"), 1);
    assert_eq!(apply_bps(1, 4_999, 10_000).expect("below"), 0);
    assert_eq!(apply_bps(0, 10_000, 10_000).expect("zero"), 0);
}

#[test]
fn calc_loop_free_and_leg_gate() {
    let free = billed_for_delta(
        BillingDirection::BothSum,
        &[0],
        MultiplierMode::IngressOnly,
        10_000,
        LegRole::Ingress,
        1000,
        2000,
    )
    .expect("free");
    assert_eq!(free.billed_bytes, 0);
    assert_eq!(free.applied_multiplier_bps, 0);
    for role in [
        LegRole::Relay,
        LegRole::Egress,
        LegRole::Diag,
        LegRole::Unspecified,
    ] {
        let out = billed_for_delta(
            BillingDirection::BothSum,
            &[10_000],
            MultiplierMode::IngressOnly,
            10_000,
            role,
            1000,
            2000,
        )
        .expect("gate");
        assert_eq!(out.billed_bytes, 0, "{role:?}");
        assert_eq!(out.base_bytes, 3000, "{role:?} base still reported");
    }
}

#[test]
fn calc_loop_multiplier_modes_and_override() {
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::IngressOnly, &[10_000, 20_000]).expect("ing"),
        10_000
    );
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::Sum, &[10_000, 10_000, 10_000]).expect("sum"),
        30_000
    );
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::Product, &[20_000, 20_000]).expect("prod"),
        40_000
    );
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::Product, &[20_000, 20_000, 20_000]).expect("prod3"),
        80_000
    );
    // Product rounding is half-up: 3333*3333/10000 = 1110.8889 -> 1111.
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::Product, &[3_333, 3_333]).expect("prodround"),
        1_111
    );
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::Sum, &[]),
        Err(CalcError::EmptyFactors)
    );
    assert!(matches!(
        combine_multiplier_bps(MultiplierMode::Sum, &[10_000, -1]),
        Err(CalcError::NegativeBps { .. })
    ));
    // End-to-end: sum mode 3x on 1000 base; product mode 4x on 1000.
    let sum = billed_for_delta(
        BillingDirection::EgressOnly,
        &[10_000, 10_000, 10_000],
        MultiplierMode::Sum,
        10_000,
        LegRole::Ingress,
        0,
        1000,
    )
    .expect("sum e2e");
    assert_eq!(sum.billed_bytes, 3000);
    // Override replaces combined; 0 override is FREE; negatives error.
    assert_eq!(effective_multiplier(Some(0), 30_000).expect("ovr0"), 0);
    assert_eq!(
        effective_multiplier(Some(20_000), 30_000).expect("ovr"),
        20_000
    );
    assert_eq!(effective_multiplier(None, 30_000).expect("none"), 30_000);
    assert!(effective_multiplier(Some(-1), 10_000).is_err());
    assert!(effective_multiplier(None, -1).is_err());
}

#[test]
fn calc_loop_negative_and_overflow_rejection() {
    assert!(matches!(
        apply_bps(100, -1, 10_000),
        Err(CalcError::NegativeBps { .. })
    ));
    assert!(matches!(
        apply_bps(100, 10_000, -1),
        Err(CalcError::NegativeBps { .. })
    ));
    assert_eq!(
        apply_bps(u64::MAX, 20_000, 10_000),
        Err(CalcError::Overflow)
    );
    assert_eq!(
        base_bytes(BillingDirection::BothSum, u64::MAX, 1),
        Err(CalcError::Overflow)
    );
    assert!(matches!(
        billed_for_delta_i64(
            BillingDirection::BothSum,
            &[10_000],
            MultiplierMode::IngressOnly,
            10_000,
            LegRole::Ingress,
            -1,
            5,
        ),
        Err(CalcError::NegativeInput { .. })
    ));
    let ok = billed_for_delta_i64(
        BillingDirection::BothSum,
        &[10_000],
        MultiplierMode::IngressOnly,
        10_000,
        LegRole::Ingress,
        1000,
        2000,
    )
    .expect("i64 ok");
    assert_eq!(ok.billed_bytes, 3000);
}

#[test]
fn calc_loop_nic_counted_bytes() {
    let cases = [
        (100, 300, 300, 300, 400),
        (500, 300, 300, 500, 800),
        (0, 0, 0, 0, 0),
    ];
    for (rx, tx, tx_only, max, bidir) in cases {
        assert_eq!(
            counted_node_bytes(NodeBillingDirection::NicTxOnly, rx, tx).expect("tx"),
            tx_only
        );
        assert_eq!(
            counted_node_bytes(NodeBillingDirection::NicMaxRxTx, rx, tx).expect("max"),
            max
        );
        assert_eq!(
            counted_node_bytes(NodeBillingDirection::NicBidirRxPlusTx, rx, tx).expect("bi"),
            bidir
        );
    }
    assert_eq!(
        counted_node_bytes(NodeBillingDirection::NicBidirRxPlusTx, u64::MAX, 1),
        Err(CalcError::Overflow)
    );
}

#[test]
fn calc_loop_reset_day_timezone_and_enum_strings() {
    assert!(validate_billing_reset_day(1).is_ok());
    assert!(validate_billing_reset_day(28).is_ok());
    for bad in [0, 29, -1] {
        assert_eq!(
            validate_billing_reset_day(bad),
            Err(CalcError::InvalidResetDay(bad))
        );
    }
    assert!(parse_billing_timezone("UTC").is_ok());
    assert!(parse_billing_timezone("Asia/Shanghai").is_ok());
    assert!(matches!(
        parse_billing_timezone("Not/AZone"),
        Err(CalcError::UnknownTimezone(_))
    ));
    assert!(parse_billing_timezone("").is_err());
    for (dir, text) in [
        (BillingDirection::BothSum, "both_sum"),
        (BillingDirection::MaxInout, "max_inout"),
        (BillingDirection::EgressOnly, "egress_only"),
    ] {
        assert_eq!(dir.to_string(), text);
        assert_eq!(BillingDirection::from_str(text).expect("parse"), dir);
    }
    for (mode, text) in [
        (MultiplierMode::IngressOnly, "ingress_only"),
        (MultiplierMode::Sum, "sum"),
        (MultiplierMode::Product, "product"),
    ] {
        assert_eq!(mode.to_string(), text);
        assert_eq!(
            MultiplierMode::from_str(text).expect("parse"),
            text.parse().expect("p2")
        );
    }
    for (dir, text) in [
        (NodeBillingDirection::NicTxOnly, "nic_tx_only"),
        (NodeBillingDirection::NicMaxRxTx, "nic_max_rx_tx"),
        (
            NodeBillingDirection::NicBidirRxPlusTx,
            "nic_bidir_rx_plus_tx",
        ),
    ] {
        assert_eq!(dir.to_string(), text);
        assert_eq!(NodeBillingDirection::from_str(text).expect("parse"), dir);
    }
    assert!(BillingDirection::from_str("nope").is_err());
    // Proto NIC direction conversions (Unspecified rejected).
    let proto = relvo_proto::v1::NodeBillingDirection::NicMaxRxTx;
    assert_eq!(
        NodeBillingDirection::try_from(proto).expect("proto in"),
        NodeBillingDirection::NicMaxRxTx
    );
    assert_eq!(
        relvo_proto::v1::NodeBillingDirection::from(NodeBillingDirection::NicMaxRxTx),
        proto
    );
    assert!(
        NodeBillingDirection::try_from(relvo_proto::v1::NodeBillingDirection::Unspecified).is_err()
    );
}

#[test]
fn calc_loop_core_trait_adapter() {
    let calc = DefaultRateCalculator;
    assert_eq!(
        calc.calculate_billable_bytes(&usage(LegRole::Ingress, 1000, 2000)),
        3000
    );
    assert_eq!(
        calc.calculate_billable_bytes(&usage(LegRole::Relay, 1000, 2000)),
        0
    );
    assert_eq!(
        calc.calculate_billable_bytes(&usage(LegRole::Diag, 1000, 2000)),
        0
    );
    let mut overhead = usage(LegRole::Ingress, 1000, 2000);
    overhead.header_calib_bps = 10_800;
    assert_eq!(billed_for_core_input(&overhead).expect("k"), 3240);
    // Infallible-trait overflow policy: saturate fail-closed at MAX,
    // while the checked fn reports Err.
    let mut huge = usage(LegRole::Ingress, u64::MAX, 0);
    huge.rx_multiplier_bps = u32::MAX;
    huge.header_calib_bps = u32::MAX;
    assert_eq!(billed_for_core_input(&huge), Err(CalcError::Overflow));
    assert_eq!(calc.calculate_billable_bytes(&huge), u64::MAX);
    // Usable through AppState's slot type.
    let boxed: Arc<dyn RateCalculator> = Arc::new(DefaultRateCalculator);
    assert_eq!(
        boxed.calculate_billable_bytes(&usage(LegRole::Ingress, 5, 5)),
        10
    );
}

#[test]
fn calc_loop_route_hops_ok_and_bounds() {
    assert!(check_route_hops_with_ingress(None, None, &[], DEFAULT_HOP_TTL).is_ok());
    assert!(check_route_hops_with_ingress(None, None, &[], 0).is_ok());
    let three = [
        hop(1, "a.example:443"),
        hop(2, "b.example:443"),
        hop(3, "c.example:443"),
    ];
    assert!(check_route_hops_with_ingress(Some(node(9)), None, &three, DEFAULT_HOP_TTL).is_ok());
    assert!(check_route_hops_with_ingress(None, None, &three[..2], 2).is_ok());
    // 4 hops exceed the community bound even with distinct nodes.
    let four = [hop(1, "a:1"), hop(2, "b:2"), hop(3, "c:3"), hop(4, "d:4")];
    assert_eq!(
        check_route_hops_with_ingress(None, None, &four, DEFAULT_HOP_TTL),
        Err(LoopError::TooManyHops(4))
    );
    assert_eq!(
        check_route_hops_with_ingress(None, None, &three[..1], 0),
        Err(LoopError::HopTtlExhausted)
    );
    assert_eq!(
        check_route_hops_with_ingress(None, None, &three[..2], 1),
        Err(LoopError::HopTtlExhausted)
    );
}

#[test]
fn calc_loop_route_hops_cycles() {
    // Self-loop: ingress A, first hop is A (same node+port).
    assert!(matches!(
        check_route_hops_with_ingress(Some(node(1)), None, &[hop(1, "a:443")], DEFAULT_HOP_TTL),
        Err(LoopError::SelfLoop(_))
    ));
    // Consecutive same node on a different port.
    assert!(matches!(
        check_route_hops_with_ingress(
            None,
            None,
            &[hop(1, "a:443"), hop(1, "a:8443")],
            DEFAULT_HOP_TTL
        ),
        Err(LoopError::SelfLoop(_))
    ));
    // Two-cycle A -> B -> A reports the cycle path.
    match check_route_hops_with_ingress(
        None,
        None,
        &[hop(1, "a:1"), hop(2, "b:2"), hop(1, "a:3")],
        DEFAULT_HOP_TTL,
    ) {
        Err(LoopError::Cycle(path)) => {
            let ids: Vec<Uuid> = path.iter().map(|v| v.node_id).collect();
            assert_eq!(ids, vec![node(1), node(2), node(1)]);
        }
        other => panic!("expected Cycle, got {other:?}"),
    }
    // Non-adjacent repeat B after C (ingress A -> B -> C -> B).
    assert!(matches!(
        check_route_hops_with_ingress(
            Some(node(1)),
            None,
            &[hop(2, "b:2"), hop(3, "c:3"), hop(2, "b:9")],
            DEFAULT_HOP_TTL,
        ),
        Err(LoopError::Cycle(_))
    ));
    // Distinct non-nil nodes may share an endpoint string.
    assert!(
        check_route_hops_with_ingress(None, None, &[hop(1, "x:1"), hop(2, "x:1")], DEFAULT_HOP_TTL)
            .is_ok()
    );
    // Nil-node hops: normalized endpoint is the identity.
    let nil_a = HopEdge {
        node_id: Uuid::nil(),
        scheme: "raw".to_owned(),
        endpoint: "Relay.Example.:9000".to_owned(),
        via_endpoint: None,
    };
    let nil_b = HopEdge {
        endpoint: "relay.example:9000".to_owned(),
        ..nil_a.clone()
    };
    assert!(matches!(
        check_route_hops_with_ingress(None, None, &[nil_a, nil_b], DEFAULT_HOP_TTL),
        Err(LoopError::SelfLoop(_))
    ));
}

#[test]
fn calc_loop_route_hops_via_and_endpoint_validation() {
    // via is the predecessor's physical dial address: via == own
    // endpoint is a direct dial, which is valid (core accepts it).
    let mut direct_dial = hop(1, "a.example:443");
    direct_dial.via_endpoint = Some("A.Example.:443".to_owned());
    assert!(check_route_hops_with_ingress(None, None, &[direct_dial], DEFAULT_HOP_TTL).is_ok());
    // via participates physically: B dials through A's endpoint.
    let mut via_prior = hop(2, "b.example:443");
    via_prior.via_endpoint = Some("a.example:443".to_owned());
    assert!(matches!(
        check_route_hops_with_ingress(
            None,
            None,
            &[hop(1, "a.example:443"), via_prior],
            DEFAULT_HOP_TTL
        ),
        Err(LoopError::Cycle(_))
    ));
    let mut via_ok = hop(2, "b.example:443");
    via_ok.via_endpoint = Some("front.example:8443".to_owned());
    assert!(
        check_route_hops_with_ingress(
            None,
            None,
            &[hop(1, "a.example:443"), via_ok],
            DEFAULT_HOP_TTL
        )
        .is_ok()
    );
    let mut via_blank = hop(1, "a:1");
    via_blank.via_endpoint = Some("  ".to_owned());
    assert!(matches!(
        check_route_hops_with_ingress(None, None, &[via_blank], DEFAULT_HOP_TTL),
        Err(LoopError::InvalidViaEndpoint(_))
    ));
    let mut via_long = hop(1, "a:1");
    via_long.via_endpoint = Some("x".repeat(513));
    assert!(matches!(
        check_route_hops_with_ingress(None, None, &[via_long], DEFAULT_HOP_TTL),
        Err(LoopError::InvalidViaEndpoint(_))
    ));
    assert_eq!(
        check_route_hops_with_ingress(None, None, &[hop(1, "a:1"), hop(2, "  ")], DEFAULT_HOP_TTL),
        Err(LoopError::EmptyEndpoint { hop_index: 1 })
    );
}

#[test]
fn calc_loop_route_hops_ingress_dial_back() {
    // First hop dialing back through the ingress node's own endpoint
    // is a physical cycle (ingress -> hop via ingress address).
    let mut dial_back = hop(2, "b.example:443");
    dial_back.via_endpoint = Some("a.example:443".to_owned());
    assert!(matches!(
        check_route_hops_with_ingress(
            Some(node(1)),
            Some("A.Example.:443"),
            &[dial_back],
            DEFAULT_HOP_TTL,
        ),
        Err(LoopError::Cycle(_))
    ));
    // Same rule on a later hop: via == ingress endpoint closes a cycle.
    let mut late_dial_back = hop(3, "c.example:443");
    late_dial_back.via_endpoint = Some("a.example:443".to_owned());
    assert!(matches!(
        check_route_hops_with_ingress(
            Some(node(1)),
            Some("a.example:443"),
            &[hop(2, "b.example:443"), late_dial_back],
            DEFAULT_HOP_TTL,
        ),
        Err(LoopError::Cycle(_))
    ));
    // Missing and blank ingress endpoints are both unknown.
    let mut via_ingress = hop(2, "b.example:443");
    via_ingress.via_endpoint = Some("a.example:443".to_owned());
    assert!(
        check_route_hops_with_ingress(Some(node(1)), None, &[via_ingress.clone()], DEFAULT_HOP_TTL)
            .is_ok()
    );
    assert!(
        check_route_hops_with_ingress(Some(node(1)), Some("  "), &[via_ingress], DEFAULT_HOP_TTL,)
            .is_ok()
    );
}

#[test]
fn calc_loop_route_hops_port_canonicalization() {
    // Numeric port tails canonicalize: 09000 == 9000 (plain + bracketed).
    let plain = [
        HopEdge {
            node_id: Uuid::nil(),
            scheme: "raw".to_owned(),
            endpoint: "relay.example:09000".to_owned(),
            via_endpoint: None,
        },
        HopEdge {
            node_id: Uuid::nil(),
            scheme: "raw".to_owned(),
            endpoint: "relay.example:9000".to_owned(),
            via_endpoint: None,
        },
    ];
    assert!(matches!(
        check_route_hops_with_ingress(None, None, &plain, DEFAULT_HOP_TTL),
        Err(LoopError::SelfLoop(_))
    ));
    let bracketed = [
        HopEdge {
            node_id: Uuid::nil(),
            scheme: "raw".to_owned(),
            endpoint: "[2001:DB8::1]:09000".to_owned(),
            via_endpoint: None,
        },
        HopEdge {
            node_id: Uuid::nil(),
            scheme: "raw".to_owned(),
            endpoint: "[2001:db8::1]:9000".to_owned(),
            via_endpoint: None,
        },
    ];
    assert!(matches!(
        check_route_hops_with_ingress(None, None, &bracketed, DEFAULT_HOP_TTL),
        Err(LoopError::SelfLoop(_))
    ));
    // Non-numeric port tails stay verbatim: differing case is not a dup.
    let verbatim = [
        HopEdge {
            node_id: Uuid::nil(),
            scheme: "raw".to_owned(),
            endpoint: "relay.example:AbC".to_owned(),
            via_endpoint: None,
        },
        HopEdge {
            node_id: Uuid::nil(),
            scheme: "raw".to_owned(),
            endpoint: "relay.example:abc".to_owned(),
            via_endpoint: None,
        },
    ];
    assert!(check_route_hops_with_ingress(None, None, &verbatim, DEFAULT_HOP_TTL).is_ok());
}

#[test]
fn calc_loop_route_decision_adaptation() {
    let resolved = |n: u128, endpoint: &str| ResolvedHop {
        hop_index: 0,
        node_id: node(n),
        scheme: "tls".to_owned(),
        endpoint: endpoint.to_owned(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions: HashMap::new(),
    };
    let ok = RouteDecision {
        rule_id: node(50),
        hops: vec![resolved(1, "a:443"), resolved(2, "b:443")],
        target: None,
        pro_extensions: HashMap::new(),
    };
    assert!(check_route_decision_with_ingress(&ok, Some(node(9)), None, DEFAULT_HOP_TTL).is_ok());
    let bad = RouteDecision {
        hops: vec![resolved(1, "a:443"), resolved(1, "a:8443")],
        ..ok
    };
    assert!(matches!(
        check_route_decision_with_ingress(&bad, None, None, DEFAULT_HOP_TTL),
        Err(LoopError::SelfLoop(_))
    ));
}

#[test]
fn calc_loop_directed_edges_graph() {
    let (a, b, c, d) = (node(1), node(2), node(3), node(4));
    // Disjoint chains and a diamond DAG are fine.
    assert!(check_directed_edges(&[(a, b), (c, d)]).is_ok());
    assert!(check_directed_edges(&[(a, b), (a, c), (b, d), (c, d)]).is_ok());
    assert!(check_directed_edges(&[(a, c), (b, c)]).is_ok());
    assert!(check_directed_edges(&[]).is_ok());
    assert!(matches!(
        check_directed_edges(&[(a, a)]),
        Err(LoopError::SelfLoop(_))
    ));
    match check_directed_edges(&[(a, b), (b, a)]) {
        Err(LoopError::Cycle(path)) => {
            let ids: Vec<Uuid> = path.iter().map(|v| v.node_id).collect();
            assert_eq!(ids, vec![a, b]);
        }
        other => panic!("expected Cycle, got {other:?}"),
    }
    assert!(matches!(
        check_directed_edges(&[(a, b), (b, c), (c, a)]),
        Err(LoopError::Cycle(_))
    ));
    // Cycle hiding in a later component is still found.
    assert!(matches!(
        check_directed_edges(&[(a, b), (c, d), (d, c)]),
        Err(LoopError::Cycle(_))
    ));
}
