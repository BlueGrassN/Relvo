#[cfg(test)]
mod suite {
    //! Port-table export tests: `GeoDNS` preference, pinned fallback,
    //! listen-IP fallback, CSV escaping, format negotiation.

    use axum::http::StatusCode as HttpStatus;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::super::tests::suite::{
        World, admin_subject, get_raw, make_route, setup, user_subject,
    };
    use crate::dto::{NodeGroupUpdateRequest, NodeUpdateRequest};
    use crate::services::node::NodeService;
    use crate::services::node_group::NodeGroupService;
    use crate::services::route::addresses::public_addr_hosts;

    #[test]
    fn public_addrs_parsing_shapes() {
        for invalid in [
            json!("geo.example.com"),
            json!([{"host": "obj.example"}]),
            json!([["nested.example"]]),
            Value::Null,
        ] {
            assert!(public_addr_hosts(&invalid).is_err());
        }
        assert_eq!(
            public_addr_hosts(&json!(["a.example", "b.example", "a.example"])).unwrap(),
            vec!["a.example", "b.example"]
        );
        assert_eq!(public_addr_hosts(&json!([])).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn public_addrs_normalizes_only_host_routes_before_dedup() {
        assert_eq!(
            public_addr_hosts(&json!([
                " 192.0.2.7/32 ",
                "Keep.Example.",
                "192.0.2.7",
                "::ffff:192.0.2.7/128",
                "2001:0db8:0::7/128",
                "2001:db8::7",
                "2001:0DB8:0::8",
                "192.0.2.0/24",
                "2001:db8::/64",
                "192.0.2.7/128",
                "2001:db8::7/32",
                "2001:db8::7/129",
                "bad.example/32",
            ]))
            .unwrap(),
            vec![
                "192.0.2.7",
                "Keep.Example.",
                "2001:db8::7",
                "2001:0DB8:0::8",
                "192.0.2.0/24",
                "2001:db8::/64",
                "192.0.2.7/128",
                "2001:db8::7/32",
                "2001:db8::7/129",
                "bad.example/32",
            ]
        );
    }

    async fn route_with_remark(w: &World, port: u32, remark: &str) -> Uuid {
        let created = make_route(w, w.ws, w.group_in, port, json!([])).await;
        let svc = w.routes();
        let patch: crate::dto::route::RouteUpdateRequest =
            serde_json::from_value(json!({"remark": remark})).expect("patch");
        svc.update(created.id, &patch, None)
            .await
            .expect("remark update");
        created.id
    }

    async fn assert_host_route_exports(w: &World, route_id: Uuid, hosts: &[&str]) {
        let app = w.app(user_subject(w.ws));
        let (status, bytes, _headers) =
            get_raw(app, "/api/v1/routes/export-port-table?fmt=json").await;
        assert_eq!(status, HttpStatus::OK);
        let v: Value = serde_json::from_slice(&bytes).expect("json");
        let rows: Vec<_> = hosts
            .iter()
            .map(|host| {
                json!({
                    "route_id": route_id,
                    "remark": "cidr-port",
                    "protocol": "tcp",
                    "host": host,
                    "port_start": 18204, "port_end": 18206
                })
            })
            .collect();
        assert_eq!(v["data"], json!({"rows": rows, "total": rows.len()}));

        let app = w.app(user_subject(w.ws));
        let (status, bytes, headers) =
            get_raw(app, "/api/v1/routes/export-port-table?fmt=csv").await;
        assert_eq!(status, HttpStatus::OK);
        assert_eq!(
            headers.get("content-disposition").expect("attachment"),
            "attachment; filename=\"port-table.csv\""
        );
        let csv_rows: Vec<_> = hosts
            .iter()
            .map(|host| format!("{route_id},cidr-port,tcp,{host},18204,18206"))
            .collect();
        assert_eq!(
            String::from_utf8(bytes).expect("utf8 csv"),
            format!(
                "route_id,remark,protocol,host,port_start,port_end\n{}\n",
                csv_rows.join("\n")
            )
        );
    }

    #[tokio::test]
    async fn export_saved_node_and_group_host_routes_without_rewriting_storage() {
        let w = setup().await;
        let nodes = NodeService::from_state(&w.state);
        let groups = NodeGroupService::from_state(&w.state);
        let node_addrs = json!([
            "8.8.8.8",
            "pinned.example",
            "8.8.8.8/32",
            "2606:4700:4700::1111/128"
        ]);
        let saved_node = nodes
            .update_node(
                w.node_in2,
                NodeUpdateRequest {
                    public_addrs: Some(node_addrs.clone()),
                    ..Default::default()
                },
            )
            .await
            .expect("save node addresses");
        assert_eq!(saved_node.public_addrs, node_addrs);

        let req: crate::dto::route::RouteCreateRequest = serde_json::from_value(json!({
            "workspace_id": w.ws,
            "ingress_group_id": w.group_plain,
            "pinned_ingress_node_id": w.node_in2,
            "remark": "cidr-port",
            "protocol": "tcp",
            "matcher_type": "port",
            "matcher_value": "18204-18206",
            "targets": [{"host": "origin.example", "port": 443}]
        }))
        .expect("valid pinned route");
        let route = w.routes().create(&req, None).await.expect("pinned route");
        assert_host_route_exports(
            &w,
            route.id,
            &["8.8.8.8", "pinned.example", "2606:4700:4700::1111"],
        )
        .await;

        let group_addrs = json!([
            "9.9.9.9/32",
            "2620:fe::fe/128",
            "group.example",
            "2620:fe::fe"
        ]);
        let saved_group = groups
            .update_group(
                w.group_plain,
                NodeGroupUpdateRequest {
                    public_addrs: Some(group_addrs.clone()),
                    ..Default::default()
                },
            )
            .await
            .expect("save group addresses");
        assert_eq!(saved_group.public_addrs.as_ref(), Some(&group_addrs));

        // Adding a group endpoint must supersede the pinned node endpoints.
        assert_host_route_exports(&w, route.id, &["9.9.9.9", "2620:fe::fe", "group.example"]).await;
        assert_eq!(
            nodes
                .get_node(w.node_in2)
                .await
                .expect("read node")
                .public_addrs,
            node_addrs
        );
        assert_eq!(
            groups
                .get_group(w.group_plain)
                .await
                .expect("read group")
                .public_addrs,
            Some(group_addrs)
        );
        w.close().await;
    }

    #[tokio::test]
    async fn export_prefers_group_geodns_json_and_csv_escaping() {
        let w = setup().await;
        let _route_id = route_with_remark(&w, 18200, "a,\"b\"").await;

        let app = w.app(admin_subject());
        let (status, bytes, _headers) =
            get_raw(app, "/api/v1/routes/export-port-table?fmt=json").await;
        assert_eq!(status, HttpStatus::OK);
        let v: Value = serde_json::from_slice(&bytes).expect("json");
        let rows = v["data"]["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 1, "{v}");
        assert_eq!(rows[0]["host"], "geo.example.com");
        assert_eq!(rows[0]["port_start"], 18200);

        let app = w.app(admin_subject());
        let (status, bytes, headers) =
            get_raw(app, "/api/v1/routes/export-port-table?fmt=csv").await;
        assert_eq!(status, HttpStatus::OK);
        assert_eq!(
            headers
                .get("content-type")
                .expect("ct")
                .to_str()
                .expect("ct"),
            "text/csv; charset=utf-8"
        );
        let csv = String::from_utf8(bytes).expect("utf8 csv");
        assert!(
            csv.starts_with("route_id,remark,protocol,host,port_start,port_end\n"),
            "{csv}"
        );
        // Remark `a,"b"` must be RFC4180-escaped as "a,""b""".
        assert!(csv.contains("\"a,\"\"b\"\"\""), "{csv}");
        assert!(csv.contains(",geo.example.com,18200,18200"), "{csv}");
        w.close().await;
    }

    #[tokio::test]
    async fn export_fallback_pinned_node_then_listen_ip_and_bad_fmt() {
        let w = setup().await;
        // group_plain has no public_addrs; pin node_in2 (member of it)
        // whose public_addrs are pinned.example.
        let req = json!({
            "workspace_id": w.ws,
            "ingress_group_id": w.group_plain,
            "pinned_ingress_node_id": w.node_in2,
            "protocol": "tcp",
            "matcher_type": "port",
            "matcher_value": "18201",
            "targets": [{"host": "origin.example", "port": 443}]
        });
        let body: crate::dto::route::RouteCreateRequest =
            serde_json::from_value(req).expect("valid");
        w.routes().create(&body, None).await.expect("pinned route");

        // Unpinned route in the same plain group with a listen override.
        let req = json!({
            "workspace_id": w.ws,
            "ingress_group_id": w.group_plain,
            "listen_ip_override": "192.0.2.5",
            "protocol": "tcp",
            "matcher_type": "port",
            "matcher_value": "18202",
            "targets": [{"host": "origin.example", "port": 443}]
        });
        let body: crate::dto::route::RouteCreateRequest =
            serde_json::from_value(req).expect("valid");
        w.routes().create(&body, None).await.expect("plain route");

        // Foreign-workspace route must not leak to a tenant user.
        let _foreign = make_route(&w, w.ws2, w.group_in, 18203, json!([])).await;

        let app = w.app(user_subject(w.ws));
        let (status, bytes, _h) = get_raw(
            app,
            &format!(
                "/api/v1/routes/export-port-table?fmt=json&workspace_id={}",
                w.ws
            ),
        )
        .await;
        assert_eq!(status, HttpStatus::OK);
        let v: Value = serde_json::from_slice(&bytes).expect("json");
        let rows = v["data"]["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{v}");
        let host_for_port = |port: u64| {
            rows.iter()
                .find(|r| r["port_start"] == port)
                .map(|r| r["host"].clone())
                .expect("row for port")
        };
        assert_eq!(host_for_port(18201), "pinned.example");
        assert_eq!(host_for_port(18202), "192.0.2.5");

        let app = w.app(admin_subject());
        let (status, _bytes, _h) = get_raw(app, "/api/v1/routes/export-port-table?fmt=xml").await;
        assert_eq!(status, HttpStatus::BAD_REQUEST);
        w.close().await;
    }

    #[tokio::test]
    async fn export_csv_formula_injection_neutralized_json_unchanged() {
        let w = setup().await;
        let remark = "=HYPERLINK(\"https://evil.example\",\"x\")";
        let _route_id = route_with_remark(&w, 18310, remark).await;

        let app = w.app(admin_subject());
        let (status, bytes, _h) = get_raw(app, "/api/v1/routes/export-port-table?fmt=json").await;
        assert_eq!(status, HttpStatus::OK);
        let v: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(v["data"]["rows"][0]["remark"], remark);

        let app = w.app(admin_subject());
        let (status, bytes, _h) = get_raw(app, "/api/v1/routes/export-port-table?fmt=csv").await;
        assert_eq!(status, HttpStatus::OK);
        let csv = String::from_utf8(bytes).expect("utf8 csv");
        assert!(
            csv.contains("\"'=HYPERLINK(\"\"https://evil.example\"\",\"\"x\"\")\""),
            "{csv}"
        );
        w.close().await;
    }
}
