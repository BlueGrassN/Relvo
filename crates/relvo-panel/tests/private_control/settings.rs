use super::*;

impl Panel {
    fn settings(&self, method: &str) -> reqwest::RequestBuilder {
        let path = if method == "POST" { "/check" } else { "" };
        self.http
            .request(
                method.parse().unwrap(),
                format!("{}/api/v1/settings/agent{path}", self.base),
            )
            .header("cookie", &self.cookie)
            .header("Origin", self.base.strip_suffix(SECRET).unwrap())
            .header(
                "x-csrf-token",
                self.cookie
                    .split("; ")
                    .find_map(|item| item.strip_prefix("relvo_csrf="))
                    .unwrap(),
            )
    }

    async fn configured(&self) -> Value {
        self.settings("GET")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["data"]
            .clone()
    }
}

async fn validate_settings(panel: &Panel) -> u16 {
    let blank = panel.configured().await;
    assert_eq!(blank["configured"], false);
    assert_eq!(blank["port"], 9443);
    assert_eq!(
        panel.assembled.state.control_endpoints(),
        Vec::<String>::new()
    );
    let url = format!("{}/api/v1/settings/agent", panel.base);
    assert_eq!(panel.http.get(&url).send().await.unwrap().status(), 401);
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    let data = json!({"host":"127.0.0.1","port":port});
    assert_eq!(
        panel
            .http
            .put(&url)
            .header("cookie", &panel.cookie)
            .json(&data)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        panel
            .settings("PUT")
            .json(&data)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    drop(probe);
    for host in [
        "https://agent.example",
        "[::1]:443",
        "agent.example:443",
        "127.0.0.1:443",
        "bad.name/",
        "0.0.0.0",
        "*.example",
        "a.node.relvo.internal",
    ] {
        assert_eq!(
            panel
                .settings("POST")
                .json(&json!({"host":host,"port":port}))
                .send()
                .await
                .unwrap()
                .status(),
            400,
            "{host}"
        );
    }
    for host in ["2001:db8::5", "s1.agent.example", "127.0.0.1"] {
        panel
            .settings("POST")
            .json(&json!({"host":host,"port":port}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    assert_eq!(panel.configured().await["configured"], false);
    port
}

#[tokio::test]
async fn admin_settings_bind_check_reconfigure_push_and_restore() {
    let panel = Panel::fixture(temp_dir("agent-settings"), false).await;
    let port = validate_settings(&panel).await;
    let data = json!({"host":"127.0.0.1","port":port});
    panel
        .settings("PUT")
        .json(&data)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let id = panel.enroll("direct").await;
    assert_eq!(
        id.agent_endpoints,
        [format!("wss://127.0.0.1:{port}{SECRET}/agent-ws")]
    );
    let old = Endpoint::parse(&id.agent_endpoints[0]).unwrap();
    let dialer = panel.dialer(&id);
    let mut live = connect(&dialer, &old).await;
    auth(&mut live, &id, true).await;
    panel.status(id.node_id, true, "online").await;
    let next = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    panel
        .settings("PUT")
        .json(&json!({"host":"localhost","port":next}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let Payload::EndpointsUpdate(update) = read(&mut live).await else {
        panic!("missing endpoint update")
    };
    assert_eq!(
        update.agent_endpoints,
        [format!("wss://localhost:{next}{SECRET}/agent-ws")]
    );
    assert_ne!(update.panel_signature, [] as [u8; 0]);
    let endpoint = Endpoint::parse(&update.agent_endpoints[0]).unwrap();
    let mut revised = connect(&dialer, &endpoint).await;
    auth(&mut revised, &id, true).await;
    // Previous port remains reachable during the overlap.
    assert!(dialer.dial(&old, &[]).await.is_ok());
    drop(revised);
    panel.stop.send_replace(true);
    timeout(BOUND, panel.job).await.unwrap().unwrap().unwrap();
    let reboot = Panel::fixture(panel.dir, false).await;
    let current = reboot.configured().await;
    assert_eq!(current["host"], "localhost");
    assert_eq!(current["port"], next);
    assert_eq!(current["configured"], true);
    let mut resumed = connect(&reboot.dialer(&id), &endpoint).await;
    auth(&mut resumed, &id, true).await;
    reboot.stop.send_replace(true);
    timeout(BOUND, reboot.job).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn changing_only_the_host_keeps_both_names_valid_until_restart() {
    let panel = Panel::fixture(temp_dir("agent-settings-host"), false).await;
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    for host in ["localhost", "127.0.0.1"] {
        panel
            .settings("PUT")
            .json(&json!({"host":host,"port":port}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    let id = panel.enroll("dual-name").await;
    let endpoint = Endpoint::parse(&id.agent_endpoints[0]).unwrap();
    let mut old = endpoint.clone();
    old.server_name = "localhost".to_owned();
    let dialer = panel.dialer(&id);
    assert!(dialer.dial(&old, &[]).await.is_ok());
    assert!(dialer.dial(&endpoint, &[]).await.is_ok());
    panel.stop.send_replace(true);
    timeout(BOUND, panel.job).await.unwrap().unwrap().unwrap();
    let reboot = Panel::fixture(panel.dir, false).await;
    let dialer = reboot.dialer(&id);
    assert!(dialer.dial(&old, &[]).await.is_err());
    assert!(dialer.dial(&endpoint, &[]).await.is_ok());
    reboot.stop.send_replace(true);
    timeout(BOUND, reboot.job).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn occupied_port_on_reboot_keeps_web_access_and_allows_retry() {
    let panel = Panel::fixture(temp_dir("agent-settings-busy"), false).await;
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let data = json!({"host":"127.0.0.1","port":port});
    panel
        .settings("PUT")
        .json(&data)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    panel.stop.send_replace(true);
    timeout(BOUND, panel.job).await.unwrap().unwrap().unwrap();
    let occupied = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let reboot = Panel::fixture(panel.dir, false).await;
    let current = reboot.configured().await;
    assert_eq!(current["host"], "127.0.0.1");
    assert_eq!(current["port"], port);
    assert_eq!(current["configured"], false);
    assert_eq!(
        reboot.assembled.state.control_endpoints(),
        Vec::<String>::new()
    );
    drop(occupied);
    reboot
        .settings("PUT")
        .json(&data)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(reboot.configured().await["configured"], true);
    reboot.stop.send_replace(true);
    timeout(BOUND, reboot.job).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn ordered_aliases_survive_signed_push_and_real_supervisor_fallback() {
    let panel = Panel::start().await;
    let name = "ordered-addresses";
    let id = panel.enroll(name).await;
    let mut supervisor = panel.supervisor(id.clone(), name);
    supervisor.agent_config.agent_endpoints.clear();
    let config = supervisor.agent_config.clone();
    let task = tokio::spawn(relvo_agent::supervisor::run(supervisor));
    panel.status(id.node_id, true, "online").await;
    let port = u16::try_from(panel.configured().await["port"].as_u64().unwrap()).unwrap();
    let forwarded = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let external = forwarded.local_addr().unwrap().port();

    // Explicit private bind on 127.0.0.1. The first advertised IP is
    // unreachable, the second forwards TLS unmodified, including client auth.
    let data = json!({"host":"127.0.0.2","port":port,"alternates":[
        {"host":"LocalHost.","port":external}, {"host":"::1","port":external}
    ]});
    for invalid in [
        json!([{"host":"127.0.0.2","port":port}]),
        json!([{"host":"a.Example.","port":external},{"host":"A.example","port":external}]),
        json!([{"host":"*.example","port":port}]),
        json!([{"host":"x.node.relvo.internal","port":port}]),
        json!([{"host":"127.0.0.1","port":0}]),
        json!(
            (0..64)
                .map(|i| json!({"host":format!("node{i}.example"),"port":port}))
                .collect::<Vec<_>>()
        ),
    ] {
        let mut rejected = data.clone();
        rejected["alternates"] = invalid;
        let response = panel.settings("PUT").json(&rejected).send().await.unwrap();
        assert_eq!(response.status(), 400);
    }
    assert_eq!(panel.configured().await["alternates"], json!([]));
    panel
        .settings("POST")
        .json(&data)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(panel.configured().await["alternates"], json!([]));
    panel
        .settings("PUT")
        .json(&data)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let expected = vec![
        format!("wss://127.0.0.2:{port}{SECRET}/agent-ws"),
        format!("wss://localhost:{external}{SECRET}/agent-ws"),
        format!("wss://[::1]:{external}{SECRET}/agent-ws"),
    ];
    timeout(BOUND, async {
        loop {
            let current = load_identity(&config, &panel.dir.path).unwrap();
            if current.agent_endpoints == expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("signed update did not reach durable storage");
    assert_eq!(
        panel.enroll("ordered-fresh").await.agent_endpoints,
        expected
    );
    panel.stop.send_replace(true);
    timeout(BOUND, panel.job).await.unwrap().unwrap().unwrap();
    let reboot = Panel::fixture_on(panel.dir, true, port).await;
    let alias = tokio::spawn(async move {
        let (mut upstream, _) = forwarded.accept().await.unwrap();
        let mut actual = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        tokio::io::copy_bidirectional(&mut upstream, &mut actual)
            .await
            .unwrap()
    });
    assert_eq!(reboot.assembled.state.control_endpoints(), expected);
    assert_eq!(
        reboot.configured().await["alternates"],
        json!([
            {"host":"localhost","port":external}, {"host":"::1","port":external}
        ])
    );
    reboot.status(id.node_id, true, "online").await;
    task.abort();
    let _ = task.await;
    let (sent, received) = timeout(BOUND, alias).await.unwrap().unwrap();
    assert!(sent > 0 && received > 0);
    reboot.stop.send_replace(true);
    timeout(BOUND, reboot.job).await.unwrap().unwrap().unwrap();
}
