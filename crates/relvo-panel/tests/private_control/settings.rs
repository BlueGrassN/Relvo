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
