// Actual cookie login and HTTP EventSource endpoint, backed by a real
// migrated database and production services on a loopback test listener.
#[cfg(test)]
mod stream_contracts {
    use super::*;
    use relvo_panel_core::dto::{QuotaGrantCreateRequest, QuotaPolicyCreateRequest};
    use relvo_panel_core::entity::{user, workspace, workspace_member};
    use relvo_panel_core::routes::auth::{CSRF_COOKIE_NAME, CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
    use relvo_panel_core::services::quota::QuotaService;
    use relvo_panel_core::traits::PanelEvent;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    fn loopback_client() -> reqwest::Client {
        // Isolated test filters cannot depend on any other test installing
        // the workspace's rustls-no-provider choice first.
        #[expect(deprecated, reason = "Relvo selects the ring provider")]
        let _ = rustls::crypto::ring::default_provider().install_default();
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("loopback test client")
    }

    struct Member {
        user: Uuid,
        workspace: Uuid,
        cookie: String,
        csrf: String,
    }

    async fn login(fx: &Fixture, role: &str) -> Member {
        let user = Uuid::new_v4();
        let workspace = Uuid::new_v4();
        let email = format!("{user}@example.test");
        let password = Uuid::new_v4().to_string();
        let phc =
            relvo_crypto::password::hash_password(password.as_bytes()).expect("test password");
        user::ActiveModel {
            id: Set(user),
            email: Set(email.clone()),
            password_hash: Set(phc),
            role: Set(role.into()),
            tg_chat_id: Set(String::new()),
            ..Default::default()
        }
        .insert(&fx.db)
        .await
        .expect("test account");
        workspace::ActiveModel {
            id: Set(workspace),
            kind: Set("personal".into()),
            name: Set(user.to_string()),
            status: Set("active".into()),
            ..Default::default()
        }
        .insert(&fx.db)
        .await
        .expect("active workspace");
        workspace_member::ActiveModel {
            user_id: Set(user),
            workspace_id: Set(workspace),
        }
        .insert(&fx.db)
        .await
        .expect("member");
        let response = loopback_client()
            .post(format!("http://{}/s/api/v1/auth/login", fx.addr))
            .json(&serde_json::json!({"email":email,"password":password}))
            .send()
            .await
            .expect("login");
        assert!(response.status().is_success());
        let value = |name: &str| {
            response
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .filter_map(|v| v.split(';').next())
                .find_map(|v| {
                    v.split_once('=')
                        .filter(|(k, _)| *k == name)
                        .map(|(_, v)| v.to_owned())
                })
                .expect("cookie from login")
        };
        let csrf = value(CSRF_COOKIE_NAME);
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={}; {CSRF_COOKIE_NAME}={csrf}",
            value(SESSION_COOKIE_NAME)
        );
        Member {
            user,
            workspace,
            cookie,
            csrf,
        }
    }

    async fn open(fx: &Fixture, m: &Member) -> reqwest::Response {
        loopback_client()
            .get(format!("http://{}/s/api/v1/stream/events", fx.addr))
            .header("cookie", &m.cookie)
            .send()
            .await
            .expect("subscribe")
    }

    async fn policy(q: &QuotaService) -> Uuid {
        let p:QuotaPolicyCreateRequest = serde_json::from_value(serde_json::json!({"name":"stream test", "traffic_limit_bytes":0,"max_rules":0,"max_ports":0})).expect("policy request");
        q.create_policy(&p, None).await.expect("policy").id
    }

    async fn grant(q: &QuotaService, p: Uuid, w: Uuid) -> Uuid {
        q.create_grant(
            &QuotaGrantCreateRequest {
                workspace_id: w,
                policy_id: p,
                total_bytes: 1024,
                expires_at: None,
                external_ref: None,
                metadata: None,
            },
            None,
        )
        .await
        .expect("grant")
        .id
    }

    async fn read_to(response: &mut reqwest::Response, word: &str) -> String {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut text = String::new();
            while !text.contains(word) {
                let part = response
                    .chunk()
                    .await
                    .expect("read stream")
                    .expect("expected event");
                text.push_str(&String::from_utf8_lossy(&part));
            }
            text
        })
        .await
        .expect("timely event")
    }

    #[tokio::test]
    async fn route_rate_stream_skips_foreign_unowned_and_misattributed_events() {
        use relvo_panel_core::entity::node_group;
        use relvo_panel_core::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};
        use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

        let fx = Fixture::serve("/s").await;
        let first = login(&fx, "user").await;
        let second = login(&fx, "user").await;
        let group = Uuid::new_v4();
        let node = Uuid::new_v4();
        let own = Uuid::new_v4();
        let foreign = Uuid::new_v4();
        node_group::ActiveModel {
            id: Set(group),
            name: Set("test-group".into()),
            role: Set("ingress".into()),
            billing_direction: Set("both".into()),
            multiplier_mode: Set("ingress_only".into()),
            multiplier_bps: Set(10000),
            overhead_factor_bps: Set(10000),
            allow_private_targets: Set(false),
            ..Default::default()
        }
        .insert(&fx.db)
        .await
        .expect("group");
        for (rule, workspace) in [(own, first.workspace), (foreign, second.workspace)] {
            fx.db.execute_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
                "INSERT INTO route(id, workspace_id, ingress_group_id, remark, tags, lifecycle_state,
                  protocol, matcher_type, matcher_value, port_map_mode, direction, hops_json,
                  target_pool_json, dns_policy, inbound_proxy_protocol, outbound_proxy_protocol,
                  guard_policy_json, traffic_reset_cycle)
                 VALUES(?,?,?,'fixture','[]','active','tcp','port','12443','many_to_one',
                  'forward','[]','[]','prefer_v4','off','off','{}','none')",
                [rule.into(),workspace.into(),group.into()]
            )).await.expect("route");
        }
        let source = DbSnapshotSource::new(fx.db.clone(), "test");
        let owners = source
            .rate_owners(&[own, foreign, Uuid::new_v4()])
            .await
            .expect("owners");
        assert_eq!(owners.len(), 2);
        assert_eq!(owners[&own], first.workspace);
        assert_eq!(owners[&foreign], second.workspace);
        let mut response = open(&fx, &first).await;
        for (id, owner, actor, rate) in [
            (foreign, Some(owners[&foreign]), node, 101),
            (foreign, Some(owners[&own]), node, 102),
            (own, None, node, 103),
            (own, Some(owners[&own]), Uuid::new_v4(), 104),
            (own, Some(owners[&own]), node, 105),
        ] {
            fx.state
                .event_bus
                .publish(PanelEvent {
                    event_id: Uuid::new_v4(),
                    event_type: "route.rate".into(),
                    actor_id: Some(actor),
                    payload: serde_json::json!({
                        "node_id":node,"route_id":id,"workspace_id":owner,"raw_in_bps":rate
                    }),
                    occurred_at_unix: chrono::Utc::now().timestamp(),
                })
                .await
                .expect("publish sample");
        }
        let text = read_to(&mut response, r#""raw_in_bps":105"#).await;
        assert_eq!(text.matches("event: route.rate").count(), 1);
        assert!(text.contains("id: 1\n") && text.contains(&own.to_string()));
        assert!(!text.contains(&foreign.to_string()));
        drop(response);
        fx.cleanup();
    }

    #[tokio::test]
    async fn workspace_events_have_recipient_local_ids_and_session_signout_ends_idle_stream() {
        let fx = Fixture::serve("/s").await;
        let first = login(&fx, "user").await;
        let second = login(&fx, "user").await;
        let q = QuotaService::from_state(&fx.state);
        let p = policy(&q).await;
        let mut response = open(&fx, &first).await;
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let other = grant(&q, p, second.workspace).await;
        let own = grant(&q, p, first.workspace).await;
        let text = read_to(&mut response, &own.to_string()).await;
        assert!(text.contains("event: quota.grant_changed") && text.contains("id: 1\n"));
        assert!(!text.contains(&other.to_string()));
        q.delete_grant(own, None).await.expect("remove grant");
        let removed = read_to(&mut response, "deleted").await;
        assert!(removed.contains("id: 2\n") && removed.contains(&own.to_string()));
        fx.sessions
            .revoke_all_for_user(first.user)
            .await
            .expect("sign out all sessions");
        assert!(
            tokio::time::timeout(Duration::from_secs(3), response.chunk())
                .await
                .expect("idle stream promptly ends")
                .expect("clean end")
                .is_none()
        );
        assert_eq!(
            open(&fx, &first).await.status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        // Real self-service individual-session revocation must wake the
        // idle client just as promptly as force-signout for an entire user.
        let mut idle = open(&fx, &second).await;
        assert!(idle.status().is_success());
        let client = loopback_client();
        let url = format!("http://{}/s/api/v1/auth/sessions", fx.addr);
        let sessions: serde_json::Value = client
            .get(&url)
            .header("cookie", &second.cookie)
            .send()
            .await
            .expect("list own sessions")
            .json()
            .await
            .expect("session list");
        let id = sessions["data"][0]["id"].as_str().expect("own session id");
        let removed = client
            .delete(format!("{url}/{id}"))
            .header("Origin", format!("http://{}", fx.addr))
            .header(CSRF_HEADER_NAME, &second.csrf)
            .header("cookie", &second.cookie)
            .send()
            .await
            .expect("remove own browser session");
        assert!(removed.status().is_success());
        assert!(
            tokio::time::timeout(Duration::from_secs(3), idle.chunk())
                .await
                .expect("individual signout wakes stream")
                .expect("clean end")
                .is_none()
        );
        fx.cleanup();
    }

    #[tokio::test]
    async fn current_role_and_membership_govern_already_open_web_streams() {
        let fx = Fixture::serve("/s").await;
        let operator = login(&fx, "super_admin").await;
        let ordinary = login(&fx, "user").await;
        let mut op = open(&fx, &operator).await;
        let member = open(&fx, &ordinary).await;
        assert!(op.status().is_success() && member.status().is_success());
        let q = QuotaService::from_state(&fx.state);
        let p = policy(&q).await;
        assert!(
            read_to(&mut op, &p.to_string())
                .await
                .contains("event: quota.policy_changed")
        );
        user::Entity::update_many()
            .set(user::ActiveModel {
                role: Set("user".into()),
                ..Default::default()
            })
            .filter(user::Column::Id.eq(operator.user))
            .exec(&fx.db)
            .await
            .expect("operator demoted");
        let removed = workspace::Entity::delete_by_id(ordinary.workspace)
            .exec(&fx.db)
            .await
            .expect("workspace removed");
        assert_eq!(removed.rows_affected, 1);
        // A normal, scoped change wakes both readers. No pre-authorized
        // payload queue can survive the account/membership transition.
        let _ = grant(&q, p, operator.workspace).await;
        // A committed tombstone from the deleted workspace can still be in
        // flight on the bus; it must cause a live membership recheck.
        fx.state.event_bus.publish(PanelEvent{event_id:Uuid::new_v4(),event_type:"route.changed".into(),actor_id:None,payload:serde_json::json!({"route_id":Uuid::new_v4(),"workspace_id":ordinary.workspace,"action":"deleted"}),occurred_at_unix:chrono::Utc::now().timestamp()}).await.expect("publish deletion");
        for mut stream in [op, member] {
            assert!(
                tokio::time::timeout(Duration::from_secs(3), stream.chunk())
                    .await
                    .expect("timely close")
                    .expect("clean end")
                    .is_none()
            );
        }
        assert_eq!(
            open(&fx, &ordinary).await.status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            open(&fx, &operator).await.status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        fx.cleanup();
    }
    // A deterministic scheduling barrier in front of the actual Community
    // policy. Verify a legitimate account-claims update committed *while*
    // permission is being checked, not just before a stream is opened.
    #[derive(Default)]
    struct Gate {
        arm: std::sync::atomic::AtomicBool,
        checking: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl relvo_panel_core::traits::PolicyAuthorizer for Gate {
        async fn authorize(
            &self,
            s: &AuthSubject,
            action: relvo_panel_core::traits::AuthAction,
            resource: relvo_panel_core::traits::AuthResource,
            owner: Option<Uuid>,
        ) -> Result<(), relvo_panel_core::ApiError> {
            use relvo_panel_core::traits::{AuthAction, AuthResource};
            let permit = WebSessionAuthorizer
                .authorize(s, action, resource, owner)
                .await;
            if action == AuthAction::Read
                && resource == AuthResource::Quota
                && self.arm.swap(false, std::sync::atomic::Ordering::AcqRel)
            {
                self.checking.notify_one();
                self.release.notified().await;
            }
            permit
        }
    }

    #[tokio::test]
    async fn changed_claims_close_stream_even_during_a_resource_decision() {
        use relvo_panel_core::entity::session;
        let gate = Arc::new(Gate::default());
        let fx = Fixture::serve_with_policy("/s", gate.clone()).await;
        let user = login(&fx, "user").await;
        let q = QuotaService::from_state(&fx.state);
        let p = policy(&q).await;
        let mut stream = open(&fx, &user).await;
        assert!(stream.status().is_success());
        let first = grant(&q, p, user.workspace).await;
        assert!(
            read_to(&mut stream, &first.to_string())
                .await
                .contains("id: 1\n")
        );
        gate.arm.store(true, std::sync::atomic::Ordering::Release);
        let _ = grant(&q, p, user.workspace).await;
        tokio::time::timeout(Duration::from_secs(3), gate.checking.notified())
            .await
            .expect("in resource permission check");
        let changes = session::Entity::update_many()
            .set(session::ActiveModel {
                scopes_json: Set(r#"["routes.read"]"#.into()),
                ..Default::default()
            })
            .filter(session::Column::UserId.eq(user.user))
            .exec(&fx.db)
            .await
            .expect("reduce session's granted scopes");
        assert_eq!(changes.rows_affected, 1);
        gate.release.notify_one();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), stream.chunk())
                .await
                .expect("updated claims invalidate current frame")
                .expect("clean end")
                .is_none()
        );
        fx.cleanup();
    }
}
