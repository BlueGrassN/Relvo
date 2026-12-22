use super::*;

#[tokio::test]
async fn credentials_extra_fields_invalid_addresses_and_names_never_persist() {
    let w = World::new().await;
    for key in [
        "tunnel_credential",
        "proof",
        "token",
        "unknown",
        "not-for-response",
    ] {
        for pointer in ["", "/paths/0", "/paths/0/legs/0"] {
            let mut body = w.body();
            body.pointer_mut(pointer).unwrap()[key] = json!("not-for-response");
            w.reject(body).await;
        }
    }
    for address in [
        "user:not-for-response@host:443",
        "https://host:443",
        "host/web:443",
        "host:443?q=token",
        "host:0",
        "host:65536",
        "host:+80",
        " host:80",
        "ab..com:10",
        "::1:80",
        "127.0.0.1:80",
        "[::ffff:169.254.169.254]:80",
        "[::1]:80",
    ] {
        let mut body = w.body();
        let hop = &mut body["paths"][0]["legs"][0];
        hop["automatic"] = json!(false);
        hop["endpoint"] = json!(address);
        w.reject(body).await;
    }
    for name in ["", " padded", "line\nbreak", &"a".repeat(65)] {
        let mut body = w.body();
        body["paths"][0]["name"] = json!(name);
        w.reject(body).await;
    }
    let mut body = w.body();
    body["paths"] = json!([w.path(), w.path()]);
    body["paths"][0]["name"] = json!("Example");
    body["paths"][1]["name"] = json!("example");
    w.reject(body).await;
    let mut body = w.body();
    body["paths"] = Value::Array(
        (0..101)
            .map(|i| {
                let mut path = w.path();
                path["name"] = json!(i.to_string());
                path
            })
            .collect(),
    );
    w.reject(body).await;
    let mut oversized = w.body();
    oversized["bad"] = json!("x".repeat(205_000));
    w.reject(oversized).await;
    assert_eq!(
        tunnel_template::Entity::find()
            .all(&w.state.db)
            .await
            .unwrap(),
        Vec::<tunnel_template::Model>::new()
    );
}

#[tokio::test]
async fn pins_membership_role_key_and_loop_must_match_the_inventory() {
    let w = World::new().await;
    for field in ["pin", "group"] {
        let mut body = w.body();
        body["paths"][0][field] = json!(Uuid::new_v4());
        w.reject(body).await;
    }
    let mut stale = w.body();
    stale["paths"][0]["legs"][0]["endpoint"] = json!("old.example:8443");
    w.reject(stale).await;
    let db = &w.state.db;
    exec(
        db,
        "UPDATE node_group SET role='relay' WHERE role='egress'",
        vec![],
    )
    .await;
    w.reject(w.body()).await;
    exec(
        db,
        "UPDATE node_group SET role='egress' WHERE role='relay'",
        vec![],
    )
    .await;
    exec(
        db,
        "UPDATE node SET ed25519_pubkey='' WHERE id=?",
        vec![w.exit.into()],
    )
    .await;
    w.reject(w.body()).await;
    exec(
        db,
        "UPDATE node SET ed25519_pubkey=(SELECT ed25519_pubkey FROM node WHERE id=?) WHERE id=?",
        vec![w.entry.into(), w.exit.into()],
    )
    .await;
    exec(db,"INSERT INTO node_group_member (group_id,node_id,weight,priority,is_backup) VALUES (?,?,100,0,FALSE)",
        vec![w.ingress.into(),w.exit.into()]).await;
    let mut unpinned = w.body();
    unpinned["paths"][0]["pin"] = json!("");
    w.reject(unpinned).await;
    w.save(w.body()).await;
}

#[tokio::test]
async fn a_stale_catalog_is_readable_and_entries_can_be_removed_individually() {
    let w = World::new().await;
    let mut body = w.body();
    let mut manual = w.path();
    manual["name"] = json!("manual");
    manual["legs"][0] =
        json!({"nodeId":w.exit,"transport":"wss","automatic":false,"endpoint":"alt.example:443"});
    body["paths"] = json!([w.path(), manual]);
    let saved = w.save(body.clone()).await;
    exec(
        &w.state.db,
        "DELETE FROM node WHERE id=?",
        vec![w.exit.into()],
    )
    .await;
    assert_eq!(w.get().await, saved);
    body["revision"] = saved["revision"].clone();
    body["paths"] = json!([w.path()]);
    let reduced = w.save(body.clone()).await;
    body["revision"] = reduced["revision"].clone();
    body["paths"][0]["name"] = json!("changed");
    w.reject(body.clone()).await;
    body["paths"] = json!([]);
    assert_eq!(w.save(body).await["paths"], json!([]));
}

#[tokio::test]
async fn assigned_streams_need_registration_one_live_listener_and_one_automatic_hop() {
    let mut w = World::new().await;
    exec(
        &w.state.db,
        "UPDATE node SET tunnel_endpoint=? WHERE id=?",
        vec![
            json!({"addr":"exit.example","port":8443,"tunnel_listens":[
                {"scheme":"fixture_stream","addr":"q.example","port":9443},
                {"scheme":"second_stream","addr":"mux.example","port":9555}
            ]})
            .into(),
            w.exit.into(),
        ],
    )
    .await;
    let mut body = w.body();
    body["paths"][0]["legs"][0] = json!({"nodeId":w.exit,"transport":"fixture_stream","endpoint":"q.example:9443","automatic":true});
    w.reject(body.clone()).await;
    w.state.assigned_streams = AssignedStreams::new(&["fixture_stream", "second_stream"]).unwrap();
    let mut manual = body.clone();
    manual["paths"][0]["legs"][0]["automatic"] = json!(false);
    w.reject(manual).await;
    let mut wrong = body.clone();
    wrong["paths"][0]["legs"][0]["endpoint"] = json!("exit.example:8443");
    w.reject(wrong).await;
    let saved = w.save(body.clone()).await;
    body["revision"] = saved["revision"].clone();
    body["paths"][0]["legs"][0] = json!({"nodeId":w.exit,"transport":"second_stream","endpoint":"mux.example:9555","automatic":true});
    w.save(body).await;
}

#[tokio::test]
async fn managed_tls_cannot_be_reused_for_wss_even_with_a_host_alias() {
    let w = World::new().await;
    exec(
        &w.state.db,
        "UPDATE node SET tunnel_endpoint=? WHERE id=?",
        vec![
            json!({"mode":"auto_tls","addr":"exit.example","port":8443}).into(),
            w.exit.into(),
        ],
    )
    .await;
    let mut body = w.body();
    body["paths"][0]["legs"][0] = json!({"nodeId":w.exit,"transport":"wss","endpoint":"Exit.EXAMPLE:08443","automatic":false});
    w.reject(body).await;
    w.save(w.body()).await;
}
