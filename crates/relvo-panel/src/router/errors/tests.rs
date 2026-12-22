#![cfg(test)]

use super::*;
use axum::{
    Router,
    extract::Path,
    middleware::from_fn_with_state,
    routing::{get, post},
};
use reqwest::{Client, Response as HttpResponse};
use std::net::Ipv4Addr;
use tokio::net::TcpListener;

const PREFIX: &str = "/mount/api/v1";

async fn server() -> (Client, String, tokio::task::JoinHandle<()>) {
    #[expect(deprecated, reason = "Relvo selects the ring provider")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let router = Router::new()
        .route(
            "/mount/api/v1/raw/{status}",
            get(|Path(status): Path<u16>| async move {
                (
                    StatusCode::from_u16(status).unwrap(),
                    "private parser diagnostic",
                )
            }),
        )
        .route(
            "/mount/api/v1/write",
            post(|Json(body): Json<Value>| async move { Json(body) }),
        )
        .route(
            "/mount/api/v1/replayed",
            get(|| async {
                (
                    StatusCode::CONFLICT,
                    [("x-request-id", "current-attempt")],
                    Json(json!({"code":"CONFLICT", "message":"Request conflict",
                               "details":{"item":"id"}, "request_id":"original-operation"})),
                )
            }),
        )
        .route(
            "/mount/api/v1/large",
            get(|| async { (StatusCode::BAD_REQUEST, "x".repeat(70_000)) }),
        )
        .route(
            "/mount/api/v10/outside",
            get(|| async { (StatusCode::NOT_FOUND, "not an API route") }),
        )
        .layer(from_fn_with_state(PREFIX.to_owned(), envelope));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = Client::builder().no_proxy().build().unwrap();
    (client, base, task)
}

async fn error(response: HttpResponse, status: u16) -> Value {
    assert_eq!(response.status().as_u16(), status);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!response.headers()["x-request-id"].is_empty());
    let error: Value = response.json().await.unwrap();
    assert_eq!(error.as_object().unwrap().len(), 4);
    for field in ["code", "message", "request_id"] {
        assert!(error[field].as_str().is_some_and(|s| !s.is_empty()));
    }
    assert!(error["details"].is_object());
    assert!(!error.to_string().contains("private parser diagnostic"));
    error
}

#[tokio::test]
async fn all_client_and_server_error_statuses_use_the_api_contract() {
    let (client, base, task) = server().await;
    for status in 400..=599 {
        let url = format!("{base}{PREFIX}/raw/{status}");
        let value = error(client.get(url).send().await.unwrap(), status).await;
        if status == 500 {
            assert_eq!(value["message"], "Internal server error");
        }
    }
    task.abort();
}

#[tokio::test]
async fn extraction_replay_limits_and_non_api_boundaries() {
    let (client, base, task) = server().await;
    for (suffix, expected) in [
        ("missing", 404),
        ("write", 405),
        ("raw/invalid", 400),
        ("large", 400),
    ] {
        let url = format!("{base}{PREFIX}/{suffix}");
        error(client.get(url).send().await.unwrap(), expected).await;
    }
    let write = format!("{base}{PREFIX}/write");
    let malformed = client
        .post(&write)
        .header(header::CONTENT_TYPE, "application/json")
        .body("{")
        .send()
        .await
        .unwrap();
    error(malformed, 400).await;
    let success = client
        .post(write)
        .json(&json!({"ok":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(success.json::<Value>().await.unwrap(), json!({"ok":true}));
    let replay = client
        .get(format!("{base}{PREFIX}/replayed"))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.headers()["x-request-id"], "current-attempt");
    let value = error(replay, 409).await;
    assert_eq!(value["details"]["item"], "id");
    assert_eq!(value["request_id"], "original-operation");
    let plain = client
        .get(format!("{base}{PREFIX}0/outside"))
        .send()
        .await
        .unwrap();
    assert_eq!(plain.text().await.unwrap(), "not an API route");
    task.abort();
}
