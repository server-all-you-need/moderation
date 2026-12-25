#![allow(dead_code)]
mod support;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request};
use axum::Router;
use chrono::{TimeZone, Utc};
use moderation::domain::{
    Decision, ModerationResult, ProviderError, RiskLevel, ERROR_CODE_PROVIDER_TEMPORARY,
};
use moderation::http::{assert_openapi_parity, router, AppState, ClientConfig, OPENAPI_JSON};
use moderation::kafka_runtime::LagReporter;
use moderation::limiter::LimitReason;
use moderation::memory_store::MemoryStore;
use moderation::ready::ReadyCheck;
use moderation::store::ModerationStore;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::*;
use tower::ServiceExt;

fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

struct TestReady(AtomicBool);

#[async_trait]
impl ReadyCheck for TestReady {
    async fn check(&self) -> Result<(), String> {
        if self.0.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err("postgres unavailable".to_string())
        }
    }
}

struct FakeLag {
    lag: Result<i64, String>,
}

#[async_trait]
impl LagReporter for FakeLag {
    async fn consumer_lag(&self) -> Result<i64, String> {
        self.lag.clone()
    }
}

struct TestEnv {
    app: Router,
    store: Arc<MemoryStore>,
    provider: Arc<FakeProvider>,
    limiter: Arc<FakeLimiter>,
    ready: Arc<TestReady>,
}

async fn test_env() -> TestEnv {
    test_env_with_lag(None).await
}

async fn test_env_with_lag(lag: Option<Result<i64, String>>) -> TestEnv {
    let store = Arc::new(MemoryStore::new(
        Utc.with_ymd_and_hms(2026, 8, 25, 10, 0, 0).unwrap(),
    ));
    store
        .register_webhook_endpoint(
            "client-a",
            "https://hooks.example.com/moderation",
            "hook-secret",
        )
        .await
        .unwrap();
    for (id, name, token) in [
        ("client-a", "Client A", "test-token"),
        ("client-readonly", "Readonly", "read-token"),
    ] {
        store
            .upsert_api_client(moderation::store::ApiClient {
                id: id.to_string(),
                name: name.to_string(),
                token_sha256: sha256_hex(token),
                scopes: vec!["moderation:read".to_string()],
                created_at: None,
                disabled_at: None,
            })
            .await
            .unwrap();
    }
    let provider = FakeProvider::new();
    let limiter = FakeLimiter::new();
    let ready = Arc::new(TestReady(AtomicBool::new(true)));
    let mut webhooks = std::collections::HashMap::new();
    webhooks.insert(
        "https://hooks.example.com/moderation".to_string(),
        "hook-secret".to_string(),
    );
    let state = Arc::new(AppState {
        store: store.clone(),
        provider: provider.clone(),
        limiter: limiter.clone(),
        lag: lag.map(|value| Arc::new(FakeLag { lag: value }) as Arc<dyn LagReporter>),
        clients: vec![
            ClientConfig {
                id: "client-a".to_string(),
                name: "Client A".to_string(),
                token_sha256: sha256_hex("test-token"),
                scopes: vec![
                    "moderation:check".to_string(),
                    "moderation:submit".to_string(),
                    "moderation:read".to_string(),
                ],
                webhooks,
            },
            ClientConfig {
                id: "client-readonly".to_string(),
                name: "Readonly".to_string(),
                token_sha256: sha256_hex("read-token"),
                scopes: vec!["moderation:read".to_string()],
                webhooks: std::collections::HashMap::new(),
            },
        ],
        admin_token_sha256: sha256_hex("admin-token"),
        ready: ready.clone(),
    });
    TestEnv {
        app: router(state),
        store,
        provider,
        limiter,
        ready,
    }
}

struct Resp {
    status: u16,
    content_type: String,
    body: String,
    json: Option<Value>,
}

impl Resp {
    fn json(&self) -> &Value {
        self.json.as_ref().expect("response is not JSON")
    }
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> Resp {
    let mut builder = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).unwrap())
        .uri(path);
    if body.is_some() {
        builder = builder.header("Content-Type", "application/json");
    }
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(body.map(Body::from).unwrap_or_else(Body::empty))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes).to_string();
    let json = serde_json::from_str::<Value>(&body).ok();
    Resp {
        status,
        content_type,
        body,
        json,
    }
}

fn json_body(value: Value) -> String {
    serde_json::to_string(&value).unwrap()
}

fn task_body(item: &str, text: &str) -> String {
    json_body(serde_json::json!({
        "client_item_id": item,
        "content_type": "text",
        "policy": "text.general",
        "text": text,
    }))
}

fn batch_body() -> String {
    json_body(serde_json::json!({
        "webhook_url": "https://hooks.example.com/moderation",
        "items": [
            {"client_item_id": "post-1", "content_type": "text", "policy": "text.general", "text": "one"},
            {"client_item_id": "img-1", "content_type": "image", "policy": "image.general", "image_url": "https://cdn.example.com/a.png"}
        ]
    }))
}

#[tokio::test]
async fn exact_routing_semantics() {
    let env = test_env().await;
    let wrong_method = send(&env.app, "DELETE", "/healthz", None, &[], None).await;
    assert_eq!(wrong_method.status, 405);
    let trailing_slash = send(&env.app, "GET", "/healthz/", None, &[], None).await;
    assert_eq!(trailing_slash.status, 404);
    let health = send(&env.app, "GET", "/healthz", None, &[], None).await;
    assert_eq!(health.status, 200);
    assert_eq!(health.json()["status"], "ok");

    let created = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "path-param")],
        Some(task_body("post-gin", "hello")),
    )
    .await;
    assert_eq!(created.status, 202, "body={}", created.body);
    let task_id = created.json()["task_id"].as_str().unwrap().to_string();
    let got = send(
        &env.app,
        "GET",
        &format!("/api/v1/moderation-tasks/{task_id}"),
        Some("test-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(got.status, 200, "body={}", got.body);
}

#[tokio::test]
async fn public_auth_scopes_strict_json_and_sync_provider_budget() {
    let env = test_env().await;
    let unauth = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        None,
        &[],
        Some("{}".to_string()),
    )
    .await;
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.json()["error"]["code"], "unauthorized");

    let forbidden = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("read-token"),
        &[],
        Some(task_body("post-1", "hello")),
    )
    .await;
    assert_eq!(forbidden.status, 403);
    assert_eq!(forbidden.json()["error"]["code"], "forbidden");

    let unknown_field = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("test-token"),
        &[],
        Some(
            json_body(serde_json::json!({
                "client_item_id":"post-1","content_type":"text","policy":"text.general","text":"hello","extra":true
            })),
        ),
    )
    .await;
    assert_eq!(unknown_field.status, 400);
    assert_eq!(unknown_field.json()["error"]["code"], "invalid_request");

    let ok = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("test-token"),
        &[],
        Some(task_body("post-1", "hello")),
    )
    .await;
    assert_eq!(ok.status, 200, "body={}", ok.body);
    assert_eq!(ok.json()["decision"], "pass");
    assert_eq!(ok.json()["risk_level"], "low");
    assert_eq!(ok.json()["provider_name"], "fake");
    assert_eq!(ok.json()["labels"], serde_json::json!([]));
    assert!(ok.json().get("provider_request_id").is_some());
    assert_eq!(env.provider.call_count(), 1);
    assert_eq!(
        env.limiter
            .caller_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert_eq!(
        env.limiter
            .sync_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    *env.limiter.sync_outcome.lock().unwrap() =
        Some(denied(LimitReason::Provider));
    let limited = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("test-token"),
        &[],
        Some(task_body("post-2", "hello")),
    )
    .await;
    assert_eq!(limited.status, 429);
    assert_eq!(limited.json()["error"]["code"], "rate_limited");
    assert_eq!(limited.json()["error"]["message"], "provider");
    assert_eq!(env.provider.call_count(), 1);

    env.limiter.sync_error.store(true, Ordering::SeqCst);
    let unavailable = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("test-token"),
        &[],
        Some(task_body("post-3", "hello")),
    )
    .await;
    assert_eq!(unavailable.status, 503);
    assert_eq!(unavailable.json()["error"]["code"], "dependency_unavailable");
    assert_eq!(
        unavailable.json()["error"]["message"],
        "rate limiter unavailable"
    );
}

#[tokio::test]
async fn provider_failure_is_sanitized_and_mapped() {
    let env = test_env().await;
    env.provider.with_error(ProviderError::retryable(
        ERROR_CODE_PROVIDER_TEMPORARY,
        "upstream request detail",
    ));
    let failed = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("test-token"),
        &[],
        Some(task_body("post-1", "hello")),
    )
    .await;
    assert_eq!(failed.status, 502);
    assert_eq!(failed.json()["error"]["code"], "provider_failure");
    assert_eq!(
        failed.json()["error"]["message"],
        ERROR_CODE_PROVIDER_TEMPORARY
    );
    assert!(!failed.body.contains("upstream request detail"));

    env.provider.with_error(ProviderError::permanent(
        "invalid_request",
        "bad provider input",
    ));
    let invalid = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("test-token"),
        &[],
        Some(task_body("post-2", "hello")),
    )
    .await;
    assert_eq!(invalid.status, 400);
    assert_eq!(invalid.json()["error"]["code"], "provider_failure");
}

#[tokio::test]
async fn request_dtos_reject_webhook_outside_top_level_async_and_batch() {
    let env = test_env().await;
    let sync_webhook = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("test-token"),
        &[],
        Some(
            json_body(serde_json::json!({
                "client_item_id":"post-1","content_type":"text","policy":"text.general","text":"hello",
                "webhook_url":"https://hooks.example.com/moderation"
            })),
        ),
    )
    .await;
    assert_eq!(sync_webhook.status, 400);
    assert_eq!(sync_webhook.json()["error"]["code"], "invalid_request");

    let item_webhook = send(
        &env.app,
        "POST",
        "/api/v1/moderation-batches",
        Some("test-token"),
        &[("Idempotency-Key", "batch-with-item-hook")],
        Some(
            json_body(serde_json::json!({
                "items": [{
                    "client_item_id":"post-1","content_type":"text","policy":"text.general","text":"hello",
                    "webhook_url":"https://hooks.example.com/moderation"
                }]
            })),
        ),
    )
    .await;
    assert_eq!(item_webhook.status, 400);

    let async_webhook = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "task-with-hook")],
        Some(
            json_body(serde_json::json!({
                "client_item_id":"post-1","content_type":"text","policy":"text.general","text":"hello",
                "webhook_url":"https://hooks.example.com/moderation"
            })),
        ),
    )
    .await;
    assert_eq!(async_webhook.status, 202, "body={}", async_webhook.body);
}

#[tokio::test]
async fn async_submissions_return_accepted_without_provider_or_sync_budget() {
    let env = test_env().await;
    let task = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "async-task-nonblocking")],
        Some(task_body("post-async", "hello")),
    )
    .await;
    assert_eq!(task.status, 202, "body={}", task.body);
    assert_eq!(task.json()["status"], "queued");
    assert!(task.json().get("task_id").is_some());
    assert_eq!(env.provider.call_count(), 0);
    assert_eq!(
        env.limiter
            .caller_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        env.limiter
            .sync_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    let batch = send(
        &env.app,
        "POST",
        "/api/v1/moderation-batches",
        Some("test-token"),
        &[("Idempotency-Key", "async-batch-nonblocking")],
        Some(batch_body()),
    )
    .await;
    assert_eq!(batch.status, 202, "body={}", batch.body);
    assert_eq!(batch.json()["total"], 2);
    assert_eq!(batch.json()["queued"], 2);
    assert_eq!(env.provider.call_count(), 0);
    assert_eq!(
        env.limiter
            .caller_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );

    *env.limiter.caller_outcome.lock().unwrap() = Some(denied(LimitReason::Caller));
    let limited = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "limited")],
        Some(task_body("post-limited", "hello")),
    )
    .await;
    assert_eq!(limited.status, 429);
    assert_eq!(limited.json()["error"]["message"], "caller");
}

#[tokio::test]
async fn body_limit_and_strict_json_multi_value_rules() {
    let env = test_env().await;
    let largest = json_body(serde_json::json!({
        "items": (0..100).map(|i| serde_json::json!({
            "client_item_id": format!("post-{i}"),
            "content_type": "text",
            "policy": "text.general",
            "text": "😀".repeat(2000),
        })).collect::<Vec<_>>()
    }));
    assert!(largest.len() < 1_048_576);
    let accepted = send(
        &env.app,
        "POST",
        "/api/v1/moderation-batches",
        Some("test-token"),
        &[("Idempotency-Key", "large-batch")],
        Some(largest),
    )
    .await;
    assert_eq!(accepted.status, 202, "body={}", accepted.body);

    let mut over_limit = " ".repeat(1_048_576);
    over_limit.push_str(&task_body("post-1", "hello"));
    let rejected = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "too-large")],
        Some(over_limit),
    )
    .await;
    assert_eq!(rejected.status, 400);
    assert_eq!(rejected.json()["error"]["code"], "invalid_request");

    let multiple = format!("{}{}", task_body("post-1", "hello"), task_body("post-2", "hello"));
    let multi_resp = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "multi-json")],
        Some(multiple),
    )
    .await;
    assert_eq!(multi_resp.status, 400);
    assert_eq!(multi_resp.json()["error"]["code"], "invalid_request");

    let empty = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "empty")],
        Some(String::new()),
    )
    .await;
    assert_eq!(empty.status, 400);
    assert_eq!(empty.json()["error"]["code"], "invalid_request");

    let no_body = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "no-body")],
        None,
    )
    .await;
    assert_eq!(no_body.status, 400);
}

#[tokio::test]
async fn idempotency_replay_conflict_ownership_and_no_raw_content() {
    let env = test_env().await;
    let body = task_body("post-1", "sensitive");
    let first = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "idem-1")],
        Some(body.clone()),
    )
    .await;
    assert_eq!(first.status, 202);
    let task_id = first.json()["task_id"].as_str().unwrap().to_string();
    assert_eq!(first.json()["status"], "queued");
    assert!(first.json().get("batch_id").is_none());

    let spaced = format!(
        "  {}\n",
        serde_json::to_string_pretty(&serde_json::from_str::<Value>(&body).unwrap()).unwrap()
    );
    let replay = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "  idem-1  ")],
        Some(spaced),
    )
    .await;
    assert_eq!(replay.status, 202, "body={}", replay.body);
    assert_eq!(replay.json()["task_id"], task_id);

    let conflict = send(
        &env.app,
        "POST",
        "/api/v1/moderation-tasks",
        Some("test-token"),
        &[("Idempotency-Key", "idem-1")],
        Some(task_body("post-1", "changed")),
    )
    .await;
    assert_eq!(conflict.status, 409);
    assert_eq!(conflict.json()["error"]["code"], "idempotency_conflict");

    let got = send(
        &env.app,
        "GET",
        &format!("/api/v1/moderation-tasks/{task_id}"),
        Some("test-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(got.status, 200);
    assert!(!got.body.contains("sensitive"));
    assert!(!got.body.contains("image_url"));
    assert!(!got.body.contains("caller_id"));
    assert_eq!(got.json()["attempts"], 0);

    let other = send(
        &env.app,
        "GET",
        &format!("/api/v1/moderation-tasks/{task_id}"),
        Some("read-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(other.status, 404);
    assert_eq!(other.json()["error"]["code"], "not_found");

    for key in ["", &"k".repeat(129)] {
        let resp = send(
            &env.app,
            "POST",
            "/api/v1/moderation-tasks",
            Some("test-token"),
            &[("Idempotency-Key", key)],
            Some(task_body("post-key", "hello")),
        )
        .await;
        assert_eq!(resp.status, 400, "key={key:?}");
        assert_eq!(resp.json()["error"]["code"], "invalid_request");
    }
}

#[tokio::test]
async fn batch_cursor_pagination_internal_admin_contract_and_openapi() {
    let env = test_env().await;
    let submitted = send(
        &env.app,
        "POST",
        "/api/v1/moderation-batches",
        Some("test-token"),
        &[("Idempotency-Key", "batch-1")],
        Some(batch_body()),
    )
    .await;
    assert_eq!(submitted.status, 202, "body={}", submitted.body);
    let batch_id = submitted.json()["batch_id"].as_str().unwrap().to_string();

    let page1 = send(
        &env.app,
        "GET",
        &format!("/api/v1/moderation-batches/{batch_id}/items?limit=1"),
        Some("test-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(page1.status, 200, "body={}", page1.body);
    let cursor = page1.json()["next_cursor"].as_str().unwrap().to_string();
    assert!(!cursor.is_empty());
    let task_id = page1.json()["items"][0]["task_id"]
        .as_str()
        .unwrap()
        .to_string();
    let page2 = send(
        &env.app,
        "GET",
        &format!(
            "/api/v1/moderation-batches/{batch_id}/items?limit=1&cursor={cursor}"
        ),
        Some("test-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(page2.status, 200);
    assert!(!page2.body.contains("https://cdn.example.com"));
    assert_eq!(page2.json()["next_cursor"], "");

    let admin_stats = send(
        &env.app,
        "GET",
        "/internal/v1/moderation/stats",
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(admin_stats.status, 200, "body={}", admin_stats.body);
    assert!(admin_stats.json().get("task_status_counts").is_some());
    assert!(!admin_stats.body.contains("TokenSHA256"));
    assert!(!admin_stats.body.contains("token_sha256"));

    let admin_clients = send(
        &env.app,
        "GET",
        "/internal/v1/moderation/clients",
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(admin_clients.status, 200, "body={}", admin_clients.body);
    assert!(!admin_clients.body.contains("TokenSHA256"));
    assert!(!admin_clients.body.contains("token_sha256"));
    // Control-plane strict wire decoder accepts lowercase response fields.
    let wire: ControlPlaneClients =
        serde_json::from_str(&admin_clients.body).expect("control-plane clients decode");
    assert_eq!(wire.items.len(), 2);

    let admin_task = send(
        &env.app,
        "GET",
        &format!("/internal/v1/moderation/tasks/{task_id}"),
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(admin_task.status, 200, "body={}", admin_task.body);
    assert!(!admin_task.body.contains("\"one\""));
    assert_eq!(admin_task.json()["caller_id"], "client-a");
    // Control-plane strict task decoder.
    let cp_task: ControlPlaneTask =
        serde_json::from_str(&admin_task.body).expect("control-plane task decode");
    assert_eq!(cp_task.caller_id, "client-a");
    assert_eq!(cp_task.task_id, task_id);

    let admin_batch = send(
        &env.app,
        "GET",
        &format!("/internal/v1/moderation/batches/{batch_id}"),
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(admin_batch.status, 200);
    let cp_batch: ControlPlaneBatch =
        serde_json::from_str(&admin_batch.body).expect("control-plane batch decode");
    assert_eq!(cp_batch.batch_id, batch_id);
    assert_eq!(cp_batch.caller_id, "client-a");

    let filtered_batches = send(
        &env.app,
        "GET",
        "/internal/v1/moderation/batches?content_type=image&policy=image.general&caller_id=client-a",
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(filtered_batches.status, 200);
    assert!(filtered_batches.body.contains(&batch_id));
    let cp_batch_page: ControlPlaneBatchPage =
        serde_json::from_str(&filtered_batches.body).expect("control-plane batch page decode");
    assert_eq!(cp_batch_page.items.len(), 1);

    let admin_tasks = send(
        &env.app,
        "GET",
        "/internal/v1/moderation/tasks?caller_id=client-a&content_type=text&policy=text.general&status=queued",
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(admin_tasks.status, 200);
    let cp_task_page: ControlPlaneTaskPage =
        serde_json::from_str(&admin_tasks.body).expect("control-plane task page decode");
    assert_eq!(cp_task_page.items.len(), 1);
    assert_eq!(cp_task_page.items[0].caller_id, "client-a");

    let admin_batch_items = send(
        &env.app,
        "GET",
        &format!("/internal/v1/moderation/batches/{batch_id}/items?limit=1"),
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(admin_batch_items.status, 200);
    assert!(admin_batch_items.body.contains("\"next_cursor\""));
    assert!(!admin_batch_items.body.contains("https://cdn.example.com"));
    let cp_items_page: ControlPlaneTaskPage =
        serde_json::from_str(&admin_batch_items.body).expect("control-plane batch items decode");
    assert_eq!(cp_items_page.items.len(), 1);

    let no_auth = send(
        &env.app,
        "GET",
        &format!("/internal/v1/moderation/batches/{batch_id}/items"),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(no_auth.status, 401);
    let public_token_on_admin = send(
        &env.app,
        "GET",
        "/internal/v1/moderation/stats",
        Some("test-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(public_token_on_admin.status, 401);
    let admin_token_on_public = send(
        &env.app,
        "GET",
        &format!("/api/v1/moderation-tasks/{task_id}"),
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(admin_token_on_public.status, 401);

    for path in [
        format!("/api/v1/moderation-batches/{batch_id}/items?cursor=not-base64"),
        format!("/api/v1/moderation-batches/{batch_id}/items?limit=0"),
        format!("/api/v1/moderation-batches/{batch_id}/items?limit=101"),
        "/internal/v1/moderation/tasks?cursor=not-base64".to_string(),
        "/internal/v1/moderation/tasks?cursor=v1.bm90LWEtdXVpZA".to_string(),
        "/internal/v1/moderation/batches?limit=abc".to_string(),
    ] {
        let token = if path.starts_with("/internal/") {
            "admin-token"
        } else {
            "test-token"
        };
        let got = send(&env.app, "GET", &path, Some(token), &[], None).await;
        assert_eq!(got.status, 400, "path={path} body={}", got.body);
        assert_eq!(got.json()["error"]["code"], "invalid_request");
    }

    // Public batch response omits caller_id; internal includes it.
    let public_batch = send(
        &env.app,
        "GET",
        &format!("/api/v1/moderation-batches/{batch_id}"),
        Some("test-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(public_batch.status, 200);
    assert!(!public_batch.body.contains("caller_id"));
    for path in [
        format!("/api/v1/moderation-tasks/{task_id}"),
        format!("/api/v1/moderation-batches/{batch_id}"),
        format!("/api/v1/moderation-batches/{batch_id}/items"),
        format!("/internal/v1/moderation/tasks/{task_id}"),
        format!("/internal/v1/moderation/batches/{batch_id}"),
        format!("/internal/v1/moderation/batches/{batch_id}/items"),
    ] {
        let (token, internal) = if path.starts_with("/internal/") {
            ("admin-token", true)
        } else {
            ("test-token", false)
        };
        let got = send(&env.app, "GET", &path, Some(token), &[], None).await;
        assert_eq!(got.status, 200, "path={path} body={}", got.body);
        assert_eq!(got.body.contains("\"caller_id\""), internal, "path={path}");
    }

    let openapi = send(&env.app, "GET", "/openapi.json", None, &[], None).await;
    assert_eq!(openapi.status, 200);
    assert_eq!(openapi.content_type, "application/json");
    assert_eq!(openapi.body, OPENAPI_JSON);
    for required in [
        "\"WebhookTaskEvent\"",
        "\"WebhookBatchEvent\"",
        "\"event_version\"",
        "\"event_id\"",
        "\"occurred_at\"",
        "\"summary\"",
        "1048576",
        "\"502\"",
    ] {
        assert!(openapi.body.contains(required), "missing {required}");
    }
    assert_openapi_parity(&env.app, OPENAPI_JSON)
        .await
        .expect("openapi parity");
}

#[tokio::test]
async fn readyz_reflects_dependencies_without_leaking_details() {
    let env = test_env().await;
    env.ready.0.store(false, Ordering::SeqCst);
    let health = send(&env.app, "GET", "/healthz", None, &[], None).await;
    assert_eq!(health.status, 200);
    let ready = send(&env.app, "GET", "/readyz", None, &[], None).await;
    assert_eq!(ready.status, 503);
    assert_eq!(ready.json()["error"]["code"], "dependency_unavailable");
    assert_eq!(
        ready.json()["error"]["message"],
        "service dependencies are not ready"
    );
    assert!(!ready.body.contains("postgres unavailable"));

    env.ready.0.store(true, Ordering::SeqCst);
    let ready = send(&env.app, "GET", "/readyz", None, &[], None).await;
    assert_eq!(ready.status, 200);
    assert_eq!(ready.json()["status"], "ready");
}

#[tokio::test]
async fn admin_stats_reports_kafka_lag_and_fails_when_lag_unavailable() {
    let env = test_env_with_lag(Some(Ok(42))).await;
    let stats = send(
        &env.app,
        "GET",
        "/internal/v1/moderation/stats",
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(stats.status, 200);
    assert_eq!(stats.json()["kafka_consumer_lag"], 42);
    let cp_stats: ControlPlaneStats =
        serde_json::from_str(&stats.body).expect("control-plane stats decode");
    assert_eq!(cp_stats.kafka_consumer_lag, 42);

    let env = test_env_with_lag(Some(Err("kafka is not ready".to_string()))).await;
    let failed = send(
        &env.app,
        "GET",
        "/internal/v1/moderation/stats",
        Some("admin-token"),
        &[],
        None,
    )
    .await;
    assert_eq!(failed.status, 500);
    assert_eq!(failed.json()["error"]["code"], "dependency_unavailable");
}

#[tokio::test]
async fn sync_result_with_provider_labels_preserves_existing_shape() {
    let env = test_env().await;
    env.provider.with_result(ModerationResult {
        client_item_id: "post-1".to_string(),
        decision: Decision::Review,
        risk_level: RiskLevel::Medium,
        provider_name: "aliyun".to_string(),
        provider_request_id: "req-text".to_string(),
        provider_data_id: "data-1".to_string(),
        labels: vec![moderation::domain::LabelEntry {
            label: "spam".to_string(),
            confidence: 82.5,
            description: "广告".to_string(),
            risk_words: vec!["foo".to_string()],
        }],
    });
    let resp = send(
        &env.app,
        "POST",
        "/api/v1/moderations:check",
        Some("test-token"),
        &[],
        Some(task_body("post-1", "hello")),
    )
    .await;
    assert_eq!(resp.status, 200, "body={}", resp.body);
    let body = resp.json();
    assert_eq!(body["decision"], "review");
    assert_eq!(body["risk_level"], "medium");
    assert_eq!(body["labels"][0]["label"], "spam");
    assert_eq!(body["labels"][0]["confidence"], 82.5);
    assert_eq!(body["labels"][0]["risk_words"][0], "foo");
    assert_eq!(body["provider_request_id"], "req-text");
    assert_eq!(body["provider_data_id"], "data-1");
}

// ---- Control-plane strict wire DTO mirrors (deny_unknown_fields) ----

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ControlPlaneTaskPage {
    items: Vec<ControlPlaneTask>,
    next_cursor: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlPlaneTask {
    #[serde(default)]
    task_id: String,
    #[serde(default)]
    batch_id: String,
    #[serde(default)]
    client_item_id: String,
    #[serde(default)]
    caller_id: String,
    #[serde(default)]
    content_type: String,
    #[serde(default)]
    policy: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    decision: String,
    #[serde(default)]
    risk_level: String,
    #[serde(default)]
    labels: Vec<ControlPlaneLabel>,
    #[serde(default)]
    provider_name: String,
    #[serde(default)]
    provider_request_id: String,
    #[serde(default)]
    provider_data_id: String,
    #[serde(default)]
    error: Option<ControlPlaneError>,
    #[serde(default)]
    attempts: i64,
    #[serde(default)]
    created_at: Option<chrono::DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<chrono::DateTime<Utc>>,
    #[serde(default)]
    terminal_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ControlPlaneLabel {
    label: String,
    confidence: f64,
    description: String,
    risk_words: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ControlPlaneError {
    code: String,
    message: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ControlPlaneBatchPage {
    items: Vec<ControlPlaneBatch>,
    next_cursor: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlPlaneBatch {
    #[serde(default)]
    batch_id: String,
    #[serde(default)]
    caller_id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    total: i64,
    #[serde(default)]
    queued: i64,
    #[serde(default)]
    processing: i64,
    #[serde(default)]
    succeeded: i64,
    #[serde(default)]
    failed: i64,
    #[serde(default)]
    created_at: Option<chrono::DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<chrono::DateTime<Utc>>,
    #[serde(default)]
    terminal_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ControlPlaneClients {
    items: Vec<ControlPlaneClientWire>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ControlPlaneClientWire {
    id: String,
    name: String,
    scopes: Vec<String>,
    created_at: Option<chrono::DateTime<Utc>>,
    disabled_at: Option<chrono::DateTime<Utc>>,
    #[serde(rename = "ID")]
    go_id: String,
    #[serde(rename = "Name")]
    go_name: String,
    #[serde(rename = "Scopes")]
    go_scopes: Vec<String>,
    #[serde(rename = "CreatedAt")]
    go_created_at: Option<chrono::DateTime<Utc>>,
    #[serde(rename = "DisabledAt")]
    go_disabled_at: Option<chrono::DateTime<Utc>>,
    #[serde(rename = "TokenSHA256")]
    go_token_sha256: String,
    token_sha256: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ControlPlaneStats {
    task_status_counts: BTreeMap<String, i64>,
    batch_status_counts: BTreeMap<String, i64>,
    risk_counts: BTreeMap<String, i64>,
    kafka_consumer_lag: i64,
    pending_task_outbox: i64,
    claimed_task_outbox: i64,
    pending_webhook_outbox: i64,
    claimed_webhook_outbox: i64,
    pending_dlq_outbox: i64,
    published_dlq_outbox: i64,
}
