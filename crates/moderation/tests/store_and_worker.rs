mod support;

use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use moderation::domain::{
    Decision, ModerationProvider, ProviderError, RiskLevel, ERROR_CODE_INVALID_REQUEST,
    ERROR_CODE_PROVIDER_RESPONSE, ERROR_CODE_PROVIDER_TEMPORARY,
};
use moderation::error::TaskConsumeError;
use moderation::memory_store::MemoryStore;
use moderation::store::{
    CreateBatchRequest, CreateTaskRequest, ListFilter, ModerationStore, TaskError, TaskPage,
};
use moderation::webhook::{
    marshal_batch_webhook_event, marshal_task_webhook_event, sign_webhook, WebhookDispatcher,
};
use moderation::worker::{
    ensure_moderation_topics, marshal_task_event, parse_task_event, publish_dlq_outbox,
    publish_task_outbox, retry_delay_for_attempt, TaskConsumer, TopicAdmin, Worker,
    MAX_PROVIDER_ATTEMPTS, TOPIC_MODERATION_TASK_DLQ, TOPIC_MODERATION_TASKS_V1,
};
use support::*;

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 8, 25, 10, 0, 0).unwrap()
}

fn new_store() -> Arc<MemoryStore> {
    Arc::new(MemoryStore::new(fixed_now()))
}

fn seq_hash(n: usize) -> String {
    format!("sha256:payload-{n}")
}

fn task_request(id: &str, text: &str) -> CreateTaskRequest {
    CreateTaskRequest {
        caller_id: "client-a".to_string(),
        operation: "task".to_string(),
        idempotency_key: "idem-1".to_string(),
        payload_hash: "sha256:payload".to_string(),
        input: text_input(id, text),
        webhook_url: String::new(),
    }
}

#[tokio::test]
async fn create_task_persists_outbox_idempotency_and_conflict() {
    let store = new_store();
    let (created, replayed) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    assert!(!replayed);
    assert_eq!(created.status, "queued");
    assert_eq!(created.text.as_deref(), Some("hello"));
    assert!(created.image_url.is_none());
    assert_eq!(store.task_outbox_rows().len(), 1);
    assert_eq!(store.task_outbox_rows()[0].task_id, created.id);

    let (again, replayed) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    assert!(replayed);
    assert_eq!(again.id, created.id);

    let mut conflicting = task_request("post-1", "hello");
    conflicting.payload_hash = "sha256:different".to_string();
    assert!(matches!(
        store.create_task(conflicting).await,
        Err(moderation::error::StoreError::IdempotencyConflict)
    ));
    assert_eq!(store.tasks().len(), 1);
}

#[tokio::test]
async fn create_batch_rejects_invalid_members_without_orphans() {
    let store = new_store();
    let err = store
        .create_batch(CreateBatchRequest {
            caller_id: "client-a".to_string(),
            operation: "batch".to_string(),
            idempotency_key: "batch-1".to_string(),
            payload_hash: "sha256:batch".to_string(),
            inputs: vec![
                text_input("post-1", "hello"),
                image_input("avatar-1", "http://example.com/a.png"),
            ],
            webhook_url: String::new(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, moderation::error::StoreError::Validation(_)));
    assert!(store.tasks().is_empty());
    assert!(store.batches().is_empty());
    assert!(store.task_outbox_rows().is_empty());
}

#[tokio::test]
async fn batch_status_counts_derived_and_terminal_scrubs_input() {
    let store = new_store();
    let (batch, tasks, replayed) = store
        .create_batch(CreateBatchRequest {
            caller_id: "client-a".to_string(),
            operation: "batch".to_string(),
            idempotency_key: "batch-1".to_string(),
            payload_hash: "sha256:batch".to_string(),
            inputs: vec![
                text_input("post-1", "sensitive text"),
                image_input("avatar-1", "https://cdn.example.com/a.png"),
            ],
            webhook_url: String::new(),
        })
        .await
        .unwrap();
    assert!(!replayed);
    assert_eq!(batch.status, "queued");
    assert_eq!((batch.total, batch.queued), (2, 2));

    store
        .complete_task(
            &tasks[0].id,
            &fake_result("post-1", Decision::Pass, RiskLevel::Low),
        )
        .await
        .unwrap();
    store
        .fail_task(
            &tasks[1].id,
            &TaskError {
                code: ERROR_CODE_PROVIDER_RESPONSE.to_string(),
                message: "blocked".to_string(),
            },
        )
        .await
        .unwrap();

    let updated = store.batch(&batch.id).unwrap();
    assert_eq!(updated.status, "partially_failed");
    assert_eq!(
        (
            updated.succeeded,
            updated.failed,
            updated.queued,
            updated.processing
        ),
        (1, 1, 0, 0)
    );
    assert!(updated.terminal_at.is_some());
    let succeeded = store.task(&tasks[0].id).unwrap();
    assert!(succeeded.text.is_none());
    assert!(succeeded.image_url.is_none());
    assert!(succeeded.result.is_some());
    assert_eq!(succeeded.status, "succeeded");
}

#[tokio::test]
async fn cleanup_is_bounded_and_removes_expired_metadata() {
    let store = new_store();
    let (old, _) = store.create_task(task_request("old", "old text")).await.unwrap();
    store
        .fail_task(
            &old.id,
            &TaskError {
                code: "failed".to_string(),
                message: "old".to_string(),
            },
        )
        .await
        .unwrap();
    store.advance_clock(Duration::from_secs(31 * 24 * 3600));
    let mut fresh_req = task_request("fresh", "fresh text");
    fresh_req.idempotency_key = "fresh".to_string();
    let (fresh, _) = store.create_task(fresh_req).await.unwrap();
    store
        .fail_task(
            &fresh.id,
            &TaskError {
                code: "failed".to_string(),
                message: "fresh".to_string(),
            },
        )
        .await
        .unwrap();

    let deleted = store
        .cleanup_expired(Duration::from_secs(30 * 24 * 3600), 1)
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    assert!(store.task(&old.id).is_none());
    assert!(store.task(&fresh.id).is_some());

    let recreated = store
        .create_task(task_request("old", "old text"))
        .await
        .unwrap();
    assert!(!recreated.1);
    assert_ne!(recreated.0.id, old.id);
}

#[tokio::test]
async fn caller_owned_reads_cursor_pagination_and_admin_filters() {
    let store = new_store();
    store
        .upsert_api_client(moderation::store::ApiClient {
            id: "client-a".to_string(),
            name: "Client A".to_string(),
            token_sha256: "hash-a".to_string(),
            scopes: vec!["moderation:read".to_string()],
            created_at: None,
            disabled_at: None,
        })
        .await
        .unwrap();
    store
        .register_webhook_endpoint("client-a", "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (batch, tasks, _) = store
        .create_batch(CreateBatchRequest {
            caller_id: "client-a".to_string(),
            operation: "batch".to_string(),
            idempotency_key: "batch-1".to_string(),
            payload_hash: "sha256:batch".to_string(),
            inputs: vec![
                text_input("post-1", "one"),
                image_input("img-1", "https://cdn.example.com/a.png"),
            ],
            webhook_url: "https://hooks.example.com/moderation".to_string(),
        })
        .await
        .unwrap();
    store.advance_clock(Duration::from_secs(1));
    let (other_batch, _, _) = store
        .create_batch(CreateBatchRequest {
            caller_id: "client-a".to_string(),
            operation: "batch".to_string(),
            idempotency_key: "batch-2".to_string(),
            payload_hash: "sha256:batch-2".to_string(),
            inputs: vec![text_input("post-2", "two")],
            webhook_url: String::new(),
        })
        .await
        .unwrap();

    let page1 = store
        .list_batch_items(
            "client-a",
            &batch.id,
            moderation::store::BatchItemCursor {
                limit: 1,
                cursor: String::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(page1.items.len(), 1);
    assert_eq!(page1.items[0].id, tasks[0].id);
    assert!(!page1.next_cursor.is_empty());
    let page2 = store
        .list_batch_items(
            "client-a",
            &batch.id,
            moderation::store::BatchItemCursor {
                limit: 1,
                cursor: page1.next_cursor.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(page2.items[0].id, tasks[1].id);
    assert!(page2.next_cursor.is_empty());
    assert!(store.get_task("other", &tasks[0].id).await.unwrap().is_none());

    let stats = store.admin_stats().await.unwrap();
    assert_eq!(stats.task_status_counts.get("queued"), Some(&3));
    assert_eq!(stats.batch_status_counts.get("queued"), Some(&2));
    assert_eq!(stats.pending_task_outbox, 3);

    let clients = store.list_api_clients().await.unwrap();
    assert_eq!(clients.len(), 1);
    assert!(clients[0].token_sha256.is_empty());

    let filtered = store
        .list_batches(ListFilter {
            caller_id: "client-a".to_string(),
            content_type: "image".to_string(),
            policy: "image.general".to_string(),
            ..ListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].id, batch.id);
    assert_ne!(filtered.items[0].id, other_batch.id);

    // Keyset pagination stays stable across newer inserts.
    let task_page1 = store
        .list_tasks(ListFilter {
            limit: 1,
            ..ListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(task_page1.items.len(), 1);
    assert!(!task_page1.next_cursor.is_empty());
    store.advance_clock(Duration::from_secs(1));
    let mut third = task_request("post-3", "three");
    third.idempotency_key = "batch-3".to_string();
    store.create_task(third).await.unwrap();
    let task_page2 = store
        .list_tasks(ListFilter {
            limit: 1,
            cursor: task_page1.next_cursor.clone(),
            ..ListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(task_page2.items.len(), 1);
    assert_ne!(task_page2.items[0].id, task_page1.items[0].id);
    assert!(["post-1", "img-1"].contains(&task_page2.items[0].client_item_id.as_str()));

    let bad = store
        .list_tasks(ListFilter {
            cursor: "not-a-cursor".to_string(),
            ..ListFilter::default()
        })
        .await;
    assert!(matches!(
        bad,
        Err(moderation::error::StoreError::InvalidCursor)
    ));
}

#[tokio::test]
async fn worker_uses_provider_budget_before_provider() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    let provider = FakeProvider::new();
    let limiter = FakeLimiter::new();
    *limiter.async_outcome.lock().unwrap() = Some(denied(moderation::limiter::LimitReason::Async));
    let worker = Worker::with_default_claim(store.clone(), provider.clone(), limiter.clone());
    worker.process_task_event(&task.id).await.unwrap();
    assert_eq!(provider.call_count(), 0);
    assert_eq!(limiter.async_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let updated = store.task(&task.id).unwrap();
    assert_eq!(updated.status, "queued");
    assert!(updated.next_attempt_at.is_some());
}

#[tokio::test]
async fn worker_redis_failure_does_not_call_provider_or_leak_details() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    let provider = FakeProvider::new();
    let limiter = FakeLimiter::new();
    limiter.async_error.store(true, std::sync::atomic::Ordering::SeqCst);
    let worker = Worker::with_default_claim(store.clone(), provider.clone(), limiter);
    worker.process_task_event(&task.id).await.unwrap();
    assert_eq!(provider.call_count(), 0);
    let updated = store.task(&task.id).unwrap();
    assert_eq!(updated.status, "queued");
    let err = updated.error.unwrap();
    assert_eq!(err.code, "rate_limiter_unavailable");
    assert!(!err.message.contains("redis down"));
}

#[tokio::test]
async fn worker_retries_retryable_failures_then_dlq_when_exhausted() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "sensitive text")).await.unwrap();
    let provider = FakeProvider::new();
    for _ in 0..5 {
        provider.with_error(ProviderError::retryable(
            ERROR_CODE_PROVIDER_TEMPORARY,
            "temporary upstream detail",
        ));
    }
    let worker = Worker::with_default_claim(
        store.clone(),
        provider.clone(),
        Arc::new(AllowAllLimiter),
    );
    let expected_delays = [
        Duration::from_secs(5),
        Duration::from_secs(30),
        Duration::from_secs(120),
        Duration::from_secs(600),
    ];
    for (index, delay) in expected_delays.iter().enumerate() {
        worker.process_task_event(&task.id).await.unwrap();
        let updated = store.task(&task.id).unwrap();
        assert_eq!(updated.status, "queued", "attempt {}", index + 1);
        assert_eq!(
            updated.next_attempt_at,
            Some(store.now() + chrono::Duration::from_std(*delay).unwrap())
        );
        assert_eq!(retry_delay_for_attempt((index + 1) as i32), *delay);
        store.advance_clock(*delay);
    }
    worker.process_task_event(&task.id).await.unwrap();
    let updated = store.task(&task.id).unwrap();
    assert_eq!(updated.status, "failed");
    assert_eq!(provider.call_count(), 5);
    let dlq_rows = store.dlq_outbox_rows();
    assert_eq!(dlq_rows.len(), 1);
    let dlq_text = String::from_utf8_lossy(&dlq_rows[0].value).to_string();
    assert!(!dlq_text.contains("sensitive text"));
    assert!(!dlq_text.contains("upstream detail"));
    assert_eq!(updated.error.unwrap().code, ERROR_CODE_PROVIDER_TEMPORARY);
}

#[tokio::test]
async fn worker_does_not_retry_permanent_or_duplicate_terminal_events() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    let provider = FakeProvider::new();
    provider.with_error(ProviderError::permanent(
        ERROR_CODE_INVALID_REQUEST,
        "invalid detail",
    ));
    let worker = Worker::with_default_claim(
        store.clone(),
        provider.clone(),
        Arc::new(AllowAllLimiter),
    );
    worker.process_task_event(&task.id).await.unwrap();
    assert_eq!(store.task(&task.id).unwrap().status, "failed");
    assert_eq!(store.dlq_outbox_rows().len(), 1);
    worker.process_task_event(&task.id).await.unwrap();
    assert_eq!(provider.call_count(), 1);

    let other = new_store();
    let (task2, _) = other.create_task(task_request("post-2", "hello")).await.unwrap();
    let provider2 = FakeProvider::new();
    let worker2 = Worker::with_default_claim(other.clone(), provider2.clone(), Arc::new(AllowAllLimiter));
    assert!(other
        .claim_task_for_processing(&task2.id, Duration::from_secs(30))
        .await
        .unwrap()
        .is_some());
    worker2.process_task_event(&task2.id).await.unwrap();
    assert_eq!(provider2.call_count(), 0);
}

#[tokio::test]
async fn limiter_denials_do_not_consume_provider_attempts() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    let denied_limiter = FakeLimiter::new();
    *denied_limiter.async_outcome.lock().unwrap() =
        Some(denied(moderation::limiter::LimitReason::Async));
    let denied_worker = Worker::with_default_claim(
        store.clone(),
        FakeProvider::new(),
        denied_limiter,
    );
    for _ in 0..5 {
        denied_worker.process_task_event(&task.id).await.unwrap();
        store.advance_clock(Duration::from_secs(5));
        store.requeue_due_retries(10).await.unwrap();
    }
    assert_eq!(store.task(&task.id).unwrap().attempts, 0);

    let provider = FakeProvider::new();
    for _ in 0..4 {
        provider.with_error(ProviderError::retryable(
            ERROR_CODE_PROVIDER_TEMPORARY,
            "temporary",
        ));
    }
    provider.with_result(fake_result("post-1", Decision::Pass, RiskLevel::Low));
    let allowed_worker =
        Worker::with_default_claim(store.clone(), provider.clone(), Arc::new(AllowAllLimiter));
    for attempt in 0..MAX_PROVIDER_ATTEMPTS {
        allowed_worker.process_task_event(&task.id).await.unwrap();
        if attempt < 4 {
            store.advance_clock(retry_delay_for_attempt(attempt + 1));
            store.requeue_due_retries(10).await.unwrap();
        }
    }
    let final_task = store.task(&task.id).unwrap();
    assert_eq!(provider.call_count(), 5);
    assert_eq!(final_task.status, "succeeded");
    assert_eq!(final_task.attempts, 5);
}

#[tokio::test]
async fn retry_scanner_requeues_due_tasks_through_task_outbox() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    let provider = FakeProvider::new();
    provider.with_error(ProviderError::retryable(
        ERROR_CODE_PROVIDER_TEMPORARY,
        "temporary",
    ));
    let worker =
        Worker::with_default_claim(store.clone(), provider, Arc::new(AllowAllLimiter));
    worker.process_task_event(&task.id).await.unwrap();
    let before = store.task_outbox_rows().len();
    store.advance_clock(Duration::from_secs(5));
    let requeued = store.requeue_due_retries(10).await.unwrap();
    assert_eq!(requeued, 1);
    assert_eq!(store.task_outbox_rows().len(), before + 1);
}

#[tokio::test]
async fn outbox_publisher_keeps_unsent_rows_claimable_and_publishes_minimal_event() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    let publisher = FakePublisher::new();
    publisher.fail_next.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(publish_task_outbox(
        store.as_ref(),
        publisher.as_ref(),
        10,
        Duration::from_secs(30)
    )
    .await
    .is_err());
    let rows = store.task_outbox_rows();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].published_at.is_none());
    assert!(!rows[0].last_error.is_empty());
    assert!(rows[0].claimed_until.is_none());

    publish_task_outbox(store.as_ref(), publisher.as_ref(), 10, Duration::from_secs(30))
        .await
        .unwrap();
    let records = publisher.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].topic, TOPIC_MODERATION_TASKS_V1);
    assert_eq!(records[0].key, task.id);
    let event: serde_json::Value = serde_json::from_slice(&records[0].value).unwrap();
    assert_eq!(event.as_object().unwrap().len(), 2);
    assert_eq!(event["version"], 1);
    assert_eq!(event["task_id"], task.id);
    assert!(store.task_outbox_rows()[0].published_at.is_some());
}

#[tokio::test]
async fn dlq_outbox_retries_publication() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "sensitive")).await.unwrap();
    let provider = FakeProvider::new();
    provider.with_error(ProviderError::permanent(ERROR_CODE_INVALID_REQUEST, "bad"));
    let worker =
        Worker::with_default_claim(store.clone(), provider, Arc::new(AllowAllLimiter));
    worker.process_task_event(&task.id).await.unwrap();
    assert_eq!(store.dlq_outbox_rows().len(), 1);

    let publisher = FakePublisher::new();
    publisher.fail_next.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(publish_dlq_outbox(store.as_ref(), publisher.as_ref(), 10, Duration::from_secs(30))
        .await
        .is_err());
    let rows = store.dlq_outbox_rows();
    assert!(rows[0].published_at.is_none());
    assert!(!rows[0].last_error.is_empty());

    publish_dlq_outbox(store.as_ref(), publisher.as_ref(), 10, Duration::from_secs(30))
        .await
        .unwrap();
    let records = publisher.records();
    assert_eq!(records[0].topic, TOPIC_MODERATION_TASK_DLQ);
    assert_eq!(records[0].key, task.id);
    assert!(store.dlq_outbox_rows()[0].published_at.is_some());
}

#[tokio::test]
async fn task_consumer_rejects_invalid_events_and_processes_valid_events() {
    let store = new_store();
    let (task, _) = store.create_task(task_request("post-1", "hello")).await.unwrap();
    let provider = FakeProvider::new();
    let worker = Arc::new(Worker::with_default_claim(
        store.clone(),
        provider.clone(),
        Arc::new(AllowAllLimiter),
    ));
    let consumer = TaskConsumer::new(worker);
    for payload in [
        &b"{\"version\":1}"[..],
        &b"{\"version\":2,\"task_id\":\"x\"}"[..],
        &b"{\"version\":1,\"task_id\":\"x\",\"caller_id\":\"c\"}"[..],
    ] {
        let err = consumer.process_message(payload).await.unwrap_err();
        assert!(matches!(err, TaskConsumeError::InvalidEvent(_)));
    }
    let value = marshal_task_event(&moderation::worker::TaskEvent {
        version: 1,
        task_id: task.id.clone(),
    })
    .unwrap();
    assert_eq!(parse_task_event(&value).unwrap().task_id, task.id);
    consumer.process_message(&value).await.unwrap();
    assert_eq!(store.task(&task.id).unwrap().status, "succeeded");
    assert_eq!(provider.call_count(), 1);
    // Duplicate terminal event is ignored.
    consumer.process_message(&value).await.unwrap();
    assert_eq!(provider.call_count(), 1);
}

#[test]
fn webhook_event_marshal_carries_public_fields_only() {
    let now = Utc.with_ymd_and_hms(2026, 8, 26, 12, 0, 0).unwrap();
    let result = moderation::domain::ModerationResult {
        client_item_id: "avatar-user-42".to_string(),
        decision: Decision::Pass,
        risk_level: RiskLevel::Low,
        provider_name: "aliyun".to_string(),
        provider_request_id: "provider-request-id".to_string(),
        provider_data_id: "provider-data-id".to_string(),
        labels: vec![moderation::domain::LabelEntry {
            label: "politics".to_string(),
            confidence: 88.5,
            description: "needs manual review".to_string(),
            risk_words: vec!["sensitive original phrase".to_string()],
        }],
    };
    let task = moderation::store::Task {
        id: "task-1".to_string(),
        caller_id: "client-a".to_string(),
        batch_id: "batch-1".to_string(),
        client_item_id: "avatar-user-42".to_string(),
        content_type: "image".to_string(),
        policy: "image.avatar".to_string(),
        status: "succeeded".to_string(),
        text: Some("sensitive text".to_string()),
        image_url: None,
        result: Some(result),
        error: None,
        attempts: 1,
        next_attempt_at: None,
        claimed_until: None,
        created_at: now,
        updated_at: now,
        terminal_at: Some(now),
        correlation_id: "corr".to_string(),
        webhook_url: "https://hooks.example.com/moderation".to_string(),
    };
    let body = marshal_task_webhook_event("event-1", &task).unwrap();
    let text = String::from_utf8_lossy(&body).to_string();
    for forbidden in [
        "sensitive text",
        "risk_words",
        "sensitive original phrase",
        "\"caller_id\"",
        "\"correlation_id\"",
    ] {
        assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
    }
    let event: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(event["event_version"], 2);
    assert_eq!(event["event_id"], "event-1");
    assert_eq!(event["type"], "task");
    assert_eq!(event["id"], "task-1");
    assert_eq!(event["batch_id"], "batch-1");
    assert_eq!(event["status"], "succeeded");
    assert_eq!(event["result"]["labels"][0]["label"], "politics");
    assert_eq!(event["result"]["labels"][0]["confidence"], 88.5);
    assert!(event["result"]["labels"][0].get("risk_words").is_none());

    // Failed standalone task omits batch_id and carries error only.
    let failed = moderation::store::Task {
        status: "failed".to_string(),
        batch_id: String::new(),
        result: None,
        error: Some(TaskError {
            code: "provider_response".to_string(),
            message: "blocked".to_string(),
        }),
        ..task.clone()
    };
    let body = marshal_task_webhook_event("event-2", &failed).unwrap();
    let text = String::from_utf8_lossy(&body).to_string();
    assert!(!text.contains("\"batch_id\""));
    let event: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(event["status"], "failed");
    assert_eq!(event["error"]["code"], "provider_response");

    // Non-terminal / incomplete tasks rejected.
    let processing = moderation::store::Task {
        status: "processing".to_string(),
        ..task.clone()
    };
    assert!(marshal_task_webhook_event("event-x", &processing).is_err());
    let missing_result = moderation::store::Task {
        result: None,
        ..task.clone()
    };
    assert!(marshal_task_webhook_event("event-x", &missing_result).is_err());
    let mut no_terminal = task.clone();
    no_terminal.terminal_at = None;
    assert!(marshal_task_webhook_event("event-x", &no_terminal).is_err());
}

#[test]
fn batch_webhook_event_carries_terminal_summary() {
    let now = Utc.with_ymd_and_hms(2026, 8, 26, 14, 0, 0).unwrap();
    let batch = moderation::store::Batch {
        id: "batch-1".to_string(),
        caller_id: "client-a".to_string(),
        status: "partially_failed".to_string(),
        total: 5,
        queued: 0,
        processing: 0,
        succeeded: 3,
        failed: 2,
        created_at: now,
        updated_at: now,
        terminal_at: Some(now),
        webhook_url: "https://hooks.example.com/moderation".to_string(),
    };
    let body = marshal_batch_webhook_event("event-3", &batch).unwrap();
    let text = String::from_utf8_lossy(&body).to_string();
    assert!(!text.contains("\"caller_id\""));
    assert!(!text.contains("\"webhook_url\""));
    let event: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(event["event_version"], 2);
    assert_eq!(event["type"], "batch");
    assert_eq!(event["status"], "partially_failed");
    assert_eq!(event["summary"]["total"], 5);
    assert_eq!(event["summary"]["succeeded"], 3);
    assert_eq!(event["summary"]["failed"], 2);

    let queued = moderation::store::Batch {
        status: "queued".to_string(),
        ..batch.clone()
    };
    assert!(marshal_batch_webhook_event("event-x", &queued).is_err());
    let no_time = moderation::store::Batch {
        terminal_at: None,
        ..batch
    };
    assert!(marshal_batch_webhook_event("event-x", &no_time).is_err());
}

#[tokio::test]
async fn webhook_dispatcher_reuses_raw_body_and_event_id_on_retry() {
    let store = new_store();
    store
        .register_webhook_endpoint("client-a", "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (task, _) = store
        .create_task(CreateTaskRequest {
            webhook_url: "https://hooks.example.com/moderation".to_string(),
            ..task_request("post-1", "hello")
        })
        .await
        .unwrap();
    store
        .fail_task(
            &task.id,
            &TaskError {
                code: ERROR_CODE_PROVIDER_RESPONSE.to_string(),
                message: "blocked".to_string(),
            },
        )
        .await
        .unwrap();
    let http = FakeWebhookHttp::new(503);
    let dispatcher = WebhookDispatcher::new(
        store.clone(),
        StaticSecrets::new(&[(
            "client-a",
            "https://hooks.example.com/moderation",
            "top-secret",
        )]),
        http.clone(),
    );
    dispatcher.dispatch_due_webhooks(1).await.unwrap();
    store.advance_clock(Duration::from_secs(60));
    dispatcher.dispatch_due_webhooks(1).await.unwrap();
    let calls = http.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].body, calls[1].body);
    let first: serde_json::Value = serde_json::from_slice(&calls[0].body).unwrap();
    assert_eq!(first["event_version"], 2);
    let signature_header = calls[0]
        .headers
        .iter()
        .find(|(name, _)| name == "X-Moderation-Signature")
        .unwrap()
        .1
        .clone();
    let timestamp_header = calls[0]
        .headers
        .iter()
        .find(|(name, _)| name == "X-Moderation-Timestamp")
        .unwrap()
        .1
        .clone();
    let timestamp = chrono::DateTime::parse_from_rfc3339(&timestamp_header)
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        signature_header,
        sign_webhook("top-secret", timestamp, &calls[0].body)
    );
    let rows = store.webhook_outbox_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].attempts, 2);
    assert!(rows[0].delivered_at.is_none());
}

#[tokio::test]
async fn webhook_claim_lease_and_token_prevent_duplicate_or_stale_attempts() {
    let store = new_store();
    store
        .register_webhook_endpoint("client-a", "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (task, _) = store
        .create_task(CreateTaskRequest {
            webhook_url: "https://hooks.example.com/moderation".to_string(),
            ..task_request("post-1", "hello")
        })
        .await
        .unwrap();
    store
        .fail_task(
            &task.id,
            &TaskError {
                code: ERROR_CODE_PROVIDER_RESPONSE.to_string(),
                message: "blocked".to_string(),
            },
        )
        .await
        .unwrap();
    let first = store
        .claim_due_webhooks(10, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(first.len(), 1);
    assert!(!first[0].claim_token.is_empty());
    let second = store
        .claim_due_webhooks(10, Duration::from_secs(30))
        .await
        .unwrap();
    assert!(second.is_empty());
    store.advance_clock(Duration::from_secs(31));
    let third = store
        .claim_due_webhooks(10, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(third.len(), 1);
    assert_ne!(third[0].claim_token, first[0].claim_token);
    assert!(!store
        .record_webhook_attempt(&first[0].id, &first[0].claim_token, 200, None)
        .await
        .unwrap());
    assert!(store
        .record_webhook_attempt(&third[0].id, &third[0].claim_token, 200, None)
        .await
        .unwrap());
    assert_eq!(store.webhook_deliveries().len(), 1);
}

#[tokio::test]
async fn webhook_exhausts_retry_budget_and_stops_counting_pending() {
    let store = new_store();
    store
        .register_webhook_endpoint("client-a", "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (task, _) = store
        .create_task(CreateTaskRequest {
            webhook_url: "https://hooks.example.com/moderation".to_string(),
            ..task_request("post-1", "hello")
        })
        .await
        .unwrap();
    store
        .fail_task(
            &task.id,
            &TaskError {
                code: ERROR_CODE_PROVIDER_RESPONSE.to_string(),
                message: "blocked".to_string(),
            },
        )
        .await
        .unwrap();
    // Retry anchor is now + delay (documented intentional change from the Go
    // createdAt anchor): after each failed attempt the next attempt is scheduled
    // relative to the attempt completion time.
    let schedule = [0i64, 60, 300, 1800, 7200, 43200];
    for (attempt, delay) in schedule.iter().enumerate() {
        if attempt > 0 {
            store.advance_clock(Duration::from_secs(*delay as u64));
        }
        let rows = store
            .claim_due_webhooks(1, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "attempt {}", attempt + 1);
        assert!(store
            .record_webhook_attempt(&rows[0].id, &rows[0].claim_token, 503, Some("temporary outage"))
            .await
            .unwrap());
    }
    assert!(store
        .claim_due_webhooks(1, Duration::from_secs(30))
        .await
        .unwrap()
        .is_empty());
    let stats = store.admin_stats().await.unwrap();
    assert_eq!(stats.pending_webhook_outbox, 0);
    assert_eq!(stats.claimed_webhook_outbox, 0);
}

#[tokio::test]
async fn webhook_without_secret_records_not_allowed_attempt() {
    let store = new_store();
    store
        .register_webhook_endpoint("client-a", "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (task, _) = store
        .create_task(CreateTaskRequest {
            webhook_url: "https://hooks.example.com/moderation".to_string(),
            ..task_request("post-1", "hello")
        })
        .await
        .unwrap();
    store
        .complete_task(
            &task.id,
            &fake_result("post-1", Decision::Pass, RiskLevel::Low),
        )
        .await
        .unwrap();
    let http = FakeWebhookHttp::new(200);
    let dispatcher = WebhookDispatcher::new(
        store.clone(),
        StaticSecrets::new(&[]),
        http.clone(),
    );
    dispatcher.dispatch_due_webhooks(10).await.unwrap();
    assert!(http.calls().is_empty());
    let rows = store.webhook_outbox_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].attempts, 1);
    assert!(!rows[0].last_error.is_empty());
}

#[tokio::test]
async fn terminal_transition_creates_webhook_once_and_rejects_bad_registration() {
    let store = new_store();
    store
        .register_webhook_endpoint("client-a", "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (task, _) = store
        .create_task(CreateTaskRequest {
            webhook_url: "https://hooks.example.com/moderation".to_string(),
            ..task_request("post-1", "hello")
        })
        .await
        .unwrap();
    let result = fake_result("post-1", Decision::Pass, RiskLevel::Low);
    store.complete_task(&task.id, &result).await.unwrap();
    store.complete_task(&task.id, &result).await.unwrap();
    assert_eq!(store.webhook_outbox_rows().len(), 1);

    assert!(store
        .register_webhook_endpoint("client-a", "http://hooks.example.com/moderation", "hook")
        .await
        .is_err());
    let unregistered = store
        .create_task(CreateTaskRequest {
            webhook_url: "https://hooks.example.com/other".to_string(),
            ..task_request("post-2", "hello")
        })
        .await;
    assert!(matches!(
        unregistered,
        Err(moderation::error::StoreError::WebhookNotAllowed)
    ));
}

#[tokio::test]
async fn batch_webhook_creates_task_events_and_batch_summary() {
    let store = new_store();
    store
        .register_webhook_endpoint("client-a", "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (batch, tasks, _) = store
        .create_batch(CreateBatchRequest {
            caller_id: "client-a".to_string(),
            operation: "batch".to_string(),
            idempotency_key: "batch-1".to_string(),
            payload_hash: "sha256:batch".to_string(),
            inputs: vec![text_input("post-1", "one"), text_input("post-2", "two")],
            webhook_url: "https://hooks.example.com/moderation".to_string(),
        })
        .await
        .unwrap();
    store
        .complete_task(
            &tasks[0].id,
            &fake_result("post-1", Decision::Pass, RiskLevel::Low),
        )
        .await
        .unwrap();
    let rows = store.webhook_outbox_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].resource_type, "task");
    store
        .fail_task(
            &tasks[1].id,
            &TaskError {
                code: ERROR_CODE_PROVIDER_RESPONSE.to_string(),
                message: "failed".to_string(),
            },
        )
        .await
        .unwrap();
    let rows = store.webhook_outbox_rows();
    assert_eq!(rows.iter().filter(|r| r.resource_type == "task").count(), 2);
    assert_eq!(rows.iter().filter(|r| r.resource_type == "batch").count(), 1);
    let batch_row = rows
        .iter()
        .find(|r| r.resource_type == "batch")
        .unwrap();
    assert_eq!(batch_row.resource_id, batch.id);
    let event: serde_json::Value = serde_json::from_slice(&batch_row.raw_body).unwrap();
    assert_eq!(event["status"], "partially_failed");
}

struct FakeTopicAdmin {
    topics: std::sync::Mutex<std::collections::HashMap<String, i32>>,
}

#[async_trait::async_trait]
impl TopicAdmin for FakeTopicAdmin {
    async fn partitions(&self, topic: &str) -> Result<Option<i32>, String> {
        Ok(self.topics.lock().unwrap().get(topic).copied())
    }
    async fn create_topic(&self, topic: &str, partitions: i32) -> Result<(), String> {
        self.topics
            .lock()
            .unwrap()
            .insert(topic.to_string(), partitions);
        Ok(())
    }
    async fn increase_partitions(&self, topic: &str, partitions: i32) -> Result<(), String> {
        self.topics
            .lock()
            .unwrap()
            .insert(topic.to_string(), partitions);
        Ok(())
    }
}

#[tokio::test]
async fn ensure_moderation_topics_creates_and_increases_partitions() {
    let admin = FakeTopicAdmin {
        topics: std::sync::Mutex::new(std::collections::HashMap::new()),
    };
    ensure_moderation_topics(&admin).await.unwrap();
    let topics = admin.topics.lock().unwrap().clone();
    assert_eq!(topics.get(TOPIC_MODERATION_TASKS_V1), Some(&12));
    assert_eq!(topics.get(TOPIC_MODERATION_TASK_DLQ), Some(&12));

    let admin = FakeTopicAdmin {
        topics: std::sync::Mutex::new(std::collections::HashMap::from([
            (TOPIC_MODERATION_TASKS_V1.to_string(), 4),
            (TOPIC_MODERATION_TASK_DLQ.to_string(), 12),
        ])),
    };
    ensure_moderation_topics(&admin).await.unwrap();
    let topics = admin.topics.lock().unwrap().clone();
    assert_eq!(topics.get(TOPIC_MODERATION_TASKS_V1), Some(&12));
}

#[tokio::test]
async fn batch_replay_returns_members_and_conflict_rolls_back() {
    let store = new_store();
    let request = |key: &str, hash: &str| CreateBatchRequest {
        caller_id: "client-a".to_string(),
        operation: "batch".to_string(),
        idempotency_key: key.to_string(),
        payload_hash: hash.to_string(),
        inputs: vec![text_input("post-1", "one")],
        webhook_url: String::new(),
    };
    let (batch, tasks, replayed) = store.create_batch(request("k1", "sha256:a")).await.unwrap();
    assert!(!replayed);
    assert_eq!(tasks.len(), 1);
    let (again, again_tasks, replayed) = store.create_batch(request("k1", "sha256:a")).await.unwrap();
    assert!(replayed);
    assert_eq!(again.id, batch.id);
    assert_eq!(again_tasks.len(), 1);
    assert!(matches!(
        store.create_batch(request("k1", "sha256:b")).await,
        Err(moderation::error::StoreError::IdempotencyConflict)
    ));
    // wrong resource type for task replay conflicts
    let mut task_req = task_request("post-1", "one");
    task_req.operation = "batch".to_string();
    task_req.idempotency_key = "k1".to_string();
    task_req.payload_hash = "sha256:a".to_string();
    assert!(store.create_task(task_req).await.is_err());
    let _ = seq_hash(1);
}

#[tokio::test]
async fn task_page_structures_compile_and_default() {
    // Trait object usability check.
    let store: Arc<dyn ModerationStore> = new_store();
    let page: TaskPage = store.list_tasks(ListFilter::default()).await.unwrap();
    assert!(page.items.is_empty());
    let _ = ModerationProvider::name(&*FakeProvider::new());
}
