mod support;

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use moderation::domain::{Decision, RiskLevel};
use moderation::error::StoreError;
use moderation::memory_store::MemoryStore;
use moderation::kafka_runtime::KafkaBackend;
use moderation::pg_store::PgStore;
use moderation::store::{
    CreateBatchRequest, CreateTaskRequest, ListFilter, ModerationStore, TaskError,
};
use moderation::worker::{publish_task_outbox, Worker, TOPIC_MODERATION_TASKS_V1};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use support::*;
use uuid::Uuid;

struct TestDb {
    admin: PgPool,
    pool: PgPool,
    schema: String,
    store: Arc<PgStore>,
}

async fn setup_db() -> Option<TestDb> {
    let dsn = std::env::var("POST_AUDIT_TEST_POSTGRES_DSN")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var("MODERATION_TEST_POSTGRES_DSN")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })?;
    let schema = format!("moderation_it_{}", Uuid::new_v4().simple());
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&dsn)
        .await
        .expect("connect moderation test postgres admin");
    sqlx::query(&format!("create schema {schema}"))
        .execute(&admin)
        .await
        .expect("create isolated schema");
    let schema_for_connect = schema.clone();
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .after_connect(move |conn, _meta| -> BoxFuture<'_, Result<(), sqlx::Error>> {
            let schema = schema_for_connect.clone();
            Box::pin(async move {
                sqlx::query(&format!("set search_path to {schema}"))
                    .execute(&mut *conn)
                    .await
                    .map(|_| ())
            })
        })
        .connect(&dsn)
        .await
        .expect("connect isolated moderation postgres");
    let store = Arc::new(PgStore::new(pool.clone()));
    store.migrate().await.expect("apply moderation migrations");
    Some(TestDb {
        admin,
        pool,
        schema,
        store,
    })
}

impl TestDb {
    async fn cleanup(self) {
        let _ = sqlx::query(&format!("drop schema {} cascade", self.schema))
            .execute(&self.admin)
            .await;
        self.pool.close().await;
        self.admin.close().await;
    }

    async fn insert_client(&self, caller_id: &str) {
        sqlx::query(
            "insert into moderation_api_clients (id, name, key_hash) values ($1,$2,$3)",
        )
        .bind(caller_id)
        .bind("Test Client")
        .bind(format!("{caller_id}-hash"))
        .execute(&self.pool)
        .await
        .expect("insert api client");
    }
}

fn require_db(db: Option<TestDb>) -> Option<TestDb> {
    if db.is_none() {
        eprintln!(
            "skipping live postgres test: POST_AUDIT_TEST_POSTGRES_DSN / MODERATION_TEST_POSTGRES_DSN is not set"
        );
    }
    db
}

#[tokio::test]
async fn postgres_migrations_apply_idempotently_and_create_expected_tables() {
    let Some(db) = require_db(setup_db().await) else {
        return;
    };
    db.store.migrate().await.expect("re-apply migrations");
    for table in [
        "moderation_api_clients",
        "moderation_webhook_endpoints",
        "moderation_tasks",
        "moderation_batches",
        "moderation_batch_tasks",
        "moderation_idempotency_keys",
        "moderation_task_outbox",
        "moderation_dlq_outbox",
        "moderation_webhook_outbox",
        "moderation_webhook_deliveries",
    ] {
        let exists: bool = sqlx::query_scalar(
            "select exists (select 1 from information_schema.tables where table_schema = $1 and table_name = $2)",
        )
        .bind(&db.schema)
        .bind(table)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert!(exists, "missing table {table}");
    }
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_concurrent_idempotent_create_task_and_batch() {
    let Some(db) = require_db(setup_db().await) else {
        return;
    };
    let caller = format!("client-{}", Uuid::new_v4().simple());
    db.insert_client(&caller).await;
    let store = db.store.clone();

    let task_request = |hash: &str| CreateTaskRequest {
        caller_id: caller.clone(),
        operation: "async_task".to_string(),
        idempotency_key: "task-key".to_string(),
        payload_hash: hash.to_string(),
        input: text_input("post-1", "hello"),
        webhook_url: String::new(),
    };
    let (first, second) = tokio::join!(
        store.create_task(task_request("sha256:task")),
        store.create_task(task_request("sha256:task"))
    );
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.0.id, second.0.id);
    assert_ne!(first.1, second.1, "exactly one caller creates and one replays");
    let conflict = store.create_task(task_request("sha256:different")).await;
    assert!(matches!(conflict, Err(StoreError::IdempotencyConflict)));

    let batch_request = |hash: &str| CreateBatchRequest {
        caller_id: caller.clone(),
        operation: "batch".to_string(),
        idempotency_key: "batch-key".to_string(),
        payload_hash: hash.to_string(),
        inputs: vec![text_input("post-2", "world")],
        webhook_url: String::new(),
    };
    let (first_batch, second_batch) = tokio::join!(
        store.create_batch(batch_request("sha256:batch")),
        store.create_batch(batch_request("sha256:batch"))
    );
    let (first_batch, second_batch) = (first_batch.unwrap(), second_batch.unwrap());
    assert_eq!(first_batch.0.id, second_batch.0.id);
    assert_eq!(first_batch.1.len(), 1);
    assert_eq!(second_batch.1.len(), 1);
    assert_ne!(first_batch.2, second_batch.2);
    let conflict = store.create_batch(batch_request("sha256:different")).await;
    assert!(matches!(conflict, Err(StoreError::IdempotencyConflict)));
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_task_outbox_lifecycle_webhooks_and_stats() {
    let Some(db) = require_db(setup_db().await) else {
        return;
    };
    let caller = format!("client-{}", Uuid::new_v4().simple());
    db.insert_client(&caller).await;
    let store = db.store.clone();
    store
        .register_webhook_endpoint(&caller, "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (task, replayed) = store
        .create_task(CreateTaskRequest {
            caller_id: caller.clone(),
            operation: "task".to_string(),
            idempotency_key: "idem-1".to_string(),
            payload_hash: "sha256:payload".to_string(),
            input: text_input("post-1", "sensitive text"),
            webhook_url: "https://hooks.example.com/moderation".to_string(),
        })
        .await
        .unwrap();
    assert!(!replayed);
    let outbox = store.claim_task_outbox(1, Duration::from_secs(30)).await.unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].task_id, task.id);
    assert!(outbox[0].claimed_until.is_some());
    // Active lease hides row from another replica.
    assert!(store
        .claim_task_outbox(1, Duration::from_secs(30))
        .await
        .unwrap()
        .is_empty());
    // Release the lease so the publisher can claim and publish it.
    store
        .mark_task_outbox_failed(&outbox[0].id, "released")
        .await
        .unwrap();

    let publisher = FakePublisher::new();
    publish_task_outbox(store.as_ref(), publisher.as_ref(), 10, Duration::from_secs(30))
        .await
        .unwrap();
    let records = publisher.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].topic, TOPIC_MODERATION_TASKS_V1);
    assert_eq!(records[0].key, task.id);

    let claimed = store
        .claim_task_for_processing(&task.id, Duration::from_secs(30))
        .await
        .unwrap()
        .expect("claim task");
    assert_eq!(claimed.status, "processing");
    assert_eq!(claimed.text.as_deref(), Some("sensitive text"));
    let attempted = store.begin_provider_attempt(&task.id).await.unwrap();
    assert_eq!(attempted.attempts, 1);
    let result = fake_result("post-1", Decision::Pass, RiskLevel::Low);
    store.complete_task(&task.id, &result).await.unwrap();
    store.complete_task(&task.id, &result).await.unwrap();

    let stored = store.get_task(&caller, &task.id).await.unwrap().unwrap();
    assert_eq!(stored.status, "succeeded");
    assert!(stored.text.is_none());
    assert!(stored.result.is_some());
    assert!(stored.terminal_at.is_some());
    let raw_check: (Option<String>, Option<String>) =
        sqlx::query_as("select text_content, image_url from moderation_tasks where id = $1")
            .bind(&task.id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(raw_check, (None, None));

    let webhook_rows = store.claim_due_webhooks(10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(webhook_rows.len(), 1);
    assert_eq!(webhook_rows[0].resource_type, "task");
    let event: serde_json::Value = serde_json::from_slice(&webhook_rows[0].raw_body).unwrap();
    assert_eq!(event["event_version"], 2);
    assert_eq!(event["status"], "succeeded");
    assert!(!String::from_utf8_lossy(&webhook_rows[0].raw_body).contains("sensitive text"));
    // Stale token cannot record attempt; current token marks delivery.
    assert!(!store
        .record_webhook_attempt(&webhook_rows[0].id, "stale-token", 200, None)
        .await
        .unwrap());
    assert!(store
        .record_webhook_attempt(&webhook_rows[0].id, &webhook_rows[0].claim_token, 204, None)
        .await
        .unwrap());
    let deliveries: Vec<(i32, Option<i32>, Option<String>)> = sqlx::query_as(
        "select attempt, status_code, error from moderation_webhook_deliveries where webhook_outbox_id = $1",
    )
    .bind(&webhook_rows[0].id)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].0, 1);
    assert_eq!(deliveries[0].1, Some(204));
    assert!(deliveries[0].2.is_none());

    let stats = store.admin_stats().await.unwrap();
    assert_eq!(stats.task_status_counts.get("succeeded"), Some(&1));
    assert_eq!(stats.risk_counts.get("low"), Some(&1));
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_batch_derive_retry_dlq_and_requeue() {
    let Some(db) = require_db(setup_db().await) else {
        return;
    };
    let caller = format!("client-{}", Uuid::new_v4().simple());
    db.insert_client(&caller).await;
    let store = db.store.clone();
    let (batch, tasks, _) = store
        .create_batch(CreateBatchRequest {
            caller_id: caller.clone(),
            operation: "batch".to_string(),
            idempotency_key: "batch-1".to_string(),
            payload_hash: "sha256:batch".to_string(),
            inputs: vec![text_input("post-1", "one"), text_input("post-2", "two")],
            webhook_url: String::new(),
        })
        .await
        .unwrap();
    let first = store
        .claim_task_for_processing(&tasks[0].id, Duration::from_secs(30))
        .await
        .unwrap()
        .unwrap();
    store.begin_provider_attempt(&first.id).await.unwrap();
    store
        .complete_task(
            &first.id,
            &fake_result("post-1", Decision::Pass, RiskLevel::Low),
        )
        .await
        .unwrap();
    let partial = store.get_admin_batch(&batch.id).await.unwrap().unwrap();
    assert_eq!(partial.status, "processing");
    assert_eq!(partial.succeeded, 1);
    assert_eq!(partial.queued, 1);

    let second = store
        .claim_task_for_processing(&tasks[1].id, Duration::from_secs(30))
        .await
        .unwrap()
        .unwrap();
    store.begin_provider_attempt(&second.id).await.unwrap();
    store
        .schedule_task_retry(&second.id, Duration::from_secs(5), "provider_temporary: temporary")
        .await
        .unwrap();
    let retried = store.get_admin_task(&second.id).await.unwrap().unwrap();
    assert_eq!(retried.status, "queued");
    assert!(retried.next_attempt_at.is_some());
    assert_eq!(retried.error.as_ref().unwrap().code, "provider_temporary");
    // Force due and requeue through outbox.
    sqlx::query("update moderation_tasks set next_attempt_at = now() - interval '1 second' where id = $1")
        .bind(&second.id)
        .execute(&db.pool)
        .await
        .unwrap();
    let requeued = store.requeue_due_retries(10).await.unwrap();
    assert!(requeued >= 1);
    let after_requeue = store.get_admin_task(&second.id).await.unwrap().unwrap();
    assert!(after_requeue.next_attempt_at.is_none());

    // Claim, fail with DLQ, batch terminates partially_failed.
    let claimed_again = store
        .claim_task_for_processing(&second.id, Duration::from_secs(30))
        .await
        .unwrap()
        .expect("re-claim after requeue");
    store.begin_provider_attempt(&claimed_again.id).await.unwrap();
    store
        .fail_task_with_dlq(
            &second.id,
            &TaskError {
                code: "provider_response".to_string(),
                message: "provider moderation failed".to_string(),
            },
            "provider_failure",
        )
        .await
        .unwrap();
    let terminal = store.get_admin_batch(&batch.id).await.unwrap().unwrap();
    assert_eq!(terminal.status, "partially_failed");
    assert_eq!((terminal.succeeded, terminal.failed), (1, 1));
    assert!(terminal.terminal_at.is_some());
    let dlq = store.claim_dlq_outbox(10, Duration::from_secs(30)).await.unwrap();
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].task_id, second.id);
    assert!(!String::from_utf8_lossy(&dlq[0].value).contains("sensitive"));
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_list_filters_keyset_cursor_and_clients() {
    let Some(db) = require_db(setup_db().await) else {
        return;
    };
    let caller = format!("client-{}", Uuid::new_v4().simple());
    db.insert_client(&caller).await;
    let store = db.store.clone();
    for index in 0..3 {
        let (task, _) = store
            .create_task(CreateTaskRequest {
                caller_id: caller.clone(),
                operation: "task".to_string(),
                idempotency_key: format!("key-{index}"),
                payload_hash: format!("sha256:{index}"),
                input: text_input(&format!("post-{index}"), "hello"),
                webhook_url: String::new(),
            })
            .await
            .unwrap();
        if index == 2 {
            store
                .complete_task(&task.id, &fake_result("post-2", Decision::Block, RiskLevel::High))
                .await
                .unwrap();
        }
    }
    let page1 = store
        .list_tasks(ListFilter {
            caller_id: caller.clone(),
            limit: 1,
            ..ListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(page1.items.len(), 1);
    assert!(!page1.next_cursor.is_empty());
    let page2 = store
        .list_tasks(ListFilter {
            caller_id: caller.clone(),
            limit: 2,
            cursor: page1.next_cursor.clone(),
            ..ListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(page2.items.len(), 2);
    assert!(page2.next_cursor.is_empty());
    let risky = store
        .list_tasks(ListFilter {
            caller_id: caller.clone(),
            risk_level: "high".to_string(),
            task_status: "succeeded".to_string(),
            ..ListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(risky.items.len(), 1);
    assert_eq!(risky.items[0].result.as_ref().unwrap().risk_level, RiskLevel::High);

    let clients = store.list_api_clients().await.unwrap();
    assert!(clients.iter().any(|client| client.id == caller && client.token_sha256.is_empty()));
    assert!(matches!(
        store
            .list_tasks(ListFilter {
                cursor: "bad-cursor".to_string(),
                ..ListFilter::default()
            })
            .await,
        Err(StoreError::InvalidCursor)
    ));
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_cleanup_expired_is_bounded_and_removes_batch_and_metadata() {
    let Some(db) = require_db(setup_db().await) else {
        return;
    };
    let caller = format!("client-{}", Uuid::new_v4().simple());
    db.insert_client(&caller).await;
    let store = db.store.clone();
    store
        .register_webhook_endpoint(&caller, "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (batch, tasks, _) = store
        .create_batch(CreateBatchRequest {
            caller_id: caller.clone(),
            operation: "batch".to_string(),
            idempotency_key: "batch-old".to_string(),
            payload_hash: "sha256:batch".to_string(),
            inputs: vec![text_input("post-old", "old")],
            webhook_url: "https://hooks.example.com/moderation".to_string(),
        })
        .await
        .unwrap();
    store
        .fail_task_with_dlq(
            &tasks[0].id,
            &TaskError {
                code: "provider_response".to_string(),
                message: "failed".to_string(),
            },
            "provider_failure",
        )
        .await
        .unwrap();
    sqlx::query(
        "update moderation_tasks set terminal_at = now() - interval '40 days', updated_at = now() - interval '40 days' where batch_id = $1",
    )
    .bind(&batch.id)
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query("update moderation_batches set terminal_at = now() - interval '40 days' where id = $1")
        .bind(&batch.id)
        .execute(&db.pool)
        .await
        .unwrap();
    for statement in [
        "update moderation_webhook_outbox set created_at = now() - interval '40 days'",
        "update moderation_dlq_outbox set created_at = now() - interval '40 days'",
        "update moderation_task_outbox set created_at = now() - interval '40 days'",
        "update moderation_idempotency_keys set created_at = now() - interval '40 days'",
    ] {
        sqlx::query(statement).execute(&db.pool).await.unwrap();
    }
    let deleted = store
        .cleanup_expired(Duration::from_secs(30 * 24 * 3600), 100)
        .await
        .unwrap();
    assert!(deleted >= 1);
    let remaining_tasks: i64 = sqlx::query_scalar("select count(*) from moderation_tasks")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(remaining_tasks, 0);
    let remaining_batches: i64 = sqlx::query_scalar("select count(*) from moderation_batches")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(remaining_batches, 0);
    let remaining_idem: i64 =
        sqlx::query_scalar("select count(*) from moderation_idempotency_keys")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(remaining_idem, 0);
    let remaining_webhooks: i64 =
        sqlx::query_scalar("select count(*) from moderation_webhook_outbox")
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(remaining_webhooks, 0);
    let remaining_dlq: i64 = sqlx::query_scalar("select count(*) from moderation_dlq_outbox")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(remaining_dlq, 0);
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_webhook_retry_exhaustion_anchor() {
    let Some(db) = require_db(setup_db().await) else {
        return;
    };
    let caller = format!("client-{}", Uuid::new_v4().simple());
    db.insert_client(&caller).await;
    let store = db.store.clone();
    store
        .register_webhook_endpoint(&caller, "https://hooks.example.com/moderation", "hook")
        .await
        .unwrap();
    let (task, _) = store
        .create_task(CreateTaskRequest {
            caller_id: caller.clone(),
            operation: "task".to_string(),
            idempotency_key: "hook-key".to_string(),
            payload_hash: "sha256:hook".to_string(),
            input: text_input("post-1", "hello"),
            webhook_url: "https://hooks.example.com/moderation".to_string(),
        })
        .await
        .unwrap();
    store
        .fail_task(
            &task.id,
            &TaskError {
                code: "provider_response".to_string(),
                message: "failed".to_string(),
            },
        )
        .await
        .unwrap();
    for (index, attempt) in (1..=6).enumerate() {
        let previous_attempts = index as i32;
        let rows = store
            .claim_due_webhooks(1, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "attempt {attempt}");
        assert_eq!(rows[0].attempts, previous_attempts);
        assert!(store
            .record_webhook_attempt(&rows[0].id, &rows[0].claim_token, 503, Some("outage"))
            .await
            .unwrap());
        if attempt < 6 {
            // Anchor is now + delay, so only future attempts are claimable after
            // moving next_attempt_at into the past.
            sqlx::query(
                "update moderation_webhook_outbox set next_attempt_at = now() - interval '1 second' where id = $1",
            )
            .bind(&rows[0].id)
            .execute(&db.pool)
            .await
            .unwrap();
        }
    }
    assert!(store
        .claim_due_webhooks(1, Duration::from_secs(30))
        .await
        .unwrap()
        .is_empty());
    let stats = store.admin_stats().await.unwrap();
    assert_eq!(stats.pending_webhook_outbox, 0);
    db.cleanup().await;
}

#[tokio::test]
async fn kafka_live_publish_consume_probe_and_lag() {
    let Some(brokers) = std::env::var("MODERATION_TEST_KAFKA_BROKERS")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        eprintln!("skipping live kafka test: MODERATION_TEST_KAFKA_BROKERS is not set");
        return;
    };
    let mut kafka_cfg = platform_config::ModerationKafkaConfig {
        brokers: brokers
            .split(',')
            .map(|broker| broker.trim().to_string())
            .filter(|broker| !broker.is_empty())
            .collect(),
        version: "2.8.1".to_string(),
        consumer_group_id: format!("moderation-test-{}", Uuid::new_v4().simple()),
        ..Default::default()
    };
    kafka_cfg.producer.return_successes = true;
    kafka_cfg.producer.return_errors = true;
    kafka_cfg.producer.required_acks = "wait_for_all".to_string();
    kafka_cfg.producer.timeout_ms = 5000;
    kafka_cfg.consumer.session_timeout_ms = 10000;
    kafka_cfg.consumer.heartbeat_interval_ms = 3000;
    kafka_cfg.consumer.offsets.initial = "earliest".to_string();
    if let Ok(mechanism) = std::env::var("MODERATION_TEST_KAFKA_SASL_MECHANISM") {
        kafka_cfg.enable_sasl = true;
        kafka_cfg.sasl_mechanism = mechanism;
        kafka_cfg.sasl_user = std::env::var("MODERATION_TEST_KAFKA_SASL_USER").unwrap_or_default();
        kafka_cfg.sasl_password =
            std::env::var("MODERATION_TEST_KAFKA_SASL_PASSWORD").unwrap_or_default();
    }

    let backend = moderation::kafka_runtime::RdkafkaBackend::new(&kafka_cfg).unwrap();
    let session = backend.bootstrap().await.expect("bootstrap kafka");
    session.probe().await.expect("probe kafka");

    let store = Arc::new(MemoryStore::new(chrono::Utc::now()));
    let provider = FakeProvider::new();
    let worker = Arc::new(Worker::with_default_claim(
        store.clone(),
        provider.clone(),
        Arc::new(AllowAllLimiter),
    ));
    let (task, _) = store
        .create_task(CreateTaskRequest {
            caller_id: "client-a".to_string(),
            operation: "task".to_string(),
            idempotency_key: "kafka-test".to_string(),
            payload_hash: "sha256:kafka".to_string(),
            input: text_input("post-kafka", "hello"),
            webhook_url: String::new(),
        })
        .await
        .unwrap();
    let event = moderation::worker::marshal_task_event(&moderation::worker::TaskEvent {
        version: 1,
        task_id: task.id.clone(),
    })
    .unwrap();
    session
        .publish(TOPIC_MODERATION_TASKS_V1, &task.id, event)
        .await
        .expect("publish task event");
    // Poison message should be routed to DLQ by the consumer.
    session
        .publish(
            TOPIC_MODERATION_TASKS_V1,
            "poison",
            b"{\"version\":1,\"caller_id\":\"leak\"}".to_vec(),
        )
        .await
        .expect("publish poison event");

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let poison = FakePublisher::new();
    let consume_session = session.clone();
    let consume = tokio::spawn(async move {
        consume_session
            .consume(worker, poison.clone(), stop_rx)
            .await
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if store.task(&task.id).map(|task| task.status == "succeeded").unwrap_or(false) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "task was not processed from kafka in time"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = stop_tx.send(true);
    let _ = consume.await;
    let _ = session
        .consumer_lag(&kafka_cfg.consumer_group_id, TOPIC_MODERATION_TASKS_V1)
        .await
        .expect("consumer lag");
}
