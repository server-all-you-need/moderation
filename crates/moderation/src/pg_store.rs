use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::cursor::{
    decode_keyset_cursor, decode_position_cursor, encode_keyset_cursor, encode_position_cursor,
};
use crate::domain::ModerationResult;
use crate::error::StoreError;
use crate::memory_store::validate_webhook_url;
use crate::store::{
    idempotency_lock_scope, normalize_list_limit, retry_task_error, AdminStats, ApiClient, Batch, BatchItemCursor, BatchItemsPage, BatchPage, CreateBatchRequest,
    CreateTaskRequest, DlqOutboxRow, ListFilter, ModerationStore, Task, TaskError, TaskOutboxRow,
    TaskPage, WebhookOutboxRow, BATCH_STATUS_QUEUED, MAX_WEBHOOK_ATTEMPTS, TASK_STATUS_FAILED,
    TASK_STATUS_PROCESSING, TASK_STATUS_QUEUED, TASK_STATUS_SUCCEEDED, WEBHOOK_SCHEDULE_SECONDS,
};
use crate::webhook::{marshal_batch_webhook_event, marshal_task_webhook_event};

const TASK_COLUMNS: &str = "id, caller_id, coalesce(batch_id, '') as batch_id, client_item_id, content_type, policy, status, text_content, image_url, result_json, error_json, attempts, next_attempt_at, claimed_until, correlation_id, coalesce(webhook_url, '') as webhook_url, created_at, updated_at, terminal_at";
const TASK_LIST_COLUMNS: &str = "id, caller_id, coalesce(batch_id, '') as batch_id, client_item_id, content_type, policy, status, null::text as text_content, null::text as image_url, result_json, error_json, attempts, next_attempt_at, claimed_until, correlation_id, coalesce(webhook_url, '') as webhook_url, created_at, updated_at, terminal_at";
const BATCH_COLUMNS: &str = "id, caller_id, status, total_count as total, queued_count as queued, processing_count as processing, succeeded_count as succeeded, failed_count as failed, coalesce(webhook_url, '') as webhook_url, created_at, updated_at, terminal_at";

#[derive(Debug, FromRow)]
struct TaskRow {
    id: String,
    caller_id: String,
    batch_id: String,
    client_item_id: String,
    content_type: String,
    policy: String,
    status: String,
    text_content: Option<String>,
    image_url: Option<String>,
    result_json: Option<Value>,
    error_json: Option<Value>,
    attempts: i32,
    next_attempt_at: Option<DateTime<Utc>>,
    claimed_until: Option<DateTime<Utc>>,
    correlation_id: String,
    webhook_url: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    terminal_at: Option<DateTime<Utc>>,
}

impl TaskRow {
    fn into_task(self) -> Result<Task, StoreError> {
        let result = match self.result_json {
            Some(value) => Some(
                serde_json::from_value::<ModerationResult>(value)
                    .map_err(|err| StoreError::Other(format!("decode task result: {err}")))?,
            ),
            None => None,
        };
        let error = match self.error_json {
            Some(value) => Some(
                serde_json::from_value::<TaskError>(value)
                    .map_err(|err| StoreError::Other(format!("decode task error: {err}")))?,
            ),
            None => None,
        };
        Ok(Task {
            id: self.id,
            caller_id: self.caller_id,
            batch_id: self.batch_id,
            client_item_id: self.client_item_id,
            content_type: self.content_type,
            policy: self.policy,
            status: self.status,
            text: self.text_content,
            image_url: self.image_url,
            result,
            error,
            attempts: self.attempts,
            next_attempt_at: self.next_attempt_at,
            claimed_until: self.claimed_until,
            created_at: self.created_at,
            updated_at: self.updated_at,
            terminal_at: self.terminal_at,
            correlation_id: self.correlation_id,
            webhook_url: self.webhook_url,
        })
    }
}

#[derive(Debug, FromRow)]
struct BatchRow {
    id: String,
    caller_id: String,
    status: String,
    total: i32,
    queued: i32,
    processing: i32,
    succeeded: i32,
    failed: i32,
    webhook_url: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    terminal_at: Option<DateTime<Utc>>,
}

impl From<BatchRow> for Batch {
    fn from(row: BatchRow) -> Self {
        Batch {
            id: row.id,
            caller_id: row.caller_id,
            status: row.status,
            total: row.total,
            queued: row.queued,
            processing: row.processing,
            succeeded: row.succeeded,
            failed: row.failed,
            created_at: row.created_at,
            updated_at: row.updated_at,
            terminal_at: row.terminal_at,
            webhook_url: row.webhook_url,
        }
    }
}

#[derive(Debug, FromRow)]
struct TaskOutboxRowDb {
    id: String,
    task_id: String,
    caller_id: String,
    batch_id: Option<String>,
    client_item_id: String,
    content_type: String,
    policy: String,
    correlation_id: String,
    attempts: i32,
    claimed_until: Option<DateTime<Utc>>,
    published_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<TaskOutboxRowDb> for TaskOutboxRow {
    fn from(row: TaskOutboxRowDb) -> Self {
        TaskOutboxRow {
            id: row.id,
            task_id: row.task_id,
            caller_id: row.caller_id,
            batch_id: row.batch_id.unwrap_or_default(),
            client_item_id: row.client_item_id,
            content_type: row.content_type,
            policy: row.policy,
            correlation_id: row.correlation_id,
            attempts: row.attempts,
            claimed_until: row.claimed_until,
            published_at: row.published_at,
            last_error: row.last_error.unwrap_or_default(),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct DlqOutboxRowDb {
    id: String,
    task_id: String,
    caller_id: String,
    correlation_id: String,
    reason: String,
    event_body: Vec<u8>,
    attempts: i32,
    claimed_until: Option<DateTime<Utc>>,
    published_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<DlqOutboxRowDb> for DlqOutboxRow {
    fn from(row: DlqOutboxRowDb) -> Self {
        DlqOutboxRow {
            id: row.id,
            task_id: row.task_id,
            caller_id: row.caller_id,
            correlation_id: row.correlation_id,
            reason: row.reason,
            value: row.event_body,
            attempts: row.attempts,
            claimed_until: row.claimed_until,
            published_at: row.published_at,
            last_error: row.last_error.unwrap_or_default(),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct WebhookOutboxRowDb {
    id: String,
    caller_id: String,
    resource_type: String,
    resource_id: String,
    destination_url: String,
    secret_id: String,
    body_bytes: Vec<u8>,
    claim_token: Option<String>,
    next_attempt_at: DateTime<Utc>,
    attempts: i32,
    claimed_until: Option<DateTime<Utc>>,
    delivered_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<WebhookOutboxRowDb> for WebhookOutboxRow {
    fn from(row: WebhookOutboxRowDb) -> Self {
        WebhookOutboxRow {
            id: row.id,
            claim_token: row.claim_token.unwrap_or_default(),
            caller_id: row.caller_id,
            resource_type: row.resource_type,
            resource_id: row.resource_id,
            destination_url: row.destination_url,
            secret_id: row.secret_id,
            raw_body: row.body_bytes,
            attempts: row.attempts,
            claimed_until: row.claimed_until,
            next_attempt_at: row.next_attempt_at,
            delivered_at: row.delivered_at,
            last_error: row.last_error.unwrap_or_default(),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct ApiClientRow {
    id: String,
    name: String,
    scopes: Vec<String>,
    created_at: Option<DateTime<Utc>>,
    disabled_at: Option<DateTime<Utc>>,
}

enum BindValue {
    Text(String),
    Time(DateTime<Utc>),
}

pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        crate::MIGRATOR
            .run(&self.pool)
            .await
            .map_err(|err| StoreError::Database(format!("run migrations: {err}")))
    }

    async fn load_task_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        task_id: &str,
    ) -> Result<Option<Task>, StoreError> {
        let sql = format!("select {TASK_COLUMNS} from moderation_tasks where id = $1");
        let row = sqlx::query_as::<_, TaskRow>(&sql)
            .bind(task_id)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(TaskRow::into_task).transpose()
    }

    async fn load_batch_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        batch_id: &str,
    ) -> Result<Option<(Batch, Vec<Task>)>, StoreError> {
        let sql = format!("select {BATCH_COLUMNS} from moderation_batches where id = $1");
        let Some(batch_row) = sqlx::query_as::<_, BatchRow>(&sql)
            .bind(batch_id)
            .fetch_optional(&mut **tx)
            .await?
        else {
            return Ok(None);
        };
        let batch: Batch = batch_row.into();
        let task_sql = "select t.id, t.caller_id, coalesce(t.batch_id, '') as batch_id, t.client_item_id, t.content_type, t.policy, t.status, t.text_content, t.image_url, t.result_json, t.error_json, t.attempts, t.next_attempt_at, t.claimed_until, t.correlation_id, coalesce(t.webhook_url, '') as webhook_url, t.created_at, t.updated_at, t.terminal_at
             from moderation_batch_tasks bt join moderation_tasks t on t.id = bt.task_id
             where bt.batch_id = $1 order by bt.position";
        let task_rows = sqlx::query_as::<_, TaskRow>(task_sql)
            .bind(batch_id)
            .fetch_all(&mut **tx)
            .await?;
        let tasks = task_rows
            .into_iter()
            .map(TaskRow::into_task)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some((batch, tasks)))
    }

    async fn require_webhook_endpoint_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        caller_id: &str,
        destination_url: &str,
    ) -> Result<(), StoreError> {
        let exists: Option<i32> = sqlx::query_scalar(
            "select 1 from moderation_webhook_endpoints where caller_id = $1 and destination_url = $2 and disabled_at is null",
        )
        .bind(caller_id)
        .bind(destination_url)
        .fetch_optional(&mut **tx)
        .await?;
        if exists.is_none() {
            return Err(StoreError::WebhookNotAllowed);
        }
        Ok(())
    }

    async fn derive_batch_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        batch_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Batch>, StoreError> {
        let sql = "
            with counts as (
              select
                count(*)::int as total_count,
                count(*) filter (where status = 'queued')::int as queued_count,
                count(*) filter (where status = 'processing')::int as processing_count,
                count(*) filter (where status = 'succeeded')::int as succeeded_count,
                count(*) filter (where status = 'failed')::int as failed_count
              from moderation_tasks
              where batch_id = $1
            ), updated as (
              update moderation_batches b
              set total_count = c.total_count,
                  queued_count = c.queued_count,
                  processing_count = c.processing_count,
                  succeeded_count = c.succeeded_count,
                  failed_count = c.failed_count,
                  status = case
                    when c.succeeded_count = c.total_count then 'completed'
                    when c.failed_count = c.total_count then 'failed'
                    when c.succeeded_count + c.failed_count = c.total_count then 'partially_failed'
                    when c.processing_count > 0 or c.succeeded_count > 0 or c.failed_count > 0 then 'processing'
                    else 'queued'
                  end,
                  terminal_at = case when c.succeeded_count + c.failed_count = c.total_count then $2 else null end,
                  updated_at = $2
              from counts c
              where b.id = $1
              returning b.id, b.caller_id, b.status, b.total_count as total, b.queued_count as queued,
                        b.processing_count as processing, b.succeeded_count as succeeded, b.failed_count as failed,
                        coalesce(b.webhook_url, '') as webhook_url, b.created_at, b.updated_at, b.terminal_at
            )
            select id, caller_id, status, total, queued, processing, succeeded, failed, webhook_url, created_at, updated_at, terminal_at from updated";
        let row = sqlx::query_as::<_, BatchRow>(sql)
            .bind(batch_id)
            .bind(now)
            .fetch_optional(&mut **tx)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let batch: Batch = row.into();
        if batch.terminal_at.is_some() {
            Self::create_batch_webhook_tx(tx, &batch, now).await?;
        }
        Ok(Some(batch))
    }

    async fn insert_webhook_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        caller_id: &str,
        resource_type: &str,
        resource_id: &str,
        destination_url: &str,
        now: DateTime<Utc>,
        marshal: impl FnOnce(&str) -> Result<Vec<u8>, StoreError>,
    ) -> Result<(), StoreError> {
        if destination_url.is_empty() {
            return Ok(());
        }
        let secret_id: Option<String> = sqlx::query_scalar(
            "select secret_id from moderation_webhook_endpoints where caller_id = $1 and destination_url = $2 and disabled_at is null",
        )
        .bind(caller_id)
        .bind(destination_url)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(secret_id) = secret_id else {
            return Ok(());
        };
        let event_id = Uuid::new_v4().to_string();
        let body = marshal(&event_id)?;
        sqlx::query(
            "insert into moderation_webhook_outbox
              (id, caller_id, resource_type, resource_id, destination_url, secret_id, body_bytes, next_attempt_at, created_at, updated_at)
             values ($1,$2,$3,$4,$5,$6,$7,$8,$8,$8)
             on conflict (resource_type, resource_id) do nothing",
        )
        .bind(&event_id)
        .bind(caller_id)
        .bind(resource_type)
        .bind(resource_id)
        .bind(destination_url)
        .bind(&secret_id)
        .bind(&body)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn create_task_webhook_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        task: &Task,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        Self::insert_webhook_tx(
            tx,
            &task.caller_id,
            "task",
            &task.id,
            &task.webhook_url,
            now,
            |event_id| marshal_task_webhook_event(event_id, task),
        )
        .await
    }

    async fn create_batch_webhook_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        batch: &Batch,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        Self::insert_webhook_tx(
            tx,
            &batch.caller_id,
            "batch",
            &batch.id,
            &batch.webhook_url,
            now,
            |event_id| marshal_batch_webhook_event(event_id, batch),
        )
        .await
    }

    async fn list_batch_items_inner(
        &self,
        batch_id: &str,
        offset: i64,
        limit: usize,
    ) -> Result<BatchItemsPage, StoreError> {
        let positions: Vec<(String, i32)> = sqlx::query_as(
            "select task_id, position from moderation_batch_tasks where batch_id = $1 and position >= $2 order by position limit $3",
        )
        .bind(batch_id)
        .bind(offset as i32)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        let next_cursor = if positions.len() > limit {
            encode_position_cursor(positions[limit].1 as i64)
        } else {
            String::new()
        };
        let task_ids: Vec<String> = positions
            .into_iter()
            .take(limit)
            .map(|(task_id, _)| task_id)
            .collect();
        if task_ids.is_empty() {
            return Ok(BatchItemsPage {
                items: Vec::new(),
                next_cursor,
            });
        }
        let task_sql = format!(
            "select {TASK_LIST_COLUMNS} from moderation_tasks where id = any($1)"
        );
        let rows = sqlx::query_as::<_, TaskRow>(&task_sql)
            .bind(&task_ids)
            .fetch_all(&self.pool)
            .await?;
        let mut tasks = rows
            .into_iter()
            .map(TaskRow::into_task)
            .collect::<Result<Vec<_>, _>>()?;
        let mut ordered = Vec::with_capacity(tasks.len());
        for task_id in &task_ids {
            if let Some(index) = tasks.iter().position(|task| &task.id == task_id) {
                ordered.push(tasks.remove(index));
            }
        }
        Ok(BatchItemsPage {
            items: ordered,
            next_cursor,
        })
    }

    async fn count(&self, sql: &str, now: DateTime<Utc>) -> Result<i64, StoreError> {
        let value: i64 = sqlx::query_scalar(sql).bind(now).fetch_one(&self.pool).await?;
        Ok(value)
    }

    async fn count_grouped(
        &self,
        sql: &str,
        target: &mut std::collections::BTreeMap<String, i64>,
    ) -> Result<(), StoreError> {
        let rows: Vec<(Option<String>, i64)> = sqlx::query_as(sql).fetch_all(&self.pool).await?;
        for (key, count) in rows {
            target.insert(key.unwrap_or_default(), count);
        }
        Ok(())
    }
}

#[async_trait]
impl ModerationStore for PgStore {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    async fn create_task(&self, req: CreateTaskRequest) -> Result<(Task, bool), StoreError> {
        req.input.validate().map_err(StoreError::Validation)?;
        let mut tx = self.pool.begin().await?;
        let scope = idempotency_lock_scope(&req.caller_id, &req.operation, &req.idempotency_key);
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&scope)
            .execute(&mut *tx)
            .await?;
        let existing: Option<(String, String, String)> = sqlx::query_as(
            "select payload_hash, resource_type, resource_id from moderation_idempotency_keys
             where caller_id = $1 and operation = $2 and idempotency_key = $3 for update",
        )
        .bind(&req.caller_id)
        .bind(&req.operation)
        .bind(&req.idempotency_key)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((payload_hash, resource_type, resource_id)) = existing {
            if payload_hash != req.payload_hash || resource_type != "task" {
                return Err(StoreError::IdempotencyConflict);
            }
            let task = Self::load_task_tx(&mut tx, &resource_id)
                .await?
                .ok_or(StoreError::NotFound)?;
            tx.commit().await?;
            return Ok((task, true));
        }
        if !req.webhook_url.is_empty() {
            Self::require_webhook_endpoint_tx(&mut tx, &req.caller_id, &req.webhook_url).await?;
        }
        let now = self.now();
        let task = Task {
            id: Uuid::new_v4().to_string(),
            caller_id: req.caller_id.clone(),
            batch_id: String::new(),
            client_item_id: req.input.client_item_id.clone(),
            content_type: req.input.content_type.clone(),
            policy: req.input.policy.clone(),
            status: TASK_STATUS_QUEUED.to_string(),
            text: if req.input.text.is_empty() {
                None
            } else {
                Some(req.input.text.clone())
            },
            image_url: if req.input.image_url.is_empty() {
                None
            } else {
                Some(req.input.image_url.clone())
            },
            result: None,
            error: None,
            attempts: 0,
            next_attempt_at: None,
            claimed_until: None,
            created_at: now,
            updated_at: now,
            terminal_at: None,
            correlation_id: Uuid::new_v4().to_string(),
            webhook_url: req.webhook_url.clone(),
        };
        sqlx::query(
            "insert into moderation_tasks
              (id, caller_id, batch_id, client_item_id, content_type, policy, status, text_content, image_url, correlation_id, webhook_url, created_at, updated_at)
             values ($1,$2,null,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)",
        )
        .bind(&task.id)
        .bind(&task.caller_id)
        .bind(&task.client_item_id)
        .bind(&task.content_type)
        .bind(&task.policy)
        .bind(&task.status)
        .bind(task.text.as_deref())
        .bind(task.image_url.as_deref())
        .bind(&task.correlation_id)
        .bind(optional_text(&task.webhook_url))
        .bind(now)
        .execute(&mut *tx)
        .await?;
        insert_task_outbox_tx(&mut tx, &task, now).await?;
        sqlx::query(
            "insert into moderation_idempotency_keys
              (caller_id, operation, idempotency_key, payload_hash, resource_type, resource_id, created_at)
             values ($1,$2,$3,$4,'task',$5,$6)",
        )
        .bind(&req.caller_id)
        .bind(&req.operation)
        .bind(&req.idempotency_key)
        .bind(&req.payload_hash)
        .bind(&task.id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((task, false))
    }

    async fn create_batch(
        &self,
        req: CreateBatchRequest,
    ) -> Result<(Batch, Vec<Task>, bool), StoreError> {
        if req.inputs.is_empty() || req.inputs.len() > 100 {
            return Err(StoreError::Validation("batch size must be 1-100".to_string()));
        }
        for input in &req.inputs {
            input.validate().map_err(StoreError::Validation)?;
        }
        let mut tx = self.pool.begin().await?;
        let scope = idempotency_lock_scope(&req.caller_id, &req.operation, &req.idempotency_key);
        sqlx::query("select pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&scope)
            .execute(&mut *tx)
            .await?;
        let existing: Option<(String, String, String)> = sqlx::query_as(
            "select payload_hash, resource_type, resource_id from moderation_idempotency_keys
             where caller_id = $1 and operation = $2 and idempotency_key = $3 for update",
        )
        .bind(&req.caller_id)
        .bind(&req.operation)
        .bind(&req.idempotency_key)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((payload_hash, resource_type, resource_id)) = existing {
            if payload_hash != req.payload_hash || resource_type != "batch" {
                return Err(StoreError::IdempotencyConflict);
            }
            let (batch, tasks) = Self::load_batch_tx(&mut tx, &resource_id)
                .await?
                .ok_or(StoreError::NotFound)?;
            tx.commit().await?;
            return Ok((batch, tasks, true));
        }
        if !req.webhook_url.is_empty() {
            Self::require_webhook_endpoint_tx(&mut tx, &req.caller_id, &req.webhook_url).await?;
        }
        let now = self.now();
        let batch = Batch {
            id: Uuid::new_v4().to_string(),
            caller_id: req.caller_id.clone(),
            status: BATCH_STATUS_QUEUED.to_string(),
            total: req.inputs.len() as i32,
            queued: req.inputs.len() as i32,
            processing: 0,
            succeeded: 0,
            failed: 0,
            created_at: now,
            updated_at: now,
            terminal_at: None,
            webhook_url: req.webhook_url.clone(),
        };
        sqlx::query(
            "insert into moderation_batches
              (id, caller_id, status, total_count, queued_count, processing_count, succeeded_count, failed_count, webhook_url, created_at, updated_at)
             values ($1,$2,$3,$4,$4,0,0,0,$5,$6,$6)",
        )
        .bind(&batch.id)
        .bind(&batch.caller_id)
        .bind(&batch.status)
        .bind(batch.total)
        .bind(optional_text(&batch.webhook_url))
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let mut tasks = Vec::with_capacity(req.inputs.len());
        for (position, input) in req.inputs.iter().enumerate() {
            let task = Task {
                id: Uuid::new_v4().to_string(),
                caller_id: req.caller_id.clone(),
                batch_id: batch.id.clone(),
                client_item_id: input.client_item_id.clone(),
                content_type: input.content_type.clone(),
                policy: input.policy.clone(),
                status: TASK_STATUS_QUEUED.to_string(),
                text: if input.text.is_empty() {
                    None
                } else {
                    Some(input.text.clone())
                },
                image_url: if input.image_url.is_empty() {
                    None
                } else {
                    Some(input.image_url.clone())
                },
                result: None,
                error: None,
                attempts: 0,
                next_attempt_at: None,
                claimed_until: None,
                created_at: now,
                updated_at: now,
                terminal_at: None,
                correlation_id: Uuid::new_v4().to_string(),
                webhook_url: req.webhook_url.clone(),
            };
            sqlx::query(
                "insert into moderation_tasks
                  (id, caller_id, batch_id, client_item_id, content_type, policy, status, text_content, image_url, correlation_id, webhook_url, created_at, updated_at)
                 values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)",
            )
            .bind(&task.id)
            .bind(&task.caller_id)
            .bind(&task.batch_id)
            .bind(&task.client_item_id)
            .bind(&task.content_type)
            .bind(&task.policy)
            .bind(&task.status)
            .bind(task.text.as_deref())
            .bind(task.image_url.as_deref())
            .bind(&task.correlation_id)
            .bind(optional_text(&task.webhook_url))
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query("insert into moderation_batch_tasks (batch_id, task_id, position) values ($1,$2,$3)")
                .bind(&batch.id)
                .bind(&task.id)
                .bind(position as i32)
                .execute(&mut *tx)
                .await?;
            insert_task_outbox_tx(&mut tx, &task, now).await?;
            tasks.push(task);
        }
        sqlx::query(
            "insert into moderation_idempotency_keys
              (caller_id, operation, idempotency_key, payload_hash, resource_type, resource_id, created_at)
             values ($1,$2,$3,$4,'batch',$5,$6)",
        )
        .bind(&req.caller_id)
        .bind(&req.operation)
        .bind(&req.idempotency_key)
        .bind(&req.payload_hash)
        .bind(&batch.id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((batch, tasks, false))
    }

    async fn get_task(&self, caller_id: &str, task_id: &str) -> Result<Option<Task>, StoreError> {
        let sql = format!("select {TASK_LIST_COLUMNS} from moderation_tasks where id = $1 and caller_id = $2");
        let row = sqlx::query_as::<_, TaskRow>(&sql)
            .bind(task_id)
            .bind(caller_id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(TaskRow::into_task).transpose()
    }

    async fn get_batch(&self, caller_id: &str, batch_id: &str) -> Result<Option<Batch>, StoreError> {
        let sql = format!("select {BATCH_COLUMNS} from moderation_batches where id = $1 and caller_id = $2");
        let row = sqlx::query_as::<_, BatchRow>(&sql)
            .bind(batch_id)
            .bind(caller_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn list_batch_items(
        &self,
        caller_id: &str,
        batch_id: &str,
        cursor: BatchItemCursor,
    ) -> Result<BatchItemsPage, StoreError> {
        let limit = normalize_list_limit(cursor.limit);
        let offset = decode_position_cursor(&cursor.cursor)?;
        let exists: Option<i32> =
            sqlx::query_scalar("select 1 from moderation_batches where id = $1 and caller_id = $2")
                .bind(batch_id)
                .bind(caller_id)
                .fetch_optional(&self.pool)
                .await?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        self.list_batch_items_inner(batch_id, offset, limit).await
    }

    async fn get_admin_task(&self, task_id: &str) -> Result<Option<Task>, StoreError> {
        let sql = format!("select {TASK_LIST_COLUMNS} from moderation_tasks where id = $1");
        let row = sqlx::query_as::<_, TaskRow>(&sql)
            .bind(task_id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(TaskRow::into_task).transpose()
    }

    async fn get_admin_batch(&self, batch_id: &str) -> Result<Option<Batch>, StoreError> {
        let sql = format!("select {BATCH_COLUMNS} from moderation_batches where id = $1");
        let row = sqlx::query_as::<_, BatchRow>(&sql)
            .bind(batch_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    async fn list_admin_batch_items(
        &self,
        batch_id: &str,
        cursor: BatchItemCursor,
    ) -> Result<BatchItemsPage, StoreError> {
        let limit = normalize_list_limit(cursor.limit);
        let offset = decode_position_cursor(&cursor.cursor)?;
        let exists: Option<i32> =
            sqlx::query_scalar("select 1 from moderation_batches where id = $1")
                .bind(batch_id)
                .fetch_optional(&self.pool)
                .await?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        self.list_batch_items_inner(batch_id, offset, limit).await
    }

    async fn list_tasks(&self, filter: ListFilter) -> Result<TaskPage, StoreError> {
        let limit = normalize_list_limit(filter.limit);
        let cursor = decode_keyset_cursor(&filter.cursor)?;
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<BindValue> = Vec::new();
        let add = |sql: &str, value: BindValue, clauses: &mut Vec<String>, values: &mut Vec<BindValue>| {
            values.push(value);
            clauses.push(format!("{sql} ${}", values.len()));
        };
        if !filter.caller_id.is_empty() {
            add("caller_id =", BindValue::Text(filter.caller_id.clone()), &mut clauses, &mut values);
        }
        if !filter.content_type.is_empty() {
            add("content_type =", BindValue::Text(filter.content_type.clone()), &mut clauses, &mut values);
        }
        if !filter.task_status.is_empty() {
            add("status =", BindValue::Text(filter.task_status.clone()), &mut clauses, &mut values);
        }
        if !filter.policy.is_empty() {
            add("policy =", BindValue::Text(filter.policy.clone()), &mut clauses, &mut values);
        }
        if !filter.risk_level.is_empty() {
            add(
                "result_json->>'risk_level' =",
                BindValue::Text(filter.risk_level.clone()),
                &mut clauses,
                &mut values,
            );
        }
        if let Some(cursor) = cursor {
            values.push(BindValue::Time(cursor.updated_at));
            values.push(BindValue::Text(cursor.id));
            clauses.push(format!(
                "(updated_at, id) < (${}, ${})",
                values.len() - 1,
                values.len()
            ));
        }
        let where_clause = if clauses.is_empty() {
            String::new()
        } else {
            format!("where {}", clauses.join(" and "))
        };
        let limit_index = values.len() + 1;
        let sql = format!(
            "select {TASK_LIST_COLUMNS} from moderation_tasks {where_clause} order by updated_at desc, id desc limit ${limit_index}"
        );
        let mut query = sqlx::query_as::<_, TaskRow>(&sql);
        for value in &values {
            query = match value {
                BindValue::Text(text) => query.bind(text.as_str()),
                BindValue::Time(time) => query.bind(*time),
            };
        }
        let rows = query.bind((limit + 1) as i64).fetch_all(&self.pool).await?;
        let mut items = rows
            .into_iter()
            .map(TaskRow::into_task)
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = if items.len() > limit {
            let next_item = &items[limit - 1];
            encode_keyset_cursor(next_item.updated_at, &next_item.id)
        } else {
            String::new()
        };
        items.truncate(limit);
        Ok(TaskPage { items, next_cursor })
    }

    async fn list_batches(&self, filter: ListFilter) -> Result<BatchPage, StoreError> {
        let limit = normalize_list_limit(filter.limit);
        let cursor = decode_keyset_cursor(&filter.cursor)?;
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<BindValue> = Vec::new();
        if !filter.caller_id.is_empty() {
            values.push(BindValue::Text(filter.caller_id.clone()));
            clauses.push(format!("caller_id = ${}", values.len()));
        }
        if !filter.batch_status.is_empty() {
            values.push(BindValue::Text(filter.batch_status.clone()));
            clauses.push(format!("status = ${}", values.len()));
        }
        let mut task_clauses: Vec<String> = Vec::new();
        if !filter.content_type.is_empty() {
            values.push(BindValue::Text(filter.content_type.clone()));
            task_clauses.push(format!("t.content_type = ${}", values.len()));
        }
        if !filter.task_status.is_empty() {
            values.push(BindValue::Text(filter.task_status.clone()));
            task_clauses.push(format!("t.status = ${}", values.len()));
        }
        if !filter.policy.is_empty() {
            values.push(BindValue::Text(filter.policy.clone()));
            task_clauses.push(format!("t.policy = ${}", values.len()));
        }
        if !filter.risk_level.is_empty() {
            values.push(BindValue::Text(filter.risk_level.clone()));
            task_clauses.push(format!("t.result_json->>'risk_level' = ${}", values.len()));
        }
        if !task_clauses.is_empty() {
            clauses.push(format!(
                "exists (select 1 from moderation_tasks t where t.batch_id = moderation_batches.id and {})",
                task_clauses.join(" and ")
            ));
        }
        if let Some(cursor) = cursor {
            values.push(BindValue::Time(cursor.updated_at));
            values.push(BindValue::Text(cursor.id));
            clauses.push(format!(
                "(updated_at, id) < (${}, ${})",
                values.len() - 1,
                values.len()
            ));
        }
        let where_clause = if clauses.is_empty() {
            String::new()
        } else {
            format!("where {}", clauses.join(" and "))
        };
        let limit_index = values.len() + 1;
        let sql = format!(
            "select {BATCH_COLUMNS} from moderation_batches {where_clause} order by updated_at desc, id desc limit ${limit_index}"
        );
        let mut query = sqlx::query_as::<_, BatchRow>(&sql);
        for value in &values {
            query = match value {
                BindValue::Text(text) => query.bind(text.as_str()),
                BindValue::Time(time) => query.bind(*time),
            };
        }
        let rows = query.bind((limit + 1) as i64).fetch_all(&self.pool).await?;
        let mut items: Vec<Batch> = rows.into_iter().map(Into::into).collect();
        let next_cursor = if items.len() > limit {
            let next_item = &items[limit - 1];
            encode_keyset_cursor(next_item.updated_at, &next_item.id)
        } else {
            String::new()
        };
        items.truncate(limit);
        Ok(BatchPage { items, next_cursor })
    }

    async fn list_api_clients(&self) -> Result<Vec<ApiClient>, StoreError> {
        let rows = sqlx::query_as::<_, ApiClientRow>(
            "select id, name, scopes, created_at, disabled_at from moderation_api_clients order by id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| ApiClient {
                id: row.id,
                name: row.name,
                token_sha256: String::new(),
                scopes: row.scopes,
                created_at: row.created_at,
                disabled_at: row.disabled_at,
            })
            .collect())
    }

    async fn admin_stats(&self) -> Result<AdminStats, StoreError> {
        let mut stats = AdminStats::default();
        self.count_grouped(
            "select status, count(*)::bigint from moderation_tasks group by status",
            &mut stats.task_status_counts,
        )
        .await?;
        self.count_grouped(
            "select status, count(*)::bigint from moderation_batches group by status",
            &mut stats.batch_status_counts,
        )
        .await?;
        self.count_grouped(
            "select result_json->>'risk_level', count(*)::bigint from moderation_tasks where result_json is not null group by result_json->>'risk_level'",
            &mut stats.risk_counts,
        )
        .await?;
        let now = self.now();
        stats.pending_task_outbox = self
            .count(
                "select count(*) from moderation_task_outbox where published_at is null and (claimed_until is null or claimed_until < $1)",
                now,
            )
            .await?;
        stats.claimed_task_outbox = self
            .count(
                "select count(*) from moderation_task_outbox where published_at is null and claimed_until >= $1",
                now,
            )
            .await?;
        stats.pending_webhook_outbox = self
            .count(
                "select count(*) from moderation_webhook_outbox where delivered_at is null and attempts < 6 and next_attempt_at <= $1 and (claimed_until is null or claimed_until < $1)",
                now,
            )
            .await?;
        stats.claimed_webhook_outbox = self
            .count(
                "select count(*) from moderation_webhook_outbox where delivered_at is null and claimed_until >= $1",
                now,
            )
            .await?;
        stats.pending_dlq_outbox = self
            .count("select count(*) from moderation_dlq_outbox where published_at is null", now)
            .await?;
        stats.published_dlq_outbox = self
            .count("select count(*) from moderation_dlq_outbox where published_at is not null", now)
            .await?;
        Ok(stats)
    }

    async fn upsert_api_client(&self, client: ApiClient) -> Result<(), StoreError> {
        if client.id.is_empty() || client.token_sha256.is_empty() {
            return Err(StoreError::Validation(
                "client id and token digest are required".to_string(),
            ));
        }
        sqlx::query(
            "insert into moderation_api_clients (id, name, key_hash, scopes, created_at)
             values ($1,$2,$3,$4,$5)
             on conflict (id) do update
             set name = excluded.name,
                 key_hash = excluded.key_hash,
                 scopes = excluded.scopes,
                 disabled_at = null",
        )
        .bind(&client.id)
        .bind(&client.name)
        .bind(&client.token_sha256)
        .bind(&client.scopes)
        .bind(self.now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn register_webhook_endpoint(
        &self,
        caller_id: &str,
        destination_url: &str,
        secret_id: &str,
    ) -> Result<(), StoreError> {
        validate_webhook_url(destination_url)?;
        sqlx::query(
            "insert into moderation_webhook_endpoints (caller_id, destination_url, secret_id, created_at)
             values ($1,$2,$3,$4)
             on conflict (caller_id, destination_url) do update
             set secret_id = excluded.secret_id, disabled_at = null",
        )
        .bind(caller_id)
        .bind(destination_url)
        .bind(secret_id)
        .bind(self.now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn claim_task_outbox(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<TaskOutboxRow>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query_as::<_, TaskOutboxRowDb>(
            "select id, task_id, caller_id, batch_id, client_item_id, content_type, policy, correlation_id, attempts, claimed_until, published_at, last_error, created_at, updated_at
             from moderation_task_outbox
             where published_at is null and (claimed_until is null or claimed_until < $1)
             order by created_at, id
             limit $2
             for update skip locked",
        )
        .bind(now)
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await?;
        let claimed_until = now + chrono::Duration::from_std(lock_for).unwrap_or_default();
        let mut claimed = Vec::with_capacity(rows.len());
        for row in rows {
            sqlx::query(
                "update moderation_task_outbox set claimed_until = $1, attempts = attempts + 1, updated_at = $2
                 where id = $3 and published_at is null",
            )
            .bind(claimed_until)
            .bind(now)
            .bind(&row.id)
            .execute(&mut *tx)
            .await?;
            let mut out: TaskOutboxRow = row.into();
            out.claimed_until = Some(claimed_until);
            out.attempts += 1;
            out.updated_at = now;
            claimed.push(out);
        }
        tx.commit().await?;
        Ok(claimed)
    }

    async fn mark_task_outbox_published(&self, id: &str) -> Result<(), StoreError> {
        let now = self.now();
        sqlx::query(
            "update moderation_task_outbox set published_at = $1, claimed_until = null, last_error = null, updated_at = $1 where id = $2",
        )
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn mark_task_outbox_failed(&self, id: &str, message: &str) -> Result<(), StoreError> {
        let now = self.now();
        sqlx::query(
            "update moderation_task_outbox set claimed_until = null, last_error = $1, updated_at = $2 where id = $3",
        )
        .bind(message)
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn claim_task_for_processing(
        &self,
        task_id: &str,
        lock_for: Duration,
    ) -> Result<Option<Task>, StoreError> {
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        let sql = format!(
            "select {TASK_COLUMNS} from moderation_tasks
             where id = $1
               and status in ('queued','processing')
               and (claimed_until is null or claimed_until < $2)
               and (next_attempt_at is null or next_attempt_at <= $2)
             for update skip locked"
        );
        let Some(row) = sqlx::query_as::<_, TaskRow>(&sql)
            .bind(task_id)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?
        else {
            tx.commit().await?;
            return Ok(None);
        };
        let mut task = row.into_task()?;
        let claimed_until = now + chrono::Duration::from_std(lock_for).unwrap_or_default();
        sqlx::query(
            "update moderation_tasks set status = 'processing', claimed_until = $1, updated_at = $2
             where id = $3 and status in ('queued','processing')",
        )
        .bind(claimed_until)
        .bind(now)
        .bind(&task.id)
        .execute(&mut *tx)
        .await?;
        task.status = TASK_STATUS_PROCESSING.to_string();
        task.claimed_until = Some(claimed_until);
        task.updated_at = now;
        if !task.batch_id.is_empty() {
            Self::derive_batch_tx(&mut tx, &task.batch_id, now).await?;
        }
        tx.commit().await?;
        Ok(Some(task))
    }

    async fn begin_provider_attempt(&self, task_id: &str) -> Result<Task, StoreError> {
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        let sql = format!("select {TASK_COLUMNS} from moderation_tasks where id = $1 for update");
        let row = sqlx::query_as::<_, TaskRow>(&sql)
            .bind(task_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut task = row.into_task()?;
        if task.status != TASK_STATUS_PROCESSING {
            return Err(StoreError::Conflict);
        }
        sqlx::query(
            "update moderation_tasks set attempts = attempts + 1, updated_at = $1 where id = $2 and status = 'processing'",
        )
        .bind(now)
        .bind(task_id)
        .execute(&mut *tx)
        .await?;
        task.attempts += 1;
        task.updated_at = now;
        tx.commit().await?;
        Ok(task)
    }

    async fn complete_task(
        &self,
        task_id: &str,
        result: &ModerationResult,
    ) -> Result<(), StoreError> {
        let now = self.now();
        let body = serde_json::to_value(result).map_err(|err| StoreError::Other(err.to_string()))?;
        let mut tx = self.pool.begin().await?;
        let sql = format!("select {TASK_COLUMNS} from moderation_tasks where id = $1 for update");
        let row = sqlx::query_as::<_, TaskRow>(&sql)
            .bind(task_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut task = row.into_task()?;
        if task.is_terminal() {
            tx.commit().await?;
            return Ok(());
        }
        sqlx::query(
            "update moderation_tasks set status = 'succeeded', text_content = null, image_url = null, result_json = $1, error_json = null, claimed_until = null, next_attempt_at = null, terminal_at = $2, updated_at = $2 where id = $3",
        )
        .bind(&body)
        .bind(now)
        .bind(&task.id)
        .execute(&mut *tx)
        .await?;
        task.status = TASK_STATUS_SUCCEEDED.to_string();
        task.text = None;
        task.image_url = None;
        task.result = Some(result.clone());
        task.error = None;
        task.claimed_until = None;
        task.next_attempt_at = None;
        task.terminal_at = Some(now);
        task.updated_at = now;
        Self::create_task_webhook_tx(&mut tx, &task, now).await?;
        if !task.batch_id.is_empty() {
            Self::derive_batch_tx(&mut tx, &task.batch_id, now).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn fail_task(&self, task_id: &str, task_err: &TaskError) -> Result<(), StoreError> {
        self.fail_task_inner(task_id, task_err, "").await
    }

    async fn fail_task_with_dlq(
        &self,
        task_id: &str,
        task_err: &TaskError,
        reason: &str,
    ) -> Result<(), StoreError> {
        self.fail_task_inner(task_id, task_err, reason).await
    }

    async fn schedule_task_retry(
        &self,
        task_id: &str,
        delay: Duration,
        message: &str,
    ) -> Result<(), StoreError> {
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        let batch_id: String =
            sqlx::query_scalar("select coalesce(batch_id, '') from moderation_tasks where id = $1 for update")
                .bind(task_id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(StoreError::NotFound)?;
        let error_body = serde_json::to_value(retry_task_error(message))
            .map_err(|err| StoreError::Other(err.to_string()))?;
        let next_attempt_at = now + chrono::Duration::from_std(delay).unwrap_or_default();
        sqlx::query(
            "update moderation_tasks set status = 'queued', next_attempt_at = $1, claimed_until = null, error_json = $2, updated_at = $3 where id = $4 and status = 'processing'",
        )
        .bind(next_attempt_at)
        .bind(&error_body)
        .bind(now)
        .bind(task_id)
        .execute(&mut *tx)
        .await?;
        if !batch_id.is_empty() {
            Self::derive_batch_tx(&mut tx, &batch_id, now).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn requeue_due_retries(&self, limit: usize) -> Result<usize, StoreError> {
        if limit == 0 {
            return Ok(0);
        }
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        let due: Vec<(String, String, Option<String>, String, String, String, String)> = sqlx::query_as(
            "select id, caller_id, batch_id, client_item_id, content_type, policy, correlation_id
             from moderation_tasks
             where status = 'queued' and next_attempt_at <= $1
             order by next_attempt_at, id
             limit $2
             for update skip locked",
        )
        .bind(now)
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await?;
        let count = due.len();
        for (id, caller_id, batch_id, client_item_id, content_type, policy, correlation_id) in due {
            sqlx::query(
                "insert into moderation_task_outbox (id, task_id, caller_id, batch_id, client_item_id, content_type, policy, correlation_id, created_at, updated_at)
                 values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&id)
            .bind(&caller_id)
            .bind(batch_id.as_deref())
            .bind(&client_item_id)
            .bind(&content_type)
            .bind(&policy)
            .bind(&correlation_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query("update moderation_tasks set next_attempt_at = null, updated_at = $1 where id = $2")
                .bind(now)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(count)
    }

    async fn claim_dlq_outbox(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<DlqOutboxRow>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query_as::<_, DlqOutboxRowDb>(
            "select id, task_id, caller_id, correlation_id, reason, event_body, attempts, claimed_until, published_at, last_error, created_at, updated_at
             from moderation_dlq_outbox
             where published_at is null and (claimed_until is null or claimed_until < $1)
             order by created_at, id
             limit $2
             for update skip locked",
        )
        .bind(now)
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await?;
        let claimed_until = now + chrono::Duration::from_std(lock_for).unwrap_or_default();
        let mut claimed = Vec::with_capacity(rows.len());
        for row in rows {
            sqlx::query(
                "update moderation_dlq_outbox set claimed_until = $1, attempts = attempts + 1, updated_at = $2 where id = $3",
            )
            .bind(claimed_until)
            .bind(now)
            .bind(&row.id)
            .execute(&mut *tx)
            .await?;
            let mut out: DlqOutboxRow = row.into();
            out.claimed_until = Some(claimed_until);
            out.attempts += 1;
            out.updated_at = now;
            claimed.push(out);
        }
        tx.commit().await?;
        Ok(claimed)
    }

    async fn mark_dlq_outbox_published(&self, id: &str) -> Result<(), StoreError> {
        let now = self.now();
        sqlx::query(
            "update moderation_dlq_outbox set published_at = $1, claimed_until = null, last_error = null, updated_at = $1 where id = $2",
        )
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn mark_dlq_outbox_failed(&self, id: &str, message: &str) -> Result<(), StoreError> {
        let now = self.now();
        sqlx::query(
            "update moderation_dlq_outbox set claimed_until = null, last_error = $1, updated_at = $2 where id = $3",
        )
        .bind(message)
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn claim_due_webhooks(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<WebhookOutboxRow>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = self.now();
        let claimed_until = now + chrono::Duration::from_std(lock_for).unwrap_or_default();
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query_as::<_, WebhookOutboxRowDb>(
            "select id, caller_id, resource_type, resource_id, destination_url, secret_id, body_bytes, claim_token, next_attempt_at, attempts, claimed_until, delivered_at, last_error, created_at, updated_at
             from moderation_webhook_outbox
             where delivered_at is null
               and attempts < $3
               and next_attempt_at <= $1
               and (claimed_until is null or claimed_until < $1)
             order by next_attempt_at, created_at, id
             limit $2
             for update skip locked",
        )
        .bind(now)
        .bind(limit as i64)
        .bind(MAX_WEBHOOK_ATTEMPTS)
        .fetch_all(&mut *tx)
        .await?;
        let mut claimed = Vec::with_capacity(rows.len());
        for row in rows {
            let claim_token = Uuid::new_v4().to_string();
            sqlx::query(
                "update moderation_webhook_outbox set claim_token = $1, claimed_until = $2, updated_at = $3 where id = $4",
            )
            .bind(&claim_token)
            .bind(claimed_until)
            .bind(now)
            .bind(&row.id)
            .execute(&mut *tx)
            .await?;
            let mut out: WebhookOutboxRow = row.into();
            out.claim_token = claim_token;
            out.claimed_until = Some(claimed_until);
            out.updated_at = now;
            claimed.push(out);
        }
        tx.commit().await?;
        Ok(claimed)
    }

    async fn record_webhook_attempt(
        &self,
        id: &str,
        claim_token: &str,
        status_code: u16,
        error: Option<&str>,
    ) -> Result<bool, StoreError> {
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        let row: Option<(i32, DateTime<Utc>)> = sqlx::query_as(
            "select attempts, created_at from moderation_webhook_outbox where id = $1 and claim_token = $2 for update",
        )
        .bind(id)
        .bind(claim_token)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((attempts, _created_at)) = row else {
            tx.rollback().await?;
            return Ok(false);
        };
        let attempts = attempts + 1;
        let error_message = error.unwrap_or("");
        let delivered = error.is_none() && (200..300).contains(&status_code);
        let delivered_at = if delivered { Some(now) } else { None };
        sqlx::query(
            "insert into moderation_webhook_deliveries (webhook_outbox_id, attempt, status_code, error, delivered_at, created_at) values ($1,$2,$3,$4,$5,$6)",
        )
        .bind(id)
        .bind(attempts)
        .bind(if status_code == 0 {
            None
        } else {
            Some(status_code as i32)
        })
        .bind(if error_message.is_empty() {
            None
        } else {
            Some(error_message)
        })
        .bind(delivered_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let next_attempt_at = if (attempts as usize) < WEBHOOK_SCHEDULE_SECONDS.len() {
            now + chrono::Duration::seconds(WEBHOOK_SCHEDULE_SECONDS[attempts as usize])
        } else {
            now
        };
        sqlx::query(
            "update moderation_webhook_outbox set attempts = $1, claimed_until = null, next_attempt_at = $2, delivered_at = $3, last_error = $4, updated_at = $5 where id = $6",
        )
        .bind(attempts)
        .bind(next_attempt_at)
        .bind(delivered_at)
        .bind(if error_message.is_empty() {
            None
        } else {
            Some(error_message)
        })
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn cleanup_expired(&self, retention: Duration, limit: usize) -> Result<usize, StoreError> {
        if limit == 0 {
            return Ok(0);
        }
        let now = self.now();
        let retention =
            chrono::Duration::from_std(retention).unwrap_or_else(|_| chrono::Duration::zero());
        let cutoff = now - retention;
        let statements = [
            "delete from moderation_webhook_deliveries where id in (select id from moderation_webhook_deliveries where created_at < $1 order by created_at limit $2)",
            "delete from moderation_webhook_outbox where id in (select id from moderation_webhook_outbox where coalesce(delivered_at, created_at) < $1 order by created_at limit $2)",
            "delete from moderation_dlq_outbox where id in (select id from moderation_dlq_outbox where coalesce(published_at, created_at) < $1 order by created_at limit $2)",
            "delete from moderation_task_outbox where id in (select id from moderation_task_outbox where coalesce(published_at, created_at) < $1 order by created_at limit $2)",
            "delete from moderation_idempotency_keys where id in (select id from moderation_idempotency_keys where created_at < $1 order by created_at limit $2)",
            "delete from moderation_tasks where id in (select id from moderation_tasks where terminal_at < $1 order by terminal_at limit $2)",
            "delete from moderation_batches where id in (select id from moderation_batches where terminal_at < $1 and not exists (select 1 from moderation_tasks where batch_id = moderation_batches.id) order by terminal_at limit $2)",
        ];
        let mut tx = self.pool.begin().await?;
        let mut total = 0usize;
        for statement in statements {
            let result = sqlx::query(statement)
                .bind(cutoff)
                .bind(limit as i64)
                .execute(&mut *tx)
                .await?;
            total += result.rows_affected() as usize;
        }
        tx.commit().await?;
        Ok(total)
    }
}

impl PgStore {
    async fn fail_task_inner(
        &self,
        task_id: &str,
        task_err: &TaskError,
        dlq_reason: &str,
    ) -> Result<(), StoreError> {
        let now = self.now();
        let error_body =
            serde_json::to_value(task_err).map_err(|err| StoreError::Other(err.to_string()))?;
        let mut tx = self.pool.begin().await?;
        let sql = format!("select {TASK_COLUMNS} from moderation_tasks where id = $1 for update");
        let row = sqlx::query_as::<_, TaskRow>(&sql)
            .bind(task_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut task = row.into_task()?;
        if task.is_terminal() {
            tx.commit().await?;
            return Ok(());
        }
        sqlx::query(
            "update moderation_tasks set status = 'failed', text_content = null, image_url = null, result_json = null, error_json = $1, claimed_until = null, next_attempt_at = null, terminal_at = $2, updated_at = $2 where id = $3",
        )
        .bind(&error_body)
        .bind(now)
        .bind(&task.id)
        .execute(&mut *tx)
        .await?;
        if !dlq_reason.is_empty() {
            let event_body = serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "task_id": task.id,
                "caller_id": task.caller_id,
                "correlation_id": task.correlation_id,
                "reason": dlq_reason,
            }))
            .map_err(|err| StoreError::Other(err.to_string()))?;
            sqlx::query(
                "insert into moderation_dlq_outbox (id, task_id, caller_id, correlation_id, reason, event_body, created_at, updated_at)
                 values ($1,$2,$3,$4,$5,$6,$7,$7)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(&task.id)
            .bind(&task.caller_id)
            .bind(&task.correlation_id)
            .bind(dlq_reason)
            .bind(&event_body)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        task.status = TASK_STATUS_FAILED.to_string();
        task.text = None;
        task.image_url = None;
        task.result = None;
        task.error = Some(task_err.clone());
        task.claimed_until = None;
        task.next_attempt_at = None;
        task.terminal_at = Some(now);
        task.updated_at = now;
        Self::create_task_webhook_tx(&mut tx, &task, now).await?;
        if !task.batch_id.is_empty() {
            Self::derive_batch_tx(&mut tx, &task.batch_id, now).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

async fn insert_task_outbox_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    task: &Task,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "insert into moderation_task_outbox
          (id, task_id, caller_id, batch_id, client_item_id, content_type, policy, correlation_id, created_at, updated_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&task.id)
    .bind(&task.caller_id)
    .bind(optional_text(&task.batch_id))
    .bind(&task.client_item_id)
    .bind(&task.content_type)
    .bind(&task.policy)
    .bind(&task.correlation_id)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn optional_text(value: &str) -> Option<&str> {
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}
