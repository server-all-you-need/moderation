use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::{Decision, ModerationInput, ModerationResult, ProviderError, RiskLevel};
use crate::error::StoreError;

pub const TASK_STATUS_QUEUED: &str = "queued";
pub const TASK_STATUS_PROCESSING: &str = "processing";
pub const TASK_STATUS_SUCCEEDED: &str = "succeeded";
pub const TASK_STATUS_FAILED: &str = "failed";

pub const BATCH_STATUS_QUEUED: &str = "queued";
pub const BATCH_STATUS_PROCESSING: &str = "processing";
pub const BATCH_STATUS_COMPLETED: &str = "completed";
pub const BATCH_STATUS_PARTIALLY_FAILED: &str = "partially_failed";
pub const BATCH_STATUS_FAILED: &str = "failed";

pub const WEBHOOK_SCHEDULE_SECONDS: [i64; 6] = [0, 60, 300, 1800, 7200, 43200];
pub const MAX_WEBHOOK_ATTEMPTS: i32 = 6;

pub fn webhook_attempt_schedule() -> Vec<Duration> {
    WEBHOOK_SCHEDULE_SECONDS
        .iter()
        .map(|seconds| Duration::from_secs(*seconds as u64))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Task {
    pub id: String,
    pub caller_id: String,
    pub batch_id: String,
    pub client_item_id: String,
    pub content_type: String,
    pub policy: String,
    pub status: String,
    pub text: Option<String>,
    pub image_url: Option<String>,
    pub result: Option<ModerationResult>,
    pub error: Option<TaskError>,
    pub attempts: i32,
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub claimed_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub terminal_at: Option<DateTime<Utc>>,
    pub correlation_id: String,
    pub webhook_url: String,
}

impl Task {
    pub fn is_terminal(&self) -> bool {
        self.status == TASK_STATUS_SUCCEEDED || self.status == TASK_STATUS_FAILED
    }

    pub fn to_input(&self) -> ModerationInput {
        ModerationInput {
            client_item_id: self.client_item_id.clone(),
            content_type: self.content_type.clone(),
            policy: self.policy.clone(),
            text: self.text.clone().unwrap_or_default(),
            image_url: self.image_url.clone().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Batch {
    pub id: String,
    pub caller_id: String,
    pub status: String,
    pub total: i32,
    pub queued: i32,
    pub processing: i32,
    pub succeeded: i32,
    pub failed: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub terminal_at: Option<DateTime<Utc>>,
    pub webhook_url: String,
}

#[derive(Debug, Clone)]
pub struct TaskOutboxRow {
    pub id: String,
    pub task_id: String,
    pub caller_id: String,
    pub batch_id: String,
    pub client_item_id: String,
    pub content_type: String,
    pub policy: String,
    pub correlation_id: String,
    pub attempts: i32,
    pub claimed_until: Option<DateTime<Utc>>,
    pub published_at: Option<DateTime<Utc>>,
    pub last_error: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct DlqOutboxRow {
    pub id: String,
    pub task_id: String,
    pub caller_id: String,
    pub correlation_id: String,
    pub reason: String,
    pub value: Vec<u8>,
    pub attempts: i32,
    pub claimed_until: Option<DateTime<Utc>>,
    pub published_at: Option<DateTime<Utc>>,
    pub last_error: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct WebhookOutboxRow {
    pub id: String,
    pub claim_token: String,
    pub caller_id: String,
    pub resource_type: String,
    pub resource_id: String,
    pub destination_url: String,
    pub secret_id: String,
    pub raw_body: Vec<u8>,
    pub attempts: i32,
    pub claimed_until: Option<DateTime<Utc>>,
    pub next_attempt_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub last_error: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct WebhookDelivery {
    pub webhook_id: String,
    pub attempt: i32,
    pub status_code: i32,
    pub error: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ApiClient {
    pub id: String,
    pub name: String,
    pub token_sha256: String,
    pub scopes: Vec<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub disabled_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateTaskRequest {
    pub caller_id: String,
    pub operation: String,
    pub idempotency_key: String,
    pub payload_hash: String,
    pub input: ModerationInput,
    pub webhook_url: String,
}

#[derive(Debug, Clone)]
pub struct CreateBatchRequest {
    pub caller_id: String,
    pub operation: String,
    pub idempotency_key: String,
    pub payload_hash: String,
    pub inputs: Vec<ModerationInput>,
    pub webhook_url: String,
}

#[derive(Debug, Clone, Default)]
pub struct BatchItemCursor {
    pub limit: usize,
    pub cursor: String,
}

#[derive(Debug, Clone, Default)]
pub struct BatchItemsPage {
    pub items: Vec<Task>,
    pub next_cursor: String,
}

#[derive(Debug, Clone, Default)]
pub struct ListFilter {
    pub caller_id: String,
    pub content_type: String,
    pub task_status: String,
    pub batch_status: String,
    pub risk_level: String,
    pub policy: String,
    pub limit: usize,
    pub cursor: String,
}

#[derive(Debug, Clone, Default)]
pub struct TaskPage {
    pub items: Vec<Task>,
    pub next_cursor: String,
}

#[derive(Debug, Clone, Default)]
pub struct BatchPage {
    pub items: Vec<Batch>,
    pub next_cursor: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminStats {
    pub task_status_counts: std::collections::BTreeMap<String, i64>,
    pub batch_status_counts: std::collections::BTreeMap<String, i64>,
    pub risk_counts: std::collections::BTreeMap<String, i64>,
    pub kafka_consumer_lag: i64,
    pub pending_task_outbox: i64,
    pub claimed_task_outbox: i64,
    pub pending_webhook_outbox: i64,
    pub claimed_webhook_outbox: i64,
    pub pending_dlq_outbox: i64,
    pub published_dlq_outbox: i64,
}

#[async_trait]
pub trait ModerationStore: Send + Sync {
    fn now(&self) -> DateTime<Utc>;

    async fn create_task(&self, req: CreateTaskRequest) -> Result<(Task, bool), StoreError>;
    async fn create_batch(
        &self,
        req: CreateBatchRequest,
    ) -> Result<(Batch, Vec<Task>, bool), StoreError>;
    async fn get_task(&self, caller_id: &str, task_id: &str) -> Result<Option<Task>, StoreError>;
    async fn get_batch(&self, caller_id: &str, batch_id: &str) -> Result<Option<Batch>, StoreError>;
    async fn list_batch_items(
        &self,
        caller_id: &str,
        batch_id: &str,
        cursor: BatchItemCursor,
    ) -> Result<BatchItemsPage, StoreError>;
    async fn get_admin_task(&self, task_id: &str) -> Result<Option<Task>, StoreError>;
    async fn get_admin_batch(&self, batch_id: &str) -> Result<Option<Batch>, StoreError>;
    async fn list_admin_batch_items(
        &self,
        batch_id: &str,
        cursor: BatchItemCursor,
    ) -> Result<BatchItemsPage, StoreError>;
    async fn list_tasks(&self, filter: ListFilter) -> Result<TaskPage, StoreError>;
    async fn list_batches(&self, filter: ListFilter) -> Result<BatchPage, StoreError>;
    async fn list_api_clients(&self) -> Result<Vec<ApiClient>, StoreError>;
    async fn admin_stats(&self) -> Result<AdminStats, StoreError>;
    async fn upsert_api_client(&self, client: ApiClient) -> Result<(), StoreError>;
    async fn register_webhook_endpoint(
        &self,
        caller_id: &str,
        destination_url: &str,
        secret_id: &str,
    ) -> Result<(), StoreError>;

    async fn claim_task_outbox(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<TaskOutboxRow>, StoreError>;
    async fn mark_task_outbox_published(&self, id: &str) -> Result<(), StoreError>;
    async fn mark_task_outbox_failed(&self, id: &str, message: &str) -> Result<(), StoreError>;
    async fn claim_task_for_processing(
        &self,
        task_id: &str,
        lock_for: Duration,
    ) -> Result<Option<Task>, StoreError>;
    async fn begin_provider_attempt(&self, task_id: &str) -> Result<Task, StoreError>;
    async fn complete_task(
        &self,
        task_id: &str,
        result: &ModerationResult,
    ) -> Result<(), StoreError>;
    async fn fail_task(&self, task_id: &str, task_err: &TaskError) -> Result<(), StoreError>;
    async fn fail_task_with_dlq(
        &self,
        task_id: &str,
        task_err: &TaskError,
        reason: &str,
    ) -> Result<(), StoreError>;
    async fn schedule_task_retry(
        &self,
        task_id: &str,
        delay: Duration,
        message: &str,
    ) -> Result<(), StoreError>;
    async fn requeue_due_retries(&self, limit: usize) -> Result<usize, StoreError>;

    async fn claim_dlq_outbox(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<DlqOutboxRow>, StoreError>;
    async fn mark_dlq_outbox_published(&self, id: &str) -> Result<(), StoreError>;
    async fn mark_dlq_outbox_failed(&self, id: &str, message: &str) -> Result<(), StoreError>;

    async fn claim_due_webhooks(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<WebhookOutboxRow>, StoreError>;
    async fn record_webhook_attempt(
        &self,
        id: &str,
        claim_token: &str,
        status_code: u16,
        error: Option<&str>,
    ) -> Result<bool, StoreError>;
    async fn cleanup_expired(&self, retention: Duration, limit: usize) -> Result<usize, StoreError>;
}

pub fn public_task_error_message(code: &str) -> String {
    match code {
        "rate_limited" => "provider rate limit exceeded".to_string(),
        "rate_limiter_unavailable" => "rate limiter unavailable".to_string(),
        "invalid_input" | "invalid_request" => "invalid moderation input".to_string(),
        "provider_temporary" => "provider temporarily unavailable".to_string(),
        _ => "provider moderation failed".to_string(),
    }
}

pub fn retry_task_error(message: &str) -> TaskError {
    let mut code = "provider_temporary".to_string();
    if let Some((prefix, _)) = message.split_once(':') {
        if matches!(
            prefix,
            "rate_limited"
                | "rate_limiter_unavailable"
                | "provider_temporary"
                | "provider_response"
        ) {
            code = prefix.to_string();
        }
    }
    TaskError {
        code: code.clone(),
        message: public_task_error_message(&code),
    }
}

pub fn message_with_code(code: &str, message: &str) -> String {
    if message.is_empty() {
        code.to_string()
    } else {
        format!("{code}: {message}")
    }
}

pub fn provider_error_to_task_error(err: Option<&ProviderError>) -> TaskError {
    let code = err
        .map(|value| value.code.clone())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "provider_response".to_string());
    TaskError {
        message: public_task_error_message(&code),
        code,
    }
}

pub fn normalize_list_limit(limit: usize) -> usize {
    if limit == 0 || limit > 100 {
        50
    } else {
        limit
    }
}

pub fn idempotency_lock_scope(caller_id: &str, operation: &str, idempotency_key: &str) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}",
        caller_id.len(),
        caller_id,
        operation.len(),
        operation,
        idempotency_key.len(),
        idempotency_key
    )
}

pub fn task_matches_filter(task: &Task, filter: &ListFilter) -> bool {
    if !filter.caller_id.is_empty() && task.caller_id != filter.caller_id {
        return false;
    }
    if !filter.content_type.is_empty() && task.content_type != filter.content_type {
        return false;
    }
    if !filter.task_status.is_empty() && task.status != filter.task_status {
        return false;
    }
    if !filter.policy.is_empty() && task.policy != filter.policy {
        return false;
    }
    if !filter.risk_level.is_empty() {
        match &task.result {
            Some(result) => {
                let risk: &str = match result.risk_level {
                    RiskLevel::None => "none",
                    RiskLevel::Low => "low",
                    RiskLevel::Medium => "medium",
                    RiskLevel::High => "high",
                };
                if risk != filter.risk_level {
                    return false;
                }
            }
            None => return false,
        }
    }
    true
}

pub fn decision_str(decision: &Decision) -> &'static str {
    decision.as_str()
}
