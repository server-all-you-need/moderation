use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::{
    ModerationInput, ModerationProvider, ProviderError, ERROR_CODE_INVALID_INPUT,
    ERROR_CODE_PROVIDER_RESPONSE,
};
use crate::error::{StoreError, TaskConsumeError};
use crate::limiter::{LimitOutcome, Limiter};
use crate::store::{
    message_with_code, provider_error_to_task_error, public_task_error_message, ModerationStore,
    Task, TaskError, BATCH_STATUS_COMPLETED, BATCH_STATUS_PARTIALLY_FAILED,
};

pub const TOPIC_MODERATION_TASKS_V1: &str = "moderation_tasks_v1";
pub const TOPIC_MODERATION_TASK_DLQ: &str = "moderation_tasks_dlq_v1";
pub const MODERATION_TOPIC_PARTITIONS: i32 = 12;
pub const KAFKA_NOT_READY: &str = "kafka is not ready";
pub const POISON_DLQ_KEY: &str = "invalid_task_event";

pub const RETRY_DELAYS_SECONDS: [u64; 4] = [5, 30, 120, 600];
pub const MAX_PROVIDER_ATTEMPTS: i32 = 5;

pub fn retry_delays() -> Vec<Duration> {
    RETRY_DELAYS_SECONDS
        .iter()
        .map(|seconds| Duration::from_secs(*seconds))
        .collect()
}

pub fn retry_delay_for_attempt(attempt: i32) -> Duration {
    let index = if attempt <= 0 {
        0
    } else {
        ((attempt - 1) as usize).min(RETRY_DELAYS_SECONDS.len() - 1)
    };
    Duration::from_secs(RETRY_DELAYS_SECONDS[index])
}

#[async_trait]
pub trait Publisher: Send + Sync {
    async fn publish(&self, topic: &str, key: &str, value: Vec<u8>) -> Result<(), String>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskEvent {
    pub version: u8,
    pub task_id: String,
}

impl TaskEvent {
    pub fn from_task(task: &Task) -> Self {
        Self {
            version: 1,
            task_id: task.id.clone(),
        }
    }
}

pub fn marshal_task_event(event: &TaskEvent) -> Result<Vec<u8>, String> {
    let mut event = event.clone();
    if event.version == 0 {
        event.version = 1;
    }
    serde_json::to_vec(&event).map_err(|err| err.to_string())
}

pub fn parse_task_event(value: &[u8]) -> Result<TaskEvent, String> {
    let event: TaskEvent =
        serde_json::from_slice(value).map_err(|err| format!("decode task event: {err}"))?;
    if event.version != 1 || event.task_id.is_empty() {
        return Err("version and task_id are required".to_string());
    }
    Ok(event)
}

#[derive(Debug, Clone, Serialize)]
struct DlqEventWire {
    version: u8,
    task_id: String,
    caller_id: String,
    correlation_id: String,
    reason: String,
}

pub fn marshal_dlq_event(task: &Task, reason: &str) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&DlqEventWire {
        version: 1,
        task_id: task.id.clone(),
        caller_id: task.caller_id.clone(),
        correlation_id: task.correlation_id.clone(),
        reason: reason.to_string(),
    })
    .map_err(|err| err.to_string())
}

pub fn poison_dlq_value() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "reason": POISON_DLQ_KEY,
    }))
    .unwrap_or_default()
}

pub async fn publish_task_outbox(
    store: &dyn ModerationStore,
    publisher: &dyn Publisher,
    limit: usize,
    lock_for: Duration,
) -> Result<(), String> {
    let rows = store
        .claim_task_outbox(limit, lock_for)
        .await
        .map_err(|err| err.to_string())?;
    let mut first_error = None;
    for row in rows {
        let result = match marshal_task_event(&TaskEvent {
            version: 1,
            task_id: row.task_id.clone(),
        }) {
            Ok(value) => {
                publisher
                    .publish(TOPIC_MODERATION_TASKS_V1, &row.task_id, value)
                    .await
            }
            Err(err) => Err(err),
        };
        match result {
            Ok(()) => store
                .mark_task_outbox_published(&row.id)
                .await
                .map_err(|err| err.to_string())?,
            Err(err) => {
                store
                    .mark_task_outbox_failed(&row.id, &err)
                    .await
                    .map_err(|e| e.to_string())?;
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub async fn publish_dlq_outbox(
    store: &dyn ModerationStore,
    publisher: &dyn Publisher,
    limit: usize,
    lock_for: Duration,
) -> Result<(), String> {
    let rows = store
        .claim_dlq_outbox(limit, lock_for)
        .await
        .map_err(|err| err.to_string())?;
    let mut first_error = None;
    for row in rows {
        match publisher
            .publish(TOPIC_MODERATION_TASK_DLQ, &row.task_id, row.value)
            .await
        {
            Ok(()) => store
                .mark_dlq_outbox_published(&row.id)
                .await
                .map_err(|err| err.to_string())?,
            Err(err) => {
                store
                    .mark_dlq_outbox_failed(&row.id, &err)
                    .await
                    .map_err(|e| e.to_string())?;
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub struct Worker {
    store: Arc<dyn ModerationStore>,
    provider: Arc<dyn ModerationProvider>,
    budget: Arc<dyn Limiter>,
    claim_for: Duration,
}

impl Worker {
    pub fn new(
        store: Arc<dyn ModerationStore>,
        provider: Arc<dyn ModerationProvider>,
        budget: Arc<dyn Limiter>,
        claim_for: Duration,
    ) -> Self {
        Self {
            store,
            provider,
            budget,
            claim_for,
        }
    }

    pub fn with_default_claim(store: Arc<dyn ModerationStore>, provider: Arc<dyn ModerationProvider>, budget: Arc<dyn Limiter>) -> Self {
        Self::new(store, provider, budget, Duration::from_secs(30))
    }

    pub async fn process_task_event(&self, task_id: &str) -> Result<(), StoreError> {
        let Some(task) = self
            .store
            .claim_task_for_processing(task_id, self.claim_for)
            .await?
        else {
            return Ok(());
        };

        match self.budget.acquire_async_provider().await {
            Ok(outcome) if outcome.allowed => {}
            other => {
                let code = match other {
                    Err(_) => "rate_limiter_unavailable",
                    Ok(LimitOutcome { .. }) => "rate_limited",
                };
                let message = message_with_code(code, &public_task_error_message(code));
                self.store
                    .schedule_task_retry(
                        &task.id,
                        retry_delay_for_attempt(task.attempts),
                        &message,
                    )
                    .await?;
                return Ok(());
            }
        }

        let task = self.store.begin_provider_attempt(&task.id).await?;
        let input = input_from_task(&task);
        let Some(input) = input else {
            return self
                .fail_and_dlq(
                    &task,
                    TaskError {
                        code: ERROR_CODE_INVALID_INPUT.to_string(),
                        message: public_task_error_message(ERROR_CODE_INVALID_INPUT),
                    },
                    "missing_input",
                )
                .await;
        };

        match self.provider.moderate(input).await {
            Ok(result) => self.store.complete_task(&task.id, &result).await,
            Err(err) => {
                if err.retryable && task.attempts < MAX_PROVIDER_ATTEMPTS {
                    let code = effective_code(&err);
                    let message =
                        message_with_code(code, &public_task_error_message(code));
                    self.store
                        .schedule_task_retry(
                            &task.id,
                            retry_delay_for_attempt(task.attempts),
                            &message,
                        )
                        .await?;
                    return Ok(());
                }
                let task_err = provider_error_to_task_error(Some(&err));
                self.fail_and_dlq(&task, task_err, "provider_failure").await
            }
        }
    }

    async fn fail_and_dlq(
        &self,
        task: &Task,
        task_err: TaskError,
        reason: &str,
    ) -> Result<(), StoreError> {
        self.store
            .fail_task_with_dlq(&task.id, &task_err, reason)
            .await
    }
}

fn effective_code(err: &ProviderError) -> &str {
    if err.code.is_empty() {
        ERROR_CODE_PROVIDER_RESPONSE
    } else {
        &err.code
    }
}

fn input_from_task(task: &Task) -> Option<ModerationInput> {
    let text = task.text.clone().unwrap_or_default();
    let image_url = task.image_url.clone().unwrap_or_default();
    if text.is_empty() && image_url.is_empty() {
        return None;
    }
    Some(ModerationInput {
        client_item_id: task.client_item_id.clone(),
        content_type: task.content_type.clone(),
        policy: task.policy.clone(),
        text,
        image_url,
    })
}

pub struct TaskConsumer {
    worker: Arc<Worker>,
}

impl TaskConsumer {
    pub fn new(worker: Arc<Worker>) -> Self {
        Self { worker }
    }

    pub async fn process_message(&self, value: &[u8]) -> Result<(), TaskConsumeError> {
        let event = parse_task_event(value).map_err(TaskConsumeError::InvalidEvent)?;
        self.worker
            .process_task_event(&event.task_id)
            .await
            .map_err(TaskConsumeError::Processing)
    }
}

#[async_trait]
pub trait TopicAdmin: Send + Sync {
    async fn partitions(&self, topic: &str) -> Result<Option<i32>, String>;
    async fn create_topic(&self, topic: &str, partitions: i32) -> Result<(), String>;
    async fn increase_partitions(&self, topic: &str, partitions: i32) -> Result<(), String>;
}

pub async fn ensure_moderation_topics(admin: &dyn TopicAdmin) -> Result<(), String> {
    for topic in [TOPIC_MODERATION_TASKS_V1, TOPIC_MODERATION_TASK_DLQ] {
        match admin.partitions(topic).await? {
            None => admin
                .create_topic(topic, MODERATION_TOPIC_PARTITIONS)
                .await?,
            Some(current) if current < MODERATION_TOPIC_PARTITIONS => {
                admin
                    .increase_partitions(topic, MODERATION_TOPIC_PARTITIONS)
                    .await?
            }
            Some(_) => {}
        }
    }
    Ok(())
}

pub fn batch_is_terminal(status: &str) -> bool {
    matches!(
        status,
        BATCH_STATUS_COMPLETED | BATCH_STATUS_PARTIALLY_FAILED | crate::store::BATCH_STATUS_FAILED
    )
}

pub fn new_uuid() -> String {
    Uuid::new_v4().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_matches_schedule_and_clamps() {
        assert_eq!(retry_delay_for_attempt(0), Duration::from_secs(5));
        assert_eq!(retry_delay_for_attempt(1), Duration::from_secs(5));
        assert_eq!(retry_delay_for_attempt(2), Duration::from_secs(30));
        assert_eq!(retry_delay_for_attempt(3), Duration::from_secs(120));
        assert_eq!(retry_delay_for_attempt(4), Duration::from_secs(600));
        assert_eq!(retry_delay_for_attempt(10), Duration::from_secs(600));
    }

    #[test]
    fn task_event_serialization_contains_only_version_and_task_id() {
        let value = marshal_task_event(&TaskEvent {
            version: 1,
            task_id: "task-1".to_string(),
        })
        .unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&value).unwrap();
        let object = raw.as_object().unwrap();
        assert_eq!(object.len(), 2);
        assert_eq!(raw["version"], 1);
        assert_eq!(raw["task_id"], "task-1");
    }

    #[test]
    fn task_event_parser_rejects_non_minimal_payloads() {
        for payload in [
            &b"{\"version\":1}"[..],
            &b"{\"version\":2,\"task_id\":\"task-1\"}"[..],
            &b"{\"version\":1,\"task_id\":\"task-1\",\"caller_id\":\"client-a\"}"[..],
            &b"{\"version\":1,\"task_id\":\"\"}"[..],
            &b"{\"version\":1,\"task_id\":\"task-1\"} extra"[..],
        ] {
            assert!(
                parse_task_event(payload).is_err(),
                "payload {:?} should be rejected",
                String::from_utf8_lossy(payload)
            );
        }
    }

    #[test]
    fn poison_dlq_value_is_fixed_and_content_free() {
        let value = poison_dlq_value();
        let raw: serde_json::Value = serde_json::from_slice(&value).unwrap();
        assert_eq!(raw["version"], 1);
        assert_eq!(raw["reason"], "invalid_task_event");
    }

    #[test]
    fn retry_task_error_maps_prefix_to_stable_public_error() {
        let err = crate::store::retry_task_error("rate_limiter_unavailable: rate limiter unavailable");
        assert_eq!(err.code, "rate_limiter_unavailable");
        assert_eq!(err.message, "rate limiter unavailable");
        let err = crate::store::retry_task_error("something_else: detail");
        assert_eq!(err.code, "provider_temporary");
        assert_eq!(err.message, "provider temporarily unavailable");
    }
}
