use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;

use crate::domain::{Decision, LabelEntry, ModerationResult, RiskLevel};
use crate::error::StoreError;
use crate::store::{
    Batch, ModerationStore, Task, TaskError, WebhookOutboxRow, BATCH_STATUS_COMPLETED,
    BATCH_STATUS_FAILED, BATCH_STATUS_PARTIALLY_FAILED, TASK_STATUS_FAILED, TASK_STATUS_SUCCEEDED,
};

pub const WEBHOOK_EVENT_VERSION: i32 = 2;
pub const WEBHOOK_NOT_ALLOWED_MESSAGE: &str = "webhook destination is not allowlisted";

pub fn format_rfc3339_seconds(timestamp: DateTime<Utc>) -> String {
    timestamp.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn sign_webhook(secret: &str, timestamp: DateTime<Utc>, raw_body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(format_rfc3339_seconds(timestamp).as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[derive(Debug, Clone, Serialize)]
struct WebhookLabelEntry {
    label: String,
    #[serde(skip_serializing_if = "is_zero")]
    confidence: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
}

fn is_zero(value: &f64) -> bool {
    *value == 0.0
}

#[derive(Debug, Clone, Serialize)]
struct WebhookModerationResult {
    client_item_id: String,
    decision: Decision,
    risk_level: RiskLevel,
    provider_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    provider_request_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    provider_data_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    labels: Vec<WebhookLabelEntry>,
}

fn public_webhook_result(result: &ModerationResult) -> WebhookModerationResult {
    let labels = if result.labels.is_empty() {
        Vec::new()
    } else {
        result
            .labels
            .iter()
            .map(|label: &LabelEntry| WebhookLabelEntry {
                label: label.label.clone(),
                confidence: label.confidence,
                description: label.description.clone(),
            })
            .collect()
    };
    WebhookModerationResult {
        client_item_id: result.client_item_id.clone(),
        decision: result.decision,
        risk_level: result.risk_level,
        provider_name: result.provider_name.clone(),
        provider_request_id: result.provider_request_id.clone(),
        provider_data_id: result.provider_data_id.clone(),
        labels,
    }
}

#[derive(Debug, Serialize)]
struct TaskWebhookEvent {
    event_version: i32,
    event_id: String,
    #[serde(rename = "type")]
    event_type: &'static str,
    id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    batch_id: String,
    client_item_id: String,
    content_type: String,
    policy: String,
    status: String,
    occurred_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<WebhookModerationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<TaskError>,
}

pub fn marshal_task_webhook_event(event_id: &str, task: &Task) -> Result<Vec<u8>, StoreError> {
    let Some(terminal_at) = task.terminal_at else {
        return Err(StoreError::Other(
            "task webhook event requires terminal timestamp".to_string(),
        ));
    };
    let mut event = TaskWebhookEvent {
        event_version: WEBHOOK_EVENT_VERSION,
        event_id: event_id.to_string(),
        event_type: "task",
        id: task.id.clone(),
        batch_id: task.batch_id.clone(),
        client_item_id: task.client_item_id.clone(),
        content_type: task.content_type.clone(),
        policy: task.policy.clone(),
        status: task.status.clone(),
        occurred_at: terminal_at,
        result: None,
        error: None,
    };
    match task.status.as_str() {
        TASK_STATUS_SUCCEEDED => {
            if task.result.is_none() || task.error.is_some() {
                return Err(StoreError::Other(
                    "succeeded task webhook event requires result only".to_string(),
                ));
            }
            event.result = task.result.as_ref().map(public_webhook_result);
        }
        TASK_STATUS_FAILED => {
            if task.error.is_none() || task.result.is_some() {
                return Err(StoreError::Other(
                    "failed task webhook event requires error only".to_string(),
                ));
            }
            event.error = task.error.clone();
        }
        _ => {
            return Err(StoreError::Other(
                "task webhook event requires terminal status".to_string(),
            ))
        }
    }
    serde_json::to_vec(&event).map_err(|err| StoreError::Other(err.to_string()))
}

#[derive(Debug, Serialize)]
struct BatchWebhookSummary {
    total: i32,
    queued: i32,
    processing: i32,
    succeeded: i32,
    failed: i32,
}

#[derive(Debug, Serialize)]
struct BatchWebhookEvent {
    event_version: i32,
    event_id: String,
    #[serde(rename = "type")]
    event_type: &'static str,
    id: String,
    status: String,
    occurred_at: DateTime<Utc>,
    summary: BatchWebhookSummary,
}

pub fn marshal_batch_webhook_event(event_id: &str, batch: &Batch) -> Result<Vec<u8>, StoreError> {
    let Some(terminal_at) = batch.terminal_at else {
        return Err(StoreError::Other(
            "batch webhook event requires terminal timestamp".to_string(),
        ));
    };
    if !matches!(
        batch.status.as_str(),
        BATCH_STATUS_COMPLETED | BATCH_STATUS_PARTIALLY_FAILED | BATCH_STATUS_FAILED
    ) {
        return Err(StoreError::Other(
            "batch webhook event requires terminal status".to_string(),
        ));
    }
    let event = BatchWebhookEvent {
        event_version: WEBHOOK_EVENT_VERSION,
        event_id: event_id.to_string(),
        event_type: "batch",
        id: batch.id.clone(),
        status: batch.status.clone(),
        occurred_at: terminal_at,
        summary: BatchWebhookSummary {
            total: batch.total,
            queued: batch.queued,
            processing: batch.processing,
            succeeded: batch.succeeded,
            failed: batch.failed,
        },
    };
    serde_json::to_vec(&event).map_err(|err| StoreError::Other(err.to_string()))
}

pub trait SecretResolver: Send + Sync {
    fn webhook_secret(&self, caller_id: &str, destination_url: &str) -> Option<String>;
}

#[async_trait]
pub trait WebhookHttpClient: Send + Sync {
    async fn do_webhook(
        &self,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<u16, String>;
}

pub struct ReqwestWebhookClient {
    client: reqwest::Client,
}

impl ReqwestWebhookClient {
    pub fn new(timeout: Duration) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| format!("build webhook http client: {err}"))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl WebhookHttpClient for ReqwestWebhookClient {
    async fn do_webhook(
        &self,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<u16, String> {
        let mut builder = self.client.post(url).body(body);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let response = builder
            .send()
            .await
            .map_err(|err| format!("webhook request failed: {err}"))?;
        Ok(response.status().as_u16())
    }
}

pub struct WebhookDispatcher {
    store: Arc<dyn ModerationStore>,
    secrets: Arc<dyn SecretResolver>,
    http: Arc<dyn WebhookHttpClient>,
    claim_lease: Duration,
}

impl WebhookDispatcher {
    pub fn new(
        store: Arc<dyn ModerationStore>,
        secrets: Arc<dyn SecretResolver>,
        http: Arc<dyn WebhookHttpClient>,
    ) -> Self {
        Self {
            store,
            secrets,
            http,
            claim_lease: Duration::from_secs(30),
        }
    }

    pub fn with_claim_lease(mut self, lease: Duration) -> Self {
        self.claim_lease = lease;
        self
    }

    pub async fn dispatch_due_webhooks(&self, limit: usize) -> Result<(), StoreError> {
        let rows = self.store.claim_due_webhooks(limit, self.claim_lease).await?;
        for row in rows {
            self.dispatch_row(row).await?;
        }
        Ok(())
    }

    async fn dispatch_row(&self, row: WebhookOutboxRow) -> Result<(), StoreError> {
        let timestamp = self.store.now();
        let Some(secret) = self
            .secrets
            .webhook_secret(&row.caller_id, &row.destination_url)
        else {
            self.store
                .record_webhook_attempt(
                    &row.id,
                    &row.claim_token,
                    0,
                    Some(WEBHOOK_NOT_ALLOWED_MESSAGE),
                )
                .await?;
            return Ok(());
        };
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "X-Moderation-Timestamp".to_string(),
                format_rfc3339_seconds(timestamp),
            ),
            (
                "X-Moderation-Signature".to_string(),
                sign_webhook(&secret, timestamp, &row.raw_body),
            ),
        ];
        let result = self
            .http
            .do_webhook(&row.destination_url, headers, row.raw_body.clone())
            .await;
        let (status_code, error_message) = match result {
            Ok(status) if (200..300).contains(&status) => (status, None),
            Ok(status) => (status, Some(format!("webhook returned status {status}"))),
            Err(err) => (0, Some(err)),
        };
        self.store
            .record_webhook_attempt(
                &row.id,
                &row.claim_token,
                status_code,
                error_message.as_deref(),
            )
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn sign_webhook_matches_hmac_sha256_over_timestamp_and_raw_body() {
        let now = Utc.with_ymd_and_hms(2026, 8, 25, 10, 0, 0).unwrap();
        let signing_key = "testsecret";
        let body = b"{\"event_id\":\"event-1\"}";
        let signature = sign_webhook(signing_key, now, body);

        let mut mac = Hmac::<Sha256>::new_from_slice(signing_key.as_bytes()).unwrap();
        mac.update(b"2026-08-25T10:00:00Z.");
        mac.update(body);
        let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(signature, expected);
        assert!(signature.starts_with("sha256="));
        assert_eq!(signature.len(), 7 + 64);
    }
}
