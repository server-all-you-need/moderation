use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::cursor::{
    decode_keyset_cursor, decode_position_cursor, encode_keyset_cursor, encode_position_cursor,
};
use crate::domain::ModerationResult;
use crate::error::StoreError;
use crate::store::{
    normalize_list_limit, retry_task_error, task_matches_filter, AdminStats, ApiClient, Batch,
    BatchItemCursor, BatchItemsPage, BatchPage, CreateBatchRequest, CreateTaskRequest,
    DlqOutboxRow, ListFilter, ModerationStore, Task, TaskError, TaskOutboxRow, TaskPage,
    WebhookDelivery, WebhookOutboxRow, BATCH_STATUS_COMPLETED, BATCH_STATUS_FAILED,
    BATCH_STATUS_PARTIALLY_FAILED, BATCH_STATUS_PROCESSING, BATCH_STATUS_QUEUED,
    MAX_WEBHOOK_ATTEMPTS, TASK_STATUS_FAILED, TASK_STATUS_PROCESSING, TASK_STATUS_QUEUED,
    TASK_STATUS_SUCCEEDED, WEBHOOK_SCHEDULE_SECONDS,
};
use crate::webhook::{marshal_batch_webhook_event, marshal_task_webhook_event};

#[derive(Debug, Clone)]
struct IdempotencyRecord {
    payload_hash: String,
    resource_type: String,
    resource_id: String,
}

#[derive(Debug, Clone)]
struct WebhookEndpoint {
    url: String,
    secret_id: String,
}

struct MemoryState {
    now: DateTime<Utc>,
    tasks: HashMap<String, Task>,
    batches: HashMap<String, Batch>,
    outbox: HashMap<String, TaskOutboxRow>,
    dlq_outbox: HashMap<String, DlqOutboxRow>,
    idem: HashMap<String, IdempotencyRecord>,
    batch_tasks: HashMap<String, Vec<String>>,
    webhooks: HashMap<String, WebhookEndpoint>,
    webhook_rows: HashMap<String, WebhookOutboxRow>,
    deliveries: Vec<WebhookDelivery>,
    clients: HashMap<String, ApiClient>,
}

pub struct MemoryStore {
    state: Mutex<MemoryState>,
}

impl MemoryStore {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            state: Mutex::new(MemoryState {
                now,
                tasks: HashMap::new(),
                batches: HashMap::new(),
                outbox: HashMap::new(),
                dlq_outbox: HashMap::new(),
                idem: HashMap::new(),
                batch_tasks: HashMap::new(),
                webhooks: HashMap::new(),
                webhook_rows: HashMap::new(),
                deliveries: Vec::new(),
                clients: HashMap::new(),
            }),
        }
    }

    pub fn advance_clock(&self, delta: Duration) {
        let mut state = self.lock();
        state.now += chrono::Duration::from_std(delta).expect("delta fits chrono duration");
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    pub fn tasks(&self) -> Vec<Task> {
        let state = self.lock();
        let mut tasks: Vec<Task> = state.tasks.values().cloned().collect();
        tasks.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        tasks
    }

    pub fn batches(&self) -> Vec<Batch> {
        self.lock().batches.values().cloned().collect()
    }

    pub fn task_outbox_rows(&self) -> Vec<TaskOutboxRow> {
        let state = self.lock();
        let mut rows: Vec<TaskOutboxRow> = state.outbox.values().cloned().collect();
        rows.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        rows
    }

    pub fn dlq_outbox_rows(&self) -> Vec<DlqOutboxRow> {
        let state = self.lock();
        let mut rows: Vec<DlqOutboxRow> = state.dlq_outbox.values().cloned().collect();
        rows.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        rows
    }

    pub fn webhook_outbox_rows(&self) -> Vec<WebhookOutboxRow> {
        let state = self.lock();
        let mut rows: Vec<WebhookOutboxRow> = state.webhook_rows.values().cloned().collect();
        sort_webhook_rows(&mut rows);
        rows
    }

    pub fn webhook_deliveries(&self) -> Vec<WebhookDelivery> {
        self.lock().deliveries.clone()
    }

    pub fn task(&self, id: &str) -> Option<Task> {
        self.lock().tasks.get(id).cloned()
    }

    pub fn batch(&self, id: &str) -> Option<Batch> {
        self.lock().batches.get(id).cloned()
    }

    fn remove_batch_task_locked(state: &mut MemoryState, batch_id: &str, task_id: &str) {
        if let Some(ids) = state.batch_tasks.get_mut(batch_id) {
            if let Some(index) = ids.iter().position(|id| id == task_id) {
                ids.remove(index);
            }
        }
    }

    fn webhook_row_for_terminal_task_locked(
        state: &MemoryState,
        task: &Task,
    ) -> Result<Option<WebhookOutboxRow>, StoreError> {
        if task.webhook_url.is_empty() {
            return Ok(None);
        }
        let Some(endpoint) = state
            .webhooks
            .get(&webhook_key(&task.caller_id, &task.webhook_url))
        else {
            return Ok(None);
        };
        let event_id = Uuid::new_v4().to_string();
        let body = marshal_task_webhook_event(&event_id, task)?;
        Ok(Some(WebhookOutboxRow {
            id: event_id,
            claim_token: String::new(),
            caller_id: task.caller_id.clone(),
            resource_type: "task".to_string(),
            resource_id: task.id.clone(),
            destination_url: endpoint.url.clone(),
            secret_id: endpoint.secret_id.clone(),
            raw_body: body,
            attempts: 0,
            claimed_until: None,
            next_attempt_at: state.now,
            delivered_at: None,
            last_error: String::new(),
            created_at: state.now,
            updated_at: state.now,
        }))
    }

    fn webhook_row_for_terminal_batch_locked(
        state: &MemoryState,
        batch: &Batch,
    ) -> Result<Option<WebhookOutboxRow>, StoreError> {
        if batch.webhook_url.is_empty() {
            return Ok(None);
        }
        let Some(endpoint) = state
            .webhooks
            .get(&webhook_key(&batch.caller_id, &batch.webhook_url))
        else {
            return Ok(None);
        };
        let event_id = Uuid::new_v4().to_string();
        let body = marshal_batch_webhook_event(&event_id, batch)?;
        Ok(Some(WebhookOutboxRow {
            id: event_id,
            claim_token: String::new(),
            caller_id: batch.caller_id.clone(),
            resource_type: "batch".to_string(),
            resource_id: batch.id.clone(),
            destination_url: endpoint.url.clone(),
            secret_id: endpoint.secret_id.clone(),
            raw_body: body,
            attempts: 0,
            claimed_until: None,
            next_attempt_at: state.now,
            delivered_at: None,
            last_error: String::new(),
            created_at: state.now,
            updated_at: state.now,
        }))
    }

    fn derive_batch_locked(
        state: &mut MemoryState,
        batch_id: &str,
    ) -> Result<Option<WebhookOutboxRow>, StoreError> {
        if batch_id.is_empty() {
            return Ok(None);
        }
        let Some(batch) = state.batches.get(batch_id).cloned() else {
            return Ok(None);
        };
        let was_terminal = batch.terminal_at.is_some();
        let mut batch = batch;
        batch.queued = 0;
        batch.processing = 0;
        batch.succeeded = 0;
        batch.failed = 0;
        let ids = state
            .batch_tasks
            .get(batch_id)
            .cloned()
            .unwrap_or_default();
        for task_id in &ids {
            let Some(task) = state.tasks.get(task_id) else {
                continue;
            };
            match task.status.as_str() {
                TASK_STATUS_QUEUED => batch.queued += 1,
                TASK_STATUS_PROCESSING => batch.processing += 1,
                TASK_STATUS_SUCCEEDED => batch.succeeded += 1,
                TASK_STATUS_FAILED => batch.failed += 1,
                _ => {}
            }
        }
        batch.status = if batch.failed == 0 && batch.succeeded == batch.total {
            BATCH_STATUS_COMPLETED.to_string()
        } else if batch.succeeded == 0 && batch.failed == batch.total {
            BATCH_STATUS_FAILED.to_string()
        } else if batch.succeeded + batch.failed == batch.total {
            BATCH_STATUS_PARTIALLY_FAILED.to_string()
        } else if batch.processing > 0 || batch.succeeded > 0 || batch.failed > 0 {
            BATCH_STATUS_PROCESSING.to_string()
        } else {
            BATCH_STATUS_QUEUED.to_string()
        };
        let now = state.now;
        batch.updated_at = now;
        if matches!(
            batch.status.as_str(),
            BATCH_STATUS_COMPLETED | BATCH_STATUS_FAILED | BATCH_STATUS_PARTIALLY_FAILED
        ) {
            batch.terminal_at = Some(now);
        }
        let webhook_row = if !was_terminal && batch.terminal_at.is_some() {
            Self::webhook_row_for_terminal_batch_locked(state, &batch)?
        } else {
            None
        };
        state.batches.insert(batch_id.to_string(), batch);
        Ok(webhook_row)
    }

    fn webhook_allowed_locked(state: &MemoryState, caller_id: &str, destination_url: &str) -> bool {
        if validate_webhook_url(destination_url).is_err() {
            return false;
        }
        state
            .webhooks
            .contains_key(&webhook_key(caller_id, destination_url))
    }

    fn next_task_locked(
        state: &MemoryState,
        caller_id: &str,
        batch_id: &str,
        input: &crate::domain::ModerationInput,
        webhook_url: &str,
    ) -> Task {
        Task {
            id: Uuid::new_v4().to_string(),
            caller_id: caller_id.to_string(),
            batch_id: batch_id.to_string(),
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
            created_at: state.now,
            updated_at: state.now,
            terminal_at: None,
            correlation_id: Uuid::new_v4().to_string(),
            webhook_url: webhook_url.to_string(),
        }
    }
}

fn idem_key(caller_id: &str, operation: &str, key: &str) -> String {
    format!("{caller_id}\0{operation}\0{key}")
}

fn webhook_key(caller_id: &str, url: &str) -> String {
    format!("{caller_id}\0{url}")
}

fn task_outbox_from_task(task: &Task, now: DateTime<Utc>) -> TaskOutboxRow {
    TaskOutboxRow {
        id: Uuid::new_v4().to_string(),
        task_id: task.id.clone(),
        caller_id: task.caller_id.clone(),
        batch_id: task.batch_id.clone(),
        client_item_id: task.client_item_id.clone(),
        content_type: task.content_type.clone(),
        policy: task.policy.clone(),
        correlation_id: task.correlation_id.clone(),
        attempts: 0,
        claimed_until: None,
        published_at: None,
        last_error: String::new(),
        created_at: now,
        updated_at: now,
    }
}

fn dlq_event_bytes(task: &Task, reason: &str) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "task_id": task.id,
        "caller_id": task.caller_id,
        "correlation_id": task.correlation_id,
        "reason": reason,
    }))
    .map_err(|err| StoreError::Other(err.to_string()))
}

pub fn validate_webhook_url(raw: &str) -> Result<(), StoreError> {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(StoreError::WebhookNotAllowed);
    };
    if scheme != "https" {
        return Err(StoreError::WebhookNotAllowed);
    }
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(StoreError::WebhookNotAllowed);
    }
    Ok(())
}

fn sort_webhook_rows(rows: &mut [WebhookOutboxRow]) {
    rows.sort_by(|a, b| {
        a.next_attempt_at
            .cmp(&b.next_attempt_at)
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn page_from_batch_items_locked(
    state: &MemoryState,
    batch_id: &str,
    offset: usize,
    limit: usize,
) -> BatchItemsPage {
    let ids = state
        .batch_tasks
        .get(batch_id)
        .cloned()
        .unwrap_or_default();
    if offset >= ids.len() {
        return BatchItemsPage::default();
    }
    let end = (offset + limit).min(ids.len());
    let items = ids[offset..end]
        .iter()
        .filter_map(|id| state.tasks.get(id).cloned())
        .collect();
    let next_cursor = if end < ids.len() {
        encode_position_cursor(end as i64)
    } else {
        String::new()
    };
    BatchItemsPage { items, next_cursor }
}

#[async_trait]
impl ModerationStore for MemoryStore {
    fn now(&self) -> DateTime<Utc> {
        self.lock().now
    }

    async fn create_task(&self, req: CreateTaskRequest) -> Result<(Task, bool), StoreError> {
        req.input
            .validate()
            .map_err(StoreError::Validation)?;
        let key = idem_key(&req.caller_id, &req.operation, &req.idempotency_key);
        let mut state = self.lock();
        if !req.webhook_url.is_empty()
            && !Self::webhook_allowed_locked(&state, &req.caller_id, &req.webhook_url)
        {
            return Err(StoreError::WebhookNotAllowed);
        }
        if let Some(existing) = state.idem.get(&key).cloned() {
            if existing.payload_hash != req.payload_hash {
                return Err(StoreError::IdempotencyConflict);
            }
            let Some(task) = state.tasks.get(&existing.resource_id).cloned() else {
                return Err(StoreError::NotFound);
            };
            if existing.resource_type != "task" {
                return Err(StoreError::NotFound);
            }
            return Ok((task, true));
        }
        let task = Self::next_task_locked(
            &state,
            &req.caller_id,
            "",
            &req.input,
            &req.webhook_url,
        );
        let now = state.now;
        let outbox = task_outbox_from_task(&task, now);
        state.outbox.insert(outbox.id.clone(), outbox);
        state.tasks.insert(task.id.clone(), task.clone());
        state.idem.insert(
            key,
            IdempotencyRecord {
                payload_hash: req.payload_hash,
                resource_type: "task".to_string(),
                resource_id: task.id.clone(),
            },
        );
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
        let key = idem_key(&req.caller_id, &req.operation, &req.idempotency_key);
        let mut state = self.lock();
        if !req.webhook_url.is_empty()
            && !Self::webhook_allowed_locked(&state, &req.caller_id, &req.webhook_url)
        {
            return Err(StoreError::WebhookNotAllowed);
        }
        if let Some(existing) = state.idem.get(&key).cloned() {
            if existing.payload_hash != req.payload_hash {
                return Err(StoreError::IdempotencyConflict);
            }
            if existing.resource_type != "batch" {
                return Err(StoreError::NotFound);
            }
            let Some(batch) = state.batches.get(&existing.resource_id).cloned() else {
                return Err(StoreError::NotFound);
            };
            let ids = state
                .batch_tasks
                .get(&batch.id)
                .cloned()
                .unwrap_or_default();
            let tasks = ids
                .iter()
                .filter_map(|id| state.tasks.get(id).cloned())
                .collect();
            return Ok((batch, tasks, true));
        }
        let now = state.now;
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
        state.batches.insert(batch.id.clone(), batch.clone());
        let mut tasks = Vec::with_capacity(req.inputs.len());
        let mut task_ids = Vec::with_capacity(req.inputs.len());
        for input in &req.inputs {
            let task = Self::next_task_locked(
                &state,
                &req.caller_id,
                &batch.id,
                input,
                &req.webhook_url,
            );
            let outbox = task_outbox_from_task(&task, now);
            state.outbox.insert(outbox.id.clone(), outbox);
            task_ids.push(task.id.clone());
            state.tasks.insert(task.id.clone(), task.clone());
            tasks.push(task);
        }
        state.batch_tasks.insert(batch.id.clone(), task_ids);
        state.idem.insert(
            key,
            IdempotencyRecord {
                payload_hash: req.payload_hash,
                resource_type: "batch".to_string(),
                resource_id: batch.id.clone(),
            },
        );
        Ok((batch, tasks, false))
    }

    async fn get_task(&self, caller_id: &str, task_id: &str) -> Result<Option<Task>, StoreError> {
        let state = self.lock();
        Ok(state
            .tasks
            .get(task_id)
            .filter(|task| task.caller_id == caller_id)
            .cloned())
    }

    async fn get_batch(&self, caller_id: &str, batch_id: &str) -> Result<Option<Batch>, StoreError> {
        let state = self.lock();
        Ok(state
            .batches
            .get(batch_id)
            .filter(|batch| batch.caller_id == caller_id)
            .cloned())
    }

    async fn list_batch_items(
        &self,
        caller_id: &str,
        batch_id: &str,
        cursor: BatchItemCursor,
    ) -> Result<BatchItemsPage, StoreError> {
        let limit = normalize_list_limit(cursor.limit);
        let offset = decode_position_cursor(&cursor.cursor)? as usize;
        let state = self.lock();
        let Some(batch) = state.batches.get(batch_id) else {
            return Err(StoreError::NotFound);
        };
        if batch.caller_id != caller_id {
            return Err(StoreError::NotFound);
        }
        Ok(page_from_batch_items_locked(&state, batch_id, offset, limit))
    }

    async fn get_admin_task(&self, task_id: &str) -> Result<Option<Task>, StoreError> {
        Ok(self.lock().tasks.get(task_id).cloned())
    }

    async fn get_admin_batch(&self, batch_id: &str) -> Result<Option<Batch>, StoreError> {
        Ok(self.lock().batches.get(batch_id).cloned())
    }

    async fn list_admin_batch_items(
        &self,
        batch_id: &str,
        cursor: BatchItemCursor,
    ) -> Result<BatchItemsPage, StoreError> {
        let limit = normalize_list_limit(cursor.limit);
        let offset = decode_position_cursor(&cursor.cursor)? as usize;
        let state = self.lock();
        if !state.batches.contains_key(batch_id) {
            return Err(StoreError::NotFound);
        }
        Ok(page_from_batch_items_locked(&state, batch_id, offset, limit))
    }

    async fn list_tasks(&self, filter: ListFilter) -> Result<TaskPage, StoreError> {
        let limit = normalize_list_limit(filter.limit);
        let cursor = decode_keyset_cursor(&filter.cursor)?;
        let state = self.lock();
        let mut items: Vec<Task> = state
            .tasks
            .values()
            .filter(|task| task_matches_filter(task, &filter))
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        if let Some(cursor) = cursor {
            items.retain(|item| {
                item.updated_at < cursor.updated_at
                    || (item.updated_at == cursor.updated_at && item.id < cursor.id)
            });
        }
        if items.len() > limit {
            let next_item = items[limit - 1].clone();
            let next_cursor = encode_keyset_cursor(next_item.updated_at, &next_item.id);
            items.truncate(limit);
            return Ok(TaskPage { items, next_cursor });
        }
        Ok(TaskPage {
            items,
            next_cursor: String::new(),
        })
    }

    async fn list_batches(&self, filter: ListFilter) -> Result<BatchPage, StoreError> {
        let limit = normalize_list_limit(filter.limit);
        let cursor = decode_keyset_cursor(&filter.cursor)?;
        let state = self.lock();
        let member_filter_active = !filter.content_type.is_empty()
            || !filter.policy.is_empty()
            || !filter.risk_level.is_empty()
            || !filter.task_status.is_empty();
        let mut items: Vec<Batch> = state
            .batches
            .values()
            .filter(|batch| {
                if !filter.caller_id.is_empty() && batch.caller_id != filter.caller_id {
                    return false;
                }
                if !filter.batch_status.is_empty() && batch.status != filter.batch_status {
                    return false;
                }
                if !member_filter_active {
                    return true;
                }
                let task_filter = ListFilter {
                    content_type: filter.content_type.clone(),
                    task_status: filter.task_status.clone(),
                    risk_level: filter.risk_level.clone(),
                    policy: filter.policy.clone(),
                    ..ListFilter::default()
                };
                state
                    .batch_tasks
                    .get(&batch.id)
                    .map(|ids| {
                        ids.iter().any(|task_id| {
                            state
                                .tasks
                                .get(task_id)
                                .is_some_and(|task| task_matches_filter(task, &task_filter))
                        })
                    })
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        if let Some(cursor) = cursor {
            items.retain(|item| {
                item.updated_at < cursor.updated_at
                    || (item.updated_at == cursor.updated_at && item.id < cursor.id)
            });
        }
        if items.len() > limit {
            let next_item = items[limit - 1].clone();
            let next_cursor = encode_keyset_cursor(next_item.updated_at, &next_item.id);
            items.truncate(limit);
            return Ok(BatchPage { items, next_cursor });
        }
        Ok(BatchPage {
            items,
            next_cursor: String::new(),
        })
    }

    async fn list_api_clients(&self) -> Result<Vec<ApiClient>, StoreError> {
        let state = self.lock();
        let mut clients: Vec<ApiClient> = state
            .clients
            .values()
            .map(|client| {
                let mut client = client.clone();
                client.token_sha256.clear();
                client
            })
            .collect();
        clients.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(clients)
    }

    async fn admin_stats(&self) -> Result<AdminStats, StoreError> {
        let state = self.lock();
        let mut stats = AdminStats::default();
        for task in state.tasks.values() {
            *stats
                .task_status_counts
                .entry(task.status.clone())
                .or_insert(0) += 1;
            if let Some(result) = &task.result {
                *stats
                    .risk_counts
                    .entry(result.risk_level.as_str().to_string())
                    .or_insert(0) += 1;
            }
        }
        for batch in state.batches.values() {
            *stats
                .batch_status_counts
                .entry(batch.status.clone())
                .or_insert(0) += 1;
        }
        for row in state.outbox.values() {
            if row.published_at.is_none() {
                if row.claimed_until.is_some_and(|until| until > state.now) {
                    stats.claimed_task_outbox += 1;
                } else {
                    stats.pending_task_outbox += 1;
                }
            }
        }
        for row in state.webhook_rows.values() {
            if row.delivered_at.is_none() && row.attempts < MAX_WEBHOOK_ATTEMPTS {
                if row.claimed_until.is_some_and(|until| until > state.now) {
                    stats.claimed_webhook_outbox += 1;
                } else {
                    stats.pending_webhook_outbox += 1;
                }
            }
        }
        for row in state.dlq_outbox.values() {
            if row.published_at.is_none() {
                stats.pending_dlq_outbox += 1;
            } else {
                stats.published_dlq_outbox += 1;
            }
        }
        Ok(stats)
    }

    async fn upsert_api_client(&self, client: ApiClient) -> Result<(), StoreError> {
        if client.id.is_empty() {
            return Err(StoreError::Validation("client id is required".to_string()));
        }
        let mut state = self.lock();
        let mut client = client;
        if client.created_at.is_none() {
            client.created_at = Some(state.now);
        }
        state.clients.insert(client.id.clone(), client);
        Ok(())
    }

    async fn register_webhook_endpoint(
        &self,
        caller_id: &str,
        destination_url: &str,
        secret_id: &str,
    ) -> Result<(), StoreError> {
        validate_webhook_url(destination_url)?;
        let mut state = self.lock();
        state.webhooks.insert(
            webhook_key(caller_id, destination_url),
            WebhookEndpoint {
                url: destination_url.to_string(),
                secret_id: secret_id.to_string(),
            },
        );
        Ok(())
    }

    async fn claim_task_outbox(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<TaskOutboxRow>, StoreError> {
        let mut state = self.lock();
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = state.now;
        let mut rows: Vec<TaskOutboxRow> = state
            .outbox
            .values()
            .filter(|row| {
                row.published_at.is_none() && !row.claimed_until.is_some_and(|until| until > now)
            })
            .cloned()
            .collect();
        rows.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        rows.truncate(limit);
        let claimed_until = now + chrono::Duration::from_std(lock_for).unwrap_or_default();
        for row in &mut rows {
            if let Some(stored) = state.outbox.get_mut(&row.id) {
                stored.claimed_until = Some(claimed_until);
                stored.attempts += 1;
                stored.updated_at = now;
                *row = stored.clone();
            }
        }
        Ok(rows)
    }

    async fn mark_task_outbox_published(&self, id: &str) -> Result<(), StoreError> {
        let mut state = self.lock();
        let now = state.now;
        if let Some(row) = state.outbox.get_mut(id) {
            row.published_at = Some(now);
            row.claimed_until = None;
            row.last_error.clear();
            row.updated_at = now;
        }
        Ok(())
    }

    async fn mark_task_outbox_failed(&self, id: &str, message: &str) -> Result<(), StoreError> {
        let mut state = self.lock();
        let now = state.now;
        if let Some(row) = state.outbox.get_mut(id) {
            row.claimed_until = None;
            row.last_error = message.to_string();
            row.updated_at = now;
        }
        Ok(())
    }

    async fn claim_task_for_processing(
        &self,
        task_id: &str,
        lock_for: Duration,
    ) -> Result<Option<Task>, StoreError> {
        let mut state = self.lock();
        let Some(task) = state.tasks.get(task_id).cloned() else {
            // Mirrors PgStore: stale/unknown task events are ignored so an
            // at-least-once Kafka redelivery never stops the consumer.
            return Ok(None);
        };
        let now = state.now;
        if task.is_terminal() {
            return Ok(None);
        }
        if task.status == TASK_STATUS_PROCESSING
            && task.claimed_until.is_some_and(|until| until > now)
        {
            return Ok(None);
        }
        if task.next_attempt_at.is_some_and(|at| at > now) {
            return Ok(None);
        }
        let mut task = task;
        task.status = TASK_STATUS_PROCESSING.to_string();
        task.claimed_until = Some(now + chrono::Duration::from_std(lock_for).unwrap_or_default());
        task.updated_at = now;
        let batch_id = task.batch_id.clone();
        state.tasks.insert(task_id.to_string(), task.clone());
        if !batch_id.is_empty() {
            let _ = Self::derive_batch_locked(&mut state, &batch_id);
        }
        Ok(Some(task))
    }

    async fn begin_provider_attempt(&self, task_id: &str) -> Result<Task, StoreError> {
        let mut state = self.lock();
        let Some(task) = state.tasks.get(task_id).cloned() else {
            return Err(StoreError::NotFound);
        };
        if task.status != TASK_STATUS_PROCESSING {
            return Err(StoreError::Conflict);
        }
        let mut task = task;
        task.attempts += 1;
        task.updated_at = state.now;
        state.tasks.insert(task_id.to_string(), task.clone());
        Ok(task)
    }

    async fn complete_task(
        &self,
        task_id: &str,
        result: &ModerationResult,
    ) -> Result<(), StoreError> {
        let mut state = self.lock();
        let Some(original_task) = state.tasks.get(task_id).cloned() else {
            return Err(StoreError::NotFound);
        };
        if original_task.is_terminal() {
            return Ok(());
        }
        let now = state.now;
        let mut task = original_task.clone();
        task.status = TASK_STATUS_SUCCEEDED.to_string();
        task.text = None;
        task.image_url = None;
        task.error = None;
        task.result = Some(result.clone());
        task.claimed_until = None;
        task.next_attempt_at = None;
        task.updated_at = now;
        task.terminal_at = Some(now);
        let task_webhook = Self::webhook_row_for_terminal_task_locked(&state, &task)?;
        state.tasks.insert(task_id.to_string(), task.clone());
        let batch_webhook = if task.batch_id.is_empty() {
            None
        } else {
            match Self::derive_batch_locked(&mut state, &task.batch_id) {
                Ok(row) => row,
                Err(err) => {
                    state.tasks.insert(task_id.to_string(), original_task);
                    return Err(err);
                }
            }
        };
        if let Some(row) = task_webhook {
            state.webhook_rows.insert(row.id.clone(), row);
        }
        if let Some(row) = batch_webhook {
            state.webhook_rows.insert(row.id.clone(), row);
        }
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
        let mut state = self.lock();
        let Some(task) = state.tasks.get(task_id).cloned() else {
            return Err(StoreError::NotFound);
        };
        let now = state.now;
        let mut task = task;
        task.status = TASK_STATUS_QUEUED.to_string();
        task.next_attempt_at =
            Some(now + chrono::Duration::from_std(delay).unwrap_or_default());
        task.claimed_until = None;
        task.error = Some(retry_task_error(message));
        task.updated_at = now;
        let batch_id = task.batch_id.clone();
        state.tasks.insert(task_id.to_string(), task);
        if !batch_id.is_empty() {
            let _ = Self::derive_batch_locked(&mut state, &batch_id);
        }
        Ok(())
    }

    async fn requeue_due_retries(&self, limit: usize) -> Result<usize, StoreError> {
        let mut state = self.lock();
        if limit == 0 {
            return Ok(0);
        }
        let now = state.now;
        let mut due: Vec<Task> = state
            .tasks
            .values()
            .filter(|task| {
                task.status == TASK_STATUS_QUEUED
                    && task.next_attempt_at.is_some_and(|at| at <= now)
            })
            .cloned()
            .collect();
        due.sort_by(|a, b| {
            a.next_attempt_at
                .cmp(&b.next_attempt_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        due.truncate(limit);
        let count = due.len();
        for mut task in due {
            task.next_attempt_at = None;
            task.updated_at = now;
            let row = task_outbox_from_task(&task, now);
            state.tasks.insert(task.id.clone(), task);
            state.outbox.insert(row.id.clone(), row);
        }
        Ok(count)
    }

    async fn claim_dlq_outbox(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<DlqOutboxRow>, StoreError> {
        let mut state = self.lock();
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = state.now;
        let mut rows: Vec<DlqOutboxRow> = state
            .dlq_outbox
            .values()
            .filter(|row| {
                row.published_at.is_none() && !row.claimed_until.is_some_and(|until| until > now)
            })
            .cloned()
            .collect();
        rows.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        rows.truncate(limit);
        let claimed_until = now + chrono::Duration::from_std(lock_for).unwrap_or_default();
        for row in &mut rows {
            if let Some(stored) = state.dlq_outbox.get_mut(&row.id) {
                stored.claimed_until = Some(claimed_until);
                stored.attempts += 1;
                stored.updated_at = now;
                *row = stored.clone();
            }
        }
        Ok(rows)
    }

    async fn mark_dlq_outbox_published(&self, id: &str) -> Result<(), StoreError> {
        let mut state = self.lock();
        let now = state.now;
        if let Some(row) = state.dlq_outbox.get_mut(id) {
            row.published_at = Some(now);
            row.claimed_until = None;
            row.last_error.clear();
            row.updated_at = now;
        }
        Ok(())
    }

    async fn mark_dlq_outbox_failed(&self, id: &str, message: &str) -> Result<(), StoreError> {
        let mut state = self.lock();
        let now = state.now;
        if let Some(row) = state.dlq_outbox.get_mut(id) {
            row.claimed_until = None;
            row.last_error = message.to_string();
            row.updated_at = now;
        }
        Ok(())
    }

    async fn claim_due_webhooks(
        &self,
        limit: usize,
        lock_for: Duration,
    ) -> Result<Vec<WebhookOutboxRow>, StoreError> {
        let mut state = self.lock();
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = state.now;
        let mut rows: Vec<WebhookOutboxRow> = state
            .webhook_rows
            .values()
            .filter(|row| {
                row.delivered_at.is_none()
                    && row.attempts < MAX_WEBHOOK_ATTEMPTS
                    && row.next_attempt_at <= now
                    && !row.claimed_until.is_some_and(|until| until > now)
            })
            .cloned()
            .collect();
        sort_webhook_rows(&mut rows);
        rows.truncate(limit);
        if !lock_for.is_zero() {
            let claimed_until = now + chrono::Duration::from_std(lock_for).unwrap_or_default();
            for row in &mut rows {
                if let Some(stored) = state.webhook_rows.get_mut(&row.id) {
                    stored.claim_token = Uuid::new_v4().to_string();
                    stored.claimed_until = Some(claimed_until);
                    stored.updated_at = now;
                    *row = stored.clone();
                }
            }
        }
        Ok(rows)
    }

    async fn record_webhook_attempt(
        &self,
        id: &str,
        claim_token: &str,
        status_code: u16,
        error: Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut state = self.lock();
        let now = state.now;
        let Some(mut row) = state.webhook_rows.get(id).cloned() else {
            return Ok(false);
        };
        if row.claim_token.is_empty() || row.claim_token != claim_token {
            return Ok(false);
        }
        row.attempts += 1;
        let mut delivery = WebhookDelivery {
            webhook_id: id.to_string(),
            attempt: row.attempts,
            status_code: status_code as i32,
            error: String::new(),
            created_at: now,
        };
        let delivered = error.is_none() && (200..300).contains(&status_code);
        if !delivered {
            if let Some(err) = error {
                delivery.error = err.to_string();
                row.last_error = err.to_string();
            } else {
                row.last_error.clear();
            }
            row.claimed_until = None;
            if (row.attempts as usize) < WEBHOOK_SCHEDULE_SECONDS.len() {
                let delay = WEBHOOK_SCHEDULE_SECONDS[row.attempts as usize];
                row.next_attempt_at = now + chrono::Duration::seconds(delay);
            }
        } else {
            row.delivered_at = Some(now);
            row.last_error.clear();
            row.claimed_until = None;
        }
        row.updated_at = now;
        state.webhook_rows.insert(id.to_string(), row);
        state.deliveries.push(delivery);
        Ok(true)
    }

    async fn cleanup_expired(&self, retention: Duration, limit: usize) -> Result<usize, StoreError> {
        let mut state = self.lock();
        if limit == 0 {
            return Ok(0);
        }
        let now = state.now;
        let retention =
            chrono::Duration::from_std(retention).unwrap_or_else(|_| chrono::Duration::zero());
        let cutoff = now - retention;
        let mut candidates: Vec<(String, DateTime<Utc>)> = state
            .tasks
            .values()
            .filter(|task| task.terminal_at.is_some_and(|at| at < cutoff))
            .map(|task| (task.id.clone(), task.terminal_at.unwrap_or(now)))
            .collect();
        candidates.sort_by_key(|entry| entry.1);
        let mut deleted = 0usize;
        for (task_id, _) in candidates {
            if deleted >= limit {
                break;
            }
            let Some(task) = state.tasks.remove(&task_id) else {
                continue;
            };
            state.outbox.retain(|_, row| row.task_id != task_id);
            state.dlq_outbox.retain(|_, row| row.task_id != task_id);
            let mut deleted_webhook_ids = Vec::new();
            state.webhook_rows.retain(|webhook_id, row| {
                if row.resource_type == "task" && row.resource_id == task_id {
                    deleted_webhook_ids.push(webhook_id.clone());
                    false
                } else {
                    true
                }
            });
            state.idem.retain(|_, rec| rec.resource_id != task_id);
            if !task.batch_id.is_empty() {
                Self::remove_batch_task_locked(&mut state, &task.batch_id, &task.id);
                let _ = Self::derive_batch_locked(&mut state, &task.batch_id);
                let batch_empty = state
                    .batch_tasks
                    .get(&task.batch_id)
                    .map(|ids| ids.is_empty())
                    .unwrap_or(true);
                if batch_empty {
                    state.webhook_rows.retain(|webhook_id, row| {
                        if row.resource_type == "batch" && row.resource_id == task.batch_id {
                            deleted_webhook_ids.push(webhook_id.clone());
                            false
                        } else {
                            true
                        }
                    });
                    state.idem.retain(|_, rec| rec.resource_id != task.batch_id);
                    state.batch_tasks.remove(&task.batch_id);
                    state.batches.remove(&task.batch_id);
                }
            }
            if !deleted_webhook_ids.is_empty() {
                state
                    .deliveries
                    .retain(|delivery| !deleted_webhook_ids.contains(&delivery.webhook_id));
            }
            deleted += 1;
        }
        Ok(deleted)
    }
}

impl MemoryStore {
    async fn fail_task_inner(
        &self,
        task_id: &str,
        task_err: &TaskError,
        dlq_reason: &str,
    ) -> Result<(), StoreError> {
        let mut state = self.lock();
        let Some(original_task) = state.tasks.get(task_id).cloned() else {
            return Err(StoreError::NotFound);
        };
        if original_task.is_terminal() {
            return Ok(());
        }
        let now = state.now;
        let mut task = original_task.clone();
        task.status = TASK_STATUS_FAILED.to_string();
        task.text = None;
        task.image_url = None;
        task.result = None;
        task.error = Some(task_err.clone());
        task.claimed_until = None;
        task.next_attempt_at = None;
        task.updated_at = now;
        task.terminal_at = Some(now);
        let task_webhook = Self::webhook_row_for_terminal_task_locked(&state, &task)?;
        let dlq_row = if dlq_reason.is_empty() {
            None
        } else {
            let value = dlq_event_bytes(&task, dlq_reason)?;
            Some(DlqOutboxRow {
                id: Uuid::new_v4().to_string(),
                task_id: task.id.clone(),
                caller_id: task.caller_id.clone(),
                correlation_id: task.correlation_id.clone(),
                reason: dlq_reason.to_string(),
                value,
                attempts: 0,
                claimed_until: None,
                published_at: None,
                last_error: String::new(),
                created_at: now,
                updated_at: now,
            })
        };
        state.tasks.insert(task_id.to_string(), task.clone());
        if let Some(row) = dlq_row {
            state.dlq_outbox.insert(row.id.clone(), row);
        }
        let batch_webhook = if task.batch_id.is_empty() {
            None
        } else {
            match Self::derive_batch_locked(&mut state, &task.batch_id) {
                Ok(row) => row,
                Err(err) => {
                    state.tasks.insert(task_id.to_string(), original_task);
                    return Err(err);
                }
            }
        };
        if let Some(row) = task_webhook {
            state.webhook_rows.insert(row.id.clone(), row);
        }
        if let Some(row) = batch_webhook {
            state.webhook_rows.insert(row.id.clone(), row);
        }
        Ok(())
    }
}
