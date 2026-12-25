use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, Request as HttpRequest, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::domain::{
    canonical_batch_hash, canonical_task_hash, CanonicalBatchItem, CanonicalBatchRequest,
    CanonicalTaskRequest, ModerationInput, ModerationProvider, ModerationResult, ProviderError,
    ERROR_CODE_INVALID_INPUT, ERROR_CODE_INVALID_REQUEST,
};
use crate::error::StoreError;
use crate::kafka_runtime::LagReporter;
use crate::limiter::{LimitOutcome, LimitReason, Limiter};
use crate::ready::ReadyCheck;
use crate::store::{
    Batch, BatchItemCursor, ListFilter, ModerationStore, Task, TaskError,
};

pub const OPENAPI_JSON: &str = include_str!("../../../internal/httpapi/openapi.json");
pub const MAX_JSON_BODY_BYTES: usize = 1_048_576;

pub const SCOPE_CHECK: &str = "moderation:check";
pub const SCOPE_SUBMIT: &str = "moderation:submit";
pub const SCOPE_READ: &str = "moderation:read";

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub id: String,
    pub name: String,
    pub token_sha256: String,
    pub scopes: Vec<String>,
    pub webhooks: HashMap<String, String>,
}

impl ClientConfig {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|candidate| candidate == scope)
    }

    pub fn webhook_allowed(&self, url: &str) -> bool {
        url.is_empty() || self.webhooks.contains_key(url)
    }
}

pub struct AppState {
    pub store: Arc<dyn ModerationStore>,
    pub provider: Arc<dyn ModerationProvider>,
    pub limiter: Arc<dyn Limiter>,
    pub lag: Option<Arc<dyn LagReporter>>,
    pub clients: Vec<ClientConfig>,
    pub admin_token_sha256: String,
    pub ready: Arc<dyn ReadyCheck>,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/openapi.json", get(openapi))
        .route("/api/v1/moderations:check", post(sync_check))
        .route("/api/v1/moderation-tasks", post(create_task))
        .route("/api/v1/moderation-tasks/{id}", get(get_task))
        .route("/api/v1/moderation-batches", post(create_batch))
        .route("/api/v1/moderation-batches/{id}", get(get_batch))
        .route("/api/v1/moderation-batches/{id}/items", get(batch_items))
        .route("/internal/v1/moderation/stats", get(admin_stats))
        .route("/internal/v1/moderation/clients", get(admin_clients))
        .route("/internal/v1/moderation/tasks", get(admin_tasks))
        .route("/internal/v1/moderation/tasks/{id}", get(admin_task))
        .route("/internal/v1/moderation/batches", get(admin_batches))
        .route("/internal/v1/moderation/batches/{id}", get(admin_batch))
        .route(
            "/internal/v1/moderation/batches/{id}/items",
            get(admin_batch_items),
        )
        .with_state(state)
}

fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    response
}

fn error_response(status: u16, code: &str, message: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    json_response(
        status,
        &serde_json::json!({
            "error": {
                "code": code,
                "message": message,
            }
        }),
    )
}

async fn read_body(request: Request) -> Result<Vec<u8>, Response> {
    let body = request.into_body();
    let collected = axum::body::to_bytes(body, MAX_JSON_BODY_BYTES + 1)
        .await
        .map_err(|_| error_response(400, "invalid_request", "invalid JSON request"))?;
    if collected.len() > MAX_JSON_BODY_BYTES {
        return Err(error_response(400, "invalid_request", "invalid JSON request"));
    }
    Ok(collected.to_vec())
}

fn decode_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    serde_json::from_slice::<T>(body)
        .map_err(|_| error_response(400, "invalid_request", "invalid JSON request"))
}

fn parse_query(query: Option<&str>) -> HashMap<String, String> {
    let mut values = HashMap::new();
    if let Some(query) = query {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            values.entry(key.into_owned()).or_insert_with(|| value.into_owned());
        }
    }
    values
}

fn query_limit(params: &HashMap<String, String>) -> Result<Option<usize>, StoreError> {
    match params.get("limit") {
        None => Ok(None),
        Some(raw) if raw.is_empty() => Ok(None),
        Some(raw) => {
            let value: i64 = raw.parse().map_err(|_| StoreError::InvalidLimit)?;
            if !(1..=100).contains(&value) {
                return Err(StoreError::InvalidLimit);
            }
            Ok(Some(value as usize))
        }
    }
}

fn filter_from_query(
    params: &HashMap<String, String>,
    batch: bool,
) -> Result<ListFilter, StoreError> {
    let limit = query_limit(params)?.unwrap_or(0);
    let get = |key: &str| params.get(key).cloned().unwrap_or_default();
    let status = get("status");
    Ok(ListFilter {
        caller_id: get("caller_id"),
        content_type: get("content_type"),
        task_status: if batch { String::new() } else { status.clone() },
        batch_status: if batch { status } else { String::new() },
        risk_level: get("risk"),
        policy: get("policy"),
        limit,
        cursor: get("cursor"),
    })
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    let max = left.len().max(right.len());
    for index in 0..max {
        let a = *left.get(index).unwrap_or(&0);
        let b = *right.get(index).unwrap_or(&0);
        diff |= (a ^ b) as usize;
    }
    diff == 0
}

fn constant_time_sha256(token: &str, expected_hex: &str) -> bool {
    let digest = Sha256::digest(token.as_bytes());
    let actual = hex::encode(digest);
    constant_time_eq(actual.as_bytes(), expected_hex.as_bytes())
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let rest = raw.strip_prefix("Bearer ")?;
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn match_client_token<'a>(token: &str, clients: &'a [ClientConfig]) -> Option<&'a ClientConfig> {
    let mut matched = None;
    for client in clients {
        if constant_time_sha256(token, &client.token_sha256) {
            matched = Some(client);
        }
    }
    matched
}

fn require_public(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<ClientConfig, Response> {
    let token = bearer_token(headers)
        .ok_or_else(|| error_response(401, "unauthorized", "missing or invalid bearer token"))?;
    let client = match_client_token(&token, &state.clients)
        .ok_or_else(|| error_response(401, "unauthorized", "missing or invalid bearer token"))?;
    if !client.has_scope(scope) {
        return Err(error_response(403, "forbidden", "missing required scope"));
    }
    Ok(client.clone())
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    let token = bearer_token(headers)
        .ok_or_else(|| error_response(401, "unauthorized", "missing or invalid bearer token"))?;
    if !constant_time_sha256(&token, &state.admin_token_sha256) {
        return Err(error_response(401, "unauthorized", "missing or invalid bearer token"));
    }
    Ok(())
}

fn idempotency_key(headers: &HeaderMap) -> Result<String, Response> {
    let raw = headers
        .get("Idempotency-Key")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let key = raw.trim();
    if key.is_empty() || key.len() > 128 {
        return Err(error_response(
            400,
            "invalid_request",
            "Idempotency-Key is required",
        ));
    }
    Ok(key.to_string())
}

fn map_limit_outcome(result: Result<LimitOutcome, String>) -> Result<(), Response> {
    match result {
        Err(_) => Err(error_response(
            503,
            "dependency_unavailable",
            "rate limiter unavailable",
        )),
        Ok(outcome) if outcome.reason == LimitReason::RedisFailure => Err(error_response(
            503,
            "dependency_unavailable",
            "rate limiter unavailable",
        )),
        Ok(outcome) if !outcome.allowed => Err(error_response(
            429,
            "rate_limited",
            outcome.reason.as_str(),
        )),
        Ok(_) => Ok(()),
    }
}

async fn acquire_caller(state: &AppState, caller_id: &str) -> Result<(), Response> {
    map_limit_outcome(state.limiter.acquire_caller(caller_id).await)
}

async fn acquire_sync(state: &AppState, caller_id: &str) -> Result<(), Response> {
    map_limit_outcome(state.limiter.acquire_sync_provider(caller_id).await)
}

fn write_store_error(err: StoreError) -> Response {
    match err {
        StoreError::IdempotencyConflict => error_response(
            409,
            "idempotency_conflict",
            "same idempotency key was used with a different payload",
        ),
        StoreError::NotFound => error_response(404, "not_found", "resource not found"),
        StoreError::WebhookNotAllowed => {
            error_response(400, "invalid_request", "webhook_url is not registered")
        }
        StoreError::InvalidCursor => error_response(400, "invalid_request", "invalid cursor"),
        StoreError::InvalidLimit => error_response(400, "invalid_request", "invalid limit"),
        StoreError::Validation(message) => {
            error_response(400, "invalid_request", &message)
        }
        _ => error_response(500, "dependency_unavailable", "dependency unavailable"),
    }
}

fn write_provider_error(err: &ProviderError) -> Response {
    let status = if err.code == ERROR_CODE_INVALID_INPUT || err.code == ERROR_CODE_INVALID_REQUEST
    {
        400
    } else {
        502
    };
    let message = if err.code.is_empty() {
        "provider failed"
    } else {
        &err.code
    };
    error_response(status, "provider_failure", message)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncModerationRequest {
    #[serde(default)]
    client_item_id: String,
    #[serde(default)]
    content_type: String,
    #[serde(default)]
    policy: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    image_url: String,
}

impl SyncModerationRequest {
    fn to_input(&self) -> ModerationInput {
        ModerationInput {
            client_item_id: self.client_item_id.clone(),
            content_type: self.content_type.clone(),
            policy: self.policy.clone(),
            text: self.text.clone(),
            image_url: self.image_url.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsyncModerationRequest {
    #[serde(default)]
    client_item_id: String,
    #[serde(default)]
    content_type: String,
    #[serde(default)]
    policy: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    image_url: String,
    #[serde(default)]
    webhook_url: String,
}

impl AsyncModerationRequest {
    fn to_input(&self) -> ModerationInput {
        ModerationInput {
            client_item_id: self.client_item_id.clone(),
            content_type: self.content_type.clone(),
            policy: self.policy.clone(),
            text: self.text.clone(),
            image_url: self.image_url.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequest {
    #[serde(default)]
    items: Option<Vec<SyncModerationRequest>>,
    #[serde(default)]
    webhook_url: String,
}

#[derive(Debug, Serialize)]
struct SyncResultDTO {
    client_item_id: String,
    decision: String,
    risk_level: String,
    labels: Vec<crate::domain::LabelEntry>,
    provider_name: String,
    provider_request_id: String,
    provider_data_id: String,
}

impl From<ModerationResult> for SyncResultDTO {
    fn from(result: ModerationResult) -> Self {
        Self {
            client_item_id: result.client_item_id,
            decision: result.decision.to_string(),
            risk_level: result.risk_level.to_string(),
            labels: result.labels,
            provider_name: result.provider_name,
            provider_request_id: result.provider_request_id,
            provider_data_id: result.provider_data_id,
        }
    }
}

#[derive(Debug, Serialize)]
struct TaskAcceptedDTO {
    task_id: String,
    status: String,
}

#[derive(Debug, Serialize)]
struct TaskDTO {
    task_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    batch_id: String,
    client_item_id: String,
    content_type: String,
    policy: String,
    status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    decision: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    risk_level: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    labels: Vec<crate::domain::LabelEntry>,
    #[serde(skip_serializing_if = "String::is_empty")]
    provider_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    provider_request_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    provider_data_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<TaskError>,
    attempts: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    terminal_at: Option<DateTime<Utc>>,
}

impl From<&Task> for TaskDTO {
    fn from(task: &Task) -> Self {
        let result = task.result.as_ref();
        Self {
            task_id: task.id.clone(),
            batch_id: task.batch_id.clone(),
            client_item_id: task.client_item_id.clone(),
            content_type: task.content_type.clone(),
            policy: task.policy.clone(),
            status: task.status.clone(),
            decision: result
                .map(|r| r.decision.to_string())
                .unwrap_or_default(),
            risk_level: result
                .map(|r| r.risk_level.to_string())
                .unwrap_or_default(),
            labels: result.map(|r| r.labels.clone()).unwrap_or_default(),
            provider_name: result
                .map(|r| r.provider_name.clone())
                .unwrap_or_default(),
            provider_request_id: result
                .map(|r| r.provider_request_id.clone())
                .unwrap_or_default(),
            provider_data_id: result
                .map(|r| r.provider_data_id.clone())
                .unwrap_or_default(),
            error: task.error.clone(),
            attempts: task.attempts,
            created_at: task.created_at,
            updated_at: task.updated_at,
            terminal_at: task.terminal_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct InternalTaskDTO {
    caller_id: String,
    #[serde(flatten)]
    task: TaskDTO,
}

impl From<&Task> for InternalTaskDTO {
    fn from(task: &Task) -> Self {
        Self {
            caller_id: task.caller_id.clone(),
            task: TaskDTO::from(task),
        }
    }
}

#[derive(Debug, Serialize)]
struct BatchDTO {
    batch_id: String,
    status: String,
    total: i32,
    queued: i32,
    processing: i32,
    succeeded: i32,
    failed: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    terminal_at: Option<DateTime<Utc>>,
}

impl From<&Batch> for BatchDTO {
    fn from(batch: &Batch) -> Self {
        Self {
            batch_id: batch.id.clone(),
            status: batch.status.clone(),
            total: batch.total,
            queued: batch.queued,
            processing: batch.processing,
            succeeded: batch.succeeded,
            failed: batch.failed,
            created_at: batch.created_at,
            updated_at: batch.updated_at,
            terminal_at: batch.terminal_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct InternalBatchDTO {
    caller_id: String,
    #[serde(flatten)]
    batch: BatchDTO,
}

impl From<&Batch> for InternalBatchDTO {
    fn from(batch: &Batch) -> Self {
        Self {
            caller_id: batch.caller_id.clone(),
            batch: BatchDTO::from(batch),
        }
    }
}

#[derive(Debug, Serialize)]
struct TaskPageDTO {
    items: Vec<TaskDTO>,
    next_cursor: String,
}

#[derive(Debug, Serialize)]
struct InternalTaskPageDTO {
    items: Vec<InternalTaskDTO>,
    next_cursor: String,
}

#[derive(Debug, Serialize)]
struct InternalBatchPageDTO {
    items: Vec<InternalBatchDTO>,
    next_cursor: String,
}

#[derive(Debug, Serialize)]
struct AdminClientDTO {
    id: String,
    name: String,
    scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disabled_at: Option<DateTime<Utc>>,
}

async fn healthz() -> Response {
    json_response(StatusCode::OK, &serde_json::json!({"status": "ok"}))
}

async fn readyz(State(state): State<Arc<AppState>>) -> Response {
    match state.ready.check().await {
        Ok(()) => json_response(StatusCode::OK, &serde_json::json!({"status": "ready"})),
        Err(_) => error_response(
            503,
            "dependency_unavailable",
            "service dependencies are not ready",
        ),
    }
}

async fn openapi() -> Response {
    let mut response = Response::new(Body::from(OPENAPI_JSON));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    response
}

async fn sync_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let client = match require_public(&state, &headers, SCOPE_CHECK) {
        Ok(client) => client,
        Err(response) => return response,
    };
    let body = match read_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let req: SyncModerationRequest = match decode_json(&body) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let input = req.to_input();
    if let Err(message) = input.validate() {
        return error_response(400, "invalid_request", &message);
    }
    if let Err(response) = acquire_sync(&state, &client.id).await {
        return response;
    }
    match state.provider.moderate(input).await {
        Ok(result) => json_response(StatusCode::OK, &SyncResultDTO::from(result)),
        Err(err) => write_provider_error(&err),
    }
}

async fn create_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let client = match require_public(&state, &headers, SCOPE_SUBMIT) {
        Ok(client) => client,
        Err(response) => return response,
    };
    if let Err(response) = acquire_caller(&state, &client.id).await {
        return response;
    }
    let key = match idempotency_key(&headers) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let body = match read_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let req: AsyncModerationRequest = match decode_json(&body) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let input = req.to_input();
    if let Err(message) = input.validate() {
        return error_response(400, "invalid_request", &message);
    }
    if !client.webhook_allowed(&req.webhook_url) {
        return error_response(400, "invalid_request", "webhook_url is not registered");
    }
    let payload_hash = canonical_task_hash(&CanonicalTaskRequest {
        client_item_id: &req.client_item_id,
        content_type: &req.content_type,
        policy: &req.policy,
        text: &req.text,
        image_url: &req.image_url,
        webhook_url: &req.webhook_url,
    });
    let result = state
        .store
        .create_task(crate::store::CreateTaskRequest {
            caller_id: client.id.clone(),
            operation: "task".to_string(),
            idempotency_key: key,
            payload_hash,
            input,
            webhook_url: req.webhook_url.clone(),
        })
        .await;
    match result {
        Ok((task, _)) => json_response(
            StatusCode::ACCEPTED,
            &TaskAcceptedDTO {
                task_id: task.id,
                status: task.status,
            },
        ),
        Err(err) => write_store_error(err),
    }
}

async fn get_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    _request: Request,
) -> Response {
    let client = match require_public(&state, &headers, SCOPE_READ) {
        Ok(client) => client,
        Err(response) => return response,
    };
    if let Err(response) = acquire_caller(&state, &client.id).await {
        return response;
    }
    match state.store.get_task(&client.id, &id).await {
        Ok(Some(task)) => json_response(StatusCode::OK, &TaskDTO::from(&task)),
        Ok(None) => error_response(404, "not_found", "resource not found"),
        Err(err) => write_store_error(err),
    }
}

async fn create_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let client = match require_public(&state, &headers, SCOPE_SUBMIT) {
        Ok(client) => client,
        Err(response) => return response,
    };
    if let Err(response) = acquire_caller(&state, &client.id).await {
        return response;
    }
    let key = match idempotency_key(&headers) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let body = match read_body(request).await {
        Ok(body) => body,
        Err(response) => return response,
    };
    let req: BatchRequest = match decode_json(&body) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let items = req.items.unwrap_or_default();
    if items.is_empty() || items.len() > 100 {
        return error_response(400, "invalid_request", "items length must be 1-100");
    }
    let mut inputs = Vec::with_capacity(items.len());
    for item in &items {
        let input = item.to_input();
        if let Err(message) = input.validate() {
            return error_response(400, "invalid_request", &message);
        }
        inputs.push(input);
    }
    if !client.webhook_allowed(&req.webhook_url) {
        return error_response(400, "invalid_request", "webhook_url is not registered");
    }
    let canonical_items = items
        .iter()
        .map(|item| CanonicalBatchItem {
            client_item_id: &item.client_item_id,
            content_type: &item.content_type,
            policy: &item.policy,
            text: &item.text,
            image_url: &item.image_url,
        })
        .collect();
    let payload_hash = canonical_batch_hash(&CanonicalBatchRequest {
        items: canonical_items,
        webhook_url: &req.webhook_url,
    });
    match state
        .store
        .create_batch(crate::store::CreateBatchRequest {
            caller_id: client.id.clone(),
            operation: "batch".to_string(),
            idempotency_key: key,
            payload_hash,
            inputs,
            webhook_url: req.webhook_url.clone(),
        })
        .await
    {
        Ok((batch, _, _)) => json_response(StatusCode::ACCEPTED, &BatchDTO::from(&batch)),
        Err(err) => write_store_error(err),
    }
}

async fn get_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    _request: Request,
) -> Response {
    let client = match require_public(&state, &headers, SCOPE_READ) {
        Ok(client) => client,
        Err(response) => return response,
    };
    if let Err(response) = acquire_caller(&state, &client.id).await {
        return response;
    }
    match state.store.get_batch(&client.id, &id).await {
        Ok(Some(batch)) => json_response(StatusCode::OK, &BatchDTO::from(&batch)),
        Ok(None) => error_response(404, "not_found", "resource not found"),
        Err(err) => write_store_error(err),
    }
}

async fn batch_items(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let client = match require_public(&state, &headers, SCOPE_READ) {
        Ok(client) => client,
        Err(response) => return response,
    };
    if let Err(response) = acquire_caller(&state, &client.id).await {
        return response;
    }
    let params = parse_query(request.uri().query());
    let limit = match query_limit(&params) {
        Ok(limit) => limit.unwrap_or(0),
        Err(_) => {
            return error_response(400, "invalid_request", "limit must be between 1 and 100")
        }
    };
    let cursor = params.get("cursor").cloned().unwrap_or_default();
    match state
        .store
        .list_batch_items(
            &client.id,
            &id,
            BatchItemCursor { limit, cursor },
        )
        .await
    {
        Ok(page) => json_response(
            StatusCode::OK,
            &TaskPageDTO {
                items: page.items.iter().map(TaskDTO::from).collect(),
                next_cursor: page.next_cursor,
            },
        ),
        Err(err) => write_store_error(err),
    }
}

async fn admin_stats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _request: Request,
) -> Response {
    if let Err(response) = require_admin(&state, &headers) {
        return response;
    }
    let mut stats = match state.store.admin_stats().await {
        Ok(stats) => stats,
        Err(err) => return write_store_error(err),
    };
    if let Some(lag) = &state.lag {
        match lag.consumer_lag().await {
            Ok(value) => stats.kafka_consumer_lag = value,
            Err(_) => {
                return error_response(500, "dependency_unavailable", "dependency unavailable")
            }
        }
    }
    json_response(StatusCode::OK, &stats)
}

async fn admin_clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _request: Request,
) -> Response {
    if let Err(response) = require_admin(&state, &headers) {
        return response;
    }
    match state.store.list_api_clients().await {
        Ok(clients) => {
            let items = clients
                .into_iter()
                .map(|client| AdminClientDTO {
                    id: client.id,
                    name: client.name,
                    scopes: client.scopes,
                    created_at: client.created_at,
                    disabled_at: client.disabled_at,
                })
                .collect::<Vec<_>>();
            json_response(
                StatusCode::OK,
                &serde_json::json!({ "items": items }),
            )
        }
        Err(err) => write_store_error(err),
    }
}

async fn admin_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    if let Err(response) = require_admin(&state, &headers) {
        return response;
    }
    let params = parse_query(request.uri().query());
    let filter = match filter_from_query(&params, false) {
        Ok(filter) => filter,
        Err(_) => {
            return error_response(400, "invalid_request", "limit must be between 1 and 100")
        }
    };
    match state.store.list_tasks(filter).await {
        Ok(page) => json_response(
            StatusCode::OK,
            &InternalTaskPageDTO {
                items: page.items.iter().map(InternalTaskDTO::from).collect(),
                next_cursor: page.next_cursor,
            },
        ),
        Err(err) => write_store_error(err),
    }
}

async fn admin_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    _request: Request,
) -> Response {
    if let Err(response) = require_admin(&state, &headers) {
        return response;
    }
    match state.store.get_admin_task(&id).await {
        Ok(Some(task)) => json_response(StatusCode::OK, &InternalTaskDTO::from(&task)),
        Ok(None) => error_response(404, "not_found", "resource not found"),
        Err(err) => write_store_error(err),
    }
}

async fn admin_batches(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    if let Err(response) = require_admin(&state, &headers) {
        return response;
    }
    let params = parse_query(request.uri().query());
    let filter = match filter_from_query(&params, true) {
        Ok(filter) => filter,
        Err(_) => {
            return error_response(400, "invalid_request", "limit must be between 1 and 100")
        }
    };
    match state.store.list_batches(filter).await {
        Ok(page) => json_response(
            StatusCode::OK,
            &InternalBatchPageDTO {
                items: page.items.iter().map(InternalBatchDTO::from).collect(),
                next_cursor: page.next_cursor,
            },
        ),
        Err(err) => write_store_error(err),
    }
}

async fn admin_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    _request: Request,
) -> Response {
    if let Err(response) = require_admin(&state, &headers) {
        return response;
    }
    match state.store.get_admin_batch(&id).await {
        Ok(Some(batch)) => json_response(StatusCode::OK, &InternalBatchDTO::from(&batch)),
        Ok(None) => error_response(404, "not_found", "resource not found"),
        Err(err) => write_store_error(err),
    }
}

async fn admin_batch_items(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if let Err(response) = require_admin(&state, &headers) {
        return response;
    }
    let params = parse_query(request.uri().query());
    let limit = match query_limit(&params) {
        Ok(limit) => limit.unwrap_or(0),
        Err(_) => {
            return error_response(400, "invalid_request", "limit must be between 1 and 100")
        }
    };
    let cursor = params.get("cursor").cloned().unwrap_or_default();
    match state
        .store
        .list_admin_batch_items(&id, BatchItemCursor { limit, cursor })
        .await
    {
        Ok(page) => json_response(
            StatusCode::OK,
            &InternalTaskPageDTO {
                items: page.items.iter().map(InternalTaskDTO::from).collect(),
                next_cursor: page.next_cursor,
            },
        ),
        Err(err) => write_store_error(err),
    }
}

struct Operation {
    method: &'static str,
    path: &'static str,
}

fn expected_statuses(method: &str, path: &str) -> Vec<String> {
    match (method, path) {
        ("POST", "/api/v1/moderations:check") => [
            "200", "400", "401", "403", "429", "502", "503",
        ]
        .iter()
        .map(|value| value.to_string())
        .collect(),
        ("POST", "/api/v1/moderation-tasks") | ("POST", "/api/v1/moderation-batches") => [
            "202", "400", "401", "403", "409", "429", "503",
        ]
        .iter()
        .map(|value| value.to_string())
        .collect(),
        ("GET", "/api/v1/moderation-tasks/{id}")
        | ("GET", "/api/v1/moderation-batches/{id}")
        | ("GET", "/api/v1/moderation-batches/{id}/items") => [
            "200", "400", "401", "403", "404", "429", "503",
        ]
        .iter()
        .map(|value| value.to_string())
        .collect(),
        _ => Vec::new(),
    }
}

pub async fn assert_openapi_parity(router: &Router, document: &str) -> Result<(), String> {
    let spec: serde_json::Value =
        serde_json::from_str(document).map_err(|err| format!("decode openapi: {err}"))?;
    let operations = [
        Operation {
            method: "POST",
            path: "/api/v1/moderations:check",
        },
        Operation {
            method: "POST",
            path: "/api/v1/moderation-tasks",
        },
        Operation {
            method: "GET",
            path: "/api/v1/moderation-tasks/{id}",
        },
        Operation {
            method: "POST",
            path: "/api/v1/moderation-batches",
        },
        Operation {
            method: "GET",
            path: "/api/v1/moderation-batches/{id}",
        },
        Operation {
            method: "GET",
            path: "/api/v1/moderation-batches/{id}/items",
        },
    ];
    let paths = spec
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "openapi missing paths".to_string())?;
    for op in &operations {
        let path_item = paths
            .get(op.path)
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| format!("openapi missing path {}", op.path))?;
        let operation = path_item
            .get(op.method.to_lowercase().as_str())
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| format!("openapi missing operation {} {}", op.method, op.path))?;
        let responses = operation
            .get("responses")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| format!("openapi missing responses for {} {}", op.method, op.path))?;
        for status in expected_statuses(op.method, op.path) {
            if !responses.contains_key(&status) {
                return Err(format!(
                    "openapi missing response {status} for {} {}",
                    op.method, op.path
                ));
            }
        }
    }
    for (path, methods) in paths {
        if !path.starts_with("/api/v1/") {
            continue;
        }
        if let Some(methods) = methods.as_object() {
            for method in methods.keys() {
                let method = method.to_uppercase();
                if !operations
                    .iter()
                    .any(|op| op.method == method && op.path == path)
                {
                    return Err(format!(
                        "openapi documents unimplemented public operation {method} {path}"
                    ));
                }
            }
        }
    }
    if !document.contains("\"Idempotency-Key\"") || !document.contains("\"Authorization\"") {
        return Err("openapi must declare auth and idempotency headers".to_string());
    }
    for op in &operations {
        let path = op.path.replace("{id}", "resource-id");
        let request = HttpRequest::builder()
            .method(op.method)
            .uri(path)
            .body(Body::empty())
            .map_err(|err| err.to_string())?;
        let response = router
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {});
        if response.status() == StatusCode::NOT_FOUND {
            return Err(format!(
                "handler missing public operation {} {}",
                op.method, op.path
            ));
        }
    }
    Ok(())
}
