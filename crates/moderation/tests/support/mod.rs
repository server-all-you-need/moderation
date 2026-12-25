#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use moderation::domain::{
    Decision, ModerationInput, ModerationProvider, ModerationResult, ProviderError, RiskLevel,
};
use moderation::limiter::{LimitOutcome, LimitReason, Limiter};
use moderation::webhook::{SecretResolver, WebhookHttpClient};
use moderation::worker::Publisher;

pub fn text_input(id: &str, text: &str) -> ModerationInput {
    ModerationInput {
        client_item_id: id.to_string(),
        content_type: "text".to_string(),
        policy: "text.general".to_string(),
        text: text.to_string(),
        image_url: String::new(),
    }
}

pub fn image_input(id: &str, url: &str) -> ModerationInput {
    ModerationInput {
        client_item_id: id.to_string(),
        content_type: "image".to_string(),
        policy: "image.general".to_string(),
        text: String::new(),
        image_url: url.to_string(),
    }
}

pub fn fake_result(client_item_id: &str, decision: Decision, risk: RiskLevel) -> ModerationResult {
    ModerationResult {
        client_item_id: client_item_id.to_string(),
        decision,
        risk_level: risk,
        provider_name: "fake".to_string(),
        provider_request_id: "req-1".to_string(),
        provider_data_id: String::new(),
        labels: Vec::new(),
    }
}

pub struct FakeProvider {
    pub calls: Mutex<usize>,
    pub errors: Mutex<VecDeque<ProviderError>>,
    pub results: Mutex<VecDeque<ModerationResult>>,
}

impl FakeProvider {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(0),
            errors: Mutex::new(VecDeque::new()),
            results: Mutex::new(VecDeque::new()),
        })
    }

    pub fn with_error(self: &Arc<Self>, err: ProviderError) {
        self.errors.lock().unwrap().push_back(err);
    }

    pub fn with_result(self: &Arc<Self>, result: ModerationResult) {
        self.results.lock().unwrap().push_back(result);
    }

    pub fn call_count(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

#[async_trait]
impl ModerationProvider for FakeProvider {
    async fn moderate(&self, input: ModerationInput) -> Result<ModerationResult, ProviderError> {
        *self.calls.lock().unwrap() += 1;
        if let Some(err) = self.errors.lock().unwrap().pop_front() {
            return Err(err);
        }
        if let Some(result) = self.results.lock().unwrap().pop_front() {
            return Ok(result);
        }
        Ok(ModerationResult {
            client_item_id: input.client_item_id.clone(),
            decision: Decision::Pass,
            risk_level: RiskLevel::Low,
            provider_name: "fake".to_string(),
            provider_request_id: "req-1".to_string(),
            provider_data_id: String::new(),
            labels: Vec::new(),
        })
    }

    fn name(&self) -> &str {
        "fake"
    }
}

#[derive(Default)]
pub struct FakeLimiter {
    pub caller_outcome: Mutex<Option<LimitOutcome>>,
    pub sync_outcome: Mutex<Option<LimitOutcome>>,
    pub async_outcome: Mutex<Option<LimitOutcome>>,
    pub caller_error: AtomicBool,
    pub sync_error: AtomicBool,
    pub async_error: AtomicBool,
    pub caller_calls: AtomicUsize,
    pub sync_calls: AtomicUsize,
    pub async_calls: AtomicUsize,
}

impl FakeLimiter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
}

#[async_trait]
impl Limiter for FakeLimiter {
    async fn acquire_caller(&self, _caller_id: &str) -> Result<LimitOutcome, String> {
        self.caller_calls.fetch_add(1, Ordering::SeqCst);
        if self.caller_error.load(Ordering::SeqCst) {
            return Err("redis down".to_string());
        }
        Ok((*self.caller_outcome.lock().unwrap()).unwrap_or_else(LimitOutcome::allowed))
    }

    async fn acquire_sync_provider(&self, _caller_id: &str) -> Result<LimitOutcome, String> {
        self.sync_calls.fetch_add(1, Ordering::SeqCst);
        if self.sync_error.load(Ordering::SeqCst) {
            return Err("redis down".to_string());
        }
        Ok((*self.sync_outcome.lock().unwrap()).unwrap_or_else(LimitOutcome::allowed))
    }

    async fn acquire_async_provider(&self) -> Result<LimitOutcome, String> {
        self.async_calls.fetch_add(1, Ordering::SeqCst);
        if self.async_error.load(Ordering::SeqCst) {
            return Err("redis down".to_string());
        }
        Ok((*self.async_outcome.lock().unwrap()).unwrap_or_else(LimitOutcome::allowed))
    }
}

pub fn denied(reason: LimitReason) -> LimitOutcome {
    LimitOutcome::denied(reason)
}

pub struct AllowAllLimiter;

#[async_trait]
impl Limiter for AllowAllLimiter {
    async fn acquire_caller(&self, _caller_id: &str) -> Result<LimitOutcome, String> {
        Ok(LimitOutcome::allowed())
    }
    async fn acquire_sync_provider(&self, _caller_id: &str) -> Result<LimitOutcome, String> {
        Ok(LimitOutcome::allowed())
    }
    async fn acquire_async_provider(&self) -> Result<LimitOutcome, String> {
        Ok(LimitOutcome::allowed())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedRecord {
    pub topic: String,
    pub key: String,
    pub value: Vec<u8>,
}

pub struct FakePublisher {
    pub records: Mutex<Vec<PublishedRecord>>,
    pub fail_next: AtomicBool,
}

impl FakePublisher {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            records: Mutex::new(Vec::new()),
            fail_next: AtomicBool::new(false),
        })
    }

    pub fn records(&self) -> Vec<PublishedRecord> {
        self.records.lock().unwrap().clone()
    }
}

#[async_trait]
impl Publisher for FakePublisher {
    async fn publish(&self, topic: &str, key: &str, value: Vec<u8>) -> Result<(), String> {
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err("broker unavailable".to_string());
        }
        self.records.lock().unwrap().push(PublishedRecord {
            topic: topic.to_string(),
            key: key.to_string(),
            value,
        });
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct WebhookCall {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct FakeWebhookHttp {
    pub status: AtomicUsize,
    pub error: Mutex<Option<String>>,
    pub calls: Mutex<Vec<WebhookCall>>,
}

impl FakeWebhookHttp {
    pub fn new(status: u16) -> Arc<Self> {
        Arc::new(Self {
            status: AtomicUsize::new(status as usize),
            error: Mutex::new(None),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub fn calls(&self) -> Vec<WebhookCall> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl WebhookHttpClient for FakeWebhookHttp {
    async fn do_webhook(
        &self,
        url: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<u16, String> {
        self.calls.lock().unwrap().push(WebhookCall {
            url: url.to_string(),
            headers,
            body,
        });
        if let Some(err) = self.error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(self.status.load(Ordering::SeqCst) as u16)
    }
}

pub struct StaticSecrets {
    map: HashMap<(String, String), String>,
}

impl StaticSecrets {
    pub fn new(entries: &[(&str, &str, &str)]) -> Arc<Self> {
        let mut map = HashMap::new();
        for (caller, url, secret) in entries {
            map.insert(
                (caller.to_string(), url.to_string()),
                secret.to_string(),
            );
        }
        Arc::new(Self { map })
    }
}

impl SecretResolver for StaticSecrets {
    fn webhook_secret(&self, caller_id: &str, destination_url: &str) -> Option<String> {
        self.map
            .get(&(caller_id.to_string(), destination_url.to_string()))
            .cloned()
    }
}
