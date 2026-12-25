use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use platform_config::ModerationKafkaConfig;
use rdkafka::admin::{
    AdminClient, AdminOptions, NewPartitions, NewTopic, TopicReplication,
};
use rdkafka::config::{ClientConfig, FromClientConfig};
use rdkafka::consumer::{BaseConsumer, CommitMode, Consumer, StreamConsumer};
use rdkafka::error::RDKafkaErrorCode;
use rdkafka::producer::{FutureProducer, FutureRecord};
use rdkafka::topic_partition_list::Offset;
use rdkafka::Message;
use tokio::sync::watch;

use crate::kafka_config::{build_client_configs, KafkaClientConfigs};
use crate::ready::ReadyCheck;
use crate::worker::{
    ensure_moderation_topics, poison_dlq_value, Publisher, TaskConsumer, TopicAdmin, Worker,
    KAFKA_NOT_READY, POISON_DLQ_KEY, TOPIC_MODERATION_TASK_DLQ, TOPIC_MODERATION_TASKS_V1,
};
use crate::error::TaskConsumeError;

pub async fn wait_flag(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

fn is_stopped(rx: &watch::Receiver<bool>) -> bool {
    *rx.borrow()
}

fn next_backoff(current: Duration, max: Duration) -> Duration {
    let next = current.saturating_mul(2);
    if next > max {
        max
    } else {
        next
    }
}

async fn sleep_until_stop(
    duration: Duration,
    ext: &mut watch::Receiver<bool>,
    internal: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(duration) => true,
        _ = wait_flag(ext) => false,
        _ = wait_flag(internal) => false,
    }
}

#[async_trait]
pub trait KafkaSession: Send + Sync {
    async fn probe(&self) -> Result<(), String>;
    async fn consume(
        &self,
        worker: Arc<Worker>,
        poison: Arc<dyn Publisher>,
        stop: watch::Receiver<bool>,
    ) -> Result<(), String>;
    async fn publish(&self, topic: &str, key: &str, value: Vec<u8>) -> Result<(), String>;
    async fn consumer_lag(&self, group_id: &str, topic: &str) -> Result<i64, String>;
}

#[async_trait]
pub trait KafkaBackend: Send + Sync {
    async fn bootstrap(&self) -> Result<Arc<dyn KafkaSession>, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KafkaStatus {
    pub ready: bool,
    pub error: Option<String>,
}

struct RuntimeState {
    session: Option<Arc<dyn KafkaSession>>,
    ready_err: Option<String>,
}

pub struct KafkaRuntime {
    backend: Arc<dyn KafkaBackend>,
    worker: Arc<Worker>,
    state: Arc<Mutex<RuntimeState>>,
    initial_backoff: Duration,
    max_backoff: Duration,
    probe_interval: Duration,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    probe_failure_limit: usize,
}

impl KafkaRuntime {
    pub fn new(backend: Arc<dyn KafkaBackend>, worker: Arc<Worker>) -> Self {
        Self {
            backend,
            worker,
            state: Arc::new(Mutex::new(RuntimeState {
                session: None,
                ready_err: Some(KAFKA_NOT_READY.to_string()),
            })),
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            probe_interval: Duration::from_secs(15),
            shutdown_tx: Mutex::new(None),
            handle: Mutex::new(None),
            probe_failure_limit: 2,
        }
    }

    pub fn with_intervals(
        mut self,
        initial_backoff: Duration,
        max_backoff: Duration,
        probe_interval: Duration,
    ) -> Self {
        self.initial_backoff = initial_backoff;
        self.max_backoff = max_backoff.max(initial_backoff);
        self.probe_interval = probe_interval;
        self
    }

    pub fn status(&self) -> KafkaStatus {
        let state = self.lock_state();
        if state.session.is_none() {
            KafkaStatus {
                ready: false,
                error: Some(KAFKA_NOT_READY.to_string()),
            }
        } else {
            KafkaStatus {
                ready: state.ready_err.is_none(),
                error: state.ready_err.clone(),
            }
        }
    }

    pub fn ready(&self) -> Result<(), String> {
        let status = self.status();
        if status.ready {
            Ok(())
        } else {
            Err(status.error.unwrap_or_else(|| KAFKA_NOT_READY.to_string()))
        }
    }

    pub fn is_ready(&self) -> bool {
        self.status().ready
    }

    pub fn publisher(&self) -> Arc<dyn Publisher> {
        Arc::new(KafkaPublisher {
            state: self.state.clone(),
        })
    }

    pub async fn consumer_lag(&self, group_id: &str, topic: &str) -> Result<i64, String> {
        let session = {
            let state = self.lock_state();
            state.session.clone()
        };
        let Some(session) = session else {
            return Err(KAFKA_NOT_READY.to_string());
        };
        session.consumer_lag(group_id, topic).await
    }

    pub fn start(self: &Arc<Self>, ext_stop: watch::Receiver<bool>) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        *self.shutdown_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(shutdown_tx);
        let this = self.clone();
        let handle = tokio::spawn(async move {
            this.run(ext_stop, shutdown_rx).await;
        });
        *self.handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    pub async fn shutdown(&self) {
        if let Some(tx) = self
            .shutdown_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(true);
        }
        let handle = self
            .handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, RuntimeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_state(&self, session: Option<Arc<dyn KafkaSession>>, ready_err: Option<String>) {
        let mut state = self.lock_state();
        let ready = session.is_some();
        state.session = session;
        state.ready_err = if ready {
            ready_err
        } else {
            Some(KAFKA_NOT_READY.to_string())
        };
    }

    fn set_ready(&self, err: Option<String>) {
        let mut state = self.lock_state();
        if state.session.is_some() {
            state.ready_err = err;
        } else {
            state.ready_err = Some(KAFKA_NOT_READY.to_string());
        }
    }

    async fn run(
        self: Arc<Self>,
        mut ext_stop: watch::Receiver<bool>,
        mut internal_stop: watch::Receiver<bool>,
    ) {
        let mut backoff = self.initial_backoff;
        loop {
            if is_stopped(&ext_stop) || is_stopped(&internal_stop) {
                break;
            }
            let session = match self.backend.bootstrap().await {
                Ok(session) => session,
                Err(err) => {
                    self.set_state(None, Some(err.clone()));
                    tracing::error!(
                        error = %err,
                        retry_in_ms = backoff.as_millis() as u64,
                        "kafka bootstrap failed"
                    );
                    if !sleep_until_stop(backoff, &mut ext_stop, &mut internal_stop).await {
                        break;
                    }
                    backoff = next_backoff(backoff, self.max_backoff);
                    continue;
                }
            };
            if is_stopped(&ext_stop) || is_stopped(&internal_stop) {
                break;
            }
            self.set_state(Some(session.clone()), None);
            backoff = self.initial_backoff;
            let (cycle_tx, cycle_rx) = watch::channel(false);
            let probe_handle = tokio::spawn(self.clone().probe_loop(
                session.clone(),
                cycle_rx,
                cycle_tx.clone(),
            ));
            let mut cycle_select = cycle_tx.subscribe();
            let poison: Arc<dyn Publisher> = self.publisher();
            enum Outcome {
                Consume(Result<(), String>),
                Recycled,
                Stopped,
            }
            let outcome = tokio::select! {
                result = session.consume(self.worker.clone(), poison, cycle_tx.subscribe()) => Outcome::Consume(result),
                _ = wait_flag(&mut cycle_select) => Outcome::Recycled,
                _ = wait_flag(&mut ext_stop) => Outcome::Stopped,
                _ = wait_flag(&mut internal_stop) => Outcome::Stopped,
            };
            let _ = cycle_tx.send(true);
            let _ = probe_handle.await;
            drop(session);
            self.set_state(None, None);
            if is_stopped(&ext_stop) || is_stopped(&internal_stop) {
                break;
            }
            match &outcome {
                Outcome::Recycled => {
                    tracing::error!(
                        retry_in_ms = backoff.as_millis() as u64,
                        "kafka resources recycled after repeated probe failures"
                    );
                }
                Outcome::Consume(Ok(())) => {
                    tracing::error!(
                        retry_in_ms = backoff.as_millis() as u64,
                        "moderation task consumer stopped"
                    );
                }
                Outcome::Consume(Err(err)) => {
                    tracing::error!(
                        error = %err,
                        retry_in_ms = backoff.as_millis() as u64,
                        "moderation task consumer stopped"
                    );
                }
                Outcome::Stopped => break,
            }
            if !sleep_until_stop(backoff, &mut ext_stop, &mut internal_stop).await {
                break;
            }
            backoff = next_backoff(backoff, self.max_backoff);
        }
    }

    async fn probe_loop(
        self: Arc<Self>,
        session: Arc<dyn KafkaSession>,
        mut stop: watch::Receiver<bool>,
        recycle: watch::Sender<bool>,
    ) {
        let mut interval = tokio::time::interval(self.probe_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        let mut failures = 0usize;
        loop {
            tokio::select! {
                _ = wait_flag(&mut stop) => return,
                _ = interval.tick() => {
                    match session.probe().await {
                        Ok(()) => {
                            failures = 0;
                            self.set_ready(None);
                        }
                        Err(err) => {
                            failures += 1;
                            self.set_ready(Some(err.clone()));
                            tracing::error!(error = %err, consecutive_failures = failures, "kafka health probe failed");
                            if failures >= self.probe_failure_limit {
                                let _ = recycle.send(true);
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

pub struct KafkaPublisher {
    state: Arc<Mutex<RuntimeState>>,
}

#[async_trait]
impl Publisher for KafkaPublisher {
    async fn publish(&self, topic: &str, key: &str, value: Vec<u8>) -> Result<(), String> {
        let session = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.session.clone()
        };
        let Some(session) = session else {
            return Err(KAFKA_NOT_READY.to_string());
        };
        session.publish(topic, key, value).await
    }
}

#[async_trait]
pub trait LagReporter: Send + Sync {
    async fn consumer_lag(&self) -> Result<i64, String>;
}

pub struct KafkaLagReporter {
    runtime: Arc<KafkaRuntime>,
    group_id: String,
    topic: String,
}

impl KafkaLagReporter {
    pub fn new(runtime: Arc<KafkaRuntime>, group_id: String, topic: String) -> Self {
        Self {
            runtime,
            group_id,
            topic,
        }
    }
}

#[async_trait]
impl LagReporter for KafkaLagReporter {
    async fn consumer_lag(&self) -> Result<i64, String> {
        self.runtime
            .consumer_lag(&self.group_id, &self.topic)
            .await
    }
}

pub struct KafkaCheck {
    runtime: Arc<KafkaRuntime>,
}

impl KafkaCheck {
    pub fn new(runtime: Arc<KafkaRuntime>) -> Self {
        Self { runtime }
    }
}

#[async_trait]
impl ReadyCheck for KafkaCheck {
    async fn check(&self) -> Result<(), String> {
        self.runtime.ready()
    }
}

pub struct RdkafkaBackend {
    configs: KafkaClientConfigs,
}

impl RdkafkaBackend {
    pub fn new(cfg: &ModerationKafkaConfig) -> Result<Self, String> {
        Ok(Self {
            configs: build_client_configs(cfg)?,
        })
    }
}

struct RdkafkaSession {
    producer: FutureProducer,
    admin: Arc<AdminClient<rdkafka::client::DefaultClientContext>>,
    consumer: StreamConsumer,
    consumer_config: ClientConfig,
}

struct RdkafkaTopicAdmin {
    admin: Arc<AdminClient<rdkafka::client::DefaultClientContext>>,
}

#[async_trait]
impl TopicAdmin for RdkafkaTopicAdmin {
    async fn partitions(&self, topic: &str) -> Result<Option<i32>, String> {
        let admin = self.admin.clone();
        let topic_owned = topic.to_string();
        tokio::task::spawn_blocking(move || {
            let metadata = admin
                .inner()
                .fetch_metadata(Some(&topic_owned), Duration::from_secs(5))
                .map_err(|err| format!("describe topic {topic_owned}: {err}"))?;
            let Some(topic_meta) = metadata.topics().iter().find(|t| t.name() == topic_owned) else {
                return Ok(None);
            };
            if topic_meta.error().is_some() {
                return Ok(None);
            }
            Ok(Some(topic_meta.partitions().len() as i32))
        })
        .await
        .map_err(|err| format!("describe topic task: {err}"))?
    }

    async fn create_topic(&self, topic: &str, partitions: i32) -> Result<(), String> {
        let opts = AdminOptions::new()
            .request_timeout(Some(Duration::from_secs(5)))
            .operation_timeout(Some(Duration::from_secs(5)));
        let new_topic = NewTopic::new(topic, partitions, TopicReplication::Fixed(1));
        let results = self
            .admin
            .create_topics([&new_topic], &opts)
            .await
            .map_err(|err| format!("create topic {topic}: {err}"))?;
        for result in results {
            if let Err((name, code)) = result {
                if code != RDKafkaErrorCode::TopicAlreadyExists {
                    return Err(format!("create topic {name}: {code:?}"));
                }
            }
        }
        Ok(())
    }

    async fn increase_partitions(&self, topic: &str, partitions: i32) -> Result<(), String> {
        let opts = AdminOptions::new()
            .request_timeout(Some(Duration::from_secs(5)))
            .operation_timeout(Some(Duration::from_secs(5)));
        let new_partitions = NewPartitions::new(topic, partitions as usize);
        let results = self
            .admin
            .create_partitions([&new_partitions], &opts)
            .await
            .map_err(|err| format!("increase topic partitions {topic}: {err}"))?;
        for result in results {
            if let Err((name, code)) = result {
                if code != RDKafkaErrorCode::TopicAlreadyExists {
                    return Err(format!("increase topic partitions {name}: {code:?}"));
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl KafkaBackend for RdkafkaBackend {
    async fn bootstrap(&self) -> Result<Arc<dyn KafkaSession>, String> {
        let admin = Arc::new(
            AdminClient::from_config(&self.configs.base)
                .map_err(|err| format!("create kafka admin client: {err}"))?,
        );
        let topic_admin = RdkafkaTopicAdmin {
            admin: admin.clone(),
        };
        ensure_moderation_topics(&topic_admin).await?;
        let producer: FutureProducer = self
            .configs
            .producer
            .create()
            .map_err(|err| format!("create kafka producer: {err}"))?;
        let consumer: StreamConsumer = self
            .configs
            .consumer
            .create()
            .map_err(|err| format!("create kafka consumer: {err}"))?;
        consumer
            .subscribe(&[TOPIC_MODERATION_TASKS_V1])
            .map_err(|err| format!("subscribe moderation tasks topic: {err}"))?;
        Ok(Arc::new(RdkafkaSession {
            producer,
            admin,
            consumer,
            consumer_config: self.configs.consumer.clone(),
        }))
    }
}

#[async_trait]
impl KafkaSession for RdkafkaSession {
    async fn probe(&self) -> Result<(), String> {
        for topic in [TOPIC_MODERATION_TASKS_V1, TOPIC_MODERATION_TASK_DLQ] {
            let admin = self.admin.clone();
            let topic_owned = topic.to_string();
            let result = tokio::task::spawn_blocking(move || {
                let metadata = admin
                    .inner()
                    .fetch_metadata(Some(&topic_owned), Duration::from_secs(3))
                    .map_err(|err| format!("kafka metadata probe {topic_owned}: {err}"))?;
                let topic_meta = metadata
                    .topics()
                    .iter()
                    .find(|t| t.name() == topic_owned)
                    .ok_or_else(|| format!("kafka metadata probe: topic {topic_owned} missing"))?;
                if let Some(err) = topic_meta.error() {
                    return Err(format!(
                        "kafka metadata probe {topic_owned}: topic error {err:?}"
                    ));
                }
                Ok(())
            })
            .await
            .map_err(|err| format!("kafka metadata probe task: {err}"))?;
            result?;
        }
        Ok(())
    }

    async fn consume(
        &self,
        worker: Arc<Worker>,
        poison: Arc<dyn Publisher>,
        mut stop: watch::Receiver<bool>,
    ) -> Result<(), String> {
        let consumer = &self.consumer;
        let task_consumer = TaskConsumer::new(worker);
        let mut stream = Box::pin(consumer.stream());
        loop {
            tokio::select! {
                _ = wait_flag(&mut stop) => return Ok(()),
                message = stream.next() => {
                    match message {
                        None => return Err("task consumer stream ended".to_string()),
                        Some(Err(err)) => return Err(format!("task consumer error: {err}")),
                        Some(Ok(message)) => {
                            let payload = message.payload().unwrap_or_default();
                            match task_consumer.process_message(payload).await {
                                Ok(()) => {
                                    consumer
                                        .commit_message(&message, CommitMode::Sync)
                                        .map_err(|err| format!("commit moderation task event: {err}"))?;
                                }
                                Err(TaskConsumeError::InvalidEvent(reason)) => {
                                    tracing::warn!(reason = %reason, "invalid moderation task event routed to DLQ");
                                    poison
                                        .publish(TOPIC_MODERATION_TASK_DLQ, POISON_DLQ_KEY, poison_dlq_value())
                                        .await?;
                                    consumer
                                        .commit_message(&message, CommitMode::Sync)
                                        .map_err(|err| format!("commit invalid moderation task event: {err}"))?;
                                }
                                Err(TaskConsumeError::Processing(err)) => {
                                    return Err(format!("process moderation task event: {err}"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn publish(&self, topic: &str, key: &str, value: Vec<u8>) -> Result<(), String> {
        self.producer
            .send(
                FutureRecord::to(topic).key(key).payload(value.as_slice()),
                Duration::from_secs(5),
            )
            .await
            .map(|_| ())
            .map_err(|(err, _)| format!("publish kafka message: {err}"))
    }

    async fn consumer_lag(&self, group_id: &str, topic: &str) -> Result<i64, String> {
        let admin = self.admin.clone();
        let mut consumer_config = self.consumer_config.clone();
        consumer_config.set("group.id", group_id);
        let topic = topic.to_string();
        tokio::task::spawn_blocking(move || {
            let metadata = admin
                .inner()
                .fetch_metadata(Some(&topic), Duration::from_secs(3))
                .map_err(|err| format!("kafka lag metadata: {err}"))?;
            let topic_meta = metadata
                .topics()
                .iter()
                .find(|t| t.name() == topic)
                .ok_or_else(|| format!("kafka lag metadata: topic {topic} missing"))?;
            let partitions: Vec<i32> = topic_meta
                .partitions()
                .iter()
                .map(|partition| partition.id())
                .collect();
            let mut tpl = rdkafka::TopicPartitionList::new();
            for partition in &partitions {
                let _ = tpl.add_partition(&topic, *partition);
            }
            let consumer: BaseConsumer = consumer_config
                .create()
                .map_err(|err| format!("create kafka lag consumer: {err}"))?;
            let committed = consumer
                .committed_offsets(tpl, Duration::from_secs(3))
                .map_err(|err| format!("fetch committed offsets: {err}"))?;
            let mut committed_by_partition: HashMap<i32, i64> = HashMap::new();
            for element in committed.elements() {
                if let Offset::Offset(offset) = element.offset() {
                    if offset >= 0 {
                        committed_by_partition.insert(element.partition(), offset);
                    }
                }
            }
            let mut lag = 0i64;
            for partition in partitions {
                let (_low, high) = admin
                    .inner()
                    .fetch_watermarks(&topic, partition, Duration::from_secs(3))
                    .map_err(|err| format!("fetch watermarks: {err}"))?;
                let committed = committed_by_partition.get(&partition).copied().unwrap_or(0);
                if high > committed {
                    lag += high - committed;
                }
            }
            Ok(lag)
        })
        .await
        .map_err(|err| format!("kafka lag task: {err}"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ModerationInput, ModerationProvider, ModerationResult, ProviderError};
    use crate::limiter::{LimitOutcome, Limiter};
    use crate::memory_store::MemoryStore;
    use chrono::Utc;

    struct NoopProvider;

    #[async_trait]
    impl ModerationProvider for NoopProvider {
        async fn moderate(
            &self,
            _input: ModerationInput,
        ) -> Result<ModerationResult, ProviderError> {
            Ok(ModerationResult {
                client_item_id: "x".into(),
                decision: crate::domain::Decision::Pass,
                risk_level: crate::domain::RiskLevel::Low,
                provider_name: "noop".into(),
                provider_request_id: String::new(),
                provider_data_id: String::new(),
                labels: Vec::new(),
            })
        }
        fn name(&self) -> &str {
            "noop"
        }
    }

    struct AllowLimiter;

    #[async_trait]
    impl Limiter for AllowLimiter {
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

    fn test_worker() -> Arc<Worker> {
        Arc::new(Worker::with_default_claim(
            Arc::new(MemoryStore::new(Utc::now())),
            Arc::new(NoopProvider),
            Arc::new(AllowLimiter),
        ))
    }

    #[derive(Clone, Copy)]
    enum ConsumeBehavior {
        WaitForStop,
        StopImmediately,
    }

    struct FakeState {
        remaining_bootstrap_failures: Mutex<usize>,
        bootstrap_attempts: Mutex<usize>,
        consume_starts: Mutex<usize>,
        probe_calls: Mutex<usize>,
        consume_behavior: ConsumeBehavior,
        probe_fail_from: Option<usize>,
        probe_always_fail: bool,
    }

    struct FakeSession {
        state: Arc<FakeState>,
    }

    #[async_trait]
    impl KafkaSession for FakeSession {
        async fn probe(&self) -> Result<(), String> {
            let mut calls = self.state.probe_calls.lock().unwrap();
            *calls += 1;
            if self.state.probe_always_fail {
                return Err("write tcp: broken pipe".to_string());
            }
            if let Some(threshold) = self.state.probe_fail_from {
                if *calls >= threshold {
                    return Err("topic metadata unavailable".to_string());
                }
            }
            Ok(())
        }

        async fn consume(
            &self,
            _worker: Arc<Worker>,
            _poison: Arc<dyn Publisher>,
            mut stop: watch::Receiver<bool>,
        ) -> Result<(), String> {
            *self.state.consume_starts.lock().unwrap() += 1;
            match self.state.consume_behavior {
                ConsumeBehavior::StopImmediately => Err("consumer stopped".to_string()),
                ConsumeBehavior::WaitForStop => {
                    wait_flag(&mut stop).await;
                    Ok(())
                }
            }
        }

        async fn publish(&self, _topic: &str, _key: &str, _value: Vec<u8>) -> Result<(), String> {
            Ok(())
        }

        async fn consumer_lag(&self, _group_id: &str, _topic: &str) -> Result<i64, String> {
            Ok(0)
        }
    }

    fn default_state() -> FakeState {
        FakeState {
            remaining_bootstrap_failures: Mutex::new(0),
            bootstrap_attempts: Mutex::new(0),
            consume_starts: Mutex::new(0),
            probe_calls: Mutex::new(0),
            consume_behavior: ConsumeBehavior::WaitForStop,
            probe_fail_from: None,
            probe_always_fail: false,
        }
    }

    async fn wait_until<F: Fn() -> bool>(timeout: Duration, condition: F) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        false
    }

    fn started_runtime(
        backend: Arc<dyn KafkaBackend>,
        intervals: (Duration, Duration, Duration),
    ) -> (Arc<KafkaRuntime>, watch::Sender<bool>) {
        let runtime = Arc::new(
            KafkaRuntime::new(backend, test_worker()).with_intervals(intervals.0, intervals.1, intervals.2),
        );
        let (stop_tx, stop_rx) = watch::channel(false);
        runtime.start(stop_rx);
        (runtime, stop_tx)
    }

    #[tokio::test]
    async fn retries_bootstrap_until_ready() {
        let fake = FakeState {
            remaining_bootstrap_failures: Mutex::new(2),
            ..default_state()
        };
        let state_arc = Arc::new(fake);
        struct SharedBackend(Arc<FakeState>);
        #[async_trait]
        impl KafkaBackend for SharedBackend {
            async fn bootstrap(&self) -> Result<Arc<dyn KafkaSession>, String> {
                *self.0.bootstrap_attempts.lock().unwrap() += 1;
                let mut remaining = self.0.remaining_bootstrap_failures.lock().unwrap();
                if *remaining > 0 {
                    *remaining -= 1;
                    return Err("kafka unavailable".to_string());
                }
                Ok(Arc::new(FakeSession {
                    state: self.0.clone(),
                }))
            }
        }
        let backend: Arc<dyn KafkaBackend> = Arc::new(SharedBackend(state_arc.clone()));
        let (runtime, stop) = started_runtime(
            backend,
            (
                Duration::from_millis(2),
                Duration::from_millis(10),
                Duration::from_millis(50),
            ),
        );
        assert!(
            wait_until(Duration::from_secs(2), || runtime.is_ready()).await,
            "runtime did not become ready"
        );
        assert_eq!(*state_arc.bootstrap_attempts.lock().unwrap(), 3);
        let _ = stop.send(true);
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn marks_not_ready_when_consumer_stops_and_retries() {
        let fake = FakeState {
            consume_behavior: ConsumeBehavior::StopImmediately,
            ..default_state()
        };
        let state = Arc::new(fake);
        struct SharedBackend(Arc<FakeState>);
        #[async_trait]
        impl KafkaBackend for SharedBackend {
            async fn bootstrap(&self) -> Result<Arc<dyn KafkaSession>, String> {
                *self.0.bootstrap_attempts.lock().unwrap() += 1;
                Ok(Arc::new(FakeSession {
                    state: self.0.clone(),
                }))
            }
        }
        let backend: Arc<dyn KafkaBackend> = Arc::new(SharedBackend(state.clone()));
        let (runtime, stop) = started_runtime(
            backend,
            (
                Duration::from_millis(15),
                Duration::from_millis(15),
                Duration::from_secs(60),
            ),
        );
        assert!(
            wait_until(Duration::from_secs(2), || {
                *state.bootstrap_attempts.lock().unwrap() >= 2 && !runtime.is_ready()
            })
            .await,
            "runtime should retry after consumer stop and stay not ready"
        );
        let _ = stop.send(true);
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn probe_failure_clears_readiness() {
        let fake = FakeState {
            probe_fail_from: Some(2),
            ..default_state()
        };
        let state = Arc::new(fake);
        struct SharedBackend(Arc<FakeState>);
        #[async_trait]
        impl KafkaBackend for SharedBackend {
            async fn bootstrap(&self) -> Result<Arc<dyn KafkaSession>, String> {
                *self.0.bootstrap_attempts.lock().unwrap() += 1;
                Ok(Arc::new(FakeSession {
                    state: self.0.clone(),
                }))
            }
        }
        let backend: Arc<dyn KafkaBackend> = Arc::new(SharedBackend(state.clone()));
        let (runtime, stop) = started_runtime(
            backend,
            (
                Duration::from_millis(2),
                Duration::from_millis(10),
                Duration::from_millis(5),
            ),
        );
        assert!(
            wait_until(Duration::from_secs(2), || {
                runtime.ready().is_err() && *state.probe_calls.lock().unwrap() >= 2
            })
            .await,
            "probe failure should clear readiness"
        );
        let _ = stop.send(true);
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn recycles_resources_when_probe_keeps_failing() {
        let fake = FakeState {
            probe_always_fail: true,
            ..default_state()
        };
        let state = Arc::new(fake);
        struct SharedBackend(Arc<FakeState>);
        #[async_trait]
        impl KafkaBackend for SharedBackend {
            async fn bootstrap(&self) -> Result<Arc<dyn KafkaSession>, String> {
                *self.0.bootstrap_attempts.lock().unwrap() += 1;
                Ok(Arc::new(FakeSession {
                    state: self.0.clone(),
                }))
            }
        }
        let backend: Arc<dyn KafkaBackend> = Arc::new(SharedBackend(state.clone()));
        let (runtime, stop) = started_runtime(
            backend,
            (
                Duration::from_millis(5),
                Duration::from_millis(10),
                Duration::from_millis(5),
            ),
        );
        assert!(
            wait_until(Duration::from_secs(2), || {
                *state.bootstrap_attempts.lock().unwrap() >= 2
                    && *state.consume_starts.lock().unwrap() >= 2
            })
            .await,
            "repeated probe failures should recycle kafka resources"
        );
        let _ = stop.send(true);
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn stops_after_context_cancel_and_publisher_is_not_ready_without_bootstrap() {
        let fake = FakeState {
            remaining_bootstrap_failures: Mutex::new(usize::MAX),
            ..default_state()
        };
        let state = Arc::new(fake);
        struct SharedBackend(Arc<FakeState>);
        #[async_trait]
        impl KafkaBackend for SharedBackend {
            async fn bootstrap(&self) -> Result<Arc<dyn KafkaSession>, String> {
                *self.0.bootstrap_attempts.lock().unwrap() += 1;
                let mut remaining = self.0.remaining_bootstrap_failures.lock().unwrap();
                if *remaining > 0 {
                    *remaining -= 1;
                    return Err("kafka unavailable".to_string());
                }
                Ok(Arc::new(FakeSession {
                    state: self.0.clone(),
                }))
            }
        }
        let backend: Arc<dyn KafkaBackend> = Arc::new(SharedBackend(state.clone()));
        let runtime = Arc::new(
            KafkaRuntime::new(backend, test_worker()).with_intervals(
                Duration::from_millis(5),
                Duration::from_millis(5),
                Duration::from_secs(60),
            ),
        );
        let publisher = runtime.publisher();
        assert_eq!(
            publisher.publish("topic", "key", b"value".to_vec()).await,
            Err(KAFKA_NOT_READY.to_string())
        );
        let (stop_tx, stop_rx) = watch::channel(false);
        runtime.start(stop_rx);
        assert!(
            wait_until(Duration::from_secs(2), || {
                *state.bootstrap_attempts.lock().unwrap() > 0
            })
            .await
        );
        let _ = stop_tx.send(true);
        runtime.shutdown().await;
        let settled = *state.bootstrap_attempts.lock().unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(*state.bootstrap_attempts.lock().unwrap(), settled);
        assert!(runtime.ready().is_err());
    }
}
