use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use moderation::aliyun::AliyunModerationClient;
use moderation::config::{load_config, resolve_config_path, WebhookSecrets};
use moderation::http::{router, AppState, ClientConfig};
use moderation::kafka_runtime::{
    wait_flag, KafkaCheck, KafkaLagReporter, KafkaRuntime, RdkafkaBackend,
};
use moderation::limiter::RedisLimiter;
use moderation::pg_store::PgStore;
use moderation::ready::{PostgresCheck, ReadyCheck, ReadyProbe, RedisCheck};
use moderation::store::{ApiClient, ModerationStore};
use moderation::webhook::{ReqwestWebhookClient, WebhookDispatcher};
use moderation::worker::{
    publish_dlq_outbox, publish_task_outbox, Worker, KAFKA_NOT_READY, TOPIC_MODERATION_TASKS_V1,
};
use platform_config::ModerationConfig;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

fn main() {
    let cli_config = match parse_cli() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };
    let path = resolve_config_path(cli_config.as_deref());
    let cfg = match load_config(&path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    init_tracing(&cfg.log.level, &cfg.log.encoding);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("initialize tokio runtime: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = runtime.block_on(run(cfg)) {
        tracing::error!(error = %err, "moderation service stopped");
        eprintln!("moderation service stopped: {err}");
        std::process::exit(1);
    }
}

fn parse_cli() -> Result<Option<String>, String> {
    let mut args = std::env::args().skip(1);
    let mut config = None;
    while let Some(arg) = args.next() {
        if let Some(value) = arg
            .strip_prefix("--config=")
            .or_else(|| arg.strip_prefix("-config="))
        {
            config = Some(value.to_string());
        } else if arg == "--config" || arg == "-config" {
            let value = args
                .next()
                .ok_or_else(|| "--config requires a path".to_string())?;
            config = Some(value);
        } else if arg == "--help" || arg == "-h" {
            println!("usage: moderation [--config path]");
            std::process::exit(0);
        } else {
            return Err(format!("unknown argument: {arg}"));
        }
    }
    Ok(config)
}

fn init_tracing(level: &str, encoding: &str) {
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    if encoding.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

fn timeout_ms(value: i64, fallback: Duration) -> Duration {
    if value <= 0 {
        fallback
    } else {
        Duration::from_millis(value as u64)
    }
}

fn normalize_addr(addr: &str) -> String {
    if let Some(port) = addr.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        addr.to_string()
    }
}

async fn run(cfg: ModerationConfig) -> Result<(), String> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&cfg.database.url)
        .await
        .map_err(|err| format!("connect postgres: {err}"))?;
    sqlx::query_scalar::<_, i32>("select 1")
        .fetch_one(&pool)
        .await
        .map_err(|err| format!("ping postgres: {err}"))?;
    let store = Arc::new(PgStore::new(pool.clone()));
    store
        .migrate()
        .await
        .map_err(|err| format!("apply migrations: {err}"))?;

    let limiter = Arc::new(
        RedisLimiter::connect(&cfg.redis)
            .await
            .map_err(|err| format!("connect redis: {err}"))?,
    );
    limiter
        .ping()
        .await
        .map_err(|err| format!("ping redis: {err}"))?;

    let aliyun_timeout = if cfg.aliyun_audit.timeout_ms > 0 {
        Some(Duration::from_millis(cfg.aliyun_audit.timeout_ms as u64))
    } else {
        None
    };
    let provider = Arc::new(
        AliyunModerationClient::new(
            cfg.aliyun_audit.access_key_id.clone(),
            cfg.aliyun_audit.access_key_secret.clone(),
            cfg.aliyun_audit.endpoint_or_default().to_string(),
            aliyun_timeout,
        )
        .map_err(|err| format!("create aliyun client: {err}"))?,
    );

    let kafka_backend = Arc::new(
        RdkafkaBackend::new(&cfg.kafka).map_err(|err| format!("kafka config: {err}"))?,
    );

    let mut clients = Vec::with_capacity(cfg.api_clients.len());
    for client in &cfg.api_clients {
        store
            .upsert_api_client(ApiClient {
                id: client.id.clone(),
                name: client.name.clone(),
                token_sha256: client.token_sha256.clone(),
                scopes: client.scopes.clone(),
                created_at: None,
                disabled_at: None,
            })
            .await
            .map_err(|err| format!("upsert api client {}: {err}", client.id))?;
        let mut webhooks = HashMap::new();
        for endpoint in &client.webhook_endpoints {
            store
                .register_webhook_endpoint(&client.id, &endpoint.url, &endpoint.secret_id)
                .await
                .map_err(|err| format!("register webhook endpoint: {err}"))?;
            webhooks.insert(endpoint.url.clone(), endpoint.secret_id.clone());
        }
        clients.push(ClientConfig {
            id: client.id.clone(),
            name: client.name.clone(),
            token_sha256: client.token_sha256.clone(),
            scopes: client.scopes.clone(),
            webhooks,
        });
    }

    let write_timeout = timeout_ms(cfg.server.write_timeout_ms, Duration::from_secs(10));
    let secrets = Arc::new(WebhookSecrets::from_config(&cfg));
    let webhook_http = Arc::new(
        ReqwestWebhookClient::new(write_timeout)
            .map_err(|err| format!("create webhook http client: {err}"))?,
    );
    let webhook_dispatcher = Arc::new(WebhookDispatcher::new(
        store.clone(),
        secrets,
        webhook_http,
    ));

    let worker = Arc::new(Worker::new(
        store.clone(),
        provider.clone(),
        limiter.clone(),
        Duration::from_secs(30),
    ));

    let (stop_tx, stop_rx) = watch::channel(false);
    let kafka_runtime = Arc::new(KafkaRuntime::new(kafka_backend, worker));
    kafka_runtime.start(stop_rx.clone());
    let publisher = kafka_runtime.publisher();
    let lag_reporter = Arc::new(KafkaLagReporter::new(
        kafka_runtime.clone(),
        cfg.kafka.consumer_group_id.clone(),
        TOPIC_MODERATION_TASKS_V1.to_string(),
    ));

    let ready: Arc<dyn ReadyCheck> = Arc::new(ReadyProbe::new(
        Duration::from_secs(1),
        vec![
            (
                "postgres",
                Arc::new(PostgresCheck::new(pool.clone())) as Arc<dyn ReadyCheck>,
            ),
            (
                "redis",
                Arc::new(RedisCheck::new(limiter.connection())) as Arc<dyn ReadyCheck>,
            ),
            (
                "kafka",
                Arc::new(KafkaCheck::new(kafka_runtime.clone())) as Arc<dyn ReadyCheck>,
            ),
        ],
    ));

    let state = Arc::new(AppState {
        store: store.clone(),
        provider: provider.clone(),
        limiter: limiter.clone(),
        lag: Some(lag_reporter),
        clients,
        admin_token_sha256: cfg.admin.token_sha256.clone(),
        ready,
    });
    let app = router(state);

    let mut background = tokio::task::JoinSet::new();
    {
        let store = store.clone();
        let publisher = publisher.clone();
        let rx = stop_rx.clone();
        background.spawn(async move {
            run_periodic(rx, Duration::from_millis(500), || {
                let store = store.clone();
                let publisher = publisher.clone();
                async move {
                    if let Err(err) =
                        publish_task_outbox(store.as_ref(), publisher.as_ref(), 100, Duration::from_secs(30)).await
                    {
                        if err != KAFKA_NOT_READY {
                            tracing::error!(error = %err, "publish task outbox failed");
                        }
                    }
                }
            })
            .await;
        });
    }
    {
        let store = store.clone();
        let rx = stop_rx.clone();
        background.spawn(async move {
            run_periodic(rx, Duration::from_secs(1), move || {
                let store = store.clone();
                async move {
                    if let Err(err) = store.requeue_due_retries(100).await {
                        tracing::error!(error = %err, "requeue moderation retry failed");
                    }
                }
            })
            .await;
        });
    }
    {
        let store = store.clone();
        let publisher = publisher.clone();
        let rx = stop_rx.clone();
        background.spawn(async move {
            run_periodic(rx, Duration::from_secs(1), move || {
                let store = store.clone();
                let publisher = publisher.clone();
                async move {
                    if let Err(err) = publish_dlq_outbox(
                        store.as_ref(),
                        publisher.as_ref(),
                        100,
                        Duration::from_secs(30),
                    )
                    .await
                    {
                        if err != KAFKA_NOT_READY {
                            tracing::error!(error = %err, "publish dlq outbox failed");
                        }
                    }
                }
            })
            .await;
        });
    }
    {
        let dispatcher = webhook_dispatcher.clone();
        let rx = stop_rx.clone();
        background.spawn(async move {
            run_periodic(rx, Duration::from_secs(1), move || {
                let dispatcher = dispatcher.clone();
                async move {
                    if let Err(err) = dispatcher.dispatch_due_webhooks(100).await {
                        tracing::error!(error = %err, "dispatch webhook failed");
                    }
                }
            })
            .await;
        });
    }
    {
        let store = store.clone();
        let rx = stop_rx.clone();
        background.spawn(async move {
            run_periodic(rx, Duration::from_secs(3600), move || {
                let store = store.clone();
                async move {
                    if let Err(err) = store
                        .cleanup_expired(Duration::from_secs(30 * 24 * 3600), 500)
                        .await
                    {
                        tracing::error!(error = %err, "cleanup expired moderation metadata failed");
                    }
                }
            })
            .await;
        });
    }

    let signal_tx = stop_tx.clone();
    let signal_task = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    let listener = tokio::net::TcpListener::bind(normalize_addr(&cfg.server.addr))
        .await
        .map_err(|err| format!("bind http listener {}: {err}", cfg.server.addr))?;
    tracing::info!(addr = %cfg.server.addr, "moderation HTTP service listening");
    let mut server_rx = stop_rx.clone();
    let (server_done_tx, mut server_done_rx) = tokio::sync::oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
        let result = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                wait_flag(&mut server_rx).await;
            })
            .await
            .map_err(|err| format!("serve moderation http: {err}"));
        let _ = server_done_tx.send(());
        result
    });

    let mut wait_rx = stop_rx.clone();
    let server_ended_early = tokio::select! {
        _ = wait_flag(&mut wait_rx) => false,
        _ = &mut server_done_rx => true,
    };
    if server_ended_early {
        let _ = stop_tx.send(true);
        drain_background(&mut background).await;
        signal_task.abort();
        kafka_runtime.shutdown().await;
        pool.close().await;
        let joined = server_handle
            .await
            .map_err(|err| format!("server task join failed: {err}"))?;
        return joined;
    }

    let graceful = tokio::time::timeout(Duration::from_secs(10), &mut server_done_rx).await;
    if graceful.is_err() {
        server_handle.abort();
    }
    let _ = server_handle.await;
    drain_background(&mut background).await;
    signal_task.abort();
    kafka_runtime.shutdown().await;
    pool.close().await;
    Ok(())
}

async fn drain_background(background: &mut tokio::task::JoinSet<()>) {
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = background.join_next().await {
            if let Err(err) = result {
                if !err.is_cancelled() {
                    tracing::error!(error = %err, "background task failed");
                }
            }
        }
    })
    .await;
    if drained.is_err() {
        background.abort_all();
    }
}

async fn run_periodic<F, Fut>(mut stop: watch::Receiver<bool>, interval: Duration, mut work: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    loop {
        tokio::select! {
            _ = wait_flag(&mut stop) => return,
            _ = tokio::time::sleep(interval) => {
                work().await;
            }
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
