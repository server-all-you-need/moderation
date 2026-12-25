use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use redis::aio::ConnectionManager;
use sqlx::PgPool;

#[async_trait]
pub trait ReadyCheck: Send + Sync {
    async fn check(&self) -> Result<(), String>;
}

pub struct ReadyProbe {
    checks: Vec<(&'static str, Arc<dyn ReadyCheck>)>,
    timeout: Duration,
}

impl ReadyProbe {
    pub fn new(
        timeout: Duration,
        checks: Vec<(&'static str, Arc<dyn ReadyCheck>)>,
    ) -> Self {
        Self { checks, timeout }
    }

    pub async fn check(&self) -> Result<(), String> {
        for (name, check) in &self.checks {
            match tokio::time::timeout(self.timeout, check.check()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::error!(
                        dependency = name,
                        error = %err,
                        "readyz dependency check failed"
                    );
                    return Err(format!("{name}: {err}"));
                }
                Err(_) => {
                    tracing::error!(
                        dependency = name,
                        "readyz dependency check timed out"
                    );
                    return Err(format!("{name}: timeout"));
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl ReadyCheck for ReadyProbe {
    async fn check(&self) -> Result<(), String> {
        ReadyProbe::check(self).await
    }
}

pub struct PostgresCheck {
    pool: PgPool,
}

impl PostgresCheck {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ReadyCheck for PostgresCheck {
    async fn check(&self) -> Result<(), String> {
        sqlx::query_scalar::<_, i32>("select 1")
            .fetch_one(&self.pool)
            .await
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

pub struct RedisCheck {
    conn: ConnectionManager,
}

impl RedisCheck {
    pub fn new(conn: ConnectionManager) -> Self {
        Self { conn }
    }
}

#[async_trait]
impl ReadyCheck for RedisCheck {
    async fn check(&self) -> Result<(), String> {
        let mut conn = self.conn.clone();
        redis::cmd("PING")
            .query_async::<String>(&mut conn)
            .await
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FnCheck<F>(F);

    #[async_trait]
    impl<F> ReadyCheck for FnCheck<F>
    where
        F: Fn() -> Result<(), String> + Send + Sync,
    {
        async fn check(&self) -> Result<(), String> {
            (self.0)()
        }
    }

    struct BlockingCheck;

    #[async_trait]
    impl ReadyCheck for BlockingCheck {
        async fn check(&self) -> Result<(), String> {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn ready_probe_caps_dependency_checks() {
        let probe = ReadyProbe::new(
            Duration::from_millis(50),
            vec![("postgres", Arc::new(BlockingCheck))],
        );
        let start = std::time::Instant::now();
        let err = probe.check().await.unwrap_err();
        assert!(err.contains("timeout"));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn ready_probe_stops_at_first_failing_dependency() {
        let redis_called = Arc::new(AtomicBool::new(false));
        let redis_called_clone = redis_called.clone();
        let probe = ReadyProbe::new(
            Duration::from_secs(1),
            vec![
                (
                    "postgres",
                    Arc::new(FnCheck(|| Err("postgres unavailable".to_string()))),
                ),
                (
                    "redis",
                    Arc::new(FnCheck(move || {
                        redis_called_clone.store(true, Ordering::SeqCst);
                        Ok(())
                    })),
                ),
            ],
        );
        let err = probe.check().await.unwrap_err();
        assert!(err.contains("postgres"));
        assert!(!redis_called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn ready_probe_passes_when_dependencies_are_healthy() {
        let probe = ReadyProbe::new(
            Duration::from_secs(1),
            vec![
                ("postgres", Arc::new(FnCheck(|| Ok(())))),
                ("redis", Arc::new(FnCheck(|| Ok(())))),
            ],
        );
        assert!(probe.check().await.is_ok());
    }
}
