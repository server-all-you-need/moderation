use std::time::Duration;

use async_trait::async_trait;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::{ConnectionAddr, ConnectionInfo, ProtocolVersion, RedisConnectionInfo};

use platform_config::ModerationRedisConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitReason {
    Allowed,
    Caller,
    Provider,
    Async,
    RedisFailure,
}

impl LimitReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allowed => "",
            Self::Caller => "caller",
            Self::Provider => "provider",
            Self::Async => "async",
            Self::RedisFailure => "redis_failure",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitOutcome {
    pub allowed: bool,
    pub reason: LimitReason,
}

impl LimitOutcome {
    pub fn allowed() -> Self {
        Self {
            allowed: true,
            reason: LimitReason::Allowed,
        }
    }

    pub fn denied(reason: LimitReason) -> Self {
        Self {
            allowed: false,
            reason,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RedisLimiterConfig {
    pub caller_per_second: i64,
    pub provider_per_second: i64,
    pub async_per_second: i64,
    pub window: Duration,
}

impl Default for RedisLimiterConfig {
    fn default() -> Self {
        Self {
            caller_per_second: 20,
            provider_per_second: 80,
            async_per_second: 60,
            window: Duration::from_secs(1),
        }
    }
}

#[async_trait]
pub trait Limiter: Send + Sync {
    async fn acquire_caller(&self, caller_id: &str) -> Result<LimitOutcome, String>;
    async fn acquire_sync_provider(&self, caller_id: &str) -> Result<LimitOutcome, String>;
    async fn acquire_async_provider(&self) -> Result<LimitOutcome, String>;
}

const ACQUIRE_LIMIT_SCRIPT: &str = r#"
for i = 1, #KEYS do
  local current = tonumber(redis.call("GET", KEYS[i]) or "0")
  local limit = tonumber(ARGV[(i - 1) * 2 + 1])
  if current >= limit then
    return i
  end
end
for i = 1, #KEYS do
  local next_value = redis.call("INCR", KEYS[i])
  if next_value == 1 then
    redis.call("PEXPIRE", KEYS[i], tonumber(ARGV[(i - 1) * 2 + 2]))
  end
end
return 0
"#;

struct LimitBucket {
    key: String,
    limit: i64,
    reason: LimitReason,
}

#[derive(Clone)]
pub struct RedisLimiter {
    conn: ConnectionManager,
    config: RedisLimiterConfig,
}

impl RedisLimiter {
    pub fn client_from_config(cfg: &ModerationRedisConfig) -> Result<redis::Client, String> {
        let (host, port) = match cfg.addr.rsplit_once(':') {
            Some((host, port)) => {
                let port = port
                    .parse::<u16>()
                    .map_err(|_| format!("invalid redis addr {:?}", cfg.addr))?;
                (host.to_string(), port)
            }
            None => (cfg.addr.clone(), 6379),
        };
        let connection_info = ConnectionInfo {
            addr: ConnectionAddr::Tcp(host, port),
            redis: RedisConnectionInfo {
                db: cfg.db,
                username: if cfg.username.is_empty() {
                    None
                } else {
                    Some(cfg.username.clone())
                },
                password: if cfg.password.is_empty() {
                    None
                } else {
                    Some(cfg.password.clone())
                },
                protocol: ProtocolVersion::default(),
            },
        };
        redis::Client::open(connection_info).map_err(|err| format!("redis client: {err}"))
    }

    pub async fn connect(cfg: &ModerationRedisConfig) -> Result<Self, String> {
        let client = Self::client_from_config(cfg)?;
        let manager_config = ConnectionManagerConfig::new()
            .set_number_of_retries(2)
            .set_connection_timeout(Duration::from_secs(2))
            .set_response_timeout(Duration::from_secs(2));
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            ConnectionManager::new_with_config(client, manager_config),
        )
        .await
        .map_err(|_| "connect redis: timed out".to_string())?
        .map_err(|err| format!("connect redis: {err}"))?;
        Ok(Self {
            conn,
            config: RedisLimiterConfig::default(),
        })
    }

    pub fn with_config(mut self, config: RedisLimiterConfig) -> Self {
        self.config = config;
        self
    }

    pub fn connection(&self) -> ConnectionManager {
        self.conn.clone()
    }

    pub async fn ping(&self) -> Result<(), String> {
        let mut conn = self.conn.clone();
        redis::cmd("PING")
            .query_async::<String>(&mut conn)
            .await
            .map(|_| ())
            .map_err(|err| format!("redis ping: {err}"))
    }

    pub async fn acquire_caller(&self, caller_id: &str) -> Result<LimitOutcome, String> {
        self.acquire(&[LimitBucket {
            key: format!("moderation:limit:caller:{caller_id}"),
            limit: self.config.caller_per_second,
            reason: LimitReason::Caller,
        }])
        .await
    }

    pub async fn acquire_provider(&self) -> Result<LimitOutcome, String> {
        self.acquire(&[LimitBucket {
            key: "moderation:limit:provider".to_string(),
            limit: self.config.provider_per_second,
            reason: LimitReason::Provider,
        }])
        .await
    }

    pub async fn acquire_async_provider(&self) -> Result<LimitOutcome, String> {
        self.acquire(&[
            LimitBucket {
                key: "moderation:limit:async".to_string(),
                limit: self.config.async_per_second,
                reason: LimitReason::Async,
            },
            LimitBucket {
                key: "moderation:limit:provider".to_string(),
                limit: self.config.provider_per_second,
                reason: LimitReason::Provider,
            },
        ])
        .await
    }

    pub async fn acquire_sync_provider(&self, caller_id: &str) -> Result<LimitOutcome, String> {
        self.acquire(&[
            LimitBucket {
                key: format!("moderation:limit:caller:{caller_id}"),
                limit: self.config.caller_per_second,
                reason: LimitReason::Caller,
            },
            LimitBucket {
                key: "moderation:limit:provider".to_string(),
                limit: self.config.provider_per_second,
                reason: LimitReason::Provider,
            },
        ])
        .await
    }

    async fn acquire(&self, buckets: &[LimitBucket]) -> Result<LimitOutcome, String> {
        let mut conn = self.conn.clone();
        let window_ms = self.config.window.as_millis() as i64;
        let script = redis::Script::new(ACQUIRE_LIMIT_SCRIPT);
        let mut invocation = script.prepare_invoke();
        for bucket in buckets {
            invocation.key(bucket.key.as_str());
            invocation.arg(bucket.limit).arg(window_ms);
        }
        let result: i64 = invocation
            .invoke_async(&mut conn)
            .await
            .map_err(|err| format!("rate limiter unavailable: {err}"))?;
        if result == 0 {
            return Ok(LimitOutcome::allowed());
        }
        let index = (result - 1) as usize;
        let reason = buckets
            .get(index)
            .map(|bucket| bucket.reason)
            .ok_or_else(|| format!("unexpected rate limiter script result {result}"))?;
        Ok(LimitOutcome::denied(reason))
    }
}

#[async_trait]
impl Limiter for RedisLimiter {
    async fn acquire_caller(&self, caller_id: &str) -> Result<LimitOutcome, String> {
        RedisLimiter::acquire_caller(self, caller_id).await
    }

    async fn acquire_sync_provider(&self, caller_id: &str) -> Result<LimitOutcome, String> {
        RedisLimiter::acquire_sync_provider(self, caller_id).await
    }

    async fn acquire_async_provider(&self) -> Result<LimitOutcome, String> {
        RedisLimiter::acquire_async_provider(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform_config::ModerationRedisConfig;

    #[test]
    fn limiter_uses_expected_redis_key_names_and_budgets() {
        let cfg = RedisLimiterConfig::default();
        assert_eq!(cfg.caller_per_second, 20);
        assert_eq!(cfg.provider_per_second, 80);
        assert_eq!(cfg.async_per_second, 60);
        assert_eq!(cfg.window, Duration::from_secs(1));
        assert!(ACQUIRE_LIMIT_SCRIPT.contains("redis.call(\"INCR\", KEYS[i])"));
        assert!(ACQUIRE_LIMIT_SCRIPT.contains("PEXPIRE"));
    }

    #[tokio::test]
    async fn redis_limiter_fails_closed_when_redis_is_unreachable() {
        let cfg = ModerationRedisConfig {
            addr: "127.0.0.1:1".to_string(),
            username: String::new(),
            password: String::new(),
            db: 0,
        };
        let result = RedisLimiter::connect(&cfg).await;
        assert!(result.is_err(), "connecting to a closed port must fail");
    }

    #[tokio::test]
    async fn redis_limiter_live_budgets() {
        let Ok(addr) = std::env::var("MODERATION_TEST_REDIS_ADDR") else {
            eprintln!("skipping live redis limiter test: MODERATION_TEST_REDIS_ADDR is not set");
            return;
        };
        let cfg = ModerationRedisConfig {
            addr,
            username: std::env::var("MODERATION_TEST_REDIS_USERNAME").unwrap_or_default(),
            password: std::env::var("MODERATION_TEST_REDIS_PASSWORD").unwrap_or_default(),
            db: 0,
        };
        let limiter = RedisLimiter::connect(&cfg)
            .await
            .expect("connect test redis")
            .with_config(RedisLimiterConfig {
                caller_per_second: 2,
                provider_per_second: 3,
                async_per_second: 2,
                window: Duration::from_secs(1),
            });
        let caller = format!("caller-test-{}", uuid::Uuid::new_v4());
        let provider_key = "moderation:limit:provider".to_string();
        let async_key = "moderation:limit:async".to_string();
        let mut conn = limiter.conn.clone();
        let _: i64 = redis::cmd("DEL")
            .arg(caller_key(&caller))
            .arg(&provider_key)
            .arg(&async_key)
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!(limiter.acquire_caller(&caller).await.unwrap().allowed);
        assert!(limiter.acquire_caller(&caller).await.unwrap().allowed);
        let denied = limiter.acquire_caller(&caller).await.unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.reason, LimitReason::Caller);
        assert!(limiter.acquire_async_provider().await.unwrap().allowed);
        assert!(limiter.acquire_async_provider().await.unwrap().allowed);
        let denied = limiter.acquire_async_provider().await.unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.reason, LimitReason::Async);
        let _: i64 = redis::cmd("DEL")
            .arg(caller_key(&caller))
            .arg(&provider_key)
            .arg(&async_key)
            .query_async(&mut conn)
            .await
            .unwrap();
    }

    fn caller_key(caller_id: &str) -> String {
        format!("moderation:limit:caller:{caller_id}")
    }
}
