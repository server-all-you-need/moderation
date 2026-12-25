use std::collections::HashMap;

use platform_config::moderation::parse_config;
use platform_config::ModerationConfig;

use crate::webhook::SecretResolver;

pub const DEFAULT_CONFIG_PATH: &str = "config.development.yaml";

pub fn resolve_config_path(cli: Option<&str>) -> String {
    if let Ok(runtime_path) = std::env::var("APP_CONFIG_PATH") {
        if !runtime_path.trim().is_empty() {
            return runtime_path;
        }
    }
    cli.filter(|value| !value.trim().is_empty())
        .unwrap_or(DEFAULT_CONFIG_PATH)
        .to_string()
}

pub fn load_config(path: &str) -> Result<ModerationConfig, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|err| format!("read config {path}: {err}"))?;
    parse_config_content(&content).map_err(|err| format!("load config {path}: {err}"))
}

pub fn parse_config_content(content: &str) -> Result<ModerationConfig, String> {
    let extracted = extract_config_yaml(content);
    parse_config(extracted.as_deref().unwrap_or(content)).map_err(|err| err.to_string())
}

/// Accepts either a raw `config.yaml` document or a Kubernetes Secret JSON
/// document whose `stringData["config.yaml"]` holds the runtime config.
fn extract_config_yaml(content: &str) -> Option<String> {
    if !content.trim_start().starts_with('{') {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(content).ok()?;
    let config_yaml = value
        .get("stringData")
        .and_then(|data| data.get("config.yaml"))
        .and_then(serde_json::Value::as_str)?;
    Some(config_yaml.to_string())
}

pub struct WebhookSecrets {
    by_destination: HashMap<(String, String), String>,
}

impl WebhookSecrets {
    pub fn from_config(config: &ModerationConfig) -> Self {
        let mut by_id: HashMap<(String, String), String> = HashMap::new();
        for secret in &config.webhook_secrets {
            if !secret.value.is_empty() {
                by_id.insert(
                    (secret.caller_id.clone(), secret.secret_id.clone()),
                    secret.value.clone(),
                );
            }
        }
        let mut by_destination = HashMap::new();
        for client in &config.api_clients {
            for endpoint in &client.webhook_endpoints {
                if let Some(value) = by_id.get(&(client.id.clone(), endpoint.secret_id.clone())) {
                    by_destination.insert(
                        (client.id.clone(), endpoint.url.clone()),
                        value.clone(),
                    );
                }
            }
        }
        Self { by_destination }
    }

    pub fn empty() -> Self {
        Self {
            by_destination: HashMap::new(),
        }
    }
}

impl SecretResolver for WebhookSecrets {
    fn webhook_secret(&self, caller_id: &str, destination_url: &str) -> Option<String> {
        self.by_destination
            .get(&(caller_id.to_string(), destination_url.to_string()))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform_config::moderation::ModerationConfig;

    fn valid_yaml() -> String {
        r#"
server:
  addr: ":8080"
database:
  url: "postgres://moderation:pass@postgres/moderation?sslmode=disable"
redis:
  addr: "redis:6379"
kafka:
  brokers: ["kafka:9092"]
  version: "2.8.1"
  consumer_group_id: "moderation-worker"
  producer:
    required_acks: "wait_for_all"
    timeout_ms: 5000
    return_successes: true
    return_errors: true
  consumer:
    offsets:
      auto_commit_enable: false
      initial: "earliest"
aliyun_audit:
  access_key_id: "ak"
  access_key_secret: "secret"
api_clients:
  - id: "client-a"
    name: "Client A"
    token_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    scopes: ["moderation:check", "moderation:submit", "moderation:read"]
    webhook_endpoints:
      - url: "https://hooks.example.com/moderation"
        secret_id: "hook-secret"
admin:
  token_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
webhook_secrets:
  - caller_id: "client-a"
    secret_id: "hook-secret"
    value: "top-secret"
log:
  level: "info"
  encoding: "json"
"#
        .to_string()
    }

    #[test]
    fn decodes_v2_config_with_defaults_and_rejects_legacy_field() {
        let cfg = parse_config_content(&valid_yaml()).expect("valid config");
        assert_eq!(cfg.server.addr, ":8080");
        assert_eq!(
            cfg.aliyun_audit.endpoint_or_default(),
            "green-cip.cn-shanghai.aliyuncs.com"
        );
        assert_eq!(cfg.api_clients.len(), 1);
        assert_eq!(
            cfg.api_clients[0].webhook_endpoints[0].secret_id,
            "hook-secret"
        );

        let legacy = valid_yaml().replace(
            "aliyun_audit:\n  access_key_id:",
            "aliyun_audit:\n  text_moderation_service: \"comment_detection\"\n  access_key_id:",
        );
        let err = parse_config_content(&legacy).unwrap_err();
        assert!(err.contains("text_moderation_service"), "err={err}");
    }

    #[test]
    fn accepts_kubernetes_secret_json_shape() {
        let secret = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "moderation-config"},
            "stringData": {"config.yaml": valid_yaml()}
        });
        let cfg = parse_config_content(&secret.to_string()).expect("secret config");
        assert_eq!(cfg.database.url, "postgres://moderation:pass@postgres/moderation?sslmode=disable");
    }

    #[test]
    fn webhook_secret_resolver_maps_same_caller_destination() {
        let cfg: ModerationConfig = parse_config_content(&valid_yaml()).unwrap();
        let secrets = WebhookSecrets::from_config(&cfg);
        assert_eq!(
            secrets.webhook_secret("client-a", "https://hooks.example.com/moderation"),
            Some("top-secret".to_string())
        );
        assert_eq!(
            secrets.webhook_secret("other", "https://hooks.example.com/moderation"),
            None
        );
    }


    #[test]
    fn checked_in_example_config_parses() {
        let content = include_str!("../../../config.development.yaml");
        let cfg = parse_config_content(content).expect("example config must parse");
        assert_eq!(cfg.server.addr, ":8080");
        assert_eq!(cfg.redis.addr, "localhost:6379");
        assert_eq!(cfg.kafka.brokers, vec!["localhost:9092".to_string()]);
        assert_eq!(
            cfg.aliyun_audit.endpoint_or_default(),
            "green-cip.cn-shanghai.aliyuncs.com"
        );
        assert_eq!(cfg.api_clients.len(), 1);
        assert_eq!(cfg.webhook_secrets.len(), 1);
        assert_eq!(cfg.log.encoding, "json");
    }

    #[test]
    fn empty_config_is_rejected() {
        assert!(parse_config_content("").is_err());
        assert!(parse_config_content("{}").is_err());
    }
}
