use std::fs;

use platform_config::ModerationKafkaConfig;
use rdkafka::ClientConfig;

pub struct KafkaClientConfigs {
    pub base: ClientConfig,
    pub producer: ClientConfig,
    pub consumer: ClientConfig,
}

fn apply_common(cfg: &ModerationKafkaConfig, client: &mut ClientConfig) -> Result<(), String> {
    if cfg.brokers.is_empty() || cfg.brokers.iter().any(|broker| broker.trim().is_empty()) {
        return Err("kafka brokers are required".to_string());
    }
    if cfg.version.trim().is_empty() {
        return Err("kafka version is required".to_string());
    }
    if cfg.consumer_group_id.trim().is_empty() {
        return Err("kafka consumer_group_id is required".to_string());
    }
    client
        .set("bootstrap.servers", cfg.brokers.join(","))
        .set("client.id", "moderation");

    let protocol = match (cfg.enable_sasl, cfg.enable_tls) {
        (false, false) => "PLAINTEXT",
        (true, false) => "SASL_PLAINTEXT",
        (false, true) => "SSL",
        (true, true) => "SASL_SSL",
    };
    client.set("security.protocol", protocol);

    if cfg.enable_tls {
        if !cfg.tls_ca_file.is_empty() && fs::metadata(&cfg.tls_ca_file).is_err() {
            return Err(format!(
                "kafka tls_ca_file is not readable: {}",
                cfg.tls_ca_file
            ));
        }
        if cfg.tls_cert_file.is_empty() != cfg.tls_key_file.is_empty() {
            return Err(
                "kafka tls_cert_file and tls_key_file must be configured together".to_string(),
            );
        }
        if !cfg.tls_cert_file.is_empty() {
            if fs::metadata(&cfg.tls_cert_file).is_err() {
                return Err(format!(
                    "kafka tls_cert_file is not readable: {}",
                    cfg.tls_cert_file
                ));
            }
            if fs::metadata(&cfg.tls_key_file).is_err() {
                return Err(format!(
                    "kafka tls_key_file is not readable: {}",
                    cfg.tls_key_file
                ));
            }
            client
                .set("ssl.certificate.location", &cfg.tls_cert_file)
                .set("ssl.key.location", &cfg.tls_key_file);
        }
        if !cfg.tls_ca_file.is_empty() {
            client.set("ssl.ca.location", &cfg.tls_ca_file);
        }
        if cfg.tls_insecure_skip_verify {
            client
                .set("enable.ssl.certificate.verification", "false")
                .set("ssl.endpoint.identification.algorithm", "none");
        } else {
            client
                .set("enable.ssl.certificate.verification", "true")
                .set("ssl.endpoint.identification.algorithm", "https");
        }
    }

    if cfg.enable_sasl {
        if cfg.sasl_user.is_empty() || cfg.sasl_password.is_empty() {
            return Err(
                "kafka sasl_user and sasl_password are required when SASL is enabled".to_string(),
            );
        }
        let mechanism = match cfg.sasl_mechanism.trim().to_uppercase().as_str() {
            "" | "PLAIN" => "PLAIN",
            "SCRAM-SHA-256" | "SCRAM256" => "SCRAM-SHA-256",
            "SCRAM-SHA-512" | "SCRAM512" => "SCRAM-SHA-512",
            other => {
                return Err(format!("unsupported kafka sasl mechanism {other:?}"));
            }
        };
        client
            .set("sasl.mechanism", mechanism)
            .set("sasl.username", &cfg.sasl_user)
            .set("sasl.password", &cfg.sasl_password);
    }
    Ok(())
}

pub fn build_client_configs(cfg: &ModerationKafkaConfig) -> Result<KafkaClientConfigs, String> {
    let mut base = ClientConfig::new();
    apply_common(cfg, &mut base)?;

    let mut producer = base.clone();
    if !cfg.producer.return_successes || !cfg.producer.return_errors {
        return Err("kafka sync producer must return successes and errors".to_string());
    }
    match cfg.producer.required_acks.as_str() {
        "" | "wait_for_all" => {
            producer
                .set("acks", "all")
                .set("enable.idempotence", "true")
                .set("max.in.flight.requests.per.connection", "1");
        }
        "wait_for_local" => {
            producer.set("acks", "1");
        }
        "no_response" => {
            return Err(
                "kafka producer required_acks=no_response is not supported for sync publishing"
                    .to_string(),
            );
        }
        other => {
            return Err(format!("unsupported kafka producer required_acks {other:?}"));
        }
    }
    if cfg.producer.timeout_ms > 0 {
        let timeout = cfg.producer.timeout_ms.to_string();
        producer
            .set("request.timeout.ms", &timeout)
            .set("message.timeout.ms", &timeout);
    }
    if cfg.producer.max_message_bytes > 0 {
        producer.set(
            "message.max.bytes",
            cfg.producer.max_message_bytes.to_string(),
        );
    }

    let mut consumer = base.clone();
    consumer
        .set("group.id", &cfg.consumer_group_id)
        .set("allow.auto.create.topics", "false")
        .set(
            "enable.auto.commit",
            if cfg.consumer.offsets.auto_commit_enable {
                "true"
            } else {
                "false"
            },
        );
    if cfg.consumer.offsets.auto_commit_interval_ms > 0 {
        consumer.set(
            "auto.commit.interval.ms",
            cfg.consumer.offsets.auto_commit_interval_ms.to_string(),
        );
    }
    if cfg.consumer.session_timeout_ms > 0 {
        consumer.set(
            "session.timeout.ms",
            cfg.consumer.session_timeout_ms.to_string(),
        );
    }
    if cfg.consumer.heartbeat_interval_ms > 0 {
        consumer.set(
            "heartbeat.interval.ms",
            cfg.consumer.heartbeat_interval_ms.to_string(),
        );
    }
    let initial = cfg.consumer.effective_initial_offset();
    match initial.as_str() {
        "" | "earliest" => {
            consumer.set("auto.offset.reset", "earliest");
        }
        "latest" => {
            consumer.set("auto.offset.reset", "latest");
        }
        other => {
            return Err(format!("unsupported kafka consumer offset initial {other:?}"));
        }
    }

    Ok(KafkaClientConfigs {
        base,
        producer,
        consumer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform_config::moderation::ModerationKafkaConfig;

    fn base_kafka() -> ModerationKafkaConfig {
        let mut cfg = ModerationKafkaConfig {
            brokers: vec!["kafka:9094".to_string()],
            version: "2.8.1".to_string(),
            consumer_group_id: "moderation_worker_v1".to_string(),
            ..Default::default()
        };
        cfg.producer.return_successes = true;
        cfg.producer.return_errors = true;
        cfg.producer.required_acks = "wait_for_all".to_string();
        cfg.producer.timeout_ms = 5000;
        cfg.producer.max_message_bytes = 1048576;
        cfg.consumer.session_timeout_ms = 30000;
        cfg.consumer.heartbeat_interval_ms = 10000;
        cfg.consumer.offsets.auto_commit_enable = false;
        cfg.consumer.offsets.auto_commit_interval_ms = 5000;
        cfg.consumer.offsets.initial = "earliest".to_string();
        cfg
    }

    fn temp_file(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "moderation-kafka-{}-{name}",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&path, "dummy").unwrap();
        path
    }

    #[test]
    fn applies_security_producer_and_consumer_settings() {
        let ca = temp_file("ca.pem");
        let cert = temp_file("client.pem");
        let key = temp_file("client.key");
        let mut cfg = base_kafka();
        cfg.enable_sasl = true;
        cfg.sasl_user = "user".to_string();
        cfg.sasl_password = "password".to_string();
        cfg.sasl_mechanism = "SCRAM-SHA-256".to_string();
        cfg.enable_tls = true;
        cfg.tls_ca_file = ca.to_string_lossy().to_string();
        cfg.tls_cert_file = cert.to_string_lossy().to_string();
        cfg.tls_key_file = key.to_string_lossy().to_string();
        cfg.producer.required_acks = "wait_for_local".to_string();
        cfg.producer.timeout_ms = 7000;
        cfg.producer.max_message_bytes = 123456;
        cfg.consumer.offsets.initial = "latest".to_string();
        let configs = build_client_configs(&cfg).unwrap();
        let producer = &configs.producer;
        assert_eq!(producer.get("security.protocol"), Some("SASL_SSL"));
        assert_eq!(producer.get("sasl.mechanism"), Some("SCRAM-SHA-256"));
        assert_eq!(producer.get("sasl.username"), Some("user"));
        assert_eq!(producer.get("sasl.password"), Some("password"));
        assert_eq!(
            producer.get("enable.ssl.certificate.verification"),
            Some("true")
        );
        assert_eq!(producer.get("acks"), Some("1"));
        assert_eq!(producer.get("request.timeout.ms"), Some("7000"));
        assert_eq!(producer.get("message.timeout.ms"), Some("7000"));
        assert_eq!(producer.get("message.max.bytes"), Some("123456"));
        let consumer = &configs.consumer;
        assert_eq!(consumer.get("group.id"), Some("moderation_worker_v1"));
        assert_eq!(consumer.get("session.timeout.ms"), Some("30000"));
        assert_eq!(consumer.get("heartbeat.interval.ms"), Some("10000"));
        assert_eq!(consumer.get("auto.offset.reset"), Some("latest"));
        assert_eq!(consumer.get("enable.auto.commit"), Some("false"));
        assert_eq!(consumer.get("auto.commit.interval.ms"), Some("5000"));
        assert_eq!(consumer.get("allow.auto.create.topics"), Some("false"));
        assert_eq!(
            configs.base.get("bootstrap.servers"),
            Some("kafka:9094")
        );
        for path in [ca, cert, key] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn wait_for_all_uses_idempotent_producer_settings() {
        let configs = build_client_configs(&base_kafka()).unwrap();
        assert_eq!(configs.producer.get("security.protocol"), Some("PLAINTEXT"));
        assert_eq!(configs.producer.get("acks"), Some("all"));
        assert_eq!(configs.producer.get("enable.idempotence"), Some("true"));
        assert_eq!(
            configs.producer.get("max.in.flight.requests.per.connection"),
            Some("1")
        );
        assert_eq!(configs.consumer.get("auto.offset.reset"), Some("earliest"));
    }

    #[test]
    fn rejects_unsupported_mechanism_and_unsafe_settings() {
        let mut cfg = base_kafka();
        cfg.enable_sasl = true;
        cfg.sasl_user = "user".to_string();
        cfg.sasl_password = "password".to_string();
        cfg.sasl_mechanism = "OAUTHBEARER".to_string();
        assert!(build_client_configs(&cfg).is_err());

        let mut cfg = base_kafka();
        cfg.producer.required_acks = "no_response".to_string();
        assert!(build_client_configs(&cfg).is_err());

        let mut cfg = base_kafka();
        cfg.consumer.offsets.initial = "middle".to_string();
        assert!(build_client_configs(&cfg).is_err());

        let mut cfg = base_kafka();
        cfg.enable_tls = true;
        cfg.tls_cert_file = "/tmp/cert-not-paired".to_string();
        assert!(build_client_configs(&cfg).is_err());

        let mut cfg = base_kafka();
        cfg.producer.return_successes = false;
        assert!(build_client_configs(&cfg).is_err());
    }
}
