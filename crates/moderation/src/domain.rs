use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const CONTENT_TYPE_TEXT: &str = "text";
pub const CONTENT_TYPE_IMAGE: &str = "image";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Pass,
    Review,
    Block,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Review => "review",
            Self::Block => "block",
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    None,
    Low,
    Medium,
    High,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Policy {
    TextComment,
    TextNickname,
    TextGeneral,
    ImageComment,
    ImageAvatar,
    ImageGeneral,
}

impl Policy {
    pub const ALL: [Policy; 6] = [
        Policy::TextComment,
        Policy::TextNickname,
        Policy::TextGeneral,
        Policy::ImageComment,
        Policy::ImageAvatar,
        Policy::ImageGeneral,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "text.comment" => Some(Self::TextComment),
            "text.nickname" => Some(Self::TextNickname),
            "text.general" => Some(Self::TextGeneral),
            "image.comment" => Some(Self::ImageComment),
            "image.avatar" => Some(Self::ImageAvatar),
            "image.general" => Some(Self::ImageGeneral),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TextComment => "text.comment",
            Self::TextNickname => "text.nickname",
            Self::TextGeneral => "text.general",
            Self::ImageComment => "image.comment",
            Self::ImageAvatar => "image.avatar",
            Self::ImageGeneral => "image.general",
        }
    }

    pub fn spec(self) -> PolicySpec {
        match self {
            Self::TextComment => PolicySpec {
                content_type: CONTENT_TYPE_TEXT,
                provider_service: "comment_detection_pro",
                max_text_code_points: Some(600),
            },
            Self::TextNickname => PolicySpec {
                content_type: CONTENT_TYPE_TEXT,
                provider_service: "nickname_detection_pro",
                max_text_code_points: Some(600),
            },
            Self::TextGeneral => PolicySpec {
                content_type: CONTENT_TYPE_TEXT,
                provider_service: "ugc_moderation_byllm",
                max_text_code_points: Some(2000),
            },
            Self::ImageComment => PolicySpec {
                content_type: CONTENT_TYPE_IMAGE,
                provider_service: "postImageCheck",
                max_text_code_points: None,
            },
            Self::ImageAvatar => PolicySpec {
                content_type: CONTENT_TYPE_IMAGE,
                provider_service: "profilePhotoCheck",
                max_text_code_points: None,
            },
            Self::ImageGeneral => PolicySpec {
                content_type: CONTENT_TYPE_IMAGE,
                provider_service: "baselineCheck_pro",
                max_text_code_points: None,
            },
        }
    }
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicySpec {
    pub content_type: &'static str,
    pub provider_service: &'static str,
    pub max_text_code_points: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModerationInput {
    pub client_item_id: String,
    pub content_type: String,
    pub policy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image_url: String,
}

impl ModerationInput {
    pub fn validate(&self) -> Result<(), String> {
        validate_client_item_id(&self.client_item_id)?;
        let policy = Policy::parse(&self.policy)
            .ok_or_else(|| format!("unknown policy {:?}", self.policy))?;
        if self.content_type != CONTENT_TYPE_TEXT && self.content_type != CONTENT_TYPE_IMAGE {
            return Err(format!(
                "unsupported content_type {:?}",
                self.content_type
            ));
        }
        let spec = policy.spec();
        if spec.content_type != self.content_type {
            return Err(format!(
                "policy {:?} does not match content_type {:?}",
                self.policy, self.content_type
            ));
        }

        let has_text = !self.text.is_empty();
        let has_image_url = !self.image_url.is_empty();
        if has_text == has_image_url {
            return Err("exactly one of text or image_url is required".to_string());
        }

        match self.content_type.as_str() {
            CONTENT_TYPE_TEXT => {
                if !has_text {
                    return Err("text content requires text".to_string());
                }
                if let Some(limit) = spec.max_text_code_points {
                    if self.text.chars().count() > limit {
                        return Err(format!("text exceeds {limit} Unicode code points"));
                    }
                }
            }
            CONTENT_TYPE_IMAGE => {
                if !has_image_url {
                    return Err("image content requires image_url".to_string());
                }
                validate_public_https_image_url(&self.image_url)?;
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn validate_client_item_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err("client_item_id must be 1-64 characters".to_string());
    }
    for byte in id.bytes() {
        let valid = byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'_' || byte == b'-';
        if !valid {
            return Err("client_item_id contains invalid character".to_string());
        }
    }
    Ok(())
}

pub fn validate_public_https_image_url(raw: &str) -> Result<(), String> {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err("invalid image_url: missing scheme".to_string());
    };
    if scheme != "https" {
        return Err("image_url must use https".to_string());
    }
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("image_url must have a hostname".to_string());
    }
    if authority.contains('@') {
        return Err("image_url must not contain userinfo".to_string());
    }

    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((host, remainder)) = inner.split_once(']') else {
            return Err("invalid image_url: invalid IPv6 host".to_string());
        };
        let port = parse_explicit_port(remainder)?;
        (host.to_string(), port)
    } else if authority.matches(':').count() > 1 {
        return Err("image_url has invalid explicit port".to_string());
    } else if let Some((host, port_str)) = authority.split_once(':') {
        if port_str.is_empty() {
            return Err("image_url has invalid explicit port".to_string());
        }
        validate_port_digits(port_str)?;
        (host.to_string(), Some(port_str.to_string()))
    } else {
        (authority.to_string(), None)
    };

    if host.is_empty() {
        return Err("image_url must have a hostname".to_string());
    }
    if let Some(port) = port {
        if port != "443" {
            return Err("image_url must not use non-443 explicit port".to_string());
        }
    }

    let normalized_host = host.to_lowercase();
    let normalized_host = normalized_host.strip_suffix('.').unwrap_or(&normalized_host);
    if normalized_host.is_empty() {
        return Err("image_url must have a hostname".to_string());
    }
    if is_ip_literal(normalized_host) {
        return Err("image_url hostname must not be an IP literal".to_string());
    }
    if normalized_host == "localhost"
        || normalized_host.ends_with(".local")
        || normalized_host.ends_with(".internal")
    {
        return Err("image_url hostname must be public".to_string());
    }
    if !is_dns_hostname(normalized_host) {
        return Err("image_url must have a DNS hostname".to_string());
    }
    Ok(())
}

fn parse_explicit_port(remainder: &str) -> Result<Option<String>, String> {
    if remainder.is_empty() {
        return Ok(None);
    }
    let Some(port_str) = remainder.strip_prefix(':') else {
        return Err("invalid image_url: invalid host".to_string());
    };
    if port_str.is_empty() {
        return Err("image_url has invalid explicit port".to_string());
    }
    validate_port_digits(port_str)?;
    Ok(Some(port_str.to_string()))
}

fn validate_port_digits(raw: &str) -> Result<(), String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid image_url: invalid port".to_string());
    }
    Ok(())
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || host.parse::<Ipv4Addr>().is_ok()
        || host.parse::<Ipv6Addr>().is_ok()
}

fn is_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        for byte in label.bytes() {
            if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-') {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LabelEntry {
    #[serde(default)]
    pub label: String,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_words: Vec<String>,
}

fn is_zero_f64(value: &f64) -> bool {
    *value == 0.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModerationResult {
    pub client_item_id: String,
    pub decision: Decision,
    pub risk_level: RiskLevel,
    pub provider_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider_request_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider_data_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<LabelEntry>,
}

pub const ERROR_CODE_INVALID_INPUT: &str = "invalid_input";
pub const ERROR_CODE_PROVIDER_RESPONSE: &str = "provider_response";
pub const ERROR_CODE_AUTHENTICATION: &str = "authentication";
pub const ERROR_CODE_PERMISSION: &str = "permission";
pub const ERROR_CODE_INVALID_REQUEST: &str = "invalid_request";
pub const ERROR_CODE_TIMEOUT: &str = "timeout";
pub const ERROR_CODE_NETWORK: &str = "network";
pub const ERROR_CODE_THROTTLED: &str = "throttled";
pub const ERROR_CODE_PROVIDER_TEMPORARY: &str = "provider_temporary";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    pub code: String,
    pub retryable: bool,
    pub message: String,
}

impl ProviderError {
    pub fn new(code: impl Into<String>, retryable: bool, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            retryable,
            message: message.into(),
        }
    }

    pub fn permanent(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, false, message)
    }

    pub fn retryable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, true, message)
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.message.is_empty() {
            f.write_str(&self.message)
        } else {
            f.write_str(&self.code)
        }
    }
}

impl std::error::Error for ProviderError {}

pub fn normalize_risk_level(raw: &str) -> Result<(RiskLevel, Decision), ProviderError> {
    match raw.trim().to_lowercase().as_str() {
        "none" => Ok((RiskLevel::None, Decision::Pass)),
        "low" => Ok((RiskLevel::Low, Decision::Pass)),
        "medium" => Ok((RiskLevel::Medium, Decision::Review)),
        "high" => Ok((RiskLevel::High, Decision::Block)),
        _ => Err(ProviderError::permanent(
            ERROR_CODE_PROVIDER_RESPONSE,
            "unknown or missing provider risk level",
        )),
    }
}

#[async_trait::async_trait]
pub trait ModerationProvider: Send + Sync {
    async fn moderate(&self, input: ModerationInput) -> Result<ModerationResult, ProviderError>;
    fn name(&self) -> &str;
}

/// Canonical request shape used for idempotency payload hashing. Whitespace and
/// field order in the original JSON never affect the digest.
#[derive(Debug, Clone, Serialize)]
pub struct CanonicalTaskRequest<'a> {
    pub client_item_id: &'a str,
    pub content_type: &'a str,
    pub policy: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub text: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub image_url: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub webhook_url: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CanonicalBatchItem<'a> {
    pub client_item_id: &'a str,
    pub content_type: &'a str,
    pub policy: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub text: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub image_url: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CanonicalBatchRequest<'a> {
    pub items: Vec<CanonicalBatchItem<'a>>,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub webhook_url: &'a str,
}

pub fn canonical_task_hash(req: &CanonicalTaskRequest<'_>) -> String {
    canonical_json_hash(req)
}

pub fn canonical_batch_hash(req: &CanonicalBatchRequest<'_>) -> String {
    canonical_json_hash(req)
}

fn canonical_json_hash<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_input(id: &str, policy: &str, text: &str) -> ModerationInput {
        ModerationInput {
            client_item_id: id.to_string(),
            content_type: CONTENT_TYPE_TEXT.to_string(),
            policy: policy.to_string(),
            text: text.to_string(),
            image_url: String::new(),
        }
    }

    fn image_input(id: &str, policy: &str, url: &str) -> ModerationInput {
        ModerationInput {
            client_item_id: id.to_string(),
            content_type: CONTENT_TYPE_IMAGE.to_string(),
            policy: policy.to_string(),
            text: String::new(),
            image_url: url.to_string(),
        }
    }

    #[test]
    fn policy_specs_use_required_provider_services_and_text_limits() {
        let cases = [
            (Policy::TextComment, "text", "comment_detection_pro", Some(600)),
            (Policy::TextNickname, "text", "nickname_detection_pro", Some(600)),
            (Policy::TextGeneral, "text", "ugc_moderation_byllm", Some(2000)),
            (Policy::ImageComment, "image", "postImageCheck", None),
            (Policy::ImageAvatar, "image", "profilePhotoCheck", None),
            (Policy::ImageGeneral, "image", "baselineCheck_pro", None),
        ];
        for (policy, content_type, service, limit) in cases {
            let spec = policy.spec();
            assert_eq!(spec.content_type, content_type, "policy {policy}");
            assert_eq!(spec.provider_service, service, "policy {policy}");
            assert_eq!(spec.max_text_code_points, limit, "policy {policy}");
            assert_eq!(Policy::parse(policy.as_str()), Some(policy));
        }
    }

    #[test]
    fn moderation_input_validation_rejects_invalid_content_combinations() {
        let cases = vec![
            ModerationInput {
                image_url: "https://cdn.example.com/a.png".into(),
                ..text_input("post.1", "text.comment", "hello")
            },
            text_input("post.1", "text.comment", ""),
            image_input("post.1", "image.comment", ""),
            ModerationInput {
                content_type: "image".into(),
                ..text_input("post.1", "text.comment", "hello")
            },
            ModerationInput {
                content_type: "text".into(),
                ..image_input("post.1", "image.comment", "https://cdn.example.com/a.png")
            },
            text_input("post.1", "unknown.policy", "hello"),
        ];
        for input in cases {
            assert!(input.validate().is_err(), "input should fail: {input:?}");
        }
    }

    #[test]
    fn moderation_input_accepts_exact_text_limit_by_unicode_code_points() {
        let mut input = text_input("post_1", "text.comment", &"界".repeat(600));
        input.validate().expect("exact limit");
        input.text.push('界');
        assert!(input.validate().is_err());
    }

    #[test]
    fn client_item_id_validation() {
        for id in ["a", "A-Z_09.1", &"a".repeat(64)] {
            text_input(id, "text.comment", "hello")
                .validate()
                .unwrap_or_else(|err| panic!("valid id {id:?} rejected: {err}"));
        }
        for id in ["", &"a".repeat(65), "has space", "中文", "slash/id"] {
            assert!(
                text_input(id, "text.comment", "hello").validate().is_err(),
                "invalid id {id:?} accepted"
            );
        }
    }

    #[test]
    fn image_url_validation_requires_public_https_dns_host() {
        for url in [
            "https://cdn.example.com/a.png",
            "https://cdn.example.com:443/a.png",
        ] {
            image_input("img-1", "image.comment", url)
                .validate()
                .unwrap_or_else(|err| panic!("valid url {url:?} rejected: {err}"));
        }
        for url in [
            "http://cdn.example.com/a.png",
            "https://user:pass@cdn.example.com/a.png",
            "https://@cdn.example.com/a.png",
            "https://cdn.example.com:8443/a.png",
            "https://cdn.example.com:abc/a.png",
            "https://cdn.example.com:0443/a.png",
            "https://cdn.example.com:/a.png",
            "https://127.0.0.1/a.png",
            "https://[::1]/a.png",
            "https://localhost/a.png",
            "https://image.local/a.png",
            "https://image.internal/a.png",
            "https:///a.png",
            "https://cdn..example.com/a.png",
            "https://-cdn.example.com/a.png",
            "https://cdn-.example.com/a.png",
            "https://bad!host.example.com/a.png",
            "ftp://cdn.example.com/a.png",
            "",
        ] {
            assert!(
                image_input("img-1", "image.comment", url).validate().is_err(),
                "invalid url {url:?} accepted"
            );
        }
    }

    #[test]
    fn normalize_risk_level_maps_known_provider_risks() {
        let cases = [
            ("none", RiskLevel::None, Decision::Pass),
            ("low", RiskLevel::Low, Decision::Pass),
            ("medium", RiskLevel::Medium, Decision::Review),
            ("high", RiskLevel::High, Decision::Block),
            (" Medium ", RiskLevel::Medium, Decision::Review),
        ];
        for (raw, risk, decision) in cases {
            let (got_risk, got_decision) = normalize_risk_level(raw).unwrap();
            assert_eq!(got_risk, risk);
            assert_eq!(got_decision, decision);
        }
        for raw in ["", "unknown"] {
            let err = normalize_risk_level(raw).unwrap_err();
            assert_eq!(err.code, ERROR_CODE_PROVIDER_RESPONSE);
            assert!(!err.retryable);
        }
    }

    #[test]
    fn canonical_hash_is_stable_for_field_order_and_optional_empty_fields() {
        let a = CanonicalTaskRequest {
            client_item_id: "post-1",
            content_type: "text",
            policy: "text.general",
            text: "hello",
            image_url: "",
            webhook_url: "",
        };
        let b = CanonicalTaskRequest {
            client_item_id: "post-1",
            content_type: "text",
            policy: "text.general",
            text: "hello",
            image_url: "",
            webhook_url: "",
        };
        assert_eq!(canonical_task_hash(&a), canonical_task_hash(&b));
        assert!(canonical_task_hash(&a).starts_with("sha256:"));
        let c = CanonicalTaskRequest {
            text: "changed",
            ..a.clone()
        };
        assert_ne!(canonical_task_hash(&a), canonical_task_hash(&c));
    }
}
