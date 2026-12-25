use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha1::Sha1;

use crate::domain::{
    normalize_risk_level, LabelEntry, ModerationInput, ModerationProvider, ModerationResult,
    ProviderError, ERROR_CODE_AUTHENTICATION, ERROR_CODE_INVALID_INPUT, ERROR_CODE_INVALID_REQUEST,
    ERROR_CODE_NETWORK, ERROR_CODE_PERMISSION, ERROR_CODE_PROVIDER_RESPONSE,
    ERROR_CODE_PROVIDER_TEMPORARY, ERROR_CODE_THROTTLED, ERROR_CODE_TIMEOUT,
};

pub const API_VERSION: &str = "2022-03-02";
pub const ACTION_TEXT_MODERATION_PLUS: &str = "TextModerationPlus";
pub const ACTION_IMAGE_MODERATION: &str = "ImageModeration";

pub fn go_query_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn build_rpc_string_to_sign(method: &str, params: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = params.to_vec();
    pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let encoded = pairs
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                go_query_escape(key),
                go_query_escape(value)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let normalized = encoded
        .replace('+', "%20")
        .replace('*', "%2A")
        .replace("%7E", "~");
    format!(
        "{}&%2F&{}",
        method,
        go_query_escape(&normalized)
    )
}

pub fn sign_rpc(method: &str, secret: &str, params: &[(String, String)]) -> String {
    let string_to_sign = build_rpc_string_to_sign(method, params);
    let key = format!("{secret}&");
    let mut mac = Hmac::<Sha1>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key");
    mac.update(string_to_sign.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

pub fn format_aliyun_timestamp(timestamp: DateTime<Utc>) -> String {
    timestamp.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[derive(Debug, Clone)]
struct SignedRequest {
    url: String,
    body: String,
}

fn build_signed_rpc_request(
    endpoint: &str,
    action: &str,
    access_key_id: &str,
    access_key_secret: &str,
    timestamp: DateTime<Utc>,
    signature_nonce: &str,
    body_params: &[(&str, &str)],
) -> SignedRequest {
    let trimmed = endpoint.trim();
    let scheme = if trimmed.starts_with("http://") {
        "http"
    } else {
        "https"
    };
    let host = trimmed
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    let mut query_params: Vec<(String, String)> = vec![
        ("Action".to_string(), action.to_string()),
        ("Format".to_string(), "json".to_string()),
        ("Version".to_string(), API_VERSION.to_string()),
        (
            "Timestamp".to_string(),
            format_aliyun_timestamp(timestamp),
        ),
        ("SignatureNonce".to_string(), signature_nonce.to_string()),
        ("SignatureMethod".to_string(), "HMAC-SHA1".to_string()),
        ("SignatureVersion".to_string(), "1.0".to_string()),
        ("AccessKeyId".to_string(), access_key_id.to_string()),
    ];
    let body_pairs: Vec<(String, String)> = body_params
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    let mut signed_params = query_params.clone();
    signed_params.extend(body_pairs.iter().cloned());
    let signature = sign_rpc("POST", access_key_secret, &signed_params);
    query_params.push(("Signature".to_string(), signature));
    let query_string = query_params
        .iter()
        .map(|(key, value)| format!("{}={}", go_query_escape(key), go_query_escape(value)))
        .collect::<Vec<_>>()
        .join("&");
    let body = body_pairs
        .iter()
        .map(|(key, value)| format!("{}={}", go_query_escape(key), go_query_escape(value)))
        .collect::<Vec<_>>()
        .join("&");
    SignedRequest {
        url: format!("{scheme}://{host}/?{query_string}"),
        body,
    }
}

pub struct AliyunModerationClient {
    access_key_id: String,
    access_key_secret: String,
    endpoint: String,
    http: reqwest::Client,
}

impl AliyunModerationClient {
    pub fn new(
        access_key_id: String,
        access_key_secret: String,
        endpoint: String,
        timeout: Option<Duration>,
    ) -> Result<Self, ProviderError> {
        if access_key_id.is_empty() || access_key_secret.is_empty() {
            return Err(ProviderError::permanent(
                ERROR_CODE_AUTHENTICATION,
                "aliyun access key id and secret are required",
            ));
        }
        if endpoint.is_empty() {
            return Err(ProviderError::permanent(
                ERROR_CODE_INVALID_REQUEST,
                "aliyun endpoint is required",
            ));
        }
        let timeout = timeout.unwrap_or_else(|| Duration::from_secs(10));
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            .build()
            .map_err(|err| {
                ProviderError::permanent(
                    ERROR_CODE_INVALID_REQUEST,
                    format!("create aliyun http client failed: {err}"),
                )
            })?;
        Ok(Self {
            access_key_id,
            access_key_secret,
            endpoint,
            http,
        })
    }

    async fn post_rpc(
        &self,
        action: &str,
        service: &str,
        service_parameters: &Value,
    ) -> Result<(u16, Value), ProviderError> {
        let parameters =
            serde_json::to_string(service_parameters).map_err(|err| {
                ProviderError::permanent(
                    ERROR_CODE_INVALID_REQUEST,
                    format!("marshal moderation parameters failed: {err}"),
                )
            })?;
        let timestamp = Utc::now();
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let signed = build_signed_rpc_request(
            &self.endpoint,
            action,
            &self.access_key_id,
            &self.access_key_secret,
            timestamp,
            &nonce,
            &[
                ("Service", service),
                ("ServiceParameters", parameters.as_str()),
            ],
        );
        let response = self
            .http
            .post(&signed.url)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("x-acs-version", API_VERSION)
            .header("x-acs-action", action)
            .header("user-agent", "moderation-rust/0.1")
            .body(signed.body)
            .send()
            .await
            .map_err(classify_transport_error)?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(classify_transport_error)?;
        let value: Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(_) => {
                if status == 200 {
                    return Err(ProviderError::permanent(
                        ERROR_CODE_PROVIDER_RESPONSE,
                        "aliyun moderation response body is missing",
                    ));
                }
                return Err(provider_http_status_error(status));
            }
        };
        if !value.is_object() {
            if status == 200 {
                return Err(ProviderError::permanent(
                    ERROR_CODE_PROVIDER_RESPONSE,
                    "aliyun moderation response body is missing",
                ));
            }
            return Err(provider_http_status_error(status));
        }
        Ok((status, value))
    }

    async fn moderate_text(
        &self,
        input: &ModerationInput,
        service: &str,
    ) -> Result<ModerationResult, ProviderError> {
        let parameters = serde_json::json!({
            "content": input.text,
            "dataId": input.client_item_id,
        });
        let (status, body) = self
            .post_rpc(ACTION_TEXT_MODERATION_PLUS, service, &parameters)
            .await?;
        check_provider_status(status, &body, "text")?;
        let data = body
            .get("Data")
            .filter(|value| value.is_object())
            .ok_or_else(|| {
                ProviderError::permanent(
                    ERROR_CODE_PROVIDER_RESPONSE,
                    "aliyun text moderation response data is missing",
                )
            })?;
        let risk_raw = data.get("RiskLevel").and_then(Value::as_str).unwrap_or("");
        let (risk_level, decision) = normalize_risk_level(risk_raw)?;
        let labels = data
            .get("Result")
            .and_then(Value::as_array)
            .map(|results| {
                results
                    .iter()
                    .filter(|item| item.is_object())
                    .map(|item| LabelEntry {
                        label: string_field(item, "Label"),
                        confidence: confidence_field(item),
                        description: string_field(item, "Description"),
                        risk_words: split_risk_words(&string_field(item, "RiskWords")),
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Ok(ModerationResult {
            client_item_id: input.client_item_id.clone(),
            decision,
            risk_level,
            provider_name: "aliyun".to_string(),
            provider_request_id: string_field(&body, "RequestId"),
            provider_data_id: string_field(data, "DataId"),
            labels,
        })
    }

    async fn moderate_image(
        &self,
        input: &ModerationInput,
        service: &str,
    ) -> Result<ModerationResult, ProviderError> {
        let parameters = serde_json::json!({
            "imageUrl": input.image_url,
            "dataId": input.client_item_id,
        });
        let (status, body) = self
            .post_rpc(ACTION_IMAGE_MODERATION, service, &parameters)
            .await?;
        check_provider_status(status, &body, "image")?;
        let data = body
            .get("Data")
            .filter(|value| value.is_object())
            .ok_or_else(|| {
                ProviderError::permanent(
                    ERROR_CODE_PROVIDER_RESPONSE,
                    "aliyun image moderation response data is missing",
                )
            })?;
        let risk_raw = data.get("RiskLevel").and_then(Value::as_str).unwrap_or("");
        let (risk_level, decision) = normalize_risk_level(risk_raw)?;
        let labels = data
            .get("Result")
            .and_then(Value::as_array)
            .map(|results| {
                results
                    .iter()
                    .filter(|item| item.is_object())
                    .map(|item| LabelEntry {
                        label: string_field(item, "Label"),
                        confidence: confidence_field(item),
                        description: string_field(item, "Description"),
                        risk_words: Vec::new(),
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Ok(ModerationResult {
            client_item_id: input.client_item_id.clone(),
            decision,
            risk_level,
            provider_name: "aliyun".to_string(),
            provider_request_id: string_field(&body, "RequestId"),
            provider_data_id: string_field(data, "DataId"),
            labels,
        })
    }
}

#[async_trait::async_trait]
impl ModerationProvider for AliyunModerationClient {
    async fn moderate(&self, input: ModerationInput) -> Result<ModerationResult, ProviderError> {
        input.validate().map_err(|err| {
            ProviderError::permanent(ERROR_CODE_INVALID_INPUT, err)
        })?;
        let policy = crate::domain::Policy::parse(&input.policy).ok_or_else(|| {
            ProviderError::permanent(ERROR_CODE_INVALID_INPUT, "unknown policy")
        })?;
        let spec = policy.spec();
        match input.content_type.as_str() {
            "text" => self.moderate_text(&input, spec.provider_service).await,
            "image" => self.moderate_image(&input, spec.provider_service).await,
            _ => Err(ProviderError::permanent(
                ERROR_CODE_INVALID_INPUT,
                "unsupported content type",
            )),
        }
    }

    fn name(&self) -> &str {
        "aliyun"
    }
}

fn check_provider_status(status: u16, body: &Value, kind: &str) -> Result<(), ProviderError> {
    let code_int = body.get("Code").and_then(|value| {
        if let Some(number) = value.as_i64() {
            Some(number)
        } else {
            value.as_str().and_then(|raw| raw.parse::<i64>().ok())
        }
    });
    let code_str = body.get("Code").and_then(Value::as_str);
    if status == 200 && code_int == Some(200) {
        return Ok(());
    }
    if let Some(code) = code_int {
        if code != 0 && code != 200 {
            return Err(provider_body_code_error(code));
        }
        return Err(provider_http_status_error(status));
    }
    if let Some(code) = code_str {
        if !code.is_empty() {
            if let Some(err) = classify_error_code_string(code) {
                return Err(err);
            }
            if status != 200 {
                return Err(provider_http_status_error(status));
            }
            return Err(ProviderError::retryable(
                ERROR_CODE_NETWORK,
                "aliyun network error",
            ));
        }
    }
    if status == 200 {
        return Err(ProviderError::permanent(
            ERROR_CODE_PROVIDER_RESPONSE,
            format!("aliyun {kind} moderation response is invalid"),
        ));
    }
    Err(provider_http_status_error(status))
}

fn classify_transport_error(err: reqwest::Error) -> ProviderError {
    if err.is_timeout() {
        ProviderError::retryable(ERROR_CODE_TIMEOUT, "aliyun request timeout")
    } else {
        ProviderError::retryable(ERROR_CODE_NETWORK, "aliyun network error")
    }
}

pub fn provider_status_error(http_status: i64, body_code: i64) -> Option<ProviderError> {
    if http_status == 200 && body_code == 200 {
        return None;
    }
    if body_code != 0 && body_code != 200 {
        return Some(provider_body_code_error(body_code));
    }
    Some(provider_http_status_error_i64(http_status))
}

pub fn provider_body_code_error(code: i64) -> ProviderError {
    match code {
        403 | 429 | 588 => ProviderError::retryable(ERROR_CODE_THROTTLED, "aliyun throttled"),
        408 => ProviderError::permanent(ERROR_CODE_PERMISSION, "aliyun permission error"),
        581 => ProviderError::retryable(ERROR_CODE_TIMEOUT, "aliyun request timeout"),
        code if code >= 500 => ProviderError::retryable(
            ERROR_CODE_PROVIDER_TEMPORARY,
            format!("aliyun provider temporary error: {code}"),
        ),
        code => ProviderError::permanent(
            ERROR_CODE_INVALID_REQUEST,
            format!("aliyun invalid request: {code}"),
        ),
    }
}

fn provider_http_status_error(status: u16) -> ProviderError {
    provider_http_status_error_i64(status as i64)
}

fn provider_http_status_error_i64(status: i64) -> ProviderError {
    match status {
        200 => ProviderError::permanent(ERROR_CODE_INVALID_REQUEST, "aliyun invalid request"),
        401 => ProviderError::permanent(ERROR_CODE_AUTHENTICATION, "aliyun authentication error"),
        403 => ProviderError::permanent(ERROR_CODE_PERMISSION, "aliyun permission error"),
        408 => ProviderError::retryable(ERROR_CODE_TIMEOUT, "aliyun request timeout"),
        429 => ProviderError::retryable(ERROR_CODE_THROTTLED, "aliyun throttled"),
        status if status >= 500 => ProviderError::retryable(
            ERROR_CODE_PROVIDER_TEMPORARY,
            format!("aliyun provider temporary error: {status}"),
        ),
        status => ProviderError::permanent(
            ERROR_CODE_INVALID_REQUEST,
            format!("aliyun invalid request: {status}"),
        ),
    }
}

pub fn provider_http_status_error_for_test(status: u16) -> ProviderError {
    provider_http_status_error(status)
}

fn classify_error_code_string(raw: &str) -> Option<ProviderError> {
    let code = raw.to_lowercase();
    if code.contains("throttl") || code.contains("qps") || code.contains("toomanyrequests") {
        return Some(ProviderError::retryable(
            ERROR_CODE_THROTTLED,
            "aliyun throttled",
        ));
    }
    if code.contains("invalidaccesskey")
        || code.contains("signature")
        || code.contains("unauthorized")
    {
        return Some(ProviderError::permanent(
            ERROR_CODE_AUTHENTICATION,
            "aliyun authentication error",
        ));
    }
    if code.contains("forbidden") || code.contains("permission") || code.contains("nopermission") {
        return Some(ProviderError::permanent(
            ERROR_CODE_PERMISSION,
            "aliyun permission error",
        ));
    }
    if code.contains("invalid") || code.contains("badrequest") {
        return Some(ProviderError::permanent(
            ERROR_CODE_INVALID_REQUEST,
            "aliyun invalid request",
        ));
    }
    None
}

fn string_field(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn confidence_field(value: &Value) -> f64 {
    value
        .get("Confidence")
        .and_then(Value::as_f64)
        .map(|raw| raw as f32 as f64)
        .unwrap_or(0.0)
}

fn split_risk_words(raw: &str) -> Vec<String> {
    raw.split([',', '，'])
        .map(str::trim)
        .filter(|word| !word.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MockState {
        responses: Arc<Mutex<Vec<(u16, String)>>>,
        requests: Arc<Mutex<Vec<(String, String, axum::http::HeaderMap)>>>,
        calls: Arc<AtomicUsize>,
    }

    async fn mock_handler(
        State(state): State<MockState>,
        uri: axum::http::Uri,
        headers: axum::http::HeaderMap,
        body: String,
    ) -> impl IntoResponse {
        state.calls.fetch_add(1, Ordering::SeqCst);
        state
            .requests
            .lock()
            .unwrap()
            .push((uri.to_string(), body, headers));
        let response = {
            let mut responses = state.responses.lock().unwrap();
            if responses.is_empty() {
                (200, "{}".to_string())
            } else if responses.len() == 1 {
                responses[0].clone()
            } else {
                responses.remove(0)
            }
        };
        let status = StatusCode::from_u16(response.0).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, response.1).into_response()
    }

    async fn spawn_mock(state: MockState) -> String {
        let app = Router::new()
            .route("/", post(mock_handler))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn text_client(endpoint: String, timeout: Option<Duration>) -> AliyunModerationClient {
        AliyunModerationClient::new(
            "test-access-key".to_string(),
            "test-secret".to_string(),
            endpoint,
            timeout,
        )
        .unwrap()
    }

    fn text_input() -> ModerationInput {
        ModerationInput {
            client_item_id: "client.1".to_string(),
            content_type: "text".to_string(),
            policy: "text.comment".to_string(),
            text: "hello".to_string(),
            image_url: String::new(),
        }
    }

    fn image_input() -> ModerationInput {
        ModerationInput {
            client_item_id: "img-1".to_string(),
            content_type: "image".to_string(),
            policy: "image.avatar".to_string(),
            text: String::new(),
            image_url: "https://cdn.example.com/avatar.png".to_string(),
        }
    }

    #[test]
    fn rpc_signature_matches_official_alibaba_golden_vector() {
        let params: Vec<(String, String)> = [
            ("Format", "XML"),
            ("Version", "2014-05-26"),
            ("AccessKeyId", "testid"),
            ("SignatureMethod", "HMAC-SHA1"),
            ("Timestamp", "2016-02-23T12:46:24Z"),
            ("SignatureVersion", "1.0"),
            (
                "SignatureNonce",
                "3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf",
            ),
            ("Action", "DescribeRegions"),
        ]
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
        let string_to_sign = build_rpc_string_to_sign("GET", &params);
        assert!(string_to_sign.starts_with("GET&%2F&AccessKeyId%3D"));
        assert!(string_to_sign.contains("Timestamp%3D2016-02-23T12%253A46%253A24Z"));
        assert_eq!(sign_rpc("GET", "testsecret", &params), "OLeaidS1JvxuMvnyHOwuJ+uX5qY=");
    }

    #[tokio::test]
    async fn text_moderation_sends_signed_rpc_request_and_normalizes_response() {
        let state = MockState::default();
        state.responses.lock().unwrap().push((
            200,
            serde_json::json!({
                "Code": 200,
                "Message": "OK",
                "RequestId": "req-text",
                "Data": {
                    "DataId": "client.1",
                    "RiskLevel": "medium",
                    "Result": [{
                        "Label": "spam",
                        "Confidence": 82.5,
                        "Description": "广告",
                        "RiskWords": "foo, bar，baz"
                    }]
                }
            })
            .to_string(),
        ));
        let endpoint = spawn_mock(state.clone()).await;
        let client = text_client(endpoint, Some(Duration::from_secs(2)));
        let result = client.moderate(text_input()).await.unwrap();
        assert_eq!(state.calls.load(Ordering::SeqCst), 1);

        let (uri, body, headers) = state.requests.lock().unwrap()[0].clone();
        assert_eq!(headers.get("x-acs-action").unwrap(), "TextModerationPlus");
        assert_eq!(headers.get("x-acs-version").unwrap(), API_VERSION);
        let query_pairs: Vec<(String, String)> =
            url::form_urlencoded::parse(uri.split_once('?').unwrap().1.as_bytes())
                .into_owned()
                .collect();
        let get = |key: &str| {
            query_pairs
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(get("Action").as_deref(), Some("TextModerationPlus"));
        assert_eq!(get("Version").as_deref(), Some(API_VERSION));
        assert_eq!(get("Format").as_deref(), Some("json"));
        assert_eq!(get("AccessKeyId").as_deref(), Some("test-access-key"));
        assert_eq!(get("SignatureMethod").as_deref(), Some("HMAC-SHA1"));
        assert_eq!(get("SignatureVersion").as_deref(), Some("1.0"));
        assert!(get("Timestamp").is_some());
        assert!(get("SignatureNonce").is_some());
        let signature = get("Signature").unwrap();
        assert!(!signature.is_empty());

        let body_pairs: Vec<(String, String)> =
            url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
        let body_get = |key: &str| {
            body_pairs
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(
            body_get("Service").as_deref(),
            Some("comment_detection_pro")
        );
        let params: Value =
            serde_json::from_str(&body_get("ServiceParameters").unwrap()).unwrap();
        assert_eq!(params["content"], "hello");
        assert_eq!(params["dataId"], "client.1");

        // Verify signature over the exact query + body params the client sent.
        let mut signed: Vec<(String, String)> = query_pairs
            .iter()
            .filter(|(key, _)| key != "Signature")
            .cloned()
            .collect();
        signed.extend(body_pairs);
        assert_eq!(sign_rpc("POST", "test-secret", &signed), signature);

        assert_eq!(result.client_item_id, "client.1");
        assert_eq!(result.provider_data_id, "client.1");
        assert_eq!(result.provider_request_id, "req-text");
        assert_eq!(result.provider_name, "aliyun");
        assert_eq!(result.risk_level, crate::domain::RiskLevel::Medium);
        assert_eq!(result.decision, crate::domain::Decision::Review);
        assert_eq!(result.labels.len(), 1);
        let label = &result.labels[0];
        assert_eq!(label.label, "spam");
        assert_eq!(label.confidence, 82.5);
        assert_eq!(label.description, "广告");
        assert_eq!(label.risk_words, vec!["foo", "bar", "baz"]);
    }

    #[tokio::test]
    async fn image_moderation_uses_image_action_and_omits_risk_words() {
        let state = MockState::default();
        state.responses.lock().unwrap().push((
            200,
            serde_json::json!({
                "Code": 200,
                "Msg": "OK",
                "RequestId": "req-image",
                "Data": {
                    "DataId": "img-1",
                    "RiskLevel": "high",
                    "Result": [{
                        "Label": "violent",
                        "Confidence": 91.25,
                        "Description": "暴力",
                        "RiskLevel": "high"
                    }]
                }
            })
            .to_string(),
        ));
        let endpoint = spawn_mock(state.clone()).await;
        let client = text_client(endpoint, Some(Duration::from_secs(2)));
        let result = client.moderate(image_input()).await.unwrap();
        let (uri, body, headers) = state.requests.lock().unwrap()[0].clone();
        assert_eq!(headers.get("x-acs-action").unwrap(), "ImageModeration");
        assert!(uri.contains("Action=ImageModeration"));
        let body_pairs: Vec<(String, String)> =
            url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
        let params: Value = serde_json::from_str(
            &body_pairs
                .iter()
                .find(|(key, _)| key == "ServiceParameters")
                .unwrap()
                .1,
        )
        .unwrap();
        assert_eq!(params["imageUrl"], "https://cdn.example.com/avatar.png");
        assert_eq!(params["dataId"], "img-1");
        assert_eq!(
            body_pairs
                .iter()
                .find(|(key, _)| key == "Service")
                .unwrap()
                .1,
            "profilePhotoCheck"
        );
        assert_eq!(result.decision, crate::domain::Decision::Block);
        assert_eq!(result.risk_level, crate::domain::RiskLevel::High);
        assert_eq!(result.labels.len(), 1);
        assert_eq!(result.labels[0].label, "violent");
        assert_eq!(result.labels[0].confidence, 91.25);
        assert!(result.labels[0].risk_words.is_empty());
    }

    #[tokio::test]
    async fn provider_error_classification_matrix() {
        let cases: Vec<(u16, Value, &str, bool)> = vec![
            (
                200,
                serde_json::json!({"Code": 429, "RequestId": "r", "Data": {"RiskLevel": "none"}}),
                ERROR_CODE_THROTTLED,
                true,
            ),
            (
                200,
                serde_json::json!({"Code": 503, "RequestId": "r", "Data": {"RiskLevel": "none"}}),
                ERROR_CODE_PROVIDER_TEMPORARY,
                true,
            ),
            (
                200,
                serde_json::json!({"Code": 400, "RequestId": "r", "Data": {"RiskLevel": "none"}}),
                ERROR_CODE_INVALID_REQUEST,
                false,
            ),
            (
                200,
                serde_json::json!({"Code": 408}),
                ERROR_CODE_PERMISSION,
                false,
            ),
            (
                200,
                serde_json::json!({"Code": 581}),
                ERROR_CODE_TIMEOUT,
                true,
            ),
            (
                200,
                serde_json::json!({"Code": 588}),
                ERROR_CODE_THROTTLED,
                true,
            ),
            (
                200,
                serde_json::json!({"Code": 403}),
                ERROR_CODE_THROTTLED,
                true,
            ),
            (
                200,
                serde_json::json!({"Code": 401}),
                ERROR_CODE_INVALID_REQUEST,
                false,
            ),
            (
                200,
                serde_json::json!({"Code": 200, "RequestId": "r"}),
                ERROR_CODE_PROVIDER_RESPONSE,
                false,
            ),
            (
                200,
                serde_json::json!({"Code": 200, "RequestId": "r", "Data": {"RiskLevel": "strange"}}),
                ERROR_CODE_PROVIDER_RESPONSE,
                false,
            ),
            (
                429,
                serde_json::json!({"Code": "Throttling.User"}),
                ERROR_CODE_THROTTLED,
                true,
            ),
            (
                200,
                serde_json::json!({"Message": "bad"}),
                ERROR_CODE_PROVIDER_RESPONSE,
                false,
            ),
            (
                401,
                serde_json::json!({"RequestId": "r"}),
                ERROR_CODE_AUTHENTICATION,
                false,
            ),
            (
                403,
                serde_json::json!({"RequestId": "r"}),
                ERROR_CODE_PERMISSION,
                false,
            ),
            (
                408,
                serde_json::json!({"RequestId": "r"}),
                ERROR_CODE_TIMEOUT,
                true,
            ),
            (
                429,
                serde_json::json!({"RequestId": "r"}),
                ERROR_CODE_THROTTLED,
                true,
            ),
            (
                502,
                serde_json::json!({"RequestId": "r"}),
                ERROR_CODE_PROVIDER_TEMPORARY,
                true,
            ),
        ];
        for (status, body, expected_code, expected_retryable) in cases {
            let state = MockState::default();
            state
                .responses
                .lock()
                .unwrap()
                .push((status, body.to_string()));
            let endpoint = spawn_mock(state).await;
            let client = text_client(endpoint, Some(Duration::from_secs(2)));
            let err = client.moderate(text_input()).await.unwrap_err();
            assert_eq!(
                err.code, expected_code,
                "status={status} body={body} err={err:?}"
            );
            assert_eq!(
                err.retryable, expected_retryable,
                "status={status} body={body} err={err:?}"
            );
        }
    }

    #[tokio::test]
    async fn provider_classifies_missing_body_data_and_string_sdk_errors() {
        let cases: Vec<(u16, String, &str, bool)> = vec![
            (200, String::new(), ERROR_CODE_PROVIDER_RESPONSE, false),
            (
                200,
                serde_json::json!({"Code": 200, "RequestId": "r"}).to_string(),
                ERROR_CODE_PROVIDER_RESPONSE,
                false,
            ),
            (
                403,
                serde_json::json!({"Code": "InvalidAccessKeyId.NotFound"}).to_string(),
                ERROR_CODE_AUTHENTICATION,
                false,
            ),
            (
                403,
                serde_json::json!({"Code": "Forbidden.RAM"}).to_string(),
                ERROR_CODE_PERMISSION,
                false,
            ),
            (
                400,
                serde_json::json!({"Code": "InvalidParameter"}).to_string(),
                ERROR_CODE_INVALID_REQUEST,
                false,
            ),
        ];
        for (status, body, code, retryable) in cases {
            let state = MockState::default();
            state.responses.lock().unwrap().push((status, body.clone()));
            let endpoint = spawn_mock(state).await;
            let client = text_client(endpoint, Some(Duration::from_secs(2)));
            let err = client.moderate(text_input()).await.unwrap_err();
            assert_eq!(err.code, code, "status={status} body={body}");
            assert_eq!(err.retryable, retryable, "status={status} body={body}");
        }
    }

    #[tokio::test]
    async fn provider_classifies_timeout_and_network_errors() {
        let state = MockState::default();
        let endpoint = spawn_mock(state).await;
        let _ = endpoint;
        // Closed local port yields a network error.
        let client = text_client("http://127.0.0.1:1".to_string(), Some(Duration::from_millis(300)));
        let err = client.moderate(text_input()).await.unwrap_err();
        assert_eq!(err.code, ERROR_CODE_NETWORK);
        assert!(err.retryable);

        // A handler that delays longer than the client timeout yields timeout.
        let app = Router::new().route(
            "/",
            post(|| async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                axum::Json(serde_json::json!({"Code": 200}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = text_client(format!("http://{addr}"), Some(Duration::from_millis(80)));
        let err = client.moderate(text_input()).await.unwrap_err();
        assert_eq!(err.code, ERROR_CODE_TIMEOUT);
        assert!(err.retryable);
    }

    #[test]
    fn provider_status_error_classifies_http_status_and_body_code_separately() {
        let cases = [
            (200, 408, ERROR_CODE_PERMISSION, false),
            (200, 581, ERROR_CODE_TIMEOUT, true),
            (200, 588, ERROR_CODE_THROTTLED, true),
            (200, 403, ERROR_CODE_THROTTLED, true),
            (200, 401, ERROR_CODE_INVALID_REQUEST, false),
            (401, 0, ERROR_CODE_AUTHENTICATION, false),
            (403, 0, ERROR_CODE_PERMISSION, false),
            (408, 0, ERROR_CODE_TIMEOUT, true),
            (429, 0, ERROR_CODE_THROTTLED, true),
            (503, 0, ERROR_CODE_PROVIDER_TEMPORARY, true),
        ];
        for (http_status, body_code, code, retryable) in cases {
            let err = provider_status_error(http_status, body_code).unwrap();
            assert_eq!(err.code, code, "{http_status}/{body_code}");
            assert_eq!(err.retryable, retryable, "{http_status}/{body_code}");
        }
        assert!(provider_status_error(200, 200).is_none());
    }

    #[test]
    fn split_risk_words_handles_ascii_and_chinese_commas() {
        assert_eq!(split_risk_words(" foo,bar， baz , "), vec!["foo", "bar", "baz"]);
        assert!(split_risk_words("").is_empty());
    }
}
