use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::StoreError;

const CURSOR_VERSION: u8 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct CursorPayload {
    v: u8,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysetCursor {
    pub updated_at: DateTime<Utc>,
    pub id: String,
}

pub fn encode_keyset_cursor(updated_at: DateTime<Utc>, id: &str) -> String {
    let payload = CursorPayload {
        v: CURSOR_VERSION,
        kind: "keyset".to_string(),
        updated_at: Some(updated_at.to_rfc3339_opts(SecondsFormat::Nanos, true)),
        id: Some(id.to_string()),
        offset: None,
    };
    encode_payload(&payload)
}

pub fn decode_keyset_cursor(cursor: &str) -> Result<Option<KeysetCursor>, StoreError> {
    if cursor.is_empty() {
        return Ok(None);
    }
    let payload = decode_payload(cursor)?;
    if payload.v != CURSOR_VERSION || payload.kind != "keyset" {
        return Err(StoreError::InvalidCursor);
    }
    let updated_at_raw = payload.updated_at.ok_or(StoreError::InvalidCursor)?;
    let id = payload.id.ok_or(StoreError::InvalidCursor)?;
    let updated_at = DateTime::parse_from_rfc3339(&updated_at_raw)
        .map_err(|_| StoreError::InvalidCursor)?
        .with_timezone(&Utc);
    Uuid::parse_str(&id).map_err(|_| StoreError::InvalidCursor)?;
    Ok(Some(KeysetCursor { updated_at, id }))
}

pub fn encode_position_cursor(offset: i64) -> String {
    let payload = CursorPayload {
        v: CURSOR_VERSION,
        kind: "position".to_string(),
        updated_at: None,
        id: None,
        offset: Some(offset),
    };
    encode_payload(&payload)
}

pub fn decode_position_cursor(cursor: &str) -> Result<i64, StoreError> {
    if cursor.is_empty() {
        return Ok(0);
    }
    let payload = decode_payload(cursor)?;
    if payload.v != CURSOR_VERSION || payload.kind != "position" {
        return Err(StoreError::InvalidCursor);
    }
    let offset = payload.offset.ok_or(StoreError::InvalidCursor)?;
    if offset < 0 {
        return Err(StoreError::InvalidCursor);
    }
    Ok(offset)
}

fn encode_payload(payload: &CursorPayload) -> String {
    let bytes = serde_json::to_vec(payload).unwrap_or_default();
    format!("v1.{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_payload(cursor: &str) -> Result<CursorPayload, StoreError> {
    let Some(encoded) = cursor.strip_prefix("v1.") else {
        return Err(StoreError::InvalidCursor);
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| StoreError::InvalidCursor)?;
    serde_json::from_slice(&bytes).map_err(|_| StoreError::InvalidCursor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn keyset_cursor_roundtrips_and_rejects_invalid_values() {
        let at = Utc.with_ymd_and_hms(2026, 8, 25, 10, 0, 0).unwrap()
            + chrono::Duration::nanoseconds(123_456_000);
        let id = Uuid::new_v4().to_string();
        let cursor = encode_keyset_cursor(at, &id);
        let decoded = decode_keyset_cursor(&cursor).unwrap().unwrap();
        assert_eq!(decoded.updated_at, at);
        assert_eq!(decoded.id, id);
        assert!(decode_keyset_cursor("").unwrap().is_none());

        let invalid_id = format!(
            "v1.{}",
            URL_SAFE_NO_PAD.encode(
                serde_json::json!({
                    "v": 1,
                    "kind": "keyset",
                    "updated_at": "2026-08-25T10:00:00Z",
                    "id": "not-a-uuid"
                })
                .to_string()
            )
        );
        for bad in [
            "not-base64",
            "v1.%%%",
            "v2.abc",
            &invalid_id,
            &format!(
                "v1.{}",
                URL_SAFE_NO_PAD.encode(r#"{"v":1,"kind":"keyset","id":"x"}"#)
            ),
        ] {
            assert!(
                matches!(decode_keyset_cursor(bad), Err(StoreError::InvalidCursor)),
                "cursor {bad:?} should be invalid"
            );
        }
    }

    #[test]
    fn position_cursor_roundtrips_and_rejects_invalid_values() {
        let cursor = encode_position_cursor(50);
        assert_eq!(decode_position_cursor(&cursor).unwrap(), 50);
        assert_eq!(decode_position_cursor("").unwrap(), 0);
        for bad in [
            "not-base64",
            &encode_position_cursor(-1),
            &format!("v1.{}", URL_SAFE_NO_PAD.encode(r#"{"v":1,"kind":"keyset","offset":1}"#)),
        ] {
            assert!(matches!(
                decode_position_cursor(bad),
                Err(StoreError::InvalidCursor)
            ));
        }
    }
}
