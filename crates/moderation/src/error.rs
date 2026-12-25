use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("idempotency key already used with different payload")]
    IdempotencyConflict,
    #[error("moderation resource not found")]
    NotFound,
    #[error("moderation resource conflict")]
    Conflict,
    #[error("webhook destination is not allowlisted")]
    WebhookNotAllowed,
    #[error("invalid cursor")]
    InvalidCursor,
    #[error("invalid limit")]
    InvalidLimit,
    #[error("invalid moderation task event")]
    InvalidTaskEvent,
    #[error("{0}")]
    Validation(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("{0}")]
    Other(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err.to_string())
    }
}

#[derive(Debug, Error)]
pub enum TaskConsumeError {
    #[error("invalid moderation task event: {0}")]
    InvalidEvent(String),
    #[error("{0}")]
    Processing(#[from] StoreError),
}
