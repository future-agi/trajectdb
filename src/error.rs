use std::collections::BTreeMap;
use std::fmt;
use std::io;

use crate::codec::json::JsonValue;

pub type Result<T> = std::result::Result<T, DbError>;

#[derive(Debug)]
pub enum DbError {
    Io(io::Error),
    Corruption(String),
    Codec(String),
    Json(String),
    Protobuf(String),
    QueryParse(String),
    QueryExec(String),
    NotFound(String),
    InvalidArgument(String),
    Http(String),
    Storage(String),
    LockPoisoned(String),
    /// Memory budget, CPU quota, admission queue, or rate limit exhausted (retryable with backoff).
    ResourceExhausted(String),
    /// Cooperative query deadline or network timeout exceeded (retryable).
    Timeout(String),
    /// RBAC, RLS, or mTLS identity authorization failure (non-retryable).
    PermissionDenied(String),
    /// Request or response fan-in exceeded configured byte/row guardrails (non-retryable).
    PayloadTooLarge(String),
}

impl DbError {
    /// Machine-readable stable error code for SDKs, observability alerts, and retry logic.
    pub fn error_code(&self) -> &'static str {
        match self {
            DbError::Io(_) => "ERR_IO",
            DbError::Corruption(_) => "ERR_CORRUPTION",
            DbError::Codec(_) => "ERR_CODEC",
            DbError::Json(_) => "ERR_JSON_SYNTAX",
            DbError::Protobuf(_) => "ERR_PROTOBUF_SYNTAX",
            DbError::QueryParse(_) => "ERR_SQL_SYNTAX",
            DbError::QueryExec(_) => "ERR_QUERY_EXEC",
            DbError::NotFound(_) => "ERR_NOT_FOUND",
            DbError::InvalidArgument(_) => "ERR_INVALID_ARGUMENT",
            DbError::Http(_) => "ERR_UPSTREAM_HTTP",
            DbError::Storage(_) => "ERR_STORAGE",
            DbError::LockPoisoned(_) => "ERR_INTERNAL_LOCK",
            DbError::ResourceExhausted(_) => "ERR_RESOURCE_EXHAUSTED",
            DbError::Timeout(_) => "ERR_TIMEOUT",
            DbError::PermissionDenied(_) => "ERR_PERMISSION_DENIED",
            DbError::PayloadTooLarge(_) => "ERR_PAYLOAD_TOO_LARGE",
        }
    }

    /// Canonical HTTP status code corresponding to this error class.
    pub fn http_status(&self) -> u16 {
        match self {
            DbError::Json(_)
            | DbError::Protobuf(_)
            | DbError::QueryParse(_)
            | DbError::InvalidArgument(_) => 400,
            DbError::PermissionDenied(_) => 403,
            DbError::NotFound(_) => 404,
            DbError::PayloadTooLarge(_) => 413,
            DbError::ResourceExhausted(_) => 429,
            DbError::Timeout(_) => 504,
            DbError::Http(_) => 502,
            DbError::Io(_)
            | DbError::Corruption(_)
            | DbError::Codec(_)
            | DbError::QueryExec(_)
            | DbError::Storage(_)
            | DbError::LockPoisoned(_) => 500,
        }
    }

    /// Returns `true` when clients/SDKs should retry with exponential backoff + jitter.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            DbError::ResourceExhausted(_) | DbError::Timeout(_) | DbError::Http(_)
        )
    }

    /// Structured JSON error payload with `error`, `code`, and `retryable` metadata.
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("error".into(), JsonValue::String(self.to_string()));
        m.insert("code".into(), JsonValue::String(self.error_code().into()));
        m.insert("retryable".into(), JsonValue::Bool(self.is_retryable()));
        JsonValue::Object(m)
    }
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Io(e) => write!(f, "I/O error: {e}"),
            DbError::Corruption(s) => write!(f, "Data corruption: {s}"),
            DbError::Codec(s) => write!(f, "Codec error: {s}"),
            DbError::Json(s) => write!(f, "JSON error: {s}"),
            DbError::Protobuf(s) => write!(f, "Protobuf error: {s}"),
            DbError::QueryParse(s) => write!(f, "Query parse error: {s}"),
            DbError::QueryExec(s) => write!(f, "Query execution error: {s}"),
            DbError::NotFound(s) => write!(f, "Not found: {s}"),
            DbError::InvalidArgument(s) => write!(f, "Invalid argument: {s}"),
            DbError::Http(s) => write!(f, "HTTP error: {s}"),
            DbError::Storage(s) => write!(f, "Storage error: {s}"),
            DbError::LockPoisoned(s) => write!(f, "Lock poisoned: {s}"),
            DbError::ResourceExhausted(s) => write!(f, "Resource exhausted: {s}"),
            DbError::Timeout(s) => write!(f, "Timeout exceeded: {s}"),
            DbError::PermissionDenied(s) => write!(f, "Permission denied: {s}"),
            DbError::PayloadTooLarge(s) => write!(f, "Payload too large: {s}"),
        }
    }
}

impl std::error::Error for DbError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DbError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for DbError {
    fn from(err: io::Error) -> Self {
        DbError::Io(err)
    }
}
