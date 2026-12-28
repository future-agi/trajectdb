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
    Conflict(String),
    InvalidArgument(String),
    Http(String),
    Storage(String),
    LockPoisoned(String),
    /// Memory budget, CPU quota, admission queue, or rate limit exhausted (retryable with backoff).
    ResourceExhausted(String),
    /// Cooperative query deadline or network timeout exceeded (retryable).
    Timeout(String),
    /// Query cancelled cooperatively by client request or `KILL QUERY` (non-retryable).
    QueryCancelled(String),
    /// RBAC, RLS, or mTLS identity authorization failure (non-retryable).
    PermissionDenied(String),
    /// Request or response fan-in exceeded configured byte/row guardrails (non-retryable).
    PayloadTooLarge(String),
    /// A write failed because the volume is full or the disk quota is exhausted (`ENOSPC`,
    /// `EDQUOT`). Retrying the same write fails again until space is freed (SQLSTATE 53100).
    StorageFull(String),
    /// This node cannot serve the request now; the client should retry after `retry_after_ms`,
    /// on this node or another one. Used for node faults such as a failed local WAL write or
    /// fsync, a node latched read-only, or a corrupt object-store manifest. `reason` is a stable
    /// machine-readable tag. `ambiguous` is true when a write may have been applied even though
    /// it failed, so only idempotent requests should be retried blindly.
    ///
    /// Full build only: the edge build never raises it, and leaving it out keeps `DbError`
    /// (and so every edge `Result`) small on wasm32.
    #[cfg(feature = "full")]
    Unavailable {
        reason: &'static str,
        retry_after_ms: u64,
        ambiguous: bool,
        msg: String,
    },
}

/// Who caused a failure and whether retrying the same request can succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryClass {
    /// The request itself is invalid, too large or not permitted. Retrying it unchanged fails
    /// again.
    RequestInvalid,
    /// The server is busy. Retry after a delay.
    Overloaded,
    /// This node cannot serve the request now (storage, upstream or lock failure, latched
    /// state). Retry later or on another node.
    NodeUnavailable,
    /// A write failed after it may have been applied. Retry only idempotent requests.
    Ambiguous,
    /// Stored data is corrupt or an internal invariant failed. Retrying does not help.
    Internal,
}

/// Whether `e` reports a full volume or an exhausted disk quota.
pub fn is_storage_full_io(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

/// Error prefix emitted when `VACUUM` fails to compact one or more custom tables.
pub const VACUUM_CUSTOM_TABLE_COMPACT_ERR_PREFIX: &str =
    "VACUUM failed to compact custom table(s): ";

/// Error prefix emitted when `SYSTEM COMPACT` fails to compact one or more custom tables.
pub const SYSTEM_COMPACT_CUSTOM_TABLE_ERR_PREFIX: &str =
    "SYSTEM COMPACT failed to compact custom table(s): ";

/// Whether `msg` is a rights-refusal text rather than a client validation message that merely
/// echoes user input.
///
/// After trimming surrounding whitespace, matches case-insensitively when the text either:
/// - begins with `"permission denied"` (with or without a trailing colon),
/// - ends with `"permission denied (os error 13)"` (inaccessible local external directory), or
/// - begins with [`VACUUM_CUSTOM_TABLE_COMPACT_ERR_PREFIX`] or
///   [`SYSTEM_COMPACT_CUSTOM_TABLE_ERR_PREFIX`] and contains `"permission denied"`.
pub fn is_rights_refusal_text(msg: &str) -> bool {
    const PREFIX: &str = "permission denied";
    const OS_ERR_13_SUFFIX: &str = "permission denied (os error 13)";
    let trimmed = msg.trim();
    let starts_with_prefix = trimmed
        .get(..PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(PREFIX));
    if starts_with_prefix {
        return true;
    }
    let ends_with_os_err_13 = trimmed.len() >= OS_ERR_13_SUFFIX.len()
        && trimmed
            .get(trimmed.len() - OS_ERR_13_SUFFIX.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(OS_ERR_13_SUFFIX));
    if ends_with_os_err_13 {
        return true;
    }
    let starts_with_custom_compact_prefix = [
        VACUUM_CUSTOM_TABLE_COMPACT_ERR_PREFIX,
        SYSTEM_COMPACT_CUSTOM_TABLE_ERR_PREFIX,
    ]
    .iter()
    .any(|prefix| {
        trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    });
    starts_with_custom_compact_prefix && trimmed.to_ascii_lowercase().contains(PREFIX)
}

impl DbError {
    /// Build a [`DbError::Unavailable`] error.
    #[cfg(feature = "full")]
    pub fn unavailable(
        reason: &'static str,
        retry_after_ms: u64,
        ambiguous: bool,
        msg: impl Into<String>,
    ) -> Self {
        DbError::Unavailable {
            reason,
            retry_after_ms,
            ambiguous,
            msg: msg.into(),
        }
    }

    /// Who caused this failure and whether a retry can succeed.
    pub fn retry_class(&self) -> RetryClass {
        match self {
            DbError::InvalidArgument(_)
            | DbError::Json(_)
            | DbError::Protobuf(_)
            | DbError::QueryParse(_)
            | DbError::PermissionDenied(_)
            | DbError::PayloadTooLarge(_)
            | DbError::NotFound(_)
            | DbError::Conflict(_)
            | DbError::QueryCancelled(_) => RetryClass::RequestInvalid,
            DbError::ResourceExhausted(_) => RetryClass::Overloaded,
            DbError::Io(_)
            | DbError::Storage(_)
            | DbError::StorageFull(_)
            | DbError::Http(_)
            | DbError::Timeout(_)
            | DbError::LockPoisoned(_) => RetryClass::NodeUnavailable,
            #[cfg(feature = "full")]
            DbError::Unavailable { ambiguous: true, .. } => RetryClass::Ambiguous,
            #[cfg(feature = "full")]
            DbError::Unavailable { .. } => RetryClass::NodeUnavailable,
            DbError::Corruption(_) | DbError::Codec(_) | DbError::QueryExec(_) => {
                RetryClass::Internal
            }
        }
    }

    /// The server's suggested retry delay in milliseconds, when it gave one.
    #[cfg(feature = "full")]
    pub fn retry_after_ms(&self) -> Option<u64> {
        match self {
            DbError::Unavailable { retry_after_ms, .. } => Some(*retry_after_ms),
            _ => None,
        }
    }

    /// `true` when a failed write may still have been applied.
    #[cfg(feature = "full")]
    pub fn is_ambiguous(&self) -> bool {
        matches!(self, DbError::Unavailable { ambiguous: true, .. })
    }

    /// `true` when this error reports a fixed branch or continuous-alert capacity limit rather
    /// than a transient node-local load or memory refusal.
    pub fn is_fixed_limit(&self) -> bool {
        let DbError::ResourceExhausted(msg) = self else {
            return false;
        };
        msg.starts_with("branch limit reached (")
            || msg.starts_with("per-tenant branch quota reached for tenant '")
            || msg.starts_with("branch nesting depth ")
            || msg.starts_with("branch '")
            || msg.starts_with("merged branch '")
            || msg.starts_with("maximum alert rule count (")
    }

    /// A copy of this error with the same variant and message, so one failure can be reported
    /// to several callers. `Io` keeps its `ErrorKind` and message.
    pub fn clone_class(&self) -> DbError {
        match self {
            DbError::Io(e) => DbError::Io(io::Error::new(e.kind(), e.to_string())),
            DbError::Corruption(s) => DbError::Corruption(s.clone()),
            DbError::Codec(s) => DbError::Codec(s.clone()),
            DbError::Json(s) => DbError::Json(s.clone()),
            DbError::Protobuf(s) => DbError::Protobuf(s.clone()),
            DbError::QueryParse(s) => DbError::QueryParse(s.clone()),
            DbError::QueryExec(s) => DbError::QueryExec(s.clone()),
            DbError::NotFound(s) => DbError::NotFound(s.clone()),
            DbError::Conflict(s) => DbError::Conflict(s.clone()),
            DbError::InvalidArgument(s) => DbError::InvalidArgument(s.clone()),
            DbError::Http(s) => DbError::Http(s.clone()),
            DbError::Storage(s) => DbError::Storage(s.clone()),
            DbError::LockPoisoned(s) => DbError::LockPoisoned(s.clone()),
            DbError::ResourceExhausted(s) => DbError::ResourceExhausted(s.clone()),
            DbError::Timeout(s) => DbError::Timeout(s.clone()),
            DbError::QueryCancelled(s) => DbError::QueryCancelled(s.clone()),
            DbError::PermissionDenied(s) => DbError::PermissionDenied(s.clone()),
            DbError::PayloadTooLarge(s) => DbError::PayloadTooLarge(s.clone()),
            DbError::StorageFull(s) => DbError::StorageFull(s.clone()),
            #[cfg(feature = "full")]
            DbError::Unavailable {
                reason,
                retry_after_ms,
                ambiguous,
                msg,
            } => DbError::Unavailable {
                reason,
                retry_after_ms: *retry_after_ms,
                ambiguous: *ambiguous,
                msg: msg.clone(),
            },
        }
    }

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
            DbError::Conflict(_) => "ERR_CONFLICT",
            DbError::InvalidArgument(_) => "ERR_INVALID_ARGUMENT",
            DbError::Http(_) => "ERR_UPSTREAM_HTTP",
            DbError::Storage(_) => "ERR_STORAGE",
            DbError::LockPoisoned(_) => "ERR_INTERNAL_LOCK",
            DbError::ResourceExhausted(_) => "ERR_RESOURCE_EXHAUSTED",
            DbError::Timeout(_) => "ERR_TIMEOUT",
            DbError::QueryCancelled(_) => "ERR_QUERY_CANCELLED",
            DbError::PermissionDenied(_) => "ERR_PERMISSION_DENIED",
            DbError::PayloadTooLarge(_) => "ERR_PAYLOAD_TOO_LARGE",
            DbError::StorageFull(_) => "ERR_STORAGE_FULL",
            #[cfg(feature = "full")]
            DbError::Unavailable { .. } => "ERR_UNAVAILABLE",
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
            DbError::Conflict(_) => 409,
            DbError::PayloadTooLarge(_) => 413,
            DbError::StorageFull(_) => 507,
            DbError::ResourceExhausted(_) => 429,
            DbError::Timeout(_) => 504,
            DbError::QueryCancelled(_) => 499,
            DbError::Http(_) => 502,
            DbError::Io(_)
            | DbError::Corruption(_)
            | DbError::Codec(_)
            | DbError::QueryExec(_)
            | DbError::Storage(_)
            | DbError::LockPoisoned(_) => 500,
            #[cfg(feature = "full")]
            DbError::Unavailable { .. } => 503,
        }
    }

    /// Returns `true` when clients/SDKs should retry with exponential backoff + jitter.
    #[cfg(feature = "full")]
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            DbError::ResourceExhausted(_)
                | DbError::Timeout(_)
                | DbError::Http(_)
                | DbError::Unavailable { .. }
        )
    }

    /// Returns `true` when clients/SDKs should retry with exponential backoff + jitter.
    #[cfg(not(feature = "full"))]
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            DbError::ResourceExhausted(_) | DbError::Timeout(_) | DbError::Http(_)
        )
    }

    /// Structured JSON error payload with `error`, `code`, and `retryable` metadata.
    /// `Unavailable` errors also carry `reason`, `retry_after_ms` and `ambiguous`.
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("error".into(), JsonValue::String(self.to_string()));
        m.insert("code".into(), JsonValue::String(self.error_code().into()));
        m.insert("retryable".into(), JsonValue::Bool(self.is_retryable()));
        #[cfg(feature = "full")]
        if let DbError::Unavailable {
            reason,
            retry_after_ms,
            ambiguous,
            ..
        } = self
        {
            m.insert("reason".into(), JsonValue::String((*reason).into()));
            m.insert(
                "retry_after_ms".into(),
                JsonValue::Int(i64::try_from(*retry_after_ms).unwrap_or(i64::MAX)),
            );
            m.insert("ambiguous".into(), JsonValue::Bool(*ambiguous));
        }
        JsonValue::Object(m)
    }
    /// Compact error formatting shared by edge/WASM paths without pulling `std::io::Error::fmt`
    /// into `wasm32` binaries. The text equals `Display for DbError`, except that on `wasm32` an
    /// `Io` error is only `I/O error`. Edge code that must name a cause there has to use a variant
    /// that carries a string.
    #[inline(never)]
    pub(crate) fn format_edge_error(&self) -> String {
        let (prefix, detail) = match self {
            #[cfg(not(target_arch = "wasm32"))]
            DbError::Io(e) => return format!("I/O error: {e}"),
            #[cfg(target_arch = "wasm32")]
            DbError::Io(_) => return "I/O error".to_string(),
            DbError::Corruption(s) => ("Data corruption: ", s.as_str()),
            DbError::Codec(s) => ("Codec error: ", s.as_str()),
            DbError::Json(s) => ("JSON error: ", s.as_str()),
            DbError::Protobuf(s) => ("Protobuf error: ", s.as_str()),
            DbError::QueryParse(s) => ("Query parse error: ", s.as_str()),
            DbError::QueryExec(s) => ("Query execution error: ", s.as_str()),
            DbError::NotFound(s) => ("Not found: ", s.as_str()),
            DbError::Conflict(s) => ("Conflict: ", s.as_str()),
            DbError::InvalidArgument(s) => ("Invalid argument: ", s.as_str()),
            DbError::Http(s) => ("HTTP error: ", s.as_str()),
            DbError::Storage(s) => ("Storage error: ", s.as_str()),
            DbError::LockPoisoned(s) => ("Lock poisoned: ", s.as_str()),
            DbError::ResourceExhausted(s) => ("Resource exhausted: ", s.as_str()),
            DbError::Timeout(s) => ("Timeout exceeded: ", s.as_str()),
            DbError::QueryCancelled(s) => ("Query cancelled: ", s.as_str()),
            DbError::PermissionDenied(s) => ("Permission denied: ", s.as_str()),
            DbError::PayloadTooLarge(s) => ("Payload too large: ", s.as_str()),
            DbError::StorageFull(s) => ("Storage full: ", s.as_str()),
            #[cfg(feature = "full")]
            DbError::Unavailable { msg, .. } => ("Unavailable: ", msg.as_str()),
        };
        let mut out = String::with_capacity(prefix.len() + detail.len());
        out.push_str(prefix);
        out.push_str(detail);
        out
    }
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (prefix, detail) = match self {
            DbError::Io(e) => {
                f.write_str("I/O error: ")?;
                return fmt::Display::fmt(e, f);
            }
            DbError::Corruption(s) => ("Data corruption: ", s.as_str()),
            DbError::Codec(s) => ("Codec error: ", s.as_str()),
            DbError::Json(s) => ("JSON error: ", s.as_str()),
            DbError::Protobuf(s) => ("Protobuf error: ", s.as_str()),
            DbError::QueryParse(s) => ("Query parse error: ", s.as_str()),
            DbError::QueryExec(s) => ("Query execution error: ", s.as_str()),
            DbError::NotFound(s) => ("Not found: ", s.as_str()),
            DbError::Conflict(s) => ("Conflict: ", s.as_str()),
            DbError::InvalidArgument(s) => ("Invalid argument: ", s.as_str()),
            DbError::Http(s) => ("HTTP error: ", s.as_str()),
            DbError::Storage(s) => ("Storage error: ", s.as_str()),
            DbError::LockPoisoned(s) => ("Lock poisoned: ", s.as_str()),
            DbError::ResourceExhausted(s) => ("Resource exhausted: ", s.as_str()),
            DbError::Timeout(s) => ("Timeout exceeded: ", s.as_str()),
            DbError::QueryCancelled(s) => ("Query cancelled: ", s.as_str()),
            DbError::PermissionDenied(s) => ("Permission denied: ", s.as_str()),
            DbError::PayloadTooLarge(s) => ("Payload too large: ", s.as_str()),
            DbError::StorageFull(s) => ("Storage full: ", s.as_str()),
            #[cfg(feature = "full")]
            DbError::Unavailable { msg, .. } => ("Unavailable: ", msg.as_str()),
        };
        f.write_str(prefix)?;
        f.write_str(detail)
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

// The tests build `DbError::Unavailable`, which only the full build has.
#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[test]
    fn unavailable_is_retryable_503_with_delay_and_ambiguity() {
        let err = DbError::unavailable("wal_sync_failed", 10_000, true, "fsync failed");
        assert_eq!(err.error_code(), "ERR_UNAVAILABLE");
        assert_eq!(err.http_status(), 503);
        assert!(err.is_retryable());
        assert!(err.is_ambiguous());
        assert_eq!(err.retry_after_ms(), Some(10_000));
        assert_eq!(err.retry_class(), RetryClass::Ambiguous);
        assert_eq!(err.to_string(), "Unavailable: fsync failed");
        let JsonValue::Object(body) = err.to_json() else {
            panic!("error JSON must be an object");
        };
        assert_eq!(body.get("reason"), Some(&JsonValue::String("wal_sync_failed".into())));
        assert_eq!(body.get("retry_after_ms"), Some(&JsonValue::Int(10_000)));
        assert_eq!(body.get("ambiguous"), Some(&JsonValue::Bool(true)));
        assert_eq!(body.get("retryable"), Some(&JsonValue::Bool(true)));

        let plain = DbError::unavailable("read_only_latched", 10_000, false, "latched");
        assert!(!plain.is_ambiguous());
        assert_eq!(plain.retry_class(), RetryClass::NodeUnavailable);
    }

    #[test]
    fn other_variants_keep_their_json_shape() {
        let JsonValue::Object(body) = DbError::Storage("PUT failed".into()).to_json() else {
            panic!("error JSON must be an object");
        };
        let keys: Vec<&str> = body.keys().map(String::as_str).collect();
        assert_eq!(keys, ["code", "error", "retryable"]);
        assert_eq!(DbError::Storage("x".into()).retry_after_ms(), None);
    }

    #[test]
    fn retry_class_splits_request_node_and_internal_faults() {
        let cases = [
            (DbError::InvalidArgument("bad".into()), RetryClass::RequestInvalid),
            (DbError::Protobuf("truncated".into()), RetryClass::RequestInvalid),
            (DbError::PayloadTooLarge("big".into()), RetryClass::RequestInvalid),
            (DbError::QueryCancelled("cancelled".into()), RetryClass::RequestInvalid),
            (DbError::ResourceExhausted("busy".into()), RetryClass::Overloaded),
            (DbError::Storage("PUT".into()), RetryClass::NodeUnavailable),
            (DbError::StorageFull("ENOSPC".into()), RetryClass::NodeUnavailable),
            (DbError::Io(io::ErrorKind::BrokenPipe.into()), RetryClass::NodeUnavailable),
            (DbError::Timeout("commit".into()), RetryClass::NodeUnavailable),
            (DbError::Corruption("crc".into()), RetryClass::Internal),
            (DbError::Codec("block".into()), RetryClass::Internal),
        ];
        for (err, class) in cases {
            assert_eq!(err.retry_class(), class, "{err}");
        }
    }

    #[test]
    fn clone_class_keeps_variant_message_and_io_kind() {
        let errors = [
            DbError::Io(io::Error::new(io::ErrorKind::StorageFull, "disk full")),
            DbError::Storage("PUT failed".into()),
            DbError::StorageFull("disk full".into()),
            DbError::Codec("bad block".into()),
            DbError::QueryCancelled("client cancel".into()),
            DbError::unavailable("wal_sync_failed", 10_000, true, "fsync failed"),
        ];
        for err in errors {
            let copy = err.clone_class();
            assert_eq!(copy.error_code(), err.error_code());
            assert_eq!(copy.to_string(), err.to_string());
            assert_eq!(copy.retry_after_ms(), err.retry_after_ms());
            assert_eq!(copy.is_ambiguous(), err.is_ambiguous());
            if let (DbError::Io(a), DbError::Io(b)) = (&err, &copy) {
                assert_eq!(a.kind(), b.kind());
            }
        }
    }

    #[test]
    fn is_fixed_limit_matches_every_real_branch_and_alert_limit() {
        use crate::model::eval::{EvalScore, ScoreSource};
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::span::Span;
        use crate::query::streaming_alerts::{
            AlertCondition, AlertRule, AlertSeverity, AlertSinkConfig, ComparisonOp,
            StreamingAlertEngine, MAX_RULES_PER_ENGINE,
        };
        use crate::storage::branching::{
            BranchCatalog, MergeConflictPolicy, MAX_BRANCHES, MAX_BRANCHES_PER_TENANT,
            MAX_BRANCH_NESTING_DEPTH, MAX_OVERLAY_EVALS_PER_BRANCH, MAX_OVERLAY_SPANS_PER_BRANCH,
            MAX_OVERLAY_TABLE_ROWS_PER_BRANCH,
        };

        let make_span = |seq: u64| -> Span {
            Span {
                trace_id: TraceId::from_hex(&format!("{seq:032x}")).unwrap(),
                span_id: SpanId::from_hex(&format!("{seq:016x}")).unwrap(),
                name: "s".into(),
                ..Span::default()
            }
        };
        let make_eval = |seq: u64| -> EvalScore {
            EvalScore {
                score_id: format!("sc{seq}"),
                trace_id: TraceId::from_hex("00000000000000000000000000000001").unwrap(),
                span_id: None,
                name: format!("e{seq}"),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Programmatic,
                evaluator_version: String::new(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 0,
                version_ns: 0,
            }
        };

        // 1 & 2. Per-tenant quota (MAX_BRANCHES_PER_TENANT) and global cap (MAX_BRANCHES).
        {
            let cat = BranchCatalog::in_memory();
            let tenants_needed = MAX_BRANCHES / MAX_BRANCHES_PER_TENANT;
            for t in 0..tenants_needed {
                let tenant = format!("t{t:02}");
                for i in 0..MAX_BRANCHES_PER_TENANT {
                    cat.create_branch(&format!("b{i:03}"), None, &tenant, 0, vec![], [0u8; 32], "")
                        .unwrap();
                }
                if t == 0 {
                    let per_tenant_err = cat
                        .create_branch("b_over_tenant", None, &tenant, 0, vec![], [0u8; 32], "")
                        .expect_err("129th branch for one tenant must fail");
                    assert!(
                        per_tenant_err.is_fixed_limit(),
                        "per-tenant branch quota must match is_fixed_limit: {per_tenant_err}"
                    );
                }
            }
            let global_err = cat
                .create_branch("b_over_global", None, "t_extra", 0, vec![], [0u8; 32], "")
                .expect_err("4097th global branch must fail");
            assert!(
                global_err.is_fixed_limit(),
                "global branch limit must match is_fixed_limit: {global_err}"
            );
        }

        // 3. Branch nesting depth (MAX_BRANCH_NESTING_DEPTH).
        {
            let cat = BranchCatalog::in_memory();
            let mut parent: Option<String> = None;
            for d in 0..MAX_BRANCH_NESTING_DEPTH {
                let name = format!("d{d:02}");
                cat.create_branch(&name, parent.as_deref(), "default", 0, vec![], [0u8; 32], "")
                    .unwrap();
                parent = Some(name);
            }
            let depth_err = cat
                .create_branch("d_over", parent.as_deref(), "default", 0, vec![], [0u8; 32], "")
                .expect_err("nesting depth > MAX_BRANCH_NESTING_DEPTH must fail");
            assert!(
                depth_err.is_fixed_limit(),
                "branch nesting depth must match is_fixed_limit: {depth_err}"
            );
        }

        // 4 & 5. Overlay spans cap (write batch + tombstone delete).
        {
            let cat = BranchCatalog::in_memory();
            cat.create_branch("ov_sp", None, "default", 0, vec![], [0u8; 32], "")
                .unwrap();
            let over_spans: Vec<Span> = (1..=(MAX_OVERLAY_SPANS_PER_BRANCH as u64 + 1))
                .map(make_span)
                .collect();
            let span_err = cat
                .write_spans_to_branch("ov_sp", "default", over_spans)
                .expect_err("writing > MAX_OVERLAY_SPANS_PER_BRANCH spans must fail");
            assert!(
                span_err.is_fixed_limit(),
                "overlay spans cap must match is_fixed_limit: {span_err}"
            );

            let exact_spans: Vec<Span> = (1..=(MAX_OVERLAY_SPANS_PER_BRANCH as u64))
                .map(make_span)
                .collect();
            cat.write_spans_to_branch("ov_sp", "default", exact_spans)
                .unwrap();
            let tomb_err = cat
                .delete_span_in_branch_for_trace(
                    "ov_sp",
                    "default",
                    &format!("{:032x}", MAX_OVERLAY_SPANS_PER_BRANCH as u64 + 99),
                    &format!("{:016x}", MAX_OVERLAY_SPANS_PER_BRANCH as u64 + 99),
                )
                .expect_err("tombstone exceeding MAX_OVERLAY_SPANS_PER_BRANCH must fail");
            assert!(
                tomb_err.is_fixed_limit(),
                "overlay spans+tombstones cap must match is_fixed_limit: {tomb_err}"
            );
        }

        // 6. Overlay evals cap.
        {
            let cat = BranchCatalog::in_memory();
            cat.create_branch("ov_ev", None, "default", 0, vec![], [0u8; 32], "")
                .unwrap();
            let over_evals: Vec<EvalScore> = (1..=(MAX_OVERLAY_EVALS_PER_BRANCH as u64 + 1))
                .map(make_eval)
                .collect();
            let eval_err = cat
                .write_evals_to_branch("ov_ev", "default", over_evals)
                .expect_err("writing > MAX_OVERLAY_EVALS_PER_BRANCH evals must fail");
            assert!(
                eval_err.is_fixed_limit(),
                "overlay evals cap must match is_fixed_limit: {eval_err}"
            );
        }

        // 7. Overlay table rows cap.
        {
            let cat = BranchCatalog::in_memory();
            cat.create_branch("ov_rows", None, "default", 0, vec![], [0u8; 32], "")
                .unwrap();
            let over_rows: Vec<BTreeMap<String, JsonValue>> =
                vec![BTreeMap::new(); MAX_OVERLAY_TABLE_ROWS_PER_BRANCH + 1];
            let rows_err = cat
                .write_table_rows_to_branch("ov_rows", "default", "t1", over_rows)
                .expect_err("writing > MAX_OVERLAY_TABLE_ROWS_PER_BRANCH rows must fail");
            assert!(
                rows_err.is_fixed_limit(),
                "overlay table rows cap must match is_fixed_limit: {rows_err}"
            );
        }

        // 8, 9, 10. Merged branch overlay spans, evals, and table rows caps.
        {
            let cat = BranchCatalog::in_memory();
            cat.create_branch("m_src_sp", None, "default", 0, vec![], [0u8; 32], "").unwrap();
            cat.create_branch("m_dst_sp", None, "default", 0, vec![], [0u8; 32], "").unwrap();
            let half_plus = (MAX_OVERLAY_SPANS_PER_BRANCH / 2) + 1;
            cat.write_spans_to_branch(
                "m_src_sp",
                "default",
                (1..=(half_plus as u64)).map(make_span).collect(),
            )
            .unwrap();
            cat.write_spans_to_branch(
                "m_dst_sp",
                "default",
                ((half_plus as u64 + 1)..=(2 * half_plus as u64))
                    .map(make_span)
                    .collect(),
            )
            .unwrap();
            let merge_sp_err = cat
                .merge_branch("m_src_sp", "m_dst_sp", "default", MergeConflictPolicy::SourceWins)
                .expect_err("merged overlay spans > cap must fail");
            assert!(
                merge_sp_err.is_fixed_limit(),
                "merged overlay spans cap must match is_fixed_limit: {merge_sp_err}"
            );
        }
        {
            let cat = BranchCatalog::in_memory();
            cat.create_branch("m_src_ev", None, "default", 0, vec![], [0u8; 32], "").unwrap();
            cat.create_branch("m_dst_ev", None, "default", 0, vec![], [0u8; 32], "").unwrap();
            let half_plus = (MAX_OVERLAY_EVALS_PER_BRANCH / 2) + 1;
            cat.write_evals_to_branch(
                "m_src_ev",
                "default",
                (1..=(half_plus as u64)).map(make_eval).collect(),
            )
            .unwrap();
            cat.write_evals_to_branch(
                "m_dst_ev",
                "default",
                ((half_plus as u64 + 1)..=(2 * half_plus as u64))
                    .map(make_eval)
                    .collect(),
            )
            .unwrap();
            let merge_ev_err = cat
                .merge_branch("m_src_ev", "m_dst_ev", "default", MergeConflictPolicy::SourceWins)
                .expect_err("merged overlay evals > cap must fail");
            assert!(
                merge_ev_err.is_fixed_limit(),
                "merged overlay evals cap must match is_fixed_limit: {merge_ev_err}"
            );
        }
        {
            let cat = BranchCatalog::in_memory();
            cat.create_branch("m_src_rw", None, "default", 0, vec![], [0u8; 32], "").unwrap();
            cat.create_branch("m_dst_rw", None, "default", 0, vec![], [0u8; 32], "").unwrap();
            let half_plus = (MAX_OVERLAY_TABLE_ROWS_PER_BRANCH / 2) + 1;
            cat.write_table_rows_to_branch(
                "m_src_rw",
                "default",
                "t1",
                vec![BTreeMap::new(); half_plus],
            )
            .unwrap();
            cat.write_table_rows_to_branch(
                "m_dst_rw",
                "default",
                "t1",
                vec![BTreeMap::new(); half_plus],
            )
            .unwrap();
            let merge_rw_err = cat
                .merge_branch("m_src_rw", "m_dst_rw", "default", MergeConflictPolicy::SourceWins)
                .expect_err("merged overlay table rows > cap must fail");
            assert!(
                merge_rw_err.is_fixed_limit(),
                "merged overlay table rows cap must match is_fixed_limit: {merge_rw_err}"
            );
        }

        // 11. Maximum continuous alert rule count (MAX_RULES_PER_ENGINE).
        {
            let engine = StreamingAlertEngine::new();
            let make_rule = |name: String| {
                AlertRule::new(
                    name,
                    "default",
                    "latency_ms",
                    AlertCondition::MetricThreshold {
                        op: ComparisonOp::Gt,
                        threshold: 100.0,
                        consecutive_breaches: 1,
                    },
                    AlertSeverity::Warning,
                    0,
                    AlertSinkConfig::SseBroadcast,
                )
            };
            let initial: Vec<AlertRule> = (0..MAX_RULES_PER_ENGINE - 1)
                .map(|i| make_rule(format!("r{i:04}")))
                .collect();
            engine.seed_rules_for_test(initial).unwrap();
            assert!(engine.create_rule(make_rule("r_last".into()), false).unwrap());
            let alert_err = engine
                .create_rule(make_rule("r_over".into()), false)
                .expect_err("4097th alert rule must fail");
            assert!(
                alert_err.is_fixed_limit(),
                "maximum alert rule count must match is_fixed_limit: {alert_err}"
            );
        }

        // Negative controls: transient ResourceExhausted and other variants never match.
        for err in [
            DbError::ResourceExhausted("query exceeded max_query_memory_bytes budget".into()),
            DbError::ResourceExhausted("maximum concurrent SSE subscribers (64) reached".into()),
            DbError::ResourceExhausted("retry buffer full".into()),
            DbError::InvalidArgument("branch 'b1' already exists for tenant 'default'".into()),
            DbError::PermissionDenied("branch limit reached (MAX_BRANCHES = 4096)".into()),
        ] {
            assert!(!err.is_fixed_limit(), "unexpected is_fixed_limit match for {err:?}");
        }
    }
}

#[cfg(test)]
mod rights_refusal_text_tests {
    use super::is_rights_refusal_text;

    #[test]
    fn is_rights_refusal_text_matches_prefix_and_eacces_suffix() {
        for msg in [
            "permission denied: x",
            "permission denied for role 'a' on table 't'",
            "Permission denied on dictionary 'd'",
            "allowed_local_root '/x' is inaccessible: Permission denied (os error 13)",
            "allowed external directory '/x' is inaccessible: Permission denied (os error 13)",
            "  PERMISSION DENIED: role 'r' lacks write  \n",
            "  allowed_local_root '/x' is inaccessible: permission denied (os error 13)  \n",
            "permission denied",
            "VACUUM failed to compact custom table(s): t: Permission denied: encryption key 'k' not found or cryptographically shredded",
            "SYSTEM COMPACT failed to compact custom table(s): t: Permission denied: encryption key 'k' not found or cryptographically shredded",
            "  vacuum failed to compact custom table(s): a: invalid ttl; b: PERMISSION DENIED: missing key  \n",
            "  system compact failed to compact custom table(s): t: permission denied: missing key  \n",
        ] {
            assert!(
                is_rights_refusal_text(msg),
                "expected rights refusal match for {msg:?}"
            );
        }

        for msg in [
            "unsupported dateAdd unit 'permission denied'",
            "unsupported hybrid_pq_signature version 'permission denied'",
            "unsupported video codec 'permission denied' (expected h264, h265, or av1)",
            "unsupported trigger threshold operator 'permission denied'",
            "unsupported trigger condition type 'permission denied'",
            "MCAP unsupported chunk compression 'permission denied'",
            "unsupported dateAdd unit 'permission denied (os error 13)'",
            "VACUUM failed to compact custom table(s): a_broken: invalid persisted TTL",
            "SYSTEM COMPACT failed to compact custom table(s): a_broken: invalid persisted TTL",
            "unsupported value 'VACUUM failed to compact custom table(s): t: Permission denied'",
            "unsupported value 'SYSTEM COMPACT failed to compact custom table(s): t: Permission denied'",
            "",
            "   ",
            "\u{00c9}permission denied",
            "unknown column 'permission denied'",
        ] {
            assert!(
                !is_rights_refusal_text(msg),
                "expected non-rights refusal for {msg:?}"
            );
        }
    }
}
