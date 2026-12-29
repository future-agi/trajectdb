//! First-class evaluation, dataset snapshot, experiment, and replay checkpoint models.

use std::collections::BTreeMap;

use crate::codec::base64::hex_encode;
use crate::codec::json::{self, JsonValue};
use crate::codec::varint;
use crate::error::{DbError, Result};
use crate::model::ids::{
    is_internal_raw_id_attr, now_unix_nanos, Hash256, SpanId, TraceId, ATTR_RAW_SPAN_ID,
    ATTR_RAW_TRACE_ID,
};
use crate::model::span::{
    is_nil_uuid_or_zero_hex, parse_flexible_bool, parse_timestamp_to_ns, read_opt_hash, read_str,
    read_u8, write_opt_hash, write_str, SpanStatus,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScoreSource {
    Human = 0,
    LlmJudge = 1,
    Heuristic = 2,
    UnitTest = 3,
    Guardrail = 4,
    Programmatic = 5,
    Rlvr = 6,
    Api = 7,
}

impl ScoreSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScoreSource::Human => "HUMAN",
            ScoreSource::LlmJudge => "LLM_JUDGE",
            ScoreSource::Heuristic => "HEURISTIC",
            ScoreSource::UnitTest => "UNIT_TEST",
            ScoreSource::Guardrail => "GUARDRAIL",
            ScoreSource::Programmatic => "PROGRAMMATIC",
            ScoreSource::Rlvr => "RLVR",
            ScoreSource::Api => "API",
        }
    }

    /// Strict parser used on external write ingress (REST, ClickHouse, SQL) so unsupported
    /// score sources are rejected explicitly rather than silently rewritten to `HEURISTIC`.
    pub fn from_str_strict(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "HUMAN" | "ANNOTATOR" => Ok(ScoreSource::Human),
            "LLM_JUDGE" | "LLM" | "JUDGE" => Ok(ScoreSource::LlmJudge),
            "HEURISTIC" => Ok(ScoreSource::Heuristic),
            "UNIT_TEST" | "TEST" | "CODE" => Ok(ScoreSource::UnitTest),
            "GUARDRAIL" | "POLICY" => Ok(ScoreSource::Guardrail),
            "PROGRAMMATIC" => Ok(ScoreSource::Programmatic),
            "RLVR" => Ok(ScoreSource::Rlvr),
            "API" => Ok(ScoreSource::Api),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported score source '{other}'; expected one of HUMAN, LLM_JUDGE, HEURISTIC, UNIT_TEST, GUARDRAIL, PROGRAMMATIC, RLVR, API"
            ))),
        }
    }

    /// Loose parser for replicated-log apply and storage replay so committed entries decode
    /// without failing. Below `LEVEL_EXTENDED_SCORE_SOURCES` during replicated apply, maps the
    /// extended labels (`PROGRAMMATIC`, `RLVR`, `API`) to `HEURISTIC` so mixed-version replicas
    /// produce identical state.
    pub fn from_str_loose(s: &str) -> Self {
        let parsed = Self::from_str_strict(s).unwrap_or(ScoreSource::Heuristic);
        #[cfg(feature = "full")]
        if parsed.uses_extended_source_code()
            && crate::cluster::apply_level::replicated_apply_below(
                crate::cluster::apply_level::LEVEL_EXTENDED_SCORE_SOURCES,
            )
        {
            return ScoreSource::Heuristic;
        }
        parsed
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => ScoreSource::Human,
            1 => ScoreSource::LlmJudge,
            3 => ScoreSource::UnitTest,
            4 => ScoreSource::Guardrail,
            5 => ScoreSource::Programmatic,
            6 => ScoreSource::Rlvr,
            7 => ScoreSource::Api,
            _ => ScoreSource::Heuristic,
        }
    }

    /// Returns `true` for extended score source codes (`5..=7`) that require every Multi-Raft
    /// replica to support them before replication.
    #[inline]
    pub fn uses_extended_source_code(self) -> bool {
        matches!(
            self,
            ScoreSource::Programmatic | ScoreSource::Rlvr | ScoreSource::Api
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EvalScore {
    pub score_id: String,
    pub trace_id: TraceId,
    pub span_id: Option<SpanId>,
    pub name: String,
    pub value_num: Option<f64>,
    pub value_bool: Option<bool>,
    pub value_cat: Option<String>,
    pub source: ScoreSource,
    pub evaluator_version: String,
    pub rationale: String,
    pub experiment_id: String,
    pub dataset_item_id: String,
    pub created_ns: u64,
    pub version_ns: u64,
}

/// Canonical tenant-isolated, lossless-ID-safe LWW deduplication key for evaluation scores.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvalScoreLwwKey {
    pub tenant_scope: String,
    pub trace_id: TraceId,
    pub span_id: Option<SpanId>,
    pub raw_span_id: Option<String>,
    pub name: String,
    pub score_id: String,
}

impl EvalScore {
    /// Extract canonical tenant/project isolation scope from embedded score metadata
    /// (`project_id` > `tenant_id` > `org_id` > `workspace_id`, or `""` when untenant-scoped).
    pub fn tenant_scope(&self) -> String {
        let Some(meta) = self.parse_rationale_metadata() else {
            return String::new();
        };
        for k in ["project_id", "tenant_id", "org_id", "workspace_id"] {
            if let Some(val) = meta.get(k) {
                match val {
                    JsonValue::String(s) if !s.trim().is_empty() => return s.trim().to_string(),
                    JsonValue::Int(i) => return i.to_string(),
                    _ => {}
                }
            }
        }
        String::new()
    }

    /// Stamp `tenant_scope` (as `project_id`) into embedded score metadata when non-empty.
    pub fn set_tenant_scope(&mut self, scope: &str) {
        let trimmed = scope.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut extra = BTreeMap::new();
        extra.insert("project_id".to_string(), JsonValue::String(trimmed.to_string()));
        embed_score_metadata_in_rationale(&mut self.rationale, extra);
    }

    /// Build the canonical tenant-isolated, lossless-ID-safe LWW deduplication key for this score.
    pub fn lww_key(&self) -> EvalScoreLwwKey {
        EvalScoreLwwKey {
            tenant_scope: self.tenant_scope(),
            trace_id: self.trace_id,
            span_id: self.span_id,
            raw_span_id: self.raw_span_id(),
            name: self.name.clone(),
            score_id: self.score_id.clone(),
        }
    }

    /// Canonical composite key in the mutable Eval LSM tree.
    ///
    /// Always prefixed by `{trace_id_hex}:` so `EvalLsmStore::scores_for_trace` prefix scans remain
    /// O(log N), while including `tenant_scope` (when present) and lossless `raw_span_id` so
    /// cross-tenant scores and colliding 8-byte `SpanId` hashes NEVER overwrite each other.
    pub fn lsm_key(&self) -> String {
        let span_part = self
            .raw_span_id()
            .or_else(|| self.span_id.map(|s| s.to_hex()))
            .unwrap_or_else(|| "trace".to_string());
        let tenant = self.tenant_scope();
        if tenant.is_empty() {
            format!(
                "{}:{}:{}:{}",
                self.trace_id.to_hex(),
                span_part,
                self.name,
                self.score_id
            )
        } else {
            format!(
                "{}:t={}:{}:{}:{}",
                self.trace_id.to_hex(),
                tenant,
                span_part,
                self.name,
                self.score_id
            )
        }
    }

    /// Legacy unscoped LSM key (`trace_id:span_id:name:score_id`) for backward-compatible
    /// cleanup of pre-tenant-scoped score records.
    pub fn legacy_unscoped_lsm_key(&self) -> String {
        let span_part = self
            .span_id
            .map(|s| s.to_hex())
            .unwrap_or_else(|| "trace".to_string());
        format!(
            "{}:{}:{}:{}",
            self.trace_id.to_hex(),
            span_part,
            self.name,
            self.score_id
        )
    }

    /// Unscoped LSM key keyed by the raw span ID (`trace_id:raw_span_id:name:score_id`), or
    /// `None` when the span ID is canonical or absent.
    ///
    /// [`Self::lsm_key`] keys a non-canonical span ID by its raw text, and earlier builds dropped
    /// the project of a score that carried a plain-text rationale. Such a commented row is stored
    /// under this key, not under [`Self::legacy_unscoped_lsm_key`], which uses the span hex.
    pub fn legacy_unscoped_raw_span_lsm_key(&self) -> Option<String> {
        let raw_span = self.raw_span_id()?;
        Some(format!(
            "{}:{}:{}:{}",
            self.trace_id.to_hex(),
            raw_span,
            self.name,
            self.score_id
        ))
    }

    /// Numeric interpretation for statistical aggregation (bool maps true->1.0, false->0.0).
    pub fn effective_numeric(&self) -> Option<f64> {
        if let Some(n) = self.value_num {
            return Some(n);
        }
        self.value_bool.map(|b| if b { 1.0 } else { 0.0 })
    }

    /// Binary pass interpretation (>= 0.5 for numeric, direct for bool).
    pub fn effective_pass(&self) -> Option<bool> {
        if let Some(b) = self.value_bool {
            return Some(b);
        }
        self.value_num.map(|n| n >= 0.5)
    }

    /// Parse embedded JSON metadata from `self.rationale` (either a pure JSON object `{...}`
    /// or a trailing `\n__meta__:{...}` suffix), if present.
    pub fn parse_rationale_metadata(&self) -> Option<BTreeMap<String, JsonValue>> {
        let trimmed = self.rationale.trim();
        if trimmed.is_empty() {
            return None;
        }
        let candidate = if trimmed.starts_with('{') && trimmed.ends_with('}') {
            trimmed
        } else if let Some((_, tail)) = trimmed.rsplit_once("\n__meta__:") {
            let t = tail.trim();
            if t.starts_with('{') && t.ends_with('}') {
                t
            } else {
                return None;
            }
        } else {
            return None;
        };
        match json::parse(candidate) {
            Ok(JsonValue::Object(m)) => Some(m),
            _ => None,
        }
    }

    /// Extract the lossless original non-canonical `trace_id`, if stored in embedded metadata.
    pub fn raw_trace_id(&self) -> Option<String> {
        self.parse_rationale_metadata()?
            .get(ATTR_RAW_TRACE_ID)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    }

    /// Extract the lossless original non-canonical `span_id`, if stored in embedded metadata.
    pub fn raw_span_id(&self) -> Option<String> {
        self.parse_rationale_metadata()?
            .get(ATTR_RAW_SPAN_ID)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    }

    /// Return the exact lossless `trace_id` (dashed UUID or arbitrary string if non-canonical,
    /// else canonical 32-lowercase-hex).
    pub fn display_trace_id(&self) -> String {
        self.raw_trace_id()
            .unwrap_or_else(|| self.trace_id.to_hex())
    }

    /// Return the exact lossless `span_id` (arbitrary string/UUID/ULID if non-canonical,
    /// else canonical 16-lowercase-hex).
    pub fn display_span_id(&self) -> Option<String> {
        self.raw_span_id()
            .or_else(|| self.span_id.map(|s| s.to_hex()))
    }

    /// Return public rationale with internal `__trajectdb_raw_*` keys stripped from embedded metadata.
    pub fn display_rationale(&self) -> String {
        let trimmed = self.rationale.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if trimmed.starts_with('{')
            && trimmed.ends_with('}')
            && let Ok(JsonValue::Object(mut m)) = json::parse(trimmed)
        {
            if !m.keys().any(|k| is_internal_raw_id_attr(k)) {
                return self.rationale.clone();
            }
            m.retain(|k, _| !is_internal_raw_id_attr(k));
            return if m.is_empty() {
                String::new()
            } else {
                JsonValue::Object(m).to_canonical_string()
            };
        }
        if let Some((head, tail)) = self.rationale.rsplit_once("\n__meta__:") {
            let t = tail.trim();
            if t.starts_with('{')
                && t.ends_with('}')
                && matches!(json::parse(t), Ok(JsonValue::Object(_)))
            {
                return head.to_string();
            }
        }
        self.rationale.clone()
    }

    /// Set `trace_id` and/or `span_id` from arbitrary raw strings, storing internal
    /// `__trajectdb_raw_*` entries in embedded rationale metadata ONLY when non-canonical.
    pub fn set_raw_ids(&mut self, raw_trace_id: Option<&str>, raw_span_id: Option<&str>) {
        let mut raw_meta = BTreeMap::new();
        if let Some(raw_tid) = raw_trace_id {
            let trimmed = raw_tid.trim();
            if !trimmed.is_empty() {
                let (tid, raw_opt) = TraceId::parse_lossless(trimmed);
                self.trace_id = tid;
                if let Some(raw) = raw_opt {
                    raw_meta.insert(ATTR_RAW_TRACE_ID.to_string(), JsonValue::String(raw));
                }
            }
        }
        if let Some(raw_sid) = raw_span_id {
            let trimmed = raw_sid.trim();
            if is_nil_uuid_or_zero_hex(trimmed) {
                self.span_id = None;
            } else {
                let (sid, raw_opt) = SpanId::parse_lossless(trimmed);
                self.span_id = Some(sid);
                if let Some(raw) = raw_opt {
                    raw_meta.insert(ATTR_RAW_SPAN_ID.to_string(), JsonValue::String(raw));
                }
            }
        }
        if !raw_meta.is_empty() {
            embed_score_metadata_in_rationale(&mut self.rationale, raw_meta);
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("score_id".into(), JsonValue::String(self.score_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.display_trace_id()));
        if let Some(s) = self.display_span_id() {
            m.insert("span_id".into(), JsonValue::String(s));
        }
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        if let Some(v) = self.value_num {
            m.insert("value_num".into(), JsonValue::Float(v));
        }
        if let Some(b) = self.value_bool {
            m.insert("value_bool".into(), JsonValue::Bool(b));
        }
        if let Some(c) = &self.value_cat {
            m.insert("value_cat".into(), JsonValue::String(c.clone()));
        }
        m.insert("source".into(), JsonValue::String(self.source.as_str().into()));
        m.insert("evaluator_version".into(), JsonValue::String(self.evaluator_version.clone()));
        let pub_rationale = self.display_rationale();
        if !pub_rationale.is_empty() {
            m.insert("rationale".into(), JsonValue::String(pub_rationale));
        }
        if !self.experiment_id.is_empty() {
            m.insert("experiment_id".into(), JsonValue::String(self.experiment_id.clone()));
        }
        if !self.dataset_item_id.is_empty() {
            m.insert("dataset_item_id".into(), JsonValue::String(self.dataset_item_id.clone()));
        }
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert("version_ns".into(), JsonValue::Int(self.version_ns as i64));
        JsonValue::Object(m)
    }

    /// Lossless JSON for Raft log entries, Raft snapshots and rebalance transfers.
    ///
    /// Same fields as [`Self::to_json`], except `rationale` is the stored value verbatim. The
    /// public form keeps only the user's text, which drops a `\n__meta__:{...}` suffix and with
    /// it `project_id`/`session_id`/`custom_eval_config_id`/`annotator_id`. `tenant_scope()`
    /// and `lsm_key()` read that metadata, so a replica decoding the public form with
    /// [`Self::from_json`] stored a commented score under a different (unscoped) key.
    /// `from_json` already parses the suffix, so older decoders read this form unchanged.
    pub fn to_replication_json(&self) -> JsonValue {
        let mut v = self.to_json();
        if let JsonValue::Object(m) = &mut v {
            if self.rationale.trim().is_empty() {
                m.remove("rationale");
            } else {
                m.insert("rationale".into(), JsonValue::String(self.rationale.clone()));
            }
        }
        v
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Self::from_json_with_mode(v, false)
    }

    pub fn from_json_with_defaults(
        v: &JsonValue,
        default_now_ns: u64,
        default_score_id: &str,
    ) -> Result<Self> {
        Self::from_json_inner(v, Some(default_now_ns), Some(default_score_id), false)
    }

    /// Strict external-ingress parser: rejects unsupported `source` values explicitly outside
    /// replicated apply instead of silently mapping them to `HEURISTIC`. Inside replicated apply,
    /// delegates to loose parsing gated by `LEVEL_EXTENDED_SCORE_SOURCES`.
    pub fn from_json_strict(v: &JsonValue) -> Result<Self> {
        Self::from_json_with_mode(v, true)
    }

    fn from_json_with_mode(v: &JsonValue, strict_external: bool) -> Result<Self> {
        Self::from_json_inner(v, None, None, strict_external)
    }

    fn from_json_inner(
        v: &JsonValue,
        default_now_ns: Option<u64>,
        default_score_id: Option<&str>,
        strict_external: bool,
    ) -> Result<Self> {
        let non_empty_str = |keys: &[&str]| -> Option<&str> {
            keys.iter()
                .filter_map(|k| v.get(k).and_then(|x| x.as_str()).map(str::trim))
                .find(|s| !s.is_empty())
        };
        let first_non_null = |keys: &[&str]| -> Option<&JsonValue> {
            keys.iter()
                .filter_map(|k| v.get(k))
                .find(|val| !matches!(val, JsonValue::Null))
        };

        // Support trace-level, span-level, AND FutureAGI/Langfuse session-level scores!
        // When `trace_id` is absent, empty, OR a nil-UUID (`00000000-...`) while `session_id` /
        // `trace_session_id` is present, deterministically derive
        // `TraceId(BLAKE3("session:" || session_id)[..16])` so session-level evals never fail!
        let explicit_trace = non_empty_str(&["trace_id"]).filter(|s| !is_nil_uuid_or_zero_hex(s));
        let session_str =
            non_empty_str(&["session_id", "trace_session_id"]).filter(|s| !is_nil_uuid_or_zero_hex(s));
        let (trace_id, raw_trace_id) = if let Some(trace_str) = explicit_trace {
            TraceId::parse_lossless(trace_str)
        } else if let Some(sess) = session_str {
            (derive_session_trace_id(sess), None)
        } else {
            return Err(DbError::InvalidArgument(
                "score missing trace_id (or session_id)".into(),
            ));
        };

        let (span_id, raw_span_id) = match non_empty_str(&[
            "span_id",
            "observation_id",
            "observation_span_id",
        ])
        .filter(|s| !is_nil_uuid_or_zero_hex(s))
        {
            Some(s) => {
                let (sid, raw_sid) = SpanId::parse_lossless(s);
                (Some(sid), raw_sid)
            }
            None => (None, None),
        };
        let name = non_empty_str(&[
            "name",
            "eval_name",
            "eval_type_id",
            "label_id",
            "metric_name",
            "custom_eval_config_id",
        ])
        .ok_or_else(|| DbError::InvalidArgument("score missing name".into()))?
        .to_string();
        let now = default_now_ns.unwrap_or_else(now_unix_nanos);

        let annotator = non_empty_str(&["annotator_id", "annotator"]);
        let loose_source = if !strict_external {
            true
        } else {
            #[cfg(feature = "full")]
            {
                crate::engine::in_replicated_apply()
                    || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
            }
            #[cfg(not(feature = "full"))]
            {
                false
            }
        };
        let source = match non_empty_str(&["source", "score_source", "eval_source"]) {
            Some(raw) if loose_source => ScoreSource::from_str_loose(raw),
            Some(raw) => ScoreSource::from_str_strict(raw)?,
            None => {
                if annotator.is_some() {
                    ScoreSource::Human
                } else {
                    ScoreSource::Heuristic
                }
            }
        };
        let explicit_eval_version = non_empty_str(&[
            "evaluator_version",
            "custom_eval_config_id",
            "config_id",
            "annotator_id",
            "annotator",
            "version",
        ]);
        let evaluator_version = explicit_eval_version.unwrap_or("v1").to_string();

        let created_ns = v
            .get("created_ns")
            .and_then(|x| x.as_u64())
            .or_else(|| {
                first_non_null(&["created_at", "timestamp", "start_time"])
                    .and_then(parse_timestamp_to_ns)
            })
            .unwrap_or(now);
        let explicit_version_ns = v
            .get("version_ns")
            .and_then(|x| x.as_u64())
            .or_else(|| {
                first_non_null(&["_version", "_peerdb_version"]).and_then(|x| x.as_u64())
            })
            .or_else(|| v.get("updated_at").and_then(parse_timestamp_to_ns));
        let version_ns = explicit_version_ns.unwrap_or(created_ns);

        // Extract optional tenant scope (`project_id` / `tracer_project_id` / `tenant_id` /
        // `org_id` / `organization_id` / `workspace_id`) so deterministic `score_id` derivation
        // is strictly tenant-isolated and Tenant A can NEVER collide with Tenant B!
        let json_tenant_scope: String = [
            "project_id",
            "tracer_project_id",
            "tenant_id",
            "org_id",
            "organization_id",
            "workspace_id",
        ]
        .iter()
        .find_map(|k| match v.get(k) {
            Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(JsonValue::Int(i)) => Some(i.to_string()),
            Some(JsonValue::UInt(u)) => Some(u.to_string()),
            _ => None,
        })
        .unwrap_or_default();

        // Deterministic `score_id` hierarchy so multi-shard retries NEVER duplicate scores AND
        // cross-tenant retries NEVER collide across tenants:
        // 1. Explicit `score_id` or `id`
        // 2. Explicit `idempotency_key` (or `dedup_key`), scoped by `tenant_scope`
        // 3. Natural deterministic key `(tenant_scope, trace_id, span_id, name, version)` when any
        //    explicit version (`version_ns` / `_version` / `_peerdb_version` / `updated_at` /
        //    `evaluator_version` / `version`) is supplied
        // 4. Random fallback when none of the above are provided.
        let score_id = if let Some(explicit_id) =
            non_empty_str(&["score_id", "id"]).filter(|s| !is_nil_uuid_or_zero_hex(s))
        {
            explicit_id.to_string()
        } else if let Some(idem_key) = non_empty_str(&["idempotency_key", "dedup_key"]) {
            derive_idempotent_score_id_scoped(&json_tenant_scope, idem_key)
        } else if explicit_version_ns.is_some() || explicit_eval_version.is_some() {
            let ver_tag = match (explicit_eval_version, explicit_version_ns) {
                (Some(ev), Some(vn)) => format!("{ev}:{vn}"),
                (Some(ev), None) => ev.to_string(),
                (None, Some(vn)) => vn.to_string(),
                (None, None) => unreachable!(),
            };
            let tid_hex = trace_id.to_hex();
            let sid_hex = span_id.map(|s| s.to_hex());
            derive_deterministic_score_id_scoped(
                &json_tenant_scope,
                raw_trace_id.as_deref().unwrap_or(tid_hex.as_str()),
                raw_span_id.as_deref().or(sid_hex.as_deref()),
                &name,
                &ver_tag,
            )
        } else if let Some(fallback_id) = default_score_id {
            fallback_id.to_string()
        } else {
            format!("sc_{}", SpanId::new_random().to_hex())
        };

        let mut value_num = first_non_null(&["value_num", "output_float", "score", "numeric_value"])
            .and_then(|x| x.as_f64())
            .filter(|f| f.is_finite());
        let mut value_bool = first_non_null(&["value_bool", "output_bool", "passed", "pass"])
            .and_then(parse_flexible_bool);
        let mut value_cat = non_empty_str(&["value_cat", "label", "string_value", "output_str"])
            .map(|s| s.to_string());
        // Convenience: accept generic "value" field
        if let Some(val) = v.get("value") {
            match val {
                JsonValue::Bool(b) => value_bool = Some(*b),
                JsonValue::Int(i) => value_num = Some(*i as f64),
                JsonValue::UInt(u) => value_num = Some(*u as f64),
                JsonValue::Float(f) if f.is_finite() => value_num = Some(*f),
                JsonValue::String(s) if !s.is_empty() => value_cat = Some(s.clone()),
                _ => {}
            }
        }

        let mut rationale = non_empty_str(&[
            "rationale",
            "comment",
            "reason",
            "eval_explanation",
            "notes",
        ])
        .unwrap_or("")
        .to_string();

        // Preserve FutureAGI/tenant metadata and lossless non-canonical `trace_id`/`span_id`
        // regardless of whether a plain-text rationale/comment is present.
        let mut raw_meta = extract_futureagi_score_metadata(v);
        if let Some(rt) = raw_trace_id {
            raw_meta.insert(ATTR_RAW_TRACE_ID.to_string(), JsonValue::String(rt));
        }
        if let Some(rs) = raw_span_id {
            raw_meta.insert(ATTR_RAW_SPAN_ID.to_string(), JsonValue::String(rs));
        }
        if !raw_meta.is_empty() {
            embed_score_metadata_in_rationale(&mut rationale, raw_meta);
        }

        Ok(Self {
            score_id,
            trace_id,
            span_id,
            name,
            value_num,
            value_bool,
            value_cat,
            source,
            evaluator_version,
            rationale,
            experiment_id: non_empty_str(&["experiment_id", "dataset_run_id"])
                .unwrap_or("")
                .to_string(),
            dataset_item_id: non_empty_str(&["dataset_item_id", "dataset_row_id"])
                .unwrap_or("")
                .to_string(),
            created_ns,
            version_ns,
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        write_str(&self.score_id, &mut out);
        out.extend_from_slice(&self.trace_id.0);
        match self.span_id {
            Some(s) => {
                out.push(1);
                out.extend_from_slice(&s.0);
            }
            None => out.push(0),
        }
        write_str(&self.name, &mut out);
        match self.value_num {
            Some(n) => {
                out.push(1);
                out.extend_from_slice(&n.to_le_bytes());
            }
            None => out.push(0),
        }
        match self.value_bool {
            Some(b) => {
                out.push(1);
                out.push(if b { 1 } else { 0 });
            }
            None => out.push(0),
        }
        match &self.value_cat {
            Some(c) => {
                out.push(1);
                write_str(c, &mut out);
            }
            None => out.push(0),
        }
        out.push(self.source as u8);
        write_str(&self.evaluator_version, &mut out);
        write_str(&self.rationale, &mut out);
        write_str(&self.experiment_id, &mut out);
        write_str(&self.dataset_item_id, &mut out);
        varint::encode_u64(self.created_ns, &mut out);
        varint::encode_u64(self.version_ns, &mut out);
        out
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let mut pos = 0;
        let score_id = read_str(data, &mut pos)?;
        if pos + 16 > data.len() {
            return Err(DbError::Codec("truncated score trace_id".into()));
        }
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&data[pos..pos + 16]);
        pos += 16;
        let has_span = read_u8(data, &mut pos)?;
        let span_id = if has_span != 0 {
            if pos + 8 > data.len() {
                return Err(DbError::Codec("truncated score span_id".into()));
            }
            let mut sid = [0u8; 8];
            sid.copy_from_slice(&data[pos..pos + 8]);
            pos += 8;
            Some(SpanId(sid))
        } else {
            None
        };
        let name = read_str(data, &mut pos)?;
        let value_num = if read_u8(data, &mut pos)? != 0 {
            if pos + 8 > data.len() {
                return Err(DbError::Codec("truncated score value_num".into()));
            }
            let v = f64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            pos += 8;
            Some(v)
        } else {
            None
        };
        let value_bool = if read_u8(data, &mut pos)? != 0 {
            Some(read_u8(data, &mut pos)? != 0)
        } else {
            None
        };
        let value_cat = if read_u8(data, &mut pos)? != 0 {
            Some(read_str(data, &mut pos)?)
        } else {
            None
        };
        let source = ScoreSource::from_u8(read_u8(data, &mut pos)?);
        let evaluator_version = read_str(data, &mut pos)?;
        let rationale = read_str(data, &mut pos)?;
        let experiment_id = read_str(data, &mut pos)?;
        let dataset_item_id = read_str(data, &mut pos)?;
        let created_ns = varint::decode_u64(data, &mut pos)?;
        let version_ns = varint::decode_u64(data, &mut pos)?;
        Ok(Self {
            score_id,
            trace_id: TraceId(tid),
            span_id,
            name,
            value_num,
            value_bool,
            value_cat,
            source,
            evaluator_version,
            rationale,
            experiment_id,
            dataset_item_id,
            created_ns,
            version_ns,
        })
    }
}

/// Returns `true` when [`EvalScore::from_json`] derives a fixed (non-random) `score_id`
/// directly from `v` — because the row provides an explicit `score_id`/`id`, an
/// `idempotency_key`/`dedup_key`, an evaluator/annotator/version string column, or an explicit
/// numeric/timestamp version (`version_ns`/`_version`/`_peerdb_version`/`updated_at`).
pub(crate) fn score_json_has_fixed_id(v: &JsonValue) -> bool {
    let non_empty_str = |keys: &[&str]| -> Option<&str> {
        keys.iter()
            .filter_map(|k| v.get(k).and_then(|x| x.as_str()).map(str::trim))
            .find(|s| !s.is_empty())
    };
    let first_non_null = |keys: &[&str]| -> Option<&JsonValue> {
        keys.iter()
            .filter_map(|k| v.get(k))
            .find(|val| !matches!(val, JsonValue::Null))
    };
    if non_empty_str(&["score_id", "id"])
        .filter(|s| !is_nil_uuid_or_zero_hex(s))
        .is_some()
    {
        return true;
    }
    if non_empty_str(&["idempotency_key", "dedup_key"]).is_some() {
        return true;
    }
    if non_empty_str(&[
        "evaluator_version",
        "custom_eval_config_id",
        "config_id",
        "annotator_id",
        "annotator",
        "version",
    ])
    .is_some()
    {
        return true;
    }
    v.get("version_ns")
        .and_then(|x| x.as_u64())
        .or_else(|| first_non_null(&["_version", "_peerdb_version"]).and_then(|x| x.as_u64()))
        .or_else(|| v.get("updated_at").and_then(parse_timestamp_to_ns))
        .is_some()
}

/// Deterministically derive a canonical 128-bit `TraceId` for session-level evaluations where
/// `trace_id` is absent, empty, or the nil UUID (`00000000-0000-0000-0000-000000000000`).
pub fn derive_session_trace_id(session_id: &str) -> TraceId {
    let h = crate::crypto::blake3::hash(format!("session:{}", session_id.trim()).as_bytes());
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&h[0..16]);
    TraceId(arr)
}

/// Deterministically derive a tenant-isolated collision-resistant `score_id` from
/// `(tenant_scope, idempotency_key)` so Tenant A can NEVER collide with Tenant B's score.
pub fn derive_idempotent_score_id_scoped(tenant_scope: &str, idempotency_key: &str) -> String {
    let scope = tenant_scope.trim();
    let key = idempotency_key.trim();
    if scope.is_empty() {
        let h = crate::crypto::blake3::hash(format!("score_idem:{key}").as_bytes());
        return format!("sc_{}", hex_encode(&h[..16]));
    }
    let mut buf = Vec::with_capacity(28 + scope.len() + key.len());
    buf.extend_from_slice(b"score_idem_t:");
    for part in [scope, key] {
        buf.extend_from_slice(&(part.len() as u64).to_le_bytes());
        buf.extend_from_slice(part.as_bytes());
    }
    let h = crate::crypto::blake3::hash(&buf);
    format!("sc_{}", hex_encode(&h[..16]))
}

/// Deterministically derive a collision-resistant `score_id` from an explicit `idempotency_key`
/// so multi-shard retries never duplicate evaluation scores.
pub fn derive_idempotent_score_id(idempotency_key: &str) -> String {
    derive_idempotent_score_id_scoped("", idempotency_key)
}

/// Deterministically derive a tenant-isolated collision-resistant `score_id` from natural score
/// identity `(tenant_scope, trace_id, span_id, name, version)` so Tenant A can NEVER collide with
/// or overwrite Tenant B's score even when IDs coincide.
pub fn derive_deterministic_score_id_scoped(
    tenant_scope: &str,
    trace_id: &str,
    span_id: Option<&str>,
    name: &str,
    version: &str,
) -> String {
    let scope = tenant_scope.trim();
    let mut buf = Vec::with_capacity(
        48 + scope.len() + trace_id.len() + span_id.map_or(0, str::len) + name.len() + version.len(),
    );
    if scope.is_empty() {
        buf.extend_from_slice(b"score_det:");
        for part in [trace_id, span_id.unwrap_or(""), name, version] {
            buf.extend_from_slice(&(part.len() as u64).to_le_bytes());
            buf.extend_from_slice(part.as_bytes());
        }
    } else {
        buf.extend_from_slice(b"score_det_t:");
        for part in [scope, trace_id, span_id.unwrap_or(""), name, version] {
            buf.extend_from_slice(&(part.len() as u64).to_le_bytes());
            buf.extend_from_slice(part.as_bytes());
        }
    }
    let h = crate::crypto::blake3::hash(&buf);
    format!("sc_{}", hex_encode(&h[..16]))
}

/// Deterministically derive a collision-resistant `score_id` from natural score identity
/// `(trace_id, span_id, name, version)` so multi-shard retries never duplicate evaluation scores.
pub fn derive_deterministic_score_id(
    trace_id: &str,
    span_id: Option<&str>,
    name: &str,
    version: &str,
) -> String {
    derive_deterministic_score_id_scoped("", trace_id, span_id, name, version)
}

fn embed_score_metadata_in_rationale(rationale: &mut String, extra: BTreeMap<String, JsonValue>) {
    if extra.is_empty() {
        return;
    }
    let trimmed = rationale.trim();
    if trimmed.is_empty() {
        *rationale = JsonValue::Object(extra).to_canonical_string();
        return;
    }
    if trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && let Ok(JsonValue::Object(mut obj)) = json::parse(trimmed)
    {
        for (k, v) in extra {
            if is_internal_raw_id_attr(&k) {
                obj.insert(k, v);
            } else {
                obj.entry(k).or_insert(v);
            }
        }
        *rationale = JsonValue::Object(obj).to_canonical_string();
        return;
    }
    if let Some((head, tail)) = rationale.rsplit_once("\n__meta__:") {
        let t = tail.trim();
        if t.starts_with('{')
            && t.ends_with('}')
            && let Ok(JsonValue::Object(mut obj)) = json::parse(t)
        {
            for (k, v) in extra {
                obj.insert(k, v);
            }
            *rationale = format!("{head}\n__meta__:{}", JsonValue::Object(obj).to_canonical_string());
            return;
        }
    }
    rationale.push_str("\n__meta__:");
    rationale.push_str(&JsonValue::Object(extra).to_canonical_string());
}

/// Return `true` when a FutureAGI / ClickHouse / PeerDB eval score JSON row carries a truthy
/// `is_deleted` or `_peerdb_is_deleted` flag.
pub fn is_deleted_score_json(v: &JsonValue) -> bool {
    v.get("is_deleted")
        .filter(|x| !matches!(x, JsonValue::Null))
        .or_else(|| {
            v.get("_peerdb_is_deleted")
                .filter(|x| !matches!(x, JsonValue::Null))
        })
        .and_then(parse_flexible_bool)
        .unwrap_or(false)
}

/// Extract extra FutureAGI `tracer_eval_logger_v2` / `model_hub_score` metadata fields that are not
/// first-class columns on `EvalScore` (e.g. `session_id`, `target_type`, `project_id`,
/// `custom_eval_config_id`, `annotator_id`, `_version`, `is_deleted`).
pub fn extract_futureagi_score_metadata(v: &JsonValue) -> BTreeMap<String, JsonValue> {
    let mut meta = BTreeMap::new();
    for (src, dst) in [
        ("trace_session_id", "session_id"),
        ("session_id", "session_id"),
        ("target_type", "target_type"),
        ("tracer_project_id", "project_id"),
        ("project_id", "project_id"),
        ("tenant_id", "tenant_id"),
        ("org_id", "org_id"),
        ("organization_id", "org_id"),
        ("workspace_id", "workspace_id"),
        ("custom_eval_config_id", "custom_eval_config_id"),
        ("annotator_id", "annotator_id"),
    ] {
        if let Some(val) = v.get(src)
            && !matches!(val, JsonValue::Null)
            && !meta.contains_key(dst)
        {
            if let Some(s) = val.as_str()
                && s.trim().is_empty()
            {
                continue;
            }
            meta.insert(dst.to_string(), val.clone());
        }
    }
    if let Some(ver) = v
        .get("_version")
        .filter(|x| !matches!(x, JsonValue::Null))
        .or_else(|| {
            v.get("_peerdb_version")
                .filter(|x| !matches!(x, JsonValue::Null))
        })
        .and_then(|x| x.as_u64())
    {
        meta.insert("_version".into(), JsonValue::Int(ver.min(i64::MAX as u64) as i64));
    }
    if let Some(del) = v
        .get("is_deleted")
        .filter(|x| !matches!(x, JsonValue::Null))
        .or_else(|| {
            v.get("_peerdb_is_deleted")
                .filter(|x| !matches!(x, JsonValue::Null))
        })
        .and_then(parse_flexible_bool)
    {
        meta.insert("is_deleted".into(), JsonValue::Bool(del));
    }
    if let Some(raw_tid) = v
        .get("trace_id")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_nil_uuid_or_zero_hex(s))
        && let (_, Some(non_canon)) = TraceId::parse_lossless(raw_tid)
    {
        meta.insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(non_canon));
    }
    if let Some(raw_sid) = ["span_id", "observation_id", "observation_span_id"]
        .iter()
        .filter_map(|k| v.get(k).and_then(|x| x.as_str()).map(str::trim))
        .find(|s| !s.is_empty() && !is_nil_uuid_or_zero_hex(s))
        && let (_, Some(non_canon)) = SpanId::parse_lossless(raw_sid)
    {
        meta.insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String(non_canon));
    }
    meta
}

/// Zero-copy dataset item: may reference a production trace/span directly by pointer
/// (resolved lazily via Merkle-DAG) OR carry inline input/expected payloads.
#[derive(Debug, Clone, PartialEq)]
pub struct DatasetItem {
    pub item_id: String,
    pub input: Option<JsonValue>,
    pub expected: Option<JsonValue>,
    pub source_trace_id: Option<TraceId>,
    pub source_span_id: Option<SpanId>,
    pub metadata: BTreeMap<String, JsonValue>,
    pub tags: Vec<String>,
}

impl DatasetItem {
    // Use the same reserved keys as spans to retain noncanonical spellings without
    // adding required fields to public Rust struct literals. Only the display IDs
    // are serialized, so the snapshot encoding remains readable by older versions.
    pub fn display_source_trace_id(&self) -> Option<String> {
        self.source_trace_id.map(|tid| {
            self.metadata.get(ATTR_RAW_TRACE_ID)
                .and_then(JsonValue::as_str)
                .filter(|raw| TraceId::parse_lossless(raw).0 == tid)
                .map(str::to_owned)
                .unwrap_or_else(|| tid.to_hex())
        })
    }

    pub fn display_source_span_id(&self) -> Option<String> {
        self.source_span_id.map(|sid| {
            self.metadata.get(ATTR_RAW_SPAN_ID)
                .and_then(JsonValue::as_str)
                .filter(|raw| SpanId::parse_lossless(raw).0 == sid)
                .map(str::to_owned)
                .unwrap_or_else(|| sid.to_hex())
        })
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("item_id".into(), JsonValue::String(self.item_id.clone()));
        if let Some(i) = &self.input {
            m.insert("input".into(), i.clone());
        }
        if let Some(e) = &self.expected {
            m.insert("expected".into(), e.clone());
        }
        if let Some(t) = self.display_source_trace_id() {
            m.insert("source_trace_id".into(), JsonValue::String(t));
        }
        if let Some(s) = self.display_source_span_id() {
            m.insert("source_span_id".into(), JsonValue::String(s));
        }
        let mut metadata = self.metadata.clone();
        metadata.retain(|k, _| !is_internal_raw_id_attr(k));
        if !metadata.is_empty() {
            m.insert("metadata".into(), JsonValue::Object(metadata));
        }
        if !self.tags.is_empty() {
            m.insert(
                "tags".into(),
                JsonValue::Array(self.tags.iter().map(|t| JsonValue::String(t.clone())).collect()),
            );
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let item_id = v
            .get("item_id")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("item_{}", SpanId::new_random().to_hex()));
        let mut metadata = v.get("metadata")
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default();
        metadata.retain(|k, _| !is_internal_raw_id_attr(k));
        let source_trace_id = v.get("source_trace_id").and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty()).map(|s| {
                let (tid, raw) = TraceId::parse_lossless(s);
                if let Some(raw) = raw {
                    metadata.insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(raw));
                }
                tid
            });
        let source_span_id = v.get("source_span_id").and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty()).map(|s| {
                let (sid, raw) = SpanId::parse_lossless(s);
                if let Some(raw) = raw {
                    metadata.insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String(raw));
                }
                sid
            });
        Ok(Self {
            item_id,
            input: v.get("input").cloned(),
            expected: v.get("expected").cloned(),
            source_trace_id,
            source_span_id,
            metadata,
            tags: v
                .get("tags")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default(),
        })
    }
}

/// Immutable copy-on-write versioned evaluation dataset snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct DatasetSnapshot {
    pub name: String,
    /// Zero requests the next available version when submitted to `TrajectDb::put_dataset`.
    pub version: u32,
    pub parent_version: Option<u32>,
    pub description: String,
    pub created_ns: u64,
    pub items: Vec<DatasetItem>,
}

impl DatasetSnapshot {
    pub fn lsm_key(&self) -> String {
        format!("{}:v{:06}", self.name, self.version)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("version".into(), JsonValue::Int(self.version as i64));
        if let Some(pv) = self.parent_version {
            m.insert("parent_version".into(), JsonValue::Int(pv as i64));
        }
        m.insert("description".into(), JsonValue::String(self.description.clone()));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert("item_count".into(), JsonValue::Int(self.items.len() as i64));
        m.insert(
            "items".into(),
            JsonValue::Array(self.items.iter().map(|i| i.to_json()).collect()),
        );
        JsonValue::Object(m)
    }

    /// Metadata-only JSON representation (`name`, `version`, optional `parent_version`,
    /// `description`, `created_ns`, `item_count`) without `items`.
    pub fn to_summary_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("version".into(), JsonValue::Int(self.version as i64));
        if let Some(pv) = self.parent_version {
            m.insert("parent_version".into(), JsonValue::Int(pv as i64));
        }
        m.insert(
            "description".into(),
            JsonValue::String(self.description.clone()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert("item_count".into(), JsonValue::Int(self.items.len() as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        #[cfg(feature = "full")]
        if crate::cluster::multi_raft::current_raft_apply_entry().is_some() {
            return Self::from_json_raft_replay(v);
        }
        Self::from_json_strict(v)
    }

    pub fn from_json_strict(v: &JsonValue) -> Result<Self> {
        Self::parse_snapshot(v, false, false)
    }

    /// Parse a committed Multi-Raft log entry payload. Entries normalized by an upgraded
    /// leader carry `_tdb_raft_strict_version: true` and enforce strict name/version rules
    /// (and apply-time duplicate conflict checks); unmarked entries from legacy leaders
    /// replay compatibly (accepting legacy names, defaulting omitted version to `1`, and
    /// accepting explicit `0`).
    pub fn from_json_raft_replay(v: &JsonValue) -> Result<Self> {
        let strict = v
            .get("_tdb_raft_strict_version")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        #[cfg(feature = "full")]
        crate::cluster::multi_raft::set_current_raft_apply_strict_dataset(strict);
        Self::parse_snapshot(v, false, !strict)
    }

    pub fn validate_name(name: &str) -> Result<()> {
        if name.is_empty()
            || name.chars().any(|c| c.is_control() || c.is_whitespace())
            || name.chars().any(|c| matches!(c, '/' | '?' | '#'))
        {
            return Err(DbError::InvalidArgument(
                "dataset name contains invalid path characters".into(),
            ));
        }
        Ok(())
    }

    fn parse_snapshot(v: &JsonValue, stored: bool, raft_replay: bool) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("dataset missing name".into()))?
            .to_string();
        if !stored && !raft_replay {
            Self::validate_name(&name)?;
        }
        // Older snapshots and legacy committed Raft entries could omit version (defaulting to 1)
        // or contain an explicit version 0. Strict ingress rejects explicit 0 and maps an omitted
        // version to 0 to request automatic allocation.
        let version = match v.get("version") {
            None if raft_replay => 1,
            None if !stored => 0,
            None => return Err(DbError::Codec("stored dataset missing version".into())),
            Some(n) if raft_replay => n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(1),
            Some(n) => n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| stored || *v > 0)
                .ok_or_else(|| {
                    DbError::InvalidArgument(
                        "dataset version must be in 1..=4294967295".into(),
                    )
                })?,
        };
        let parent_version = v.get("parent_version").and_then(|x| x.as_u64()).map(|u| u as u32);
        let description = v
            .get("description")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let created_ns = v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or_else(now_unix_nanos);
        let items = match v.get("items").and_then(|x| x.as_array()) {
            Some(arr) => {
                let mut res = Vec::with_capacity(arr.len());
                for item in arr {
                    res.push(DatasetItem::from_json(item)?);
                }
                res
            }
            None => Vec::new(),
        };
        Ok(Self {
            name,
            version,
            parent_version,
            description,
            created_ns,
            items,
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        let v = json::parse(s)?;
        Self::parse_snapshot(&v, true, false)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Experiment {
    pub experiment_id: String,
    pub name: String,
    pub dataset_name: String,
    pub dataset_version: u32,
    pub agent_name: String,
    pub agent_version: String,
    pub model: String,
    pub prompt_hash: String,
    pub config: BTreeMap<String, JsonValue>,
    pub created_ns: u64,
}

impl Experiment {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("experiment_id".into(), JsonValue::String(self.experiment_id.clone()));
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("dataset_name".into(), JsonValue::String(self.dataset_name.clone()));
        m.insert("dataset_version".into(), JsonValue::Int(self.dataset_version as i64));
        m.insert("agent_name".into(), JsonValue::String(self.agent_name.clone()));
        m.insert("agent_version".into(), JsonValue::String(self.agent_version.clone()));
        m.insert("model".into(), JsonValue::String(self.model.clone()));
        m.insert("prompt_hash".into(), JsonValue::String(self.prompt_hash.clone()));
        m.insert("config".into(), JsonValue::Object(self.config.clone()));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("experiment missing name".into()))?
            .to_string();
        let experiment_id = v
            .get("experiment_id")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| name.clone());
        Ok(Self {
            experiment_id,
            name,
            dataset_name: v.get("dataset_name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            dataset_version: v.get("dataset_version").and_then(|x| x.as_u64()).unwrap_or(1) as u32,
            agent_name: v.get("agent_name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            agent_version: v.get("agent_version").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            model: v.get("model").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            prompt_hash: v.get("prompt_hash").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            config: v.get("config").and_then(|x| x.as_object()).cloned().unwrap_or_default(),
            created_ns: v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        let v = json::parse(s)?;
        Self::from_json(&v)
    }
}

/// Recorded deterministic tool invocation for mock-free offline agent replay.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCassette {
    pub step_index: u32,
    pub tool_name: String,
    pub args_hash: Hash256,
    pub args_text: String,
    pub result_text: String,
    pub status: SpanStatus,
    pub duration_ns: u64,
}

impl ToolCassette {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        m.insert("tool_name".into(), JsonValue::String(self.tool_name.clone()));
        m.insert("args_hash".into(), JsonValue::String(self.args_hash.to_hex()));
        m.insert("args".into(), JsonValue::String(self.args_text.clone()));
        m.insert("result".into(), JsonValue::String(self.result_text.clone()));
        m.insert("status".into(), JsonValue::String(self.status.as_str().into()));
        m.insert("duration_ns".into(), JsonValue::Int(self.duration_ns as i64));
        JsonValue::Object(m)
    }
}

/// Forkable replay checkpoint capturing exact conversation DAG head and tool playback cassettes.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayCheckpoint {
    pub checkpoint_id: String,
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub step_index: u32,
    pub context_dag_head: Option<Hash256>,
    pub env_state_ref: Option<Hash256>,
    pub scratchpad_ref: Option<Hash256>,
    pub cassettes: Vec<ToolCassette>,
    pub created_ns: u64,
}

impl ReplayCheckpoint {
    pub fn lsm_key(&self) -> String {
        format!("{}:step{:06}:{}", self.trace_id.to_hex(), self.step_index, self.checkpoint_id)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("checkpoint_id".into(), JsonValue::String(self.checkpoint_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        m.insert("span_id".into(), JsonValue::String(self.span_id.to_hex()));
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        if let Some(h) = self.context_dag_head {
            m.insert("context_dag_head".into(), JsonValue::String(h.to_hex()));
        }
        if let Some(h) = self.env_state_ref {
            m.insert("env_state_ref".into(), JsonValue::String(h.to_hex()));
        }
        if let Some(h) = self.scratchpad_ref {
            m.insert("scratchpad_ref".into(), JsonValue::String(h.to_hex()));
        }
        m.insert(
            "cassettes".into(),
            JsonValue::Array(self.cassettes.iter().map(|c| c.to_json()).collect()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        write_str(&self.checkpoint_id, &mut out);
        out.extend_from_slice(&self.trace_id.0);
        out.extend_from_slice(&self.span_id.0);
        varint::encode_u64(self.step_index as u64, &mut out);
        write_opt_hash(self.context_dag_head, &mut out);
        write_opt_hash(self.env_state_ref, &mut out);
        write_opt_hash(self.scratchpad_ref, &mut out);
        varint::encode_u64(self.cassettes.len() as u64, &mut out);
        for c in &self.cassettes {
            varint::encode_u64(c.step_index as u64, &mut out);
            write_str(&c.tool_name, &mut out);
            out.extend_from_slice(&c.args_hash.0);
            write_str(&c.args_text, &mut out);
            write_str(&c.result_text, &mut out);
            out.push(c.status as u8);
            varint::encode_u64(c.duration_ns, &mut out);
        }
        varint::encode_u64(self.created_ns, &mut out);
        out
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let mut pos = 0;
        let checkpoint_id = read_str(data, &mut pos)?;
        if pos + 24 > data.len() {
            return Err(DbError::Codec("truncated checkpoint header".into()));
        }
        let mut tid = [0u8; 16];
        tid.copy_from_slice(&data[pos..pos + 16]);
        pos += 16;
        let mut sid = [0u8; 8];
        sid.copy_from_slice(&data[pos..pos + 8]);
        pos += 8;
        let step_index = varint::decode_u64(data, &mut pos)? as u32;
        let context_dag_head = read_opt_hash(data, &mut pos)?;
        let env_state_ref = read_opt_hash(data, &mut pos)?;
        let scratchpad_ref = read_opt_hash(data, &mut pos)?;
        let clen = varint::decode_u64(data, &mut pos)? as usize;
        let mut cassettes = Vec::with_capacity(clen);
        for _ in 0..clen {
            let step = varint::decode_u64(data, &mut pos)? as u32;
            let tool_name = read_str(data, &mut pos)?;
            if pos + 32 > data.len() {
                return Err(DbError::Codec("truncated cassette args_hash".into()));
            }
            let mut ah = [0u8; 32];
            ah.copy_from_slice(&data[pos..pos + 32]);
            pos += 32;
            let args_text = read_str(data, &mut pos)?;
            let result_text = read_str(data, &mut pos)?;
            let status = SpanStatus::from_u8(read_u8(data, &mut pos)?);
            let duration_ns = varint::decode_u64(data, &mut pos)?;
            cassettes.push(ToolCassette {
                step_index: step,
                tool_name,
                args_hash: Hash256(ah),
                args_text,
                result_text,
                status,
                duration_ns,
            });
        }
        let created_ns = varint::decode_u64(data, &mut pos)?;
        Ok(Self {
            checkpoint_id,
            trace_id: TraceId(tid),
            span_id: SpanId(sid),
            step_index,
            context_dag_head,
            env_state_ref,
            scratchpad_ref,
            cassettes,
            created_ns,
        })
    }
}
