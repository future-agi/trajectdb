//! Hot / Warm / Cold / Sequential Tape (`.ttape`) Storage Tiering & Retention TTL Engine.
//!
//! Inspired by ClickHouse Storage Policies (`TTL ... TO VOLUME 'cold' / TO DISK 's3' / DELETE`)
//! and WORM cold-tape archival systems (Glacier Deep Archive / LTO sequential containers).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::codec::json::{self, JsonValue};
use crate::codec::{lz4, varint};
use crate::crypto::blake3;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, Hash256};
use crate::model::span::Span;

const TTAPE_MAGIC: &[u8; 4] = b"TTAP";
const TTAPE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageTier {
    Hot,
    Warm,
    Cold,
    ArchiveTape,
    Expired,
}

impl StorageTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            StorageTier::Hot => "HOT",
            StorageTier::Warm => "WARM",
            StorageTier::Cold => "COLD",
            StorageTier::ArchiveTape => "ARCHIVE_TAPE",
            StorageTier::Expired => "EXPIRED",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "HOT" => StorageTier::Hot,
            "WARM" => StorageTier::Warm,
            "COLD" => StorageTier::Cold,
            "ARCHIVE_TAPE" | "TAPE" | "GLACIER" => StorageTier::ArchiveTape,
            "EXPIRED" => StorageTier::Expired,
            _ => StorageTier::Hot,
        }
    }
}

fn json_value_matches_selector(jv: &JsonValue, expected: &str) -> bool {
    match jv {
        JsonValue::String(s) => s.eq_ignore_ascii_case(expected),
        JsonValue::Bool(b) => {
            (expected.eq_ignore_ascii_case("true") && *b)
                || (expected.eq_ignore_ascii_case("false") && !*b)
                || (expected == "1" && *b)
                || (expected == "0" && !*b)
        }
        JsonValue::Int(i) => i.to_string() == expected,
        JsonValue::Float(f) => f.to_string() == expected,
        _ => false,
    }
}

/// Selector-based retention override (e.g. retain flagged or error traces longer than default TTL).
#[derive(Debug, Clone, PartialEq)]
pub struct RetentionRule {
    pub rule_id: String,
    /// Attribute key (with optional `attributes.` prefix) or core field (`status`, `kind`, `name`,
    /// `model`, `agent_name`, `user_id`, `flagged`).
    pub match_field: String,
    /// Expected scalar string/bool/number representation; `None` matches any present non-null value
    /// (for boolean flags, prefers truthy / present match).
    pub match_value: Option<String>,
    pub warm_after_secs: Option<u64>,
    pub cold_after_secs: Option<u64>,
    pub tape_after_secs: Option<u64>,
    pub expire_after_secs: Option<u64>,
    /// When `true`, matching traces never expire automatically under `apply_retention`.
    pub never_expire: bool,
}

impl RetentionRule {
    pub fn matches_span(&self, span: &Span) -> bool {
        let field = self.match_field.trim();
        if field.is_empty() {
            return false;
        }
        let field_lower = field.to_ascii_lowercase();
        let attr_key = field
            .strip_prefix("attributes.")
            .or_else(|| field.strip_prefix("attr."))
            .unwrap_or(field);

        let check_str = |actual: &str| -> bool {
            match self.match_value.as_deref() {
                Some(exp) => actual.eq_ignore_ascii_case(exp),
                None => !actual.is_empty(),
            }
        };

        // Check core fields only when not explicitly prefixed with `attributes.`
        if !field.starts_with("attributes.") && !field.starts_with("attr.") {
            match field_lower.as_str() {
                "status" => return check_str(span.status.as_str()),
                "kind" => return check_str(span.kind.as_str()),
                "name" => return check_str(&span.name),
                "model" => return check_str(&span.model),
                "agent_name" => return check_str(&span.agent_name),
                "user_id" => return check_str(&span.user_id),
                "session_id" => return check_str(&span.session_id),
                _ => {}
            }
        }

        if let Some(av) = span.attributes.get(attr_key).or_else(|| span.attributes.get(field)) {
            if matches!(av, JsonValue::Null) {
                return false;
            }
            return match self.match_value.as_deref() {
                Some(exp) => json_value_matches_selector(av, exp),
                None => !matches!(av, JsonValue::Bool(false)),
            };
        }
        false
    }

    pub fn evaluate_tier(&self, age_secs: u64) -> StorageTier {
        if !self.never_expire
            && let Some(exp) = self.expire_after_secs
            && age_secs >= exp
        {
            return StorageTier::Expired;
        }
        if let Some(tape) = self.tape_after_secs
            && age_secs >= tape
        {
            return StorageTier::ArchiveTape;
        }
        if let Some(cold) = self.cold_after_secs
            && age_secs >= cold
        {
            return StorageTier::Cold;
        }
        if let Some(warm) = self.warm_after_secs
            && age_secs >= warm
        {
            return StorageTier::Warm;
        }
        StorageTier::Hot
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("rule_id".into(), JsonValue::String(self.rule_id.clone()));
        m.insert("match_field".into(), JsonValue::String(self.match_field.clone()));
        if let Some(ref val) = self.match_value {
            m.insert("match_value".into(), JsonValue::String(val.clone()));
        }
        if let Some(v) = self.warm_after_secs {
            m.insert("warm_after_secs".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.cold_after_secs {
            m.insert("cold_after_secs".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.tape_after_secs {
            m.insert("tape_after_secs".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.expire_after_secs {
            m.insert("expire_after_secs".into(), JsonValue::Int(v as i64));
        }
        if self.never_expire {
            m.insert("never_expire".into(), JsonValue::Bool(true));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let selector = v.get("selector");
        let match_field = v
            .get("match_field")
            .or_else(|| v.get("field"))
            .or_else(|| v.get("attribute"))
            .or_else(|| selector.and_then(|s| s.get("field").or_else(|| s.get("attribute"))))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if match_field.is_empty() {
            return Err(crate::error::DbError::InvalidArgument(
                "retention rule requires non-empty 'match_field' (or 'field')".into(),
            ));
        }
        let val_node = v
            .get("match_value")
            .or_else(|| v.get("value"))
            .or_else(|| selector.and_then(|s| s.get("value")));
        let match_value = val_node.and_then(|x| match x {
            JsonValue::String(s) => Some(s.clone()),
            JsonValue::Bool(b) => Some(b.to_string()),
            JsonValue::Int(i) => Some(i.to_string()),
            JsonValue::Float(f) => Some(f.to_string()),
            JsonValue::Null => None,
            _ => None,
        });
        let rule_id = v
            .get("rule_id")
            .or_else(|| v.get("id"))
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("rule_{match_field}"));
        Ok(Self {
            rule_id,
            match_field,
            match_value,
            warm_after_secs: v.get("warm_after_secs").and_then(|x| x.as_u64()),
            cold_after_secs: v.get("cold_after_secs").and_then(|x| x.as_u64()),
            tape_after_secs: v.get("tape_after_secs").and_then(|x| x.as_u64()),
            expire_after_secs: v.get("expire_after_secs").and_then(|x| x.as_u64()),
            never_expire: v
                .get("never_expire")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        })
    }
}

/// Configurable data retention & automated Hot -> Warm -> Cold -> Tape -> Expire lifecycle policy.
#[derive(Debug, Clone, PartialEq)]
pub struct RetentionPolicy {
    pub policy_id: String,
    pub warm_after_secs: Option<u64>,
    pub cold_after_secs: Option<u64>,
    pub tape_after_secs: Option<u64>,
    pub expire_after_secs: Option<u64>,
    pub keep_eval_scores_forever: bool,
    pub rules: Vec<RetentionRule>,
    pub created_ns: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            policy_id: "default_retention".into(),
            warm_after_secs: Some(7 * 86_400),        // 7 days -> Warm
            cold_after_secs: Some(30 * 86_400),       // 30 days -> Cold Object Store
            tape_after_secs: Some(180 * 86_400),      // 180 days -> Sequential .ttape Archive
            expire_after_secs: Some(365 * 86_400),    // 365 days -> TTL Expiration
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now_unix_nanos(),
        }
    }
}

impl RetentionPolicy {
    pub fn evaluate_tier(&self, age_secs: u64) -> StorageTier {
        if let Some(exp) = self.expire_after_secs
            && age_secs >= exp {
                return StorageTier::Expired;
            }
        if let Some(tape) = self.tape_after_secs
            && age_secs >= tape {
                return StorageTier::ArchiveTape;
            }
        if let Some(cold) = self.cold_after_secs
            && age_secs >= cold {
                return StorageTier::Cold;
            }
        if let Some(warm) = self.warm_after_secs
            && age_secs >= warm {
                return StorageTier::Warm;
            }
        StorageTier::Hot
    }

    /// Evaluate the retention tier given a pre-matched set of rules (for a span or whole trace).
    pub fn evaluate_tier_for_matched_rules(
        &self,
        matching: &[&RetentionRule],
        age_secs: u64,
    ) -> StorageTier {
        let base_tier = self.evaluate_tier(age_secs);
        if matching.is_empty() {
            return base_tier;
        }
        // Longer retention wins: never-expire > non-expired over expired > furthest retention window.
        let mut best_tier = base_tier;
        let mut best_exp: Option<u64> = self.expire_after_secs;
        let mut has_never = self.expire_after_secs.is_none();
        for rule in matching {
            let r_tier = rule.evaluate_tier(age_secs);
            if rule.never_expire || rule.expire_after_secs.is_none() {
                if rule.never_expire {
                    has_never = true;
                }
            } else if let Some(rexp) = rule.expire_after_secs {
                best_exp = Some(best_exp.map_or(rexp, |prev| prev.max(rexp)));
            }
            if r_tier != StorageTier::Expired
                && (best_tier == StorageTier::Expired || (r_tier as u8) < (best_tier as u8))
            {
                best_tier = r_tier;
            }
        }
        if has_never {
            return if best_tier == StorageTier::Expired {
                StorageTier::Warm
            } else {
                best_tier
            };
        }
        if let Some(exp) = best_exp {
            if age_secs < exp && best_tier == StorageTier::Expired {
                return StorageTier::Warm;
            }
            if age_secs >= exp {
                return StorageTier::Expired;
            }
        }
        best_tier
    }

    /// Evaluate the tier for a whole trace: if ANY span matches a rule, that rule protects all spans in the trace.
    pub fn evaluate_tier_for_trace<'a, I>(&self, trace_spans: I, age_secs: u64) -> StorageTier
    where
        I: IntoIterator<Item = &'a Span>,
    {
        if self.rules.is_empty() {
            return self.evaluate_tier(age_secs);
        }
        let mut matched_flags = vec![false; self.rules.len()];
        for span in trace_spans {
            for (idx, rule) in self.rules.iter().enumerate() {
                if !matched_flags[idx] && rule.matches_span(span) {
                    matched_flags[idx] = true;
                }
            }
        }
        let matching: Vec<&RetentionRule> = self
            .rules
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| matched_flags[idx].then_some(r))
            .collect();
        self.evaluate_tier_for_matched_rules(&matching, age_secs)
    }

    /// Evaluate the tier for a specific span after applying the longest matching selector rule.
    pub fn evaluate_tier_for_span(&self, span: &Span, age_secs: u64) -> StorageTier {
        let matching: Vec<&RetentionRule> = self.rules.iter().filter(|r| r.matches_span(span)).collect();
        self.evaluate_tier_for_matched_rules(&matching, age_secs)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("policy_id".into(), JsonValue::String(self.policy_id.clone()));
        if let Some(v) = self.warm_after_secs {
            m.insert("warm_after_secs".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.cold_after_secs {
            m.insert("cold_after_secs".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.tape_after_secs {
            m.insert("tape_after_secs".into(), JsonValue::Int(v as i64));
        }
        if let Some(v) = self.expire_after_secs {
            m.insert("expire_after_secs".into(), JsonValue::Int(v as i64));
        }
        m.insert(
            "keep_eval_scores_forever".into(),
            JsonValue::Bool(self.keep_eval_scores_forever),
        );
        if !self.rules.is_empty() {
            m.insert(
                "rules".into(),
                JsonValue::Array(self.rules.iter().map(RetentionRule::to_json).collect()),
            );
        }
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            policy_id: v
                .get("policy_id")
                .and_then(|x| x.as_str())
                .unwrap_or("default_retention")
                .to_string(),
            warm_after_secs: v.get("warm_after_secs").and_then(|x| x.as_u64()),
            cold_after_secs: v.get("cold_after_secs").and_then(|x| x.as_u64()),
            tape_after_secs: v.get("tape_after_secs").and_then(|x| x.as_u64()),
            expire_after_secs: v.get("expire_after_secs").and_then(|x| x.as_u64()),
            keep_eval_scores_forever: v
                .get("keep_eval_scores_forever")
                .and_then(|x| x.as_bool())
                .unwrap_or(true),
            rules: v
                .get("rules")
                .and_then(|x| x.as_array())
                .map(|arr| arr.iter().map(RetentionRule::from_json).collect::<Result<Vec<_>>>())
                .transpose()?
                .unwrap_or_default(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }
}

#[derive(Debug, Clone)]
pub struct SegmentTierRecord {
    pub segment_id: u64,
    pub file_name: String,
    pub tier: StorageTier,
    pub min_start_ns: u64,
    pub max_start_ns: u64,
    pub size_bytes: u64,
    pub row_count: u32,
    pub cold_key: Option<String>,
    pub tape_path: Option<String>,
    pub updated_ns: u64,
}

impl SegmentTierRecord {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("segment_id".into(), JsonValue::Int(self.segment_id as i64));
        m.insert("file_name".into(), JsonValue::String(self.file_name.clone()));
        m.insert("tier".into(), JsonValue::String(self.tier.as_str().into()));
        m.insert("min_start_ns".into(), JsonValue::Int(self.min_start_ns as i64));
        m.insert("max_start_ns".into(), JsonValue::Int(self.max_start_ns as i64));
        m.insert("size_bytes".into(), JsonValue::Int(self.size_bytes as i64));
        m.insert("row_count".into(), JsonValue::Int(self.row_count as i64));
        if let Some(ref k) = self.cold_key {
            m.insert("cold_key".into(), JsonValue::String(k.clone()));
        }
        if let Some(ref tp) = self.tape_path {
            m.insert("tape_path".into(), JsonValue::String(tp.clone()));
        }
        m.insert("updated_ns".into(), JsonValue::Int(self.updated_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            segment_id: v.get("segment_id").and_then(|x| x.as_u64()).unwrap_or(0),
            file_name: v
                .get("file_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            tier: StorageTier::from_str_loose(
                v.get("tier").and_then(|x| x.as_str()).unwrap_or("HOT"),
            ),
            min_start_ns: v.get("min_start_ns").and_then(|x| x.as_u64()).unwrap_or(0),
            max_start_ns: v.get("max_start_ns").and_then(|x| x.as_u64()).unwrap_or(0),
            size_bytes: v.get("size_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
            row_count: v.get("row_count").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            cold_key: v
                .get("cold_key")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            tape_path: v
                .get("tape_path")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            updated_ns: v.get("updated_ns").and_then(|x| x.as_u64()).unwrap_or(0),
        })
    }
}

/// Persistent `TIER_MANIFEST` manager tracking Hot/Warm/Cold/Tape placement of segments.
pub struct TierManager {
    manifest_path: PathBuf,
    pub policy: RetentionPolicy,
    pub records: BTreeMap<u64, SegmentTierRecord>,
    // Unlike the legacy tier label, this identifies an actual offload and
    // binds it to the exact segment bytes, independently of the pin file.
    pub(crate) tape_hashes: BTreeMap<u64, Hash256>,
}

impl TierManager {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;
        let manifest_path = dir.join("TIER_MANIFEST.json");
        let mut policy = RetentionPolicy::default();
        let mut records = BTreeMap::new();
        let mut tape_hashes = BTreeMap::new();

        if manifest_path.exists() {
            let txt = fs::read_to_string(&manifest_path).map_err(|e| {
                DbError::Corruption(format!(
                    "corrupt TIER_MANIFEST.json at '{}' (refusing silent reset to default policy): {e}; restore from backup or inspect/repair the manifest file before restarting",
                    manifest_path.display()
                ))
            })?;
            let v = json::parse(&txt).map_err(|e| {
                DbError::Corruption(format!(
                    "corrupt TIER_MANIFEST.json at '{}' (refusing silent reset to default policy): {e}; restore from backup or inspect/repair the manifest file before restarting",
                    manifest_path.display()
                ))
            })?;
            if let Some(p) = v.get("policy") {
                policy = RetentionPolicy::from_json(p)?;
            }
            if let Some(arr) = v.get("records").and_then(|x| x.as_array()) {
                for item in arr {
                    let rec = SegmentTierRecord::from_json(item)?;
                    if rec.tier == StorageTier::ArchiveTape
                        && let Some(hash) = item.get("offload_hash").and_then(JsonValue::as_str)
                    {
                        tape_hashes.insert(rec.segment_id, Hash256::from_hex(hash)?);
                    }
                    records.insert(rec.segment_id, rec);
                }
            }
        }

        Ok(Self {
            manifest_path,
            policy,
            records,
            tape_hashes,
        })
    }

    pub fn save(&self) -> Result<()> {
        let mut root = BTreeMap::new();
        root.insert("policy".into(), self.policy.to_json());
        root.insert(
            "records".into(),
            JsonValue::Array(self.records.values().map(|r| {
                let mut value = r.to_json();
                if r.tier == StorageTier::ArchiveTape
                    && let Some(hash) = self.tape_hashes.get(&r.segment_id)
                    && let JsonValue::Object(fields) = &mut value
                {
                    fields.insert("offload_hash".into(), JsonValue::String(hash.to_hex()));
                }
                value
            }).collect()),
        );
        let bytes = JsonValue::Object(root).to_canonical_string().into_bytes();
        let tmp = self.manifest_path.with_extension("json.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &self.manifest_path)?;
        if let Some(parent) = self.manifest_path.parent() {
            crate::storage::kernel_io::sync_dir(parent)?;
        }
        Ok(())
    }

    pub fn register_hot_segment(
        &mut self,
        segment_id: u64,
        file_name: String,
        min_start_ns: u64,
        max_start_ns: u64,
        size_bytes: u64,
        row_count: u32,
    ) {
        self.records.entry(segment_id).or_insert(SegmentTierRecord {
            segment_id,
            file_name,
            tier: StorageTier::Hot,
            min_start_ns,
            max_start_ns,
            size_bytes,
            row_count,
            cold_key: None,
            tape_path: None,
            updated_ns: now_unix_nanos(),
        });
    }
}

/// Summary report returned after writing, verifying, or restoring a `.ttape` sequential archive.
#[derive(Debug, Clone)]
pub struct TapeArchiveReport {
    pub tape_path: String,
    pub entries_count: usize,
    pub total_raw_bytes: u64,
    pub total_tape_bytes: u64,
    pub blake3_verified: usize,
    pub healthy: bool,
    pub entry_names: Vec<String>,
}

impl TapeArchiveReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("tape_path".into(), JsonValue::String(self.tape_path.clone()));
        m.insert("entries_count".into(), JsonValue::Int(self.entries_count as i64));
        m.insert(
            "total_raw_bytes".into(),
            JsonValue::Int(self.total_raw_bytes as i64),
        );
        m.insert(
            "total_tape_bytes".into(),
            JsonValue::Int(self.total_tape_bytes as i64),
        );
        m.insert(
            "compression_ratio".into(),
            JsonValue::Float(self.total_raw_bytes as f64 / self.total_tape_bytes.max(1) as f64),
        );
        m.insert(
            "blake3_verified".into(),
            JsonValue::Int(self.blake3_verified as i64),
        );
        m.insert("healthy".into(), JsonValue::Bool(self.healthy));
        m.insert(
            "entries".into(),
            JsonValue::Array(
                self.entry_names
                    .iter()
                    .map(|n| JsonValue::String(n.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// An offloaded `ArchiveTape` segment record whose bytes may still reside only on an existing `.ttape`.
#[cfg(any(feature = "full", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OffloadedTapeRecord {
    /// Expected tape entry relative path (`segments/<file_name>`).
    pub(crate) entry_name: String,
    /// Saved BLAKE3-256 digest of the offloaded `.tseg` raw bytes (`offload_hash`).
    pub(crate) hash: Hash256,
    /// Recorded destination tape path from `TIER_MANIFEST.json`, if present.
    pub(crate) tape_path: Option<String>,
}

/// Verified packed bytes of one `.ttape` entry
/// (`[PathLen][Path][BLAKE3][RawLen][CompLen][LZ4][EntryCRC32C]`), ready to be written verbatim
/// into a replacement `.ttape` archive without re-compression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PackedTapeEntry {
    pub(crate) rel_path: String,
    pub(crate) raw_len: u64,
    pub(crate) packed_bytes: Vec<u8>,
}

#[cfg(any(feature = "full", test))]
fn tape_paths_match(target: &Path, target_canon: Option<&Path>, recorded: &str) -> bool {
    let rec_path = Path::new(recorded);
    if rec_path == target {
        return true;
    }
    if let (Some(tc), Ok(rc)) = (target_canon, fs::canonicalize(rec_path))
        && tc == rc
    {
        return true;
    }
    false
}

/// Read an existing `.ttape` file at `tape_path` and return the packed bytes of entries whose
/// `(entry_name, hash)` appears in `offloaded`.
///
/// - When `offloaded` is empty, opens nothing and returns an empty vector so an existing damaged
///   tape or unrelated file is replaced as before.
/// - When `tape_path` does not exist, returns an empty vector.
/// - When `tape_path` exists and does not begin with `TTAP` magic, returns `DbError::Corruption`
///   only if at least one record in `offloaded` names `tape_path`; otherwise returns empty.
/// - When `tape_path` begins with `TTAP`, validates header/footer magic, version, full-tape
///   CRC32C, entry count, per-entry framing/CRC32C, and matched-entry payload integrity; any
///   damage returns `DbError::Corruption` and leaves the existing file untouched.
#[cfg(any(feature = "full", test))]
pub(crate) fn read_carried_tape_entries(
    tape_path: impl AsRef<Path>,
    offloaded: &[OffloadedTapeRecord],
) -> Result<Vec<PackedTapeEntry>> {
    use std::collections::HashSet;

    if offloaded.is_empty() {
        return Ok(Vec::new());
    }
    let path = tape_path.as_ref();
    let data = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };

    let target_canon = fs::canonicalize(path).ok();
    let named_by_record = offloaded.iter().any(|r| {
        r.tape_path
            .as_deref()
            .is_some_and(|tp| tape_paths_match(path, target_canon.as_deref(), tp))
    });

    if data.len() < 4 || &data[0..4] != TTAPE_MAGIC {
        if named_by_record {
            return Err(DbError::Corruption("invalid .ttape magic header".into()));
        }
        return Ok(Vec::new());
    }

    if data.len() < 24 || &data[data.len() - 4..] != TTAPE_MAGIC {
        return Err(DbError::Corruption(
            "invalid .ttape magic header/footer".into(),
        ));
    }
    let ver = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if ver != TTAPE_VERSION {
        return Err(DbError::Corruption(format!(
            "unsupported .ttape version {ver}"
        )));
    }
    let payload_end = data.len() - 8;
    let stored_full_crc =
        u32::from_le_bytes(data[payload_end..data.len() - 4].try_into().unwrap());
    if crc32c(&data[..payload_end]) != stored_full_crc {
        return Err(DbError::Corruption(
            "full-tape CRC32C mismatch in .ttape".into(),
        ));
    }
    let entry_count = u64::from_le_bytes(data[8..16].try_into().unwrap()) as usize;
    if entry_count > 1_000_000 {
        return Err(DbError::Corruption("excessive .ttape entry count".into()));
    }

    let wanted: HashSet<(&str, [u8; 32])> = offloaded
        .iter()
        .map(|r| (r.entry_name.as_str(), r.hash.0))
        .collect();
    let mut seen: HashSet<(String, [u8; 32])> = HashSet::new();
    let mut carried: Vec<PackedTapeEntry> = Vec::new();
    let mut pos = 16usize;

    for _ in 0..entry_count {
        let entry_start = pos;
        let plen = varint::decode_u64(&data[..payload_end], &mut pos)
            .map_err(|e| DbError::Corruption(format!("corrupt .ttape path length: {e}")))?
            as usize;
        let p_end = pos
            .checked_add(plen)
            .ok_or_else(|| DbError::Corruption("tape path overflow".into()))?;
        if p_end + 32 + 8 + 4 > payload_end {
            return Err(DbError::Corruption("truncated .ttape entry header".into()));
        }
        let rel_path = String::from_utf8(data[pos..p_end].to_vec())
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        pos = p_end;

        let mut expected_hash = [0u8; 32];
        expected_hash.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;

        let raw_len = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let comp_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;

        let comp_start = pos;
        let c_end = pos
            .checked_add(comp_len)
            .ok_or_else(|| DbError::Corruption("tape comp_len overflow".into()))?;
        if c_end + 4 > payload_end {
            return Err(DbError::Corruption("truncated .ttape payload".into()));
        }
        let stored_entry_crc = u32::from_le_bytes(data[c_end..c_end + 4].try_into().unwrap());
        if crc32c(&data[entry_start..c_end]) != stored_entry_crc {
            return Err(DbError::Corruption(format!(
                "per-entry CRC32C mismatch in .ttape for '{rel_path}'"
            )));
        }
        let entry_end = c_end + 4;
        pos = entry_end;

        if wanted.contains(&(rel_path.as_str(), expected_hash))
            && seen.insert((rel_path.clone(), expected_hash))
        {
            let raw = lz4::decompress(&data[comp_start..c_end]).map_err(|e| {
                DbError::Corruption(format!(
                    "corrupt LZ4 payload in .ttape for '{rel_path}': {e}"
                ))
            })?;
            if raw.len() as u64 != raw_len {
                return Err(DbError::Corruption(format!(
                    "raw length mismatch in .ttape for '{rel_path}'"
                )));
            }
            let actual_hash = blake3::hash(&raw);
            if actual_hash != expected_hash {
                return Err(DbError::Corruption(format!(
                    "BLAKE3 hash mismatch in .ttape for '{rel_path}' (expected {}, got {})",
                    Hash256(expected_hash).to_hex(),
                    Hash256(actual_hash).to_hex()
                )));
            }
            carried.push(PackedTapeEntry {
                rel_path,
                raw_len,
                packed_bytes: data[entry_start..entry_end].to_vec(),
            });
        }
    }

    if pos != payload_end {
        return Err(DbError::Corruption("trailing bytes in .ttape".into()));
    }

    Ok(carried)
}

/// Write a WORM sequential `.ttape` cold-archive container from `(relative_path, raw_bytes)` entries.
/// Format:
///   [Magic "TTAP" 4B][Version u32][EntryCount u64]
///   For each entry:
///     [PathLen varint][Path UTF-8][BLAKE3 32B][RawLen u64][CompLen u32][LZ4 Payload][EntryCRC32C u32]
///   [FullTapeCRC32C u32][Magic "TTAP" 4B]
pub fn write_tape_archive(
    tape_path: impl AsRef<Path>,
    entries: &[(String, Vec<u8>)],
) -> Result<TapeArchiveReport> {
    write_tape_archive_with_hashes(tape_path, entries, &[]).map(|(report, _)| report)
}

pub(crate) fn write_tape_archive_with_hashes(
    tape_path: impl AsRef<Path>,
    entries: &[(String, Vec<u8>)],
    carried_entries: &[PackedTapeEntry],
) -> Result<(TapeArchiveReport, Vec<Hash256>)> {
    let total_entries = carried_entries.len() + entries.len();
    let mut hashes = Vec::with_capacity(entries.len());
    let path = tape_path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut buf = Vec::new();
    buf.extend_from_slice(TTAPE_MAGIC);
    buf.extend_from_slice(&TTAPE_VERSION.to_le_bytes());
    buf.extend_from_slice(&(total_entries as u64).to_le_bytes());

    let mut total_raw = 0u64;
    let mut names = Vec::with_capacity(total_entries);

    for carried in carried_entries {
        total_raw += carried.raw_len;
        names.push(carried.rel_path.clone());
        buf.extend_from_slice(&carried.packed_bytes);
    }

    for (rel_path, raw) in entries {
        total_raw += raw.len() as u64;
        names.push(rel_path.clone());

        let digest = blake3::hash(raw);
        hashes.push(Hash256(digest));
        let comp = lz4::compress(raw);

        let entry_start = buf.len();
        varint::encode_u64(rel_path.len() as u64, &mut buf);
        buf.extend_from_slice(rel_path.as_bytes());
        buf.extend_from_slice(&digest);
        buf.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&comp);
        let entry_crc = crc32c(&buf[entry_start..]);
        buf.extend_from_slice(&entry_crc.to_le_bytes());
    }

    let full_crc = crc32c(&buf);
    buf.extend_from_slice(&full_crc.to_le_bytes());
    buf.extend_from_slice(TTAPE_MAGIC);

    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp = PathBuf::from(tmp_os);
    let write_res: Result<()> = (|| {
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&buf)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(parent) = path.parent()
        && let Ok(df) = crate::storage::kernel_io::DirSync::open(parent)
    {
        df.sync_all()?;
    }

    let report = TapeArchiveReport {
        tape_path: path.to_string_lossy().into_owned(),
        entries_count: total_entries,
        total_raw_bytes: total_raw,
        total_tape_bytes: buf.len() as u64,
        blake3_verified: total_entries,
        healthy: true,
        entry_names: names,
    };
    Ok((report, hashes))
}

pub type TapeEntries = Vec<(String, Vec<u8>)>;

/// Read, verify every entry's CRC32C + BLAKE3-256 hash, and return decoded `(rel_path, raw_bytes)`.
pub fn read_and_verify_tape_archive(
    tape_path: impl AsRef<Path>,
) -> Result<(TapeArchiveReport, TapeEntries)> {
    let path = tape_path.as_ref();
    let data = fs::read(path)?;
    if data.len() < 24 || &data[0..4] != TTAPE_MAGIC || &data[data.len() - 4..] != TTAPE_MAGIC {
        return Err(DbError::Corruption("invalid .ttape magic header/footer".into()));
    }
    let ver = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if ver != TTAPE_VERSION {
        return Err(DbError::Corruption(format!("unsupported .ttape version {ver}")));
    }
    let stored_full_crc =
        u32::from_le_bytes(data[data.len() - 8..data.len() - 4].try_into().unwrap());
    let payload_end = data.len() - 8;
    if crc32c(&data[..payload_end]) != stored_full_crc {
        return Err(DbError::Corruption("full-tape CRC32C mismatch in .ttape".into()));
    }

    let entry_count = u64::from_le_bytes(data[8..16].try_into().unwrap()) as usize;
    if entry_count > 1_000_000 {
        return Err(DbError::Corruption("excessive .ttape entry count".into()));
    }
    let mut pos = 16usize;
    let mut out = Vec::with_capacity(entry_count.min(4096));
    let mut total_raw = 0u64;
    let mut names = Vec::with_capacity(entry_count.min(4096));

    for _ in 0..entry_count {
        let entry_start = pos;
        let plen = varint::decode_u64(&data[..payload_end], &mut pos)? as usize;
        let p_end = pos
            .checked_add(plen)
            .ok_or_else(|| DbError::Corruption("tape path overflow".into()))?;
        if p_end + 32 + 8 + 4 > payload_end {
            return Err(DbError::Corruption("truncated .ttape entry header".into()));
        }
        let rel_path = String::from_utf8(data[pos..p_end].to_vec())
            .map_err(|e| DbError::Corruption(e.to_string()))?;
        pos = p_end;

        let mut expected_hash = [0u8; 32];
        expected_hash.copy_from_slice(&data[pos..pos + 32]);
        pos += 32;

        let raw_len = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        let comp_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;

        let c_end = pos
            .checked_add(comp_len)
            .ok_or_else(|| DbError::Corruption("tape comp_len overflow".into()))?;
        if c_end + 4 > payload_end {
            return Err(DbError::Corruption("truncated .ttape payload".into()));
        }
        let stored_entry_crc = u32::from_le_bytes(data[c_end..c_end + 4].try_into().unwrap());
        if crc32c(&data[entry_start..c_end]) != stored_entry_crc {
            return Err(DbError::Corruption(format!(
                "per-entry CRC32C mismatch in .ttape for '{rel_path}'"
            )));
        }

        let raw = lz4::decompress(&data[pos..c_end])?;
        if raw.len() != raw_len {
            return Err(DbError::Corruption(format!(
                "raw length mismatch in .ttape for '{rel_path}'"
            )));
        }
        let actual_hash = blake3::hash(&raw);
        if actual_hash != expected_hash {
            return Err(DbError::Corruption(format!(
                "BLAKE3 hash mismatch in .ttape for '{rel_path}' (expected {}, got {})",
                Hash256(expected_hash).to_hex(),
                Hash256(actual_hash).to_hex()
            )));
        }
        pos = c_end + 4;
        total_raw += raw.len() as u64;
        names.push(rel_path.clone());
        out.push((rel_path, raw));
    }

    let report = TapeArchiveReport {
        tape_path: path.to_string_lossy().into_owned(),
        entries_count: out.len(),
        total_raw_bytes: total_raw,
        total_tape_bytes: data.len() as u64,
        blake3_verified: out.len(),
        healthy: true,
        entry_names: names,
    };
    Ok((report, out))
}

fn normalize_tape_rel_path(rel: &str) -> Result<String> {
    if rel.is_empty()
        || !rel.is_ascii()
        || rel.contains('\0')
        || rel.starts_with('/')
        || rel.starts_with('\\')
    {
        return Err(DbError::Corruption(format!(
            "unsafe path '{rel}' in .ttape archive"
        )));
    }
    let slash_norm = rel.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(&slash_norm).components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    DbError::Corruption(format!("non-UTF-8 path '{rel}' in .ttape archive"))
                })?;
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(DbError::Corruption(format!(
                    "unsafe path '{rel}' in .ttape archive"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(DbError::Corruption(format!(
            "empty normalized path '{rel}' in .ttape archive"
        )));
    }
    Ok(parts.join("/"))
}

/// Restore every verified entry from a `.ttape` archive back into `dst_dir` (preventing path
/// traversal and NEVER shrinking or overwriting a live append-only `chunks/` file with an older
/// or divergent copy).
pub fn restore_tape_archive(
    tape_path: impl AsRef<Path>,
    dst_dir: impl AsRef<Path>,
) -> Result<TapeArchiveReport> {
    restore_tape_archive_with_stats(tape_path, dst_dir).0
}

/// Same as [`restore_tape_archive`], additionally returning `(any_chunk_file_written, files_written)`
/// even when Pass 2 fails partway through so callers know whether `merkle_idx/` must be rebuilt
/// .
pub fn restore_tape_archive_with_stats(
    tape_path: impl AsRef<Path>,
    dst_dir: impl AsRef<Path>,
) -> (Result<TapeArchiveReport>, bool, usize) {
    restore_tape_archive_checked_with_keyring(tape_path, dst_dir, false, None, |_, _| Ok(()))
}

/// Unified checked tape restore supporting both retired-generation segment validation
/// and KMS-rotated `chunks/compaction_edges.log` semantic subset verification.
pub(crate) fn restore_tape_archive_checked_with_keyring(
    tape_path: impl AsRef<Path>,
    dst_dir: impl AsRef<Path>,
    segments_only: bool,
    key_ring: Option<&crate::crypto::aead::KeyRing>,
    check_segment: impl Fn(&str, &[u8]) -> Result<()>,
) -> (Result<TapeArchiveReport>, bool, usize) {
    let (res, any_chunk, written, _) = restore_tape_archive_checked_with_keyring_and_merge(
        tape_path,
        dst_dir,
        segments_only,
        false,
        key_ring,
        check_segment,
    );
    (res, any_chunk, written)
}

pub(crate) type TapeRestoreMergeOutcome = (Result<TapeArchiveReport>, bool, usize, Vec<(String, Vec<u8>)>);

pub(crate) fn restore_tape_archive_checked_with_keyring_and_merge(
    tape_path: impl AsRef<Path>,
    dst_dir: impl AsRef<Path>,
    segments_only: bool,
    allow_chunk_merge: bool,
    key_ring: Option<&crate::crypto::aead::KeyRing>,
    check_segment: impl Fn(&str, &[u8]) -> Result<()>,
) -> TapeRestoreMergeOutcome {
    let (mut report, entries) = match read_and_verify_tape_archive(tape_path) {
        Ok(v) => v,
        Err(e) => return (Err(e), false, 0, Vec::new()),
    };
    let base = dst_dir.as_ref();
    if let Err(e) = fs::create_dir_all(base) {
        return (Err(e.into()), false, 0, Vec::new());
    }

    // Pass 1 (pre-flight): validate & normalize every entry path AND verify append-only prefix
    // compatibility for every live `chunks/` file (case-insensitively so `CHUNKS/...` cannot
    // bypass the guard on APFS/HFS+ or case-insensitive volumes) BEFORE writing any file to disk.
    let mut to_write: Vec<(PathBuf, Vec<u8>, bool)> = Vec::with_capacity(entries.len());
    let mut merge_chunks: Vec<(String, Vec<u8>)> = Vec::new();
    for (rel, raw) in entries {
        let mut norm_rel = match normalize_tape_rel_path(&rel) {
            Ok(n) => n,
            Err(e) => return (Err(e), false, 0, Vec::new()),
        };
        let norm_lower = norm_rel.to_ascii_lowercase();
        // Only immutable segment payloads belong here. The destination owns its
        // manifest, deletion vectors and purge ledger, including on repeat restores.
        let is_segment = norm_lower.starts_with("segments/");
        if is_segment && !norm_lower.ends_with(".tseg") {
            return (
                Err(DbError::Corruption(format!(
                    "refusing to restore segment metadata '{norm_rel}' from tape"
                ))),
                false,
                0,
                Vec::new(),
            );
        }
        let is_chunk_file = norm_lower == "chunks" || norm_lower.starts_with("chunks/");
        if is_chunk_file && norm_lower.starts_with("chunks/") && !norm_rel.starts_with("chunks/") {
            norm_rel = format!("chunks/{}", &norm_rel["chunks/".len()..]);
        }
        if segments_only {
            if is_chunk_file {
                continue;
            }
            if !norm_rel.starts_with("segments/") || !norm_rel.ends_with(".tseg") {
                return (
                    Err(DbError::Corruption(format!("unexpected tape entry '{norm_rel}'"))),
                    false,
                    0,
                    Vec::new(),
                );
            }
            if let Err(e) = check_segment(&norm_rel, &raw) {
                return (Err(e), false, 0, Vec::new());
            }
        }
        if allow_chunk_merge && is_chunk_file {
            merge_chunks.push((norm_rel, raw));
            continue;
        }
        let full = base.join(&norm_rel);
        if is_chunk_file && full.exists() {
            let live = match fs::read(&full) {
                Ok(b) => b,
                Err(e) => return (Err(e.into()), false, 0, Vec::new()),
            };
            if live.len() >= raw.len() {
                if live[..raw.len()] == raw[..] {
                    // Live append-only pack/log already contains the entire tape copy as a byte
                    // prefix (identical or newer with post-archive appends): NEVER shrink/overwrite!
                    continue;
                }
                if norm_rel == "chunks/compaction_edges.log"
                    && matches!(
                        crate::storage::merkle_dag::compaction_edges_log_is_semantic_subset(
                            &raw, &live, key_ring
                        ),
                        Ok(true)
                    )
                {
                    continue;
                }
                return (
                    Err(DbError::Corruption(format!(
                        "refusing to restore tape entry '{norm_rel}': live file ({} bytes) diverges from tape archive ({} bytes)",
                        live.len(),
                        raw.len()
                    ))),
                    false,
                    0,
                    Vec::new(),
                );
            } else if raw[..live.len()] == live[..] {
                // Live file is a strict prefix of the tape copy (e.g. freshly initialized 0-byte
                // log file): safe to extend without losing any live bytes.
                to_write.push((full, raw, true));
            } else if norm_rel == "chunks/compaction_edges.log"
                && matches!(
                    crate::storage::merkle_dag::compaction_edges_log_is_semantic_subset(
                        &raw, &live, key_ring
                    ),
                    Ok(true)
                )
            {
                continue;
            } else {
                return (
                    Err(DbError::Corruption(format!(
                        "refusing to restore tape entry '{norm_rel}': live file ({} bytes) diverges from tape archive ({} bytes)",
                        live.len(),
                        raw.len()
                    ))),
                    false,
                    0,
                    Vec::new(),
                );
            }
        } else if !is_chunk_file && full.exists() {
            let live = match fs::read(&full) {
                Ok(b) => b,
                Err(e) => return (Err(e.into()), false, 0, Vec::new()),
            };
            if live == raw {
                continue;
            }
            if is_segment {
                // Never replace a file already visible through MANIFEST or reuse a
                // local deletion vector against different physical row positions.
                return (
                    Err(DbError::Corruption(format!(
                        "live segment '{norm_rel}' diverges from tape archive"
                    ))),
                    false,
                    0,
                    Vec::new(),
                );
            }
            to_write.push((full, raw, false));
        } else {
            to_write.push((full, raw, is_chunk_file));
        }
    }

    // Pass 2: write only missing or strictly-extending entries via `.restore.tmp` + `sync_data` + `rename`.
    let mut any_chunk_written = false;
    let mut files_written = 0usize;
    for (idx, (full, raw, is_chunk_file)) in to_write.into_iter().enumerate() {
        if let Some(p) = full.parent()
            && let Err(e) = fs::create_dir_all(p)
        {
            return (Err(e.into()), any_chunk_written, files_written, Vec::new());
        }
        let mut tmp_os = full.as_os_str().to_os_string();
        tmp_os.push(format!(".restore.{}.{idx}.tmp", std::process::id()));
        let tmp = PathBuf::from(tmp_os);
        let write_res: Result<()> = (|| {
            {
                let mut f = File::create(&tmp)?;
                f.write_all(&raw)?;
                f.sync_data()?;
            }
            fs::rename(&tmp, &full)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return (Err(e), any_chunk_written, files_written, Vec::new());
        }
        // Count the renamed file BEFORE directory fsync so a post-rename fsync failure still
        // triggers `merkle_idx/` rebuild.
        files_written += 1;
        if is_chunk_file {
            any_chunk_written = true;
        }
        if let Some(p) = full.parent()
            && let Err(e) = crate::storage::kernel_io::sync_dir(p)
        {
            return (Err(e.into()), any_chunk_written, files_written, Vec::new());
        }
    }
    // Report actual files written (excluding skipped live/identical entries) as `entries_count`.
    report.entries_count = files_written;
    (Ok(report), any_chunk_written, files_written, merge_chunks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::SpanId;

    #[test]
    fn test_ttape_write_verify_tamper_and_restore() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tape_test_{}",
            SpanId::new_random().to_hex()
        ));
        let tape = dir.join("cold_2026.ttape");
        let entries = vec![
            ("segments/seg_00000001.tseg".into(), vec![42u8; 8192]),
            ("chunks/pack_00000001.pak".into(), b"hello multimodal cold archive".repeat(200)),
        ];
        let rep = write_tape_archive(&tape, &entries).unwrap();
        assert_eq!(rep.entries_count, 2);
        assert!(rep.total_tape_bytes < rep.total_raw_bytes);

        let restore_dir = dir.join("restored");
        let r2 = restore_tape_archive(&tape, &restore_dir).unwrap();
        assert_eq!(r2.blake3_verified, 2);
        assert_eq!(
            fs::read(restore_dir.join("segments/seg_00000001.tseg")).unwrap(),
            vec![42u8; 8192]
        );

        // Corrupt 1 bit on tape -> MUST detect!
        let mut bytes = fs::read(&tape).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        fs::write(&tape, bytes).unwrap();
        assert!(read_and_verify_tape_archive(&tape).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_carried_tape_entries_and_write_preserves_order_and_new_hashes_only() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tape_carry_{}",
            SpanId::new_random().to_hex()
        ));
        let tape = dir.join("reuse.ttape");
        let seg1 = b"segment-one-bytes".repeat(128);
        let seg2 = b"segment-two-bytes".repeat(128);
        let chunk = b"chunk-pack-bytes".repeat(64);
        let (_, orig_hashes) = write_tape_archive_with_hashes(
            &tape,
            &[
                ("segments/seg_00000001.tseg".into(), seg1.clone()),
                ("segments/seg_00000002.tseg".into(), seg2.clone()),
                ("chunks/pack_000001.pak".into(), chunk.clone()),
            ],
            &[],
        )
        .unwrap();

        let offloaded = vec![OffloadedTapeRecord {
            entry_name: "segments/seg_00000001.tseg".into(),
            hash: orig_hashes[0],
            tape_path: Some(tape.to_string_lossy().into_owned()),
        }];
        let carried = read_carried_tape_entries(&tape, &offloaded).unwrap();
        assert_eq!(carried.len(), 1);
        assert_eq!(carried[0].rel_path, "segments/seg_00000001.tseg");
        assert_eq!(carried[0].raw_len, seg1.len() as u64);

        let seg3 = b"segment-three-bytes".repeat(128);
        let (rep, new_hashes) = write_tape_archive_with_hashes(
            &tape,
            &[("segments/seg_00000003.tseg".into(), seg3.clone())],
            &carried,
        )
        .unwrap();
        assert_eq!(rep.entries_count, 2);
        assert_eq!(
            rep.entry_names,
            vec![
                "segments/seg_00000001.tseg".to_string(),
                "segments/seg_00000003.tseg".to_string()
            ]
        );
        assert_eq!(new_hashes.len(), 1, "hashes must cover newly archived entries only");
        assert_eq!(new_hashes[0], Hash256(blake3::hash(&seg3)));

        let (_, decoded) = read_and_verify_tape_archive(&tape).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], ("segments/seg_00000001.tseg".into(), seg1));
        assert_eq!(decoded[1], ("segments/seg_00000003.tseg".into(), seg3));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_carried_tape_entries_empty_list_and_corruption_rules() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tape_carry_err_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let tape = dir.join("named.ttape");
        let seg1 = b"segment-one-bytes".repeat(64);
        let (_, hashes) = write_tape_archive_with_hashes(
            &tape,
            &[("segments/seg_00000001.tseg".into(), seg1)],
            &[],
        )
        .unwrap();
        let valid_bytes = fs::read(&tape).unwrap();

        // Empty offloaded list opens nothing (even for corrupt bytes or directories).
        assert!(read_carried_tape_entries(&dir, &[]).unwrap().is_empty());

        let record_named = vec![OffloadedTapeRecord {
            entry_name: "segments/seg_00000001.tseg".into(),
            hash: hashes[0],
            tape_path: Some(tape.to_string_lossy().into_owned()),
        }];

        // Non-existent file -> empty.
        assert!(read_carried_tape_entries(dir.join("missing.ttape"), &record_named)
            .unwrap()
            .is_empty());

        // Plain text file NOT named by any listed record -> empty (not corruption).
        let text = dir.join("other.txt");
        fs::write(&text, b"hello plain text").unwrap();
        assert!(read_carried_tape_entries(&text, &record_named)
            .unwrap()
            .is_empty());

        // File without TTAP magic NAMED by a listed record -> Corruption.
        let mut flipped_first = valid_bytes.clone();
        flipped_first[0] ^= 0x01;
        fs::write(&tape, &flipped_first).unwrap();
        assert!(matches!(
            read_carried_tape_entries(&tape, &record_named),
            Err(DbError::Corruption(_))
        ));

        // File starting with TTAP but truncated / bad CRC -> Corruption even at another path.
        let other_bad = dir.join("other_bad.ttape");
        fs::write(&other_bad, b"TTAPshort").unwrap();
        assert!(matches!(
            read_carried_tape_entries(&other_bad, &record_named),
            Err(DbError::Corruption(_))
        ));

        let mut bad_crc = valid_bytes.clone();
        let mid = bad_crc.len() / 2;
        bad_crc[mid] ^= 0x80;
        fs::write(&other_bad, &bad_crc).unwrap();
        assert!(matches!(
            read_carried_tape_entries(&other_bad, &record_named),
            Err(DbError::Corruption(_))
        ));

        // Valid TTAP at another path carries over matching (name, hash) even though record names
        // a different tape path.
        let other_ok = dir.join("other_ok.ttape");
        fs::write(&other_ok, &valid_bytes).unwrap();
        let carried = read_carried_tape_entries(&other_ok, &record_named).unwrap();
        assert_eq!(carried.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
