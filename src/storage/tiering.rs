//! Hot / Warm / Cold / Sequential Tape (`.ttape`) Storage Tiering & Retention TTL Engine.
//!
//! Inspired by ClickHouse Storage Policies (`TTL ... TO VOLUME 'cold' / TO DISK 's3' / DELETE`)
//! and WORM cold-tape archival systems (Glacier Deep Archive / LTO sequential containers).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::json::{self, JsonValue};
use crate::codec::{lz4, varint};
use crate::crypto::blake3;
use crate::crypto::crc32c::crc32c_append;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, Hash256};
use crate::model::span::Span;

const TTAPE_MAGIC: &[u8; 4] = b"TTAP";
const TTAPE_VERSION_V1: u32 = 1;
const TTAPE_VERSION_V2: u32 = 2;
/// Maximum uncompressed size of a single-block v1 `.ttape` entry (`256 MiB`, matching
/// `lz4::MAX_DECOMPRESSED_SIZE`). Archives containing any larger entry automatically use
/// v2 chunked LZ4 framing so every individual LZ4 frame stays within the decoder safety cap.
const TTAPE_V1_MAX_ENTRY_BYTES: u64 = lz4::MAX_DECOMPRESSED_SIZE as u64;
/// Uncompressed chunk size used when writing v2 `.ttape` entries (`16 MiB`).
/// Bounds streaming memory during write, read-back verification, and restore while keeping
/// LZ4 compression ratios optimal (LZ4 match window is 64 KiB).
const TTAPE_V2_CHUNK_BYTES: usize = 16 * 1024 * 1024;
/// Maximum compressed LZ4 frame size for a single `<= 256 MiB` block (mode=0 raw adds 5 bytes).
const TTAPE_MAX_LZ4_FRAME_BYTES: usize = lz4::MAX_DECOMPRESSED_SIZE + 5;
/// Maximum entry path length in bytes to prevent unbounded allocation on corrupt varints.
const TTAPE_MAX_PATH_BYTES: usize = 64 * 1024;
/// Buffer size for streaming disk I/O, CRC32C, and live-file prefix comparisons.
const TTAPE_IO_BUF_BYTES: usize = 1024 * 1024;

static TTAPE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
type TapeBeforeVerifyHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
thread_local! {
    static TAPE_BEFORE_VERIFY_TEST_HOOK: std::cell::RefCell<Option<TapeBeforeVerifyHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(crate) fn set_tape_before_verify_test_hook(hook: Option<TapeBeforeVerifyHook>) {
    TAPE_BEFORE_VERIFY_TEST_HOOK.with(|h| {
        *h.borrow_mut() = hook;
    });
}

#[cfg(test)]
fn run_tape_before_verify_test_hook(tmp_path: &Path) {
    if let Some(hook) = TAPE_BEFORE_VERIFY_TEST_HOOK.with(|h| h.borrow_mut().take()) {
        hook(tmp_path);
    }
}

#[cfg(not(test))]
fn run_tape_before_verify_test_hook(_tmp_path: &Path) {}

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

/// Write a WORM sequential `.ttape` cold-archive container from `(relative_path, raw_bytes)` entries.
///
/// Format:
///   Header: `[Magic "TTAP" 4B][Version u32 LE][EntryCount u64 LE]`
///   Version 1 (all entries `<= 256 MiB`, single LZ4 block per entry):
///     `[PathLen varint][Path UTF-8][BLAKE3 32B][RawLen u64 LE][CompLen u32 LE][LZ4 Payload][EntryCRC32C u32 LE]`
///   Version 2 (used automatically when any entry exceeds `256 MiB`, chunked LZ4 frames per entry):
///     `[PathLen varint][Path UTF-8][BLAKE3 32B][RawLen u64 LE][ChunkCount u64 LE]`
///     followed by `ChunkCount` chunks `[ChunkCompLen u32 LE][LZ4 Chunk Payload]` and `[EntryCRC32C u32 LE]`
///   Footer: `[FullTapeCRC32C u32 LE][Magic "TTAP" 4B]`
///
/// The temporary archive file is synced to disk and read back end-to-end (checking magic,
/// full-tape CRC32C, per-entry CRC32C, LZ4 decompression, decoded length, and BLAKE3-256)
/// before being atomically renamed into place and reporting `healthy: true`.
pub fn write_tape_archive(
    tape_path: impl AsRef<Path>,
    entries: &[(String, Vec<u8>)],
) -> Result<TapeArchiveReport> {
    write_tape_archive_with_hashes(tape_path, entries).map(|(report, _)| report)
}

pub(crate) fn write_tape_archive_with_hashes(
    tape_path: impl AsRef<Path>,
    entries: &[(String, Vec<u8>)],
) -> Result<(TapeArchiveReport, Vec<Hash256>)> {
    let sources: Vec<TapeWriteSource<'_>> = entries
        .iter()
        .map(|(rel, bytes)| TapeWriteSource::Bytes(rel.as_str(), bytes.as_slice()))
        .collect();
    write_tape_archive_sources(tape_path.as_ref(), &sources, false)
}

/// Stream entries directly from source files on disk into a verified `.ttape` archive without
/// loading entire multi-hundred-MiB entries (such as `chunks/dag_nodes.log` or large `.tseg`
/// segments) into RAM simultaneously.
pub(crate) fn write_tape_archive_from_files_with_hashes(
    tape_path: impl AsRef<Path>,
    sources: &[(String, PathBuf)],
) -> Result<(TapeArchiveReport, Vec<Hash256>)> {
    let inputs: Vec<TapeWriteSource<'_>> = sources
        .iter()
        .map(|(rel, p)| TapeWriteSource::File(rel.as_str(), p.as_path()))
        .collect();
    write_tape_archive_sources(tape_path.as_ref(), &inputs, false)
}

enum TapeWriteSource<'a> {
    Bytes(&'a str, &'a [u8]),
    File(&'a str, &'a Path),
}

impl<'a> TapeWriteSource<'a> {
    fn rel_path(&self) -> &'a str {
        match self {
            Self::Bytes(rel, _) | Self::File(rel, _) => rel,
        }
    }

    fn estimated_len(&self) -> Result<u64> {
        match self {
            Self::Bytes(_, bytes) => Ok(bytes.len() as u64),
            Self::File(_, path) => Ok(fs::metadata(path)?.len()),
        }
    }
}

fn unique_tape_tmp_path(path: &Path) -> PathBuf {
    let seq = TTAPE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".{}.{seq}.tmp", std::process::id()));
    PathBuf::from(os)
}

struct CrcWriter<W: Write> {
    inner: W,
    full_crc: u32,
    entry_crc: u32,
    track_entry_crc: bool,
    bytes_written: u64,
}

impl<W: Write> CrcWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            full_crc: 0,
            entry_crc: 0,
            track_entry_crc: false,
            bytes_written: 0,
        }
    }

    fn begin_entry(&mut self) {
        self.entry_crc = 0;
        self.track_entry_crc = true;
    }

    fn finish_entry_crc(&mut self) -> Result<()> {
        let crc = self.entry_crc;
        self.track_entry_crc = false;
        self.write_tracked(&crc.to_le_bytes())
    }

    fn write_tracked(&mut self, bytes: &[u8]) -> Result<()> {
        self.inner.write_all(bytes)?;
        self.full_crc = crc32c_append(self.full_crc, bytes);
        if self.track_entry_crc {
            self.entry_crc = crc32c_append(self.entry_crc, bytes);
        }
        self.bytes_written = self
            .bytes_written
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| DbError::Corruption("tape archive size overflow".into()))?;
        Ok(())
    }

    fn write_footer(mut self) -> Result<(W, u64)> {
        let full_crc = self.full_crc;
        self.inner.write_all(&full_crc.to_le_bytes())?;
        self.inner.write_all(TTAPE_MAGIC)?;
        self.bytes_written = self
            .bytes_written
            .checked_add(8)
            .ok_or_else(|| DbError::Corruption("tape archive size overflow".into()))?;
        Ok((self.inner, self.bytes_written))
    }
}

fn hash_file_streaming(file: &mut File, io_buf: &mut [u8]) -> Result<(u64, [u8; 32])> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Blake3Hasher::new();
    let mut total = 0u64;
    loop {
        let n = file.read(io_buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&io_buf[..n]);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| DbError::Corruption("tape source file size overflow".into()))?;
    }
    file.seek(SeekFrom::Start(0))?;
    Ok((total, hasher.finalize()))
}

fn write_tape_archive_sources(
    path: &Path,
    sources: &[TapeWriteSource<'_>],
    mut force_v2: bool,
) -> Result<(TapeArchiveReport, Vec<Hash256>)> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    for src in sources {
        let rel = src.rel_path();
        if rel.len() > TTAPE_MAX_PATH_BYTES {
            return Err(DbError::InvalidArgument(format!(
                "tape entry path exceeds maximum length ({} > {TTAPE_MAX_PATH_BYTES})",
                rel.len()
            )));
        }
        if !force_v2 && src.estimated_len()? > TTAPE_V1_MAX_ENTRY_BYTES {
            force_v2 = true;
        }
    }

    loop {
        let version = if force_v2 {
            TTAPE_VERSION_V2
        } else {
            TTAPE_VERSION_V1
        };
        let tmp = unique_tape_tmp_path(path);
        let write_attempt = write_tape_tmp_file(&tmp, sources, version);
        let (expected_entries, total_tape_bytes, need_retry_v2) = match write_attempt {
            Ok(outcome) => outcome,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        if need_retry_v2 {
            let _ = fs::remove_file(&tmp);
            force_v2 = true;
            continue;
        }

        run_tape_before_verify_test_hook(&tmp);

        let verify_res =
            verify_tape_archive_against(&tmp, version, &expected_entries, total_tape_bytes);
        let mut report = match verify_res {
            Ok(rep) => rep,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };

        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(df) = crate::storage::kernel_io::DirSync::open(parent)
        {
            df.sync_all()?;
        }

        report.tape_path = path.to_string_lossy().into_owned();
        let hashes = expected_entries
            .into_iter()
            .map(|(_, _, digest)| Hash256(digest))
            .collect();
        return Ok((report, hashes));
    }
}

type WrittenTapeEntries = Vec<(String, u64, [u8; 32])>;

fn write_tape_tmp_file(
    tmp: &Path,
    sources: &[TapeWriteSource<'_>],
    version: u32,
) -> Result<(WrittenTapeEntries, u64, bool)> {
    let f = File::create(tmp)?;
    let mut writer = CrcWriter::new(BufWriter::with_capacity(TTAPE_IO_BUF_BYTES, f));
    writer.write_tracked(TTAPE_MAGIC)?;
    writer.write_tracked(&version.to_le_bytes())?;
    writer.write_tracked(&(sources.len() as u64).to_le_bytes())?;

    let mut expected_entries = Vec::with_capacity(sources.len());
    let mut path_len_buf = Vec::with_capacity(10);
    let mut io_buf = vec![0u8; TTAPE_IO_BUF_BYTES];
    let mut chunk_buf = Vec::new();

    for src in sources {
        let rel_path = src.rel_path();
        match src {
            TapeWriteSource::Bytes(_, raw) => {
                let raw_len = raw.len() as u64;
                if version == TTAPE_VERSION_V1 && raw_len > TTAPE_V1_MAX_ENTRY_BYTES {
                    return Ok((Vec::new(), 0, true));
                }
                let digest = blake3::hash(raw);
                writer.begin_entry();
                path_len_buf.clear();
                varint::encode_u64(rel_path.len() as u64, &mut path_len_buf);
                writer.write_tracked(&path_len_buf)?;
                writer.write_tracked(rel_path.as_bytes())?;
                writer.write_tracked(&digest)?;
                writer.write_tracked(&raw_len.to_le_bytes())?;

                if version == TTAPE_VERSION_V1 {
                    let comp = lz4::compress(raw);
                    let comp_len = u32::try_from(comp.len()).map_err(|_| {
                        DbError::Codec("tape entry compressed frame exceeds u32::MAX".into())
                    })?;
                    writer.write_tracked(&comp_len.to_le_bytes())?;
                    writer.write_tracked(&comp)?;
                } else {
                    let chunk_count = raw.len().div_ceil(TTAPE_V2_CHUNK_BYTES) as u64;
                    writer.write_tracked(&chunk_count.to_le_bytes())?;
                    for chunk in raw.chunks(TTAPE_V2_CHUNK_BYTES) {
                        let comp = lz4::compress(chunk);
                        let comp_len = u32::try_from(comp.len()).map_err(|_| {
                            DbError::Codec("tape chunk compressed frame exceeds u32::MAX".into())
                        })?;
                        writer.write_tracked(&comp_len.to_le_bytes())?;
                        writer.write_tracked(&comp)?;
                    }
                }
                writer.finish_entry_crc()?;
                expected_entries.push((rel_path.to_owned(), raw_len, digest));
            }
            TapeWriteSource::File(_, src_path) => {
                let mut src_file = File::open(src_path)?;
                let (raw_len, digest) = hash_file_streaming(&mut src_file, &mut io_buf)?;
                if version == TTAPE_VERSION_V1 && raw_len > TTAPE_V1_MAX_ENTRY_BYTES {
                    return Ok((Vec::new(), 0, true));
                }
                writer.begin_entry();
                path_len_buf.clear();
                varint::encode_u64(rel_path.len() as u64, &mut path_len_buf);
                writer.write_tracked(&path_len_buf)?;
                writer.write_tracked(rel_path.as_bytes())?;
                writer.write_tracked(&digest)?;
                writer.write_tracked(&raw_len.to_le_bytes())?;

                let mut pass2_hasher = blake3::Blake3Hasher::new();
                if version == TTAPE_VERSION_V1 {
                    let raw_len_usize = usize::try_from(raw_len).map_err(|_| {
                        DbError::Corruption("tape v1 entry size exceeds platform usize".into())
                    })?;
                    let mut raw = vec![0u8; raw_len_usize];
                    src_file.read_exact(&mut raw)?;
                    pass2_hasher.update(&raw);
                    if pass2_hasher.finalize() != digest {
                        return Err(DbError::Io(std::io::Error::other(format!(
                            "source file '{rel_path}' changed while writing tape archive"
                        ))));
                    }
                    let comp = lz4::compress(&raw);
                    let comp_len = u32::try_from(comp.len()).map_err(|_| {
                        DbError::Codec("tape entry compressed frame exceeds u32::MAX".into())
                    })?;
                    writer.write_tracked(&comp_len.to_le_bytes())?;
                    writer.write_tracked(&comp)?;
                } else {
                    let chunk_count = raw_len.div_ceil(TTAPE_V2_CHUNK_BYTES as u64);
                    writer.write_tracked(&chunk_count.to_le_bytes())?;
                    let mut remaining = raw_len;
                    for _ in 0..chunk_count {
                        let want = remaining.min(TTAPE_V2_CHUNK_BYTES as u64) as usize;
                        if chunk_buf.len() < want {
                            chunk_buf.resize(want, 0);
                        }
                        src_file.read_exact(&mut chunk_buf[..want])?;
                        pass2_hasher.update(&chunk_buf[..want]);
                        let comp = lz4::compress(&chunk_buf[..want]);
                        let comp_len = u32::try_from(comp.len()).map_err(|_| {
                            DbError::Codec("tape chunk compressed frame exceeds u32::MAX".into())
                        })?;
                        writer.write_tracked(&comp_len.to_le_bytes())?;
                        writer.write_tracked(&comp)?;
                        remaining -= want as u64;
                    }
                    if pass2_hasher.finalize() != digest {
                        return Err(DbError::Io(std::io::Error::other(format!(
                            "source file '{rel_path}' changed while writing tape archive"
                        ))));
                    }
                }
                writer.finish_entry_crc()?;
                expected_entries.push((rel_path.to_owned(), raw_len, digest));
            }
        }
    }

    let (mut buf_writer, total_bytes) = writer.write_footer()?;
    buf_writer.flush()?;
    let inner_file = buf_writer
        .into_inner()
        .map_err(|e| DbError::Io(e.into_error()))?;
    inner_file.sync_data()?;
    Ok((expected_entries, total_bytes, false))
}

pub type TapeEntries = Vec<(String, Vec<u8>)>;

#[derive(Debug, Clone)]
struct TapeHeader {
    version: u32,
    entry_count: usize,
    file_len: u64,
    payload_end: u64,
    stored_full_crc: u32,
}

#[derive(Debug, Clone)]
struct VerifiedTapeEntryMeta {
    rel_path: String,
    raw_len: u64,
    expected_hash: [u8; 32],
    payload_offset: u64,
}

struct CrcReader<R: Read> {
    inner: R,
    full_crc: u32,
    entry_crc: u32,
    track_entry_crc: bool,
    pos: u64,
    limit: u64,
}

impl<R: Read> CrcReader<R> {
    fn new(inner: R, initial_full_crc: u32, start_pos: u64, limit: u64) -> Self {
        Self {
            inner,
            full_crc: initial_full_crc,
            entry_crc: 0,
            track_entry_crc: false,
            pos: start_pos,
            limit,
        }
    }

    fn begin_entry(&mut self) {
        self.entry_crc = 0;
        self.track_entry_crc = true;
    }

    fn read_exact_tracked(&mut self, buf: &mut [u8], trunc_msg: &str) -> Result<()> {
        let len = buf.len() as u64;
        if self.pos.checked_add(len).is_none_or(|end| end > self.limit) {
            return Err(DbError::Corruption(trunc_msg.to_owned()));
        }
        self.inner.read_exact(buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                DbError::Corruption(trunc_msg.to_owned())
            } else {
                DbError::Io(e)
            }
        })?;
        self.full_crc = crc32c_append(self.full_crc, buf);
        if self.track_entry_crc {
            self.entry_crc = crc32c_append(self.entry_crc, buf);
        }
        self.pos += len;
        Ok(())
    }

    fn read_varint_u64(&mut self) -> Result<u64> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        let mut byte = [0u8; 1];
        loop {
            self.read_exact_tracked(&mut byte, "truncated .ttape entry header")?;
            let b = byte[0];
            if shift >= 64 || (shift == 63 && b > 1) {
                return Err(DbError::Codec("varint overflow".into()));
            }
            result |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn read_u32_le(&mut self, trunc_msg: &str) -> Result<u32> {
        let mut b = [0u8; 4];
        self.read_exact_tracked(&mut b, trunc_msg)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64_le(&mut self, trunc_msg: &str) -> Result<u64> {
        let mut b = [0u8; 8];
        self.read_exact_tracked(&mut b, trunc_msg)?;
        Ok(u64::from_le_bytes(b))
    }

    fn verify_entry_crc(&mut self, rel_path: &str) -> Result<()> {
        let computed = self.entry_crc;
        self.track_entry_crc = false;
        let stored = self.read_u32_le("truncated .ttape payload")?;
        if computed != stored {
            return Err(DbError::Corruption(format!(
                "per-entry CRC32C mismatch in .ttape for '{rel_path}'"
            )));
        }
        Ok(())
    }
}

trait TapeEntryVisitor {
    fn on_entry_start(&mut self, _idx: usize, _meta: &VerifiedTapeEntryMeta) -> Result<()> {
        Ok(())
    }
    fn on_chunk(&mut self, _idx: usize, _meta: &VerifiedTapeEntryMeta, _chunk: &[u8]) -> Result<()> {
        Ok(())
    }
    fn on_entry_end(&mut self, _idx: usize, _meta: &VerifiedTapeEntryMeta) -> Result<()> {
        Ok(())
    }
}

struct NoopTapeVisitor;
impl TapeEntryVisitor for NoopTapeVisitor {}

struct CollectAllTapeVisitor {
    entries: TapeEntries,
    current: Vec<u8>,
}

impl CollectAllTapeVisitor {
    fn with_capacity(entry_count: usize) -> Self {
        Self {
            entries: Vec::with_capacity(entry_count.min(4096)),
            current: Vec::new(),
        }
    }
}

impl TapeEntryVisitor for CollectAllTapeVisitor {
    fn on_entry_start(&mut self, _idx: usize, meta: &VerifiedTapeEntryMeta) -> Result<()> {
        let cap = usize::try_from(meta.raw_len)
            .map_err(|_| DbError::Corruption("tape entry size exceeds platform usize".into()))?
            .min(64 * 1024 * 1024);
        self.current = Vec::with_capacity(cap);
        Ok(())
    }

    fn on_chunk(
        &mut self,
        _idx: usize,
        _meta: &VerifiedTapeEntryMeta,
        chunk: &[u8],
    ) -> Result<()> {
        self.current.extend_from_slice(chunk);
        Ok(())
    }

    fn on_entry_end(&mut self, _idx: usize, meta: &VerifiedTapeEntryMeta) -> Result<()> {
        self.entries
            .push((meta.rel_path.clone(), std::mem::take(&mut self.current)));
        Ok(())
    }
}

fn open_and_verify_tape_header(file: &mut File) -> Result<(TapeHeader, u32)> {
    let file_len = file.metadata()?.len();
    if file_len < 24 {
        return Err(DbError::Corruption(
            "invalid .ttape magic header/footer".into(),
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut header_bytes = [0u8; 16];
    file.read_exact(&mut header_bytes)?;
    file.seek(SeekFrom::Start(file_len - 8))?;
    let mut footer_bytes = [0u8; 8];
    file.read_exact(&mut footer_bytes)?;

    if &header_bytes[0..4] != TTAPE_MAGIC || &footer_bytes[4..8] != TTAPE_MAGIC {
        return Err(DbError::Corruption(
            "invalid .ttape magic header/footer".into(),
        ));
    }
    let version = u32::from_le_bytes(header_bytes[4..8].try_into().unwrap());
    if version != TTAPE_VERSION_V1 && version != TTAPE_VERSION_V2 {
        return Err(DbError::Corruption(format!(
            "unsupported .ttape version {version}"
        )));
    }
    let stored_full_crc = u32::from_le_bytes(footer_bytes[0..4].try_into().unwrap());
    let payload_end = file_len - 8;

    // Pass 1 (streaming): verify full-tape CRC32C before decoding any entry.
    file.seek(SeekFrom::Start(0))?;
    let mut crc = 0u32;
    let mut remaining = payload_end;
    let mut io_buf = vec![0u8; TTAPE_IO_BUF_BYTES];
    while remaining > 0 {
        let want = remaining.min(io_buf.len() as u64) as usize;
        file.read_exact(&mut io_buf[..want]).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                DbError::Corruption("truncated .ttape archive".into())
            } else {
                DbError::Io(e)
            }
        })?;
        crc = crc32c_append(crc, &io_buf[..want]);
        remaining -= want as u64;
    }
    if crc != stored_full_crc {
        return Err(DbError::Corruption(
            "full-tape CRC32C mismatch in .ttape".into(),
        ));
    }

    let entry_count_u64 = u64::from_le_bytes(header_bytes[8..16].try_into().unwrap());
    if entry_count_u64 > 1_000_000 {
        return Err(DbError::Corruption("excessive .ttape entry count".into()));
    }
    let header_crc = crc32c_append(0, &header_bytes);
    file.seek(SeekFrom::Start(16))?;
    Ok((
        TapeHeader {
            version,
            entry_count: entry_count_u64 as usize,
            file_len,
            payload_end,
            stored_full_crc,
        },
        header_crc,
    ))
}

fn scan_and_verify_tape_entries<V: TapeEntryVisitor>(
    path: &Path,
    file: &mut File,
    header: &TapeHeader,
    header_crc: u32,
    visitor: &mut V,
) -> Result<(TapeArchiveReport, Vec<VerifiedTapeEntryMeta>)> {
    file.seek(SeekFrom::Start(16))?;
    let mut reader = CrcReader::new(
        BufReader::with_capacity(TTAPE_IO_BUF_BYTES, &mut *file),
        header_crc,
        16,
        header.payload_end,
    );

    let mut metas = Vec::with_capacity(header.entry_count.min(4096));
    let mut names = Vec::with_capacity(header.entry_count.min(4096));
    let mut total_raw = 0u64;
    let mut comp_buf: Vec<u8> = Vec::new();

    for idx in 0..header.entry_count {
        reader.begin_entry();
        let plen_u64 = reader.read_varint_u64()?;
        if plen_u64 > TTAPE_MAX_PATH_BYTES as u64 {
            return Err(DbError::Corruption("excessive .ttape path length".into()));
        }
        let plen = plen_u64 as usize;
        let mut path_bytes = vec![0u8; plen];
        reader.read_exact_tracked(&mut path_bytes, "truncated .ttape entry header")?;
        let rel_path =
            String::from_utf8(path_bytes).map_err(|e| DbError::Corruption(e.to_string()))?;

        let mut expected_hash = [0u8; 32];
        reader.read_exact_tracked(&mut expected_hash, "truncated .ttape entry header")?;
        let raw_len = reader.read_u64_le("truncated .ttape entry header")?;
        let payload_offset = reader.pos;

        let meta = VerifiedTapeEntryMeta {
            rel_path: rel_path.clone(),
            raw_len,
            expected_hash,
            payload_offset,
        };
        visitor.on_entry_start(idx, &meta)?;

        let mut hasher = blake3::Blake3Hasher::new();
        let mut decoded_raw_len = 0u64;

        if header.version == TTAPE_VERSION_V1 {
            let comp_len = reader.read_u32_le("truncated .ttape entry header")? as usize;
            if comp_len > TTAPE_MAX_LZ4_FRAME_BYTES {
                return Err(DbError::Corruption(format!(
                    "oversized compressed frame ({comp_len} bytes) in .ttape v1 for '{rel_path}'"
                )));
            }
            comp_buf.resize(comp_len, 0);
            reader.read_exact_tracked(&mut comp_buf, "truncated .ttape payload")?;
            reader.verify_entry_crc(&rel_path)?;

            let max_raw = usize::try_from(raw_len).unwrap_or(usize::MAX);
            let raw = lz4::decompress_bounded(&comp_buf, max_raw)?;
            if raw.len() as u64 != raw_len {
                return Err(DbError::Corruption(format!(
                    "raw length mismatch in .ttape for '{rel_path}'"
                )));
            }
            hasher.update(&raw);
            decoded_raw_len = raw.len() as u64;
            if !raw.is_empty() {
                visitor.on_chunk(idx, &meta, &raw)?;
            }
        } else {
            let chunk_count = reader.read_u64_le("truncated .ttape entry header")?;
            if raw_len == 0 && chunk_count != 0 {
                return Err(DbError::Corruption(format!(
                    "non-zero chunk count ({chunk_count}) for empty .ttape entry '{rel_path}'"
                )));
            }
            if raw_len > 0 && chunk_count == 0 {
                return Err(DbError::Corruption(format!(
                    "zero chunk count for non-empty .ttape entry '{rel_path}'"
                )));
            }
            let rem_payload = reader
                .limit
                .saturating_sub(reader.pos)
                .saturating_sub(4);
            // Each chunk needs at least 4B ChunkCompLen + 5B LZ4 header = 9B.
            if chunk_count > rem_payload / 9 {
                return Err(DbError::Corruption(format!(
                    "truncated .ttape chunk table for '{rel_path}'"
                )));
            }

            for _ in 0..chunk_count {
                let comp_len = reader.read_u32_le("truncated .ttape payload")? as usize;
                if comp_len > TTAPE_MAX_LZ4_FRAME_BYTES {
                    return Err(DbError::Corruption(format!(
                        "oversized chunk frame ({comp_len} bytes) in .ttape v2 for '{rel_path}'"
                    )));
                }
                comp_buf.resize(comp_len, 0);
                reader.read_exact_tracked(&mut comp_buf, "truncated .ttape payload")?;

                let remaining_raw = raw_len.saturating_sub(decoded_raw_len);
                let max_chunk_raw = usize::try_from(remaining_raw)
                    .unwrap_or(usize::MAX)
                    .min(lz4::MAX_DECOMPRESSED_SIZE);
                let chunk_raw = lz4::decompress_bounded(&comp_buf, max_chunk_raw)?;
                if chunk_raw.is_empty() {
                    return Err(DbError::Corruption(format!(
                        "empty chunk in .ttape v2 entry '{rel_path}'"
                    )));
                }
                decoded_raw_len = decoded_raw_len
                    .checked_add(chunk_raw.len() as u64)
                    .ok_or_else(|| DbError::Corruption("tape raw length overflow".into()))?;
                hasher.update(&chunk_raw);
                visitor.on_chunk(idx, &meta, &chunk_raw)?;
            }
            reader.verify_entry_crc(&rel_path)?;
            if decoded_raw_len != raw_len {
                return Err(DbError::Corruption(format!(
                    "raw length mismatch in .ttape for '{rel_path}'"
                )));
            }
        }

        if comp_buf.capacity() > TTAPE_V2_CHUNK_BYTES * 2 {
            comp_buf = Vec::new();
        }

        let actual_hash = hasher.finalize();
        if actual_hash != expected_hash {
            return Err(DbError::Corruption(format!(
                "BLAKE3 hash mismatch in .ttape for '{rel_path}' (expected {}, got {})",
                Hash256(expected_hash).to_hex(),
                Hash256(actual_hash).to_hex()
            )));
        }

        visitor.on_entry_end(idx, &meta)?;
        total_raw = total_raw
            .checked_add(decoded_raw_len)
            .ok_or_else(|| DbError::Corruption("tape total raw length overflow".into()))?;
        names.push(rel_path);
        metas.push(meta);
    }

    if reader.pos != header.payload_end {
        return Err(DbError::Corruption(
            "trailing bytes after final entry in .ttape archive".into(),
        ));
    }
    if reader.full_crc != header.stored_full_crc {
        return Err(DbError::Corruption(
            "full-tape CRC32C mismatch in .ttape".into(),
        ));
    }

    let report = TapeArchiveReport {
        tape_path: path.to_string_lossy().into_owned(),
        entries_count: metas.len(),
        total_raw_bytes: total_raw,
        total_tape_bytes: header.file_len,
        blake3_verified: metas.len(),
        healthy: true,
        entry_names: names,
    };
    Ok((report, metas))
}

fn stream_entry_payload(
    file: &mut File,
    version: u32,
    payload_end: u64,
    meta: &VerifiedTapeEntryMeta,
    mut on_chunk: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    file.seek(SeekFrom::Start(meta.payload_offset))?;
    let mut reader = BufReader::with_capacity(TTAPE_IO_BUF_BYTES, &mut *file);
    let mut pos = meta.payload_offset;
    let mut read_exact_bounded = |buf: &mut [u8]| -> Result<()> {
        let len = buf.len() as u64;
        if pos.checked_add(len).is_none_or(|end| end > payload_end) {
            return Err(DbError::Corruption("truncated .ttape payload".into()));
        }
        reader.read_exact(buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                DbError::Corruption("truncated .ttape payload".into())
            } else {
                DbError::Io(e)
            }
        })?;
        pos += len;
        Ok(())
    };

    let mut hasher = blake3::Blake3Hasher::new();
    let mut comp_buf = Vec::new();

    if version == TTAPE_VERSION_V1 {
        let mut len_b = [0u8; 4];
        read_exact_bounded(&mut len_b)?;
        let comp_len = u32::from_le_bytes(len_b) as usize;
        if comp_len > TTAPE_MAX_LZ4_FRAME_BYTES {
            return Err(DbError::Corruption(format!(
                "oversized compressed frame ({comp_len} bytes) in .ttape v1 for '{}'",
                meta.rel_path
            )));
        }
        comp_buf.resize(comp_len, 0);
        read_exact_bounded(&mut comp_buf)?;
        let max_raw = usize::try_from(meta.raw_len).unwrap_or(usize::MAX);
        let raw = lz4::decompress_bounded(&comp_buf, max_raw)?;
        if raw.len() as u64 != meta.raw_len {
            return Err(DbError::Corruption(format!(
                "raw length mismatch in .ttape for '{}'",
                meta.rel_path
            )));
        }
        hasher.update(&raw);
        if !raw.is_empty() {
            on_chunk(&raw)?;
        }
    } else {
        let mut decoded_raw_len = 0u64;
        let mut cnt_b = [0u8; 8];
        read_exact_bounded(&mut cnt_b)?;
        let chunk_count = u64::from_le_bytes(cnt_b);
        if meta.raw_len == 0 && chunk_count != 0 {
            return Err(DbError::Corruption(format!(
                "non-zero chunk count for empty .ttape entry '{}'",
                meta.rel_path
            )));
        }
        if meta.raw_len > 0 && chunk_count == 0 {
            return Err(DbError::Corruption(format!(
                "zero chunk count for non-empty .ttape entry '{}'",
                meta.rel_path
            )));
        }
        let rem_payload = payload_end.saturating_sub(meta.payload_offset.saturating_add(8)).saturating_sub(4);
        if chunk_count > rem_payload / 9 {
            return Err(DbError::Corruption(format!(
                "truncated .ttape chunk table for '{}'",
                meta.rel_path
            )));
        }
        for _ in 0..chunk_count {
            let mut len_b = [0u8; 4];
            read_exact_bounded(&mut len_b)?;
            let comp_len = u32::from_le_bytes(len_b) as usize;
            if comp_len > TTAPE_MAX_LZ4_FRAME_BYTES {
                return Err(DbError::Corruption(format!(
                    "oversized chunk frame ({comp_len} bytes) in .ttape v2 for '{}'",
                    meta.rel_path
                )));
            }
            comp_buf.resize(comp_len, 0);
            read_exact_bounded(&mut comp_buf)?;
            let remaining_raw = meta.raw_len.saturating_sub(decoded_raw_len);
            let max_chunk_raw = usize::try_from(remaining_raw)
                .unwrap_or(usize::MAX)
                .min(lz4::MAX_DECOMPRESSED_SIZE);
            let chunk_raw = lz4::decompress_bounded(&comp_buf, max_chunk_raw)?;
            if chunk_raw.is_empty() {
                return Err(DbError::Corruption(format!(
                    "empty chunk in .ttape v2 entry '{}'",
                    meta.rel_path
                )));
            }
            decoded_raw_len = decoded_raw_len
                .checked_add(chunk_raw.len() as u64)
                .ok_or_else(|| DbError::Corruption("tape raw length overflow".into()))?;
            hasher.update(&chunk_raw);
            on_chunk(&chunk_raw)?;
        }
        if decoded_raw_len != meta.raw_len {
            return Err(DbError::Corruption(format!(
                "raw length mismatch in .ttape for '{}'",
                meta.rel_path
            )));
        }
    }

    let actual_hash = hasher.finalize();
    if actual_hash != meta.expected_hash {
        return Err(DbError::Corruption(format!(
            "BLAKE3 hash mismatch in .ttape for '{}' (expected {}, got {})",
            meta.rel_path,
            Hash256(meta.expected_hash).to_hex(),
            Hash256(actual_hash).to_hex()
        )));
    }
    Ok(())
}

fn read_entry_payload_vec(
    file: &mut File,
    version: u32,
    payload_end: u64,
    meta: &VerifiedTapeEntryMeta,
) -> Result<Vec<u8>> {
    let cap = usize::try_from(meta.raw_len)
        .map_err(|_| DbError::Corruption("tape entry size exceeds platform usize".into()))?;
    let mut out = Vec::with_capacity(cap.min(64 * 1024 * 1024));
    stream_entry_payload(file, version, payload_end, meta, |chunk| {
        out.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(out)
}

fn verify_tape_archive_against(
    tape_path: &Path,
    expected_version: u32,
    expected_entries: &[(String, u64, [u8; 32])],
    expected_tape_bytes: u64,
) -> Result<TapeArchiveReport> {
    let mut file = File::open(tape_path)?;
    let (header, header_crc) = open_and_verify_tape_header(&mut file)?;
    if header.version != expected_version {
        return Err(DbError::Corruption(format!(
            "tape read-back version mismatch (expected {expected_version}, got {})",
            header.version
        )));
    }
    if header.file_len != expected_tape_bytes {
        return Err(DbError::Corruption(format!(
            "tape read-back length mismatch (expected {expected_tape_bytes} bytes, got {})",
            header.file_len
        )));
    }
    let mut visitor = NoopTapeVisitor;
    let (report, metas) =
        scan_and_verify_tape_entries(tape_path, &mut file, &header, header_crc, &mut visitor)?;
    if metas.len() != expected_entries.len() {
        return Err(DbError::Corruption(format!(
            "tape read-back entry count mismatch (expected {}, got {})",
            expected_entries.len(),
            metas.len()
        )));
    }
    for (meta, (exp_path, exp_len, exp_hash)) in metas.iter().zip(expected_entries.iter()) {
        if meta.rel_path != *exp_path
            || meta.raw_len != *exp_len
            || meta.expected_hash != *exp_hash
        {
            return Err(DbError::Corruption(format!(
                "tape read-back entry mismatch for '{exp_path}'"
            )));
        }
    }
    Ok(report)
}

/// Stream-verify a `.ttape` archive on disk (v1 single-block or v2 chunked) without loading
/// entire entries into RAM. Checks header/footer magic, full-tape CRC32C, per-entry CRC32C,
/// LZ4 decompression of every frame, decoded lengths, and per-entry BLAKE3-256 digests.
pub fn verify_tape_archive(tape_path: impl AsRef<Path>) -> Result<TapeArchiveReport> {
    let path = tape_path.as_ref();
    let mut file = File::open(path)?;
    let (header, header_crc) = open_and_verify_tape_header(&mut file)?;
    let mut visitor = NoopTapeVisitor;
    let (report, _) =
        scan_and_verify_tape_entries(path, &mut file, &header, header_crc, &mut visitor)?;
    Ok(report)
}

/// Read, verify every entry's CRC32C + BLAKE3-256 hash, and return decoded `(rel_path, raw_bytes)`.
/// Supports both v1 single-block and v2 chunked `.ttape` archives.
pub fn read_and_verify_tape_archive(
    tape_path: impl AsRef<Path>,
) -> Result<(TapeArchiveReport, TapeEntries)> {
    let path = tape_path.as_ref();
    let mut file = File::open(path)?;
    let (header, header_crc) = open_and_verify_tape_header(&mut file)?;
    let mut visitor = CollectAllTapeVisitor::with_capacity(header.entry_count);
    let (report, _) =
        scan_and_verify_tape_entries(path, &mut file, &header, header_crc, &mut visitor)?;
    Ok((report, visitor.entries))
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
/// even when Pass 2 fails partway through so callers know whether `merkle_idx/` must be rebuilt.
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
        None,
        key_ring,
        check_segment,
    );
    (res, any_chunk, written)
}

/// Outcome tuple: `(report_result, any_chunk_written_directly, files_written, any_merge_chunks_staged)`.
pub(crate) type TapeRestoreMergeOutcome = (Result<TapeArchiveReport>, bool, usize, bool);

struct LivePrefixCompare {
    file: File,
    live_len: u64,
    compared_bytes: u64,
    diverged: bool,
    full: PathBuf,
    norm_rel: String,
    is_chunk_file: bool,
    is_segment: bool,
}

enum PlannedRestoreAction {
    Write {
        meta_idx: usize,
        full: PathBuf,
        is_chunk_file: bool,
    },
    MergeChunk {
        meta_idx: usize,
        norm_rel: String,
    },
    CheckSegmentOnly {
        meta_idx: usize,
        norm_rel: String,
        full: PathBuf,
    },
    CheckCompactionEdgesSubset {
        meta_idx: usize,
        norm_rel: String,
        full: PathBuf,
        live_len: u64,
    },
}

struct RestorePreflightVisitor<'a> {
    base: &'a Path,
    segments_only: bool,
    allow_chunk_merge: bool,
    first_policy_err: Option<DbError>,
    actions: Vec<PlannedRestoreAction>,
    active_compare: Option<LivePrefixCompare>,
    compare_buf: Vec<u8>,
}

impl<'a> RestorePreflightVisitor<'a> {
    fn new(base: &'a Path, segments_only: bool, allow_chunk_merge: bool) -> Self {
        Self {
            base,
            segments_only,
            allow_chunk_merge,
            first_policy_err: None,
            actions: Vec::new(),
            active_compare: None,
            compare_buf: vec![0u8; TTAPE_IO_BUF_BYTES],
        }
    }

    fn record_policy_err(&mut self, err: DbError) {
        if self.first_policy_err.is_none() {
            self.first_policy_err = Some(err);
        }
        self.active_compare = None;
    }
}

impl TapeEntryVisitor for RestorePreflightVisitor<'_> {
    fn on_entry_start(&mut self, idx: usize, meta: &VerifiedTapeEntryMeta) -> Result<()> {
        self.active_compare = None;
        if self.first_policy_err.is_some() {
            return Ok(());
        }
        let mut norm_rel = match normalize_tape_rel_path(&meta.rel_path) {
            Ok(n) => n,
            Err(e) => {
                self.record_policy_err(e);
                return Ok(());
            }
        };
        let norm_lower = norm_rel.to_ascii_lowercase();
        // Only immutable segment payloads belong here. The destination owns its
        // manifest, deletion vectors and purge ledger, including on repeat restores.
        let is_segment = norm_lower.starts_with("segments/");
        if is_segment && !norm_lower.ends_with(".tseg") {
            self.record_policy_err(DbError::Corruption(format!(
                "refusing to restore segment metadata '{norm_rel}' from tape"
            )));
            return Ok(());
        }
        let is_chunk_file = norm_lower == "chunks" || norm_lower.starts_with("chunks/");
        if is_chunk_file && norm_lower.starts_with("chunks/") && !norm_rel.starts_with("chunks/") {
            norm_rel = format!("chunks/{}", &norm_rel["chunks/".len()..]);
        }
        if self.segments_only {
            if is_chunk_file {
                return Ok(());
            }
            if !norm_rel.starts_with("segments/") || !norm_rel.ends_with(".tseg") {
                self.record_policy_err(DbError::Corruption(format!(
                    "unexpected tape entry '{norm_rel}'"
                )));
                return Ok(());
            }
            let full = self.base.join(&norm_rel);
            self.actions.push(PlannedRestoreAction::CheckSegmentOnly {
                meta_idx: idx,
                norm_rel,
                full,
            });
            return Ok(());
        }
        if self.allow_chunk_merge && is_chunk_file {
            self.actions.push(PlannedRestoreAction::MergeChunk {
                meta_idx: idx,
                norm_rel,
            });
            return Ok(());
        }

        let full = self.base.join(&norm_rel);
        if full.exists() {
            match File::open(&full).and_then(|f| Ok((f.metadata()?.len(), f))) {
                Ok((live_len, file)) => {
                    self.active_compare = Some(LivePrefixCompare {
                        file,
                        live_len,
                        compared_bytes: 0,
                        diverged: false,
                        full,
                        norm_rel,
                        is_chunk_file,
                        is_segment,
                    });
                }
                Err(e) => {
                    self.record_policy_err(e.into());
                }
            }
        } else {
            self.actions.push(PlannedRestoreAction::Write {
                meta_idx: idx,
                full,
                is_chunk_file,
            });
        }
        Ok(())
    }

    fn on_chunk(
        &mut self,
        _idx: usize,
        _meta: &VerifiedTapeEntryMeta,
        chunk: &[u8],
    ) -> Result<()> {
        let Some(state) = self.active_compare.as_mut() else {
            return Ok(());
        };
        if state.diverged || state.compared_bytes >= state.live_len {
            return Ok(());
        }
        let overlap = (state.live_len - state.compared_bytes).min(chunk.len() as u64) as usize;
        let mut off = 0usize;
        while off < overlap {
            let step = (overlap - off).min(self.compare_buf.len());
            if let Err(e) = state.file.read_exact(&mut self.compare_buf[..step]) {
                self.record_policy_err(e.into());
                return Ok(());
            }
            if self.compare_buf[..step] != chunk[off..off + step] {
                state.diverged = true;
                break;
            }
            off += step;
            state.compared_bytes += step as u64;
        }
        Ok(())
    }

    fn on_entry_end(&mut self, idx: usize, meta: &VerifiedTapeEntryMeta) -> Result<()> {
        let Some(state) = self.active_compare.take() else {
            return Ok(());
        };
        if self.first_policy_err.is_some() {
            return Ok(());
        }
        if state.is_chunk_file {
            if state.live_len >= meta.raw_len {
                if !state.diverged {
                    // Live append-only pack/log already contains the entire tape copy as a byte
                    // prefix (identical or newer with post-archive appends): NEVER shrink/overwrite!
                    return Ok(());
                }
                if state.norm_rel == "chunks/compaction_edges.log" {
                    self.actions
                        .push(PlannedRestoreAction::CheckCompactionEdgesSubset {
                            meta_idx: idx,
                            norm_rel: state.norm_rel,
                            full: state.full,
                            live_len: state.live_len,
                        });
                    return Ok(());
                }
                self.record_policy_err(DbError::Corruption(format!(
                    "refusing to restore tape entry '{}': live file ({} bytes) diverges from tape archive ({} bytes)",
                    state.norm_rel, state.live_len, meta.raw_len
                )));
            } else if !state.diverged {
                // Live file is a strict prefix of the tape copy (e.g. freshly initialized 0-byte
                // log file): safe to extend without losing any live bytes.
                self.actions.push(PlannedRestoreAction::Write {
                    meta_idx: idx,
                    full: state.full,
                    is_chunk_file: true,
                });
            } else if state.norm_rel == "chunks/compaction_edges.log" {
                self.actions
                    .push(PlannedRestoreAction::CheckCompactionEdgesSubset {
                        meta_idx: idx,
                        norm_rel: state.norm_rel,
                        full: state.full,
                        live_len: state.live_len,
                    });
            } else {
                self.record_policy_err(DbError::Corruption(format!(
                    "refusing to restore tape entry '{}': live file ({} bytes) diverges from tape archive ({} bytes)",
                    state.norm_rel, state.live_len, meta.raw_len
                )));
            }
        } else if state.live_len == meta.raw_len && !state.diverged {
            return Ok(());
        } else if state.is_segment {
            // Never replace a file already visible through MANIFEST or reuse a
            // local deletion vector against different physical row positions.
            self.record_policy_err(DbError::Corruption(format!(
                "live segment '{}' diverges from tape archive",
                state.norm_rel
            )));
        } else {
            self.actions.push(PlannedRestoreAction::Write {
                meta_idx: idx,
                full: state.full,
                is_chunk_file: false,
            });
        }
        Ok(())
    }
}

pub(crate) fn restore_tape_archive_checked_with_keyring_and_merge(
    tape_path: impl AsRef<Path>,
    dst_dir: impl AsRef<Path>,
    segments_only: bool,
    merge_chunks_dir: Option<&Path>,
    key_ring: Option<&crate::crypto::aead::KeyRing>,
    check_segment: impl Fn(&str, &[u8]) -> Result<()>,
) -> TapeRestoreMergeOutcome {
    let tape_path_ref = tape_path.as_ref();
    let mut tape_file = match File::open(tape_path_ref) {
        Ok(f) => f,
        Err(e) => return (Err(e.into()), false, 0, false),
    };
    let (header, header_crc) = match open_and_verify_tape_header(&mut tape_file) {
        Ok(h) => h,
        Err(e) => return (Err(e), false, 0, false),
    };
    let base = dst_dir.as_ref();
    if let Err(e) = fs::create_dir_all(base) {
        return (Err(e.into()), false, 0, false);
    }

    // Pass 1 (streaming verify + pre-flight): verify full-tape CRC32C, every entry's CRC32C,
    // LZ4 payloads, and BLAKE3-256 hashes while checking append-only prefix compatibility for
    // live `chunks/` files without buffering whole multi-hundred-MiB entries in RAM.
    let mut visitor = RestorePreflightVisitor::new(base, segments_only, merge_chunks_dir.is_some());
    let (mut report, metas) = match scan_and_verify_tape_entries(
        tape_path_ref,
        &mut tape_file,
        &header,
        header_crc,
        &mut visitor,
    ) {
        Ok(v) => v,
        Err(e) => return (Err(e), false, 0, false),
    };
    if let Some(err) = visitor.first_policy_err {
        return (Err(err), false, 0, false);
    }

    // Complete deferred Pass 1 semantic checks (guaranteed to run AFTER the entire tape has
    // passed CRC32C and BLAKE3 verification, and BEFORE any file is written to disk).
    let mut to_write: Vec<(usize, PathBuf, bool)> = Vec::new();
    let mut merge_chunk_entries: Vec<(usize, String)> = Vec::new();

    for action in visitor.actions {
        match action {
            PlannedRestoreAction::Write {
                meta_idx,
                full,
                is_chunk_file,
            } => {
                to_write.push((meta_idx, full, is_chunk_file));
            }
            PlannedRestoreAction::MergeChunk { meta_idx, norm_rel } => {
                merge_chunk_entries.push((meta_idx, norm_rel));
            }
            PlannedRestoreAction::CheckCompactionEdgesSubset {
                meta_idx,
                norm_rel,
                full,
                live_len,
            } => {
                let live = match fs::read(&full) {
                    Ok(b) => b,
                    Err(e) => return (Err(e.into()), false, 0, false),
                };
                let raw = match read_entry_payload_vec(
                    &mut tape_file,
                    header.version,
                    header.payload_end,
                    &metas[meta_idx],
                ) {
                    Ok(b) => b,
                    Err(e) => return (Err(e), false, 0, false),
                };
                if matches!(
                    crate::storage::merkle_dag::compaction_edges_log_is_semantic_subset(
                        &raw, &live, key_ring
                    ),
                    Ok(true)
                ) {
                    continue;
                }
                return (
                    Err(DbError::Corruption(format!(
                        "refusing to restore tape entry '{norm_rel}': live file ({live_len} bytes) diverges from tape archive ({} bytes)",
                        metas[meta_idx].raw_len
                    ))),
                    false,
                    0,
                    false,
                );
            }
            PlannedRestoreAction::CheckSegmentOnly {
                meta_idx,
                norm_rel,
                full,
            } => {
                let raw = match read_entry_payload_vec(
                    &mut tape_file,
                    header.version,
                    header.payload_end,
                    &metas[meta_idx],
                ) {
                    Ok(b) => b,
                    Err(e) => return (Err(e), false, 0, false),
                };
                if let Err(e) = check_segment(&norm_rel, &raw) {
                    return (Err(e), false, 0, false);
                }
                if full.exists() {
                    let live = match fs::read(&full) {
                        Ok(b) => b,
                        Err(e) => return (Err(e.into()), false, 0, false),
                    };
                    if live == raw {
                        continue;
                    }
                    return (
                        Err(DbError::Corruption(format!(
                            "live segment '{norm_rel}' diverges from tape archive"
                        ))),
                        false,
                        0,
                        false,
                    );
                }
                to_write.push((meta_idx, full, false));
            }
        }
    }

    // Pass 2: stream missing or strictly-extending entries via `.restore.tmp` + `sync_data` + `rename`.
    let mut any_chunk_written = false;
    let mut files_written = 0usize;
    for (idx, (meta_idx, full, is_chunk_file)) in to_write.into_iter().enumerate() {
        if let Some(p) = full.parent()
            && let Err(e) = fs::create_dir_all(p)
        {
            return (Err(e.into()), any_chunk_written, files_written, false);
        }
        let mut tmp_os = full.as_os_str().to_os_string();
        tmp_os.push(format!(".restore.{}.{idx}.tmp", std::process::id()));
        let tmp = PathBuf::from(tmp_os);
        let write_res: Result<()> = (|| {
            {
                let mut w = BufWriter::with_capacity(TTAPE_IO_BUF_BYTES, File::create(&tmp)?);
                stream_entry_payload(
                    &mut tape_file,
                    header.version,
                    header.payload_end,
                    &metas[meta_idx],
                    |chunk| {
                        w.write_all(chunk)?;
                        Ok(())
                    },
                )?;
                w.flush()?;
                w.into_inner()
                    .map_err(|e| DbError::Io(e.into_error()))?
                    .sync_data()?;
            }
            fs::rename(&tmp, &full)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return (Err(e), any_chunk_written, files_written, false);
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
            return (Err(e.into()), any_chunk_written, files_written, false);
        }
    }

    // Stream chunk-merge files into caller-provided staging directory without buffering in RAM.
    let mut any_merge_chunks = false;
    if let Some(merge_dir) = merge_chunks_dir
        && !merge_chunk_entries.is_empty()
    {
        for (meta_idx, norm_rel) in merge_chunk_entries {
            if let Some(name) = norm_rel.strip_prefix("chunks/")
                && !name.is_empty()
                && !name.contains('/')
            {
                if !any_merge_chunks
                    && let Err(e) = fs::create_dir_all(merge_dir)
                {
                    return (Err(e.into()), any_chunk_written, files_written, false);
                }
                let dst_file = merge_dir.join(name);
                let stage_res: Result<()> = (|| {
                    let mut w =
                        BufWriter::with_capacity(TTAPE_IO_BUF_BYTES, File::create(&dst_file)?);
                    stream_entry_payload(
                        &mut tape_file,
                        header.version,
                        header.payload_end,
                        &metas[meta_idx],
                        |chunk| {
                            w.write_all(chunk)?;
                            Ok(())
                        },
                    )?;
                    w.flush()?;
                    Ok(())
                })();
                if let Err(e) = stage_res {
                    return (Err(e), any_chunk_written, files_written, any_merge_chunks);
                }
                any_merge_chunks = true;
            }
        }
    }

    // Report actual files written (excluding skipped live/identical entries) as `entries_count`.
    report.entries_count = files_written;
    (Ok(report), any_chunk_written, files_written, any_merge_chunks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::crc32c::crc32c;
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
            (
                "chunks/pack_00000001.pak".into(),
                b"hello multimodal cold archive".repeat(200),
            ),
        ];
        let rep = write_tape_archive(&tape, &entries).unwrap();
        assert!(rep.healthy);
        assert_eq!(rep.entries_count, 2);
        assert!(rep.total_tape_bytes < rep.total_raw_bytes);
        // Normal-sized archives keep v1 framing for backward compatibility.
        let header = fs::read(&tape).unwrap();
        assert_eq!(
            u32::from_le_bytes(header[4..8].try_into().unwrap()),
            TTAPE_VERSION_V1
        );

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
        assert!(verify_tape_archive(&tape).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ttape_entry_over_256mib_roundtrips_and_verifies() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tape_large_test_{}",
            SpanId::new_random().to_hex()
        ));
        let tape = dir.join("large_dag.ttape");
        // 257 MiB built from repeated 109-byte records (exceeds 256 MiB single-block LZ4 cap).
        let target_len = lz4::MAX_DECOMPRESSED_SIZE + 1;
        let rec: [u8; 109] = std::array::from_fn(|i| ((i * 37 + 11) % 251) as u8);
        let mut payload = Vec::with_capacity(target_len + 109);
        while payload.len() < target_len {
            payload.extend_from_slice(&rec);
        }
        payload.truncate(target_len);
        let expected_hash = blake3::hash(&payload);

        let entries = vec![
            ("segments/seg_00000001.tseg".into(), vec![7u8; 4096]),
            ("chunks/dag_nodes.log".into(), payload),
            ("chunks/empty.marker".into(), Vec::new()),
        ];
        let rep = write_tape_archive(&tape, &entries).unwrap();
        assert!(rep.healthy);
        assert_eq!(rep.blake3_verified, 3);
        assert_eq!(rep.entries_count, 3);
        // Oversized entry automatically switches container to v2 chunked framing.
        let mut hdr = [0u8; 8];
        File::open(&tape).unwrap().read_exact(&mut hdr).unwrap();
        assert_eq!(&hdr[0..4], TTAPE_MAGIC);
        assert_eq!(
            u32::from_le_bytes(hdr[4..8].try_into().unwrap()),
            TTAPE_VERSION_V2
        );

        let verify_rep = verify_tape_archive(&tape).unwrap();
        assert!(verify_rep.healthy);
        assert_eq!(verify_rep.blake3_verified, 3);
        assert_eq!(verify_rep.total_raw_bytes, (4096 + target_len) as u64);

        let (read_rep, read_entries) = read_and_verify_tape_archive(&tape)
            .expect("tape written with healthy=true must read back and verify cleanly");
        assert!(read_rep.healthy);
        assert_eq!(read_rep.blake3_verified, 3);
        assert_eq!(read_entries.len(), 3);
        assert_eq!(read_entries[1].0, "chunks/dag_nodes.log");
        assert_eq!(read_entries[1].1.len(), target_len);
        assert_eq!(blake3::hash(&read_entries[1].1), expected_hash);
        assert_eq!(read_entries[2].0, "chunks/empty.marker");
        assert!(read_entries[2].1.is_empty());

        // Restore into empty dir and verify byte-identical streaming extraction.
        let restore_dir = dir.join("restored");
        let r2 = restore_tape_archive(&tape, &restore_dir).unwrap();
        assert!(r2.healthy);
        assert_eq!(r2.entries_count, 3);
        let restored_meta = fs::metadata(restore_dir.join("chunks/dag_nodes.log")).unwrap();
        assert_eq!(restored_meta.len(), target_len as u64);
        let mut f = File::open(restore_dir.join("chunks/dag_nodes.log")).unwrap();
        let mut io_buf = vec![0u8; TTAPE_IO_BUF_BYTES];
        let (restored_len, restored_hash) = hash_file_streaming(&mut f, &mut io_buf).unwrap();
        assert_eq!(restored_len, target_len as u64);
        assert_eq!(restored_hash, expected_hash);

        // Second restore against already-present identical large file skips rewrite cleanly.
        let r3 = restore_tape_archive(&tape, &restore_dir).unwrap();
        assert_eq!(r3.entries_count, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ttape_legacy_v1_bytes_verify_and_restore() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tape_v1_compat_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let tape = dir.join("legacy_v1.ttape");

        // Hand-craft exact legacy v1 wire format bytes.
        let rel_path = "segments/seg_00000009.tseg";
        let raw = b"legacy v1 tape payload bytes repeated ".repeat(128);
        let digest = blake3::hash(&raw);
        let comp = lz4::compress(&raw);

        let mut buf = Vec::new();
        buf.extend_from_slice(b"TTAP");
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&1u64.to_le_bytes());
        let entry_start = buf.len();
        varint::encode_u64(rel_path.len() as u64, &mut buf);
        buf.extend_from_slice(rel_path.as_bytes());
        buf.extend_from_slice(&digest);
        buf.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&comp);
        let entry_crc = crc32c(&buf[entry_start..]);
        buf.extend_from_slice(&entry_crc.to_le_bytes());
        let full_crc = crc32c(&buf);
        buf.extend_from_slice(&full_crc.to_le_bytes());
        buf.extend_from_slice(b"TTAP");
        fs::write(&tape, &buf).unwrap();

        let vrep = verify_tape_archive(&tape).unwrap();
        assert!(vrep.healthy);
        assert_eq!(vrep.blake3_verified, 1);

        let (rep, entries) = read_and_verify_tape_archive(&tape).unwrap();
        assert!(rep.healthy);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, rel_path);
        assert_eq!(entries[0].1, raw);

        let restore_dir = dir.join("restored");
        let rrep = restore_tape_archive(&tape, &restore_dir).unwrap();
        assert!(rrep.healthy);
        assert_eq!(rrep.entries_count, 1);
        assert_eq!(fs::read(restore_dir.join(rel_path)).unwrap(), raw);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ttape_write_fails_and_cleans_tmp_when_readback_verification_fails() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tape_verify_fail_{}",
            SpanId::new_random().to_hex()
        ));
        let tape = dir.join("broken.ttape");
        let entries = vec![("segments/seg_00000001.tseg".into(), vec![9u8; 4096])];

        // Corrupt the synced temporary tape file right before read-back verification runs.
        set_tape_before_verify_test_hook(Some(Box::new(|tmp_path: &Path| {
            let mut b = fs::read(tmp_path).unwrap();
            let mid = b.len() / 2;
            b[mid] ^= 0xFF;
            fs::write(tmp_path, b).unwrap();
        })));

        let err = write_tape_archive(&tape, &entries)
            .expect_err("corrupted tape file must fail read-back verification");
        assert!(
            err.to_string().contains("CRC32C"),
            "unexpected verification error: {err}"
        );
        assert!(
            !tape.exists(),
            "destination tape must not be published when read-back verification fails"
        );
        let leftover_tmps: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "failed write must clean up temp files: {leftover_tmps:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ttape_v2_rejects_malformed_chunk_headers() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tape_v2_malformed_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        // Craft a valid-CRC v2 tape declaring raw_len=0 with chunk_count=1 -> must fail closed.
        let tape = dir.join("bad_empty_chunks.ttape");
        let rel_path = "segments/seg_00000001.tseg";
        let digest = blake3::hash(&[]);
        let comp = lz4::compress(&[]);
        let mut buf = Vec::new();
        buf.extend_from_slice(b"TTAP");
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&1u64.to_le_bytes());
        let entry_start = buf.len();
        varint::encode_u64(rel_path.len() as u64, &mut buf);
        buf.extend_from_slice(rel_path.as_bytes());
        buf.extend_from_slice(&digest);
        buf.extend_from_slice(&0u64.to_le_bytes()); // raw_len = 0
        buf.extend_from_slice(&1u64.to_le_bytes()); // chunk_count = 1 (invalid)
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&comp);
        let entry_crc = crc32c(&buf[entry_start..]);
        buf.extend_from_slice(&entry_crc.to_le_bytes());
        let full_crc = crc32c(&buf);
        buf.extend_from_slice(&full_crc.to_le_bytes());
        buf.extend_from_slice(b"TTAP");
        fs::write(&tape, &buf).unwrap();

        assert!(verify_tape_archive(&tape).is_err());
        assert!(read_and_verify_tape_archive(&tape).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
