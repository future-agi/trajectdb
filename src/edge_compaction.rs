//! Zero-Dependency Edge & WebAssembly Context-Compaction Ledger (`EdgeCompactionLedger`)
//! and Deterministic Pure-Rust Dropped-Entity / Fact Recall Extractor.
//!
//! Designed with ZERO external crate dependencies and ZERO `unsafe` so it compiles cleanly under:
//! - `--features full` (native cloud/server)
//! - `--no-default-features --features edge --lib` (embedded mobile/desktop edge)
//! - `--target wasm32-unknown-unknown --no-default-features --features edge --lib` (browser/WASM)
//!
//! Capabilities:
//! - Multi-round local compaction recording with iterative cycle & depth guards (`<= 1024`).
//! - Stack-safe iterative `O(|V|)` rehydration in `ExactLlmView`, `FullLossless`, and `AtTurn(N)` modes.
//! - Deterministic pure-Rust entity extractor & dropped-entity recall forensics (file paths,
//!   error codes/exceptions, identifiers, URLs, numeric constants, tool names, explicit constraints).
//! - Deterministic CRC32C-verified binary wire encoding/decoding with strict length guardrails.
//! - History-independent Prolly-Tree `(key, hash)` sync entries (`cturn:`, `cedge:`, `ctrace:`, `cowner:`)
//!   and delta merge.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::codec::base64::hex_encode;
use crate::codec::json::JsonValue;
use crate::crypto::blake3::{self, Blake3Hasher};
use crate::crypto::crc32c::crc32c;
use crate::edge::{hash_len_str, Hash32Set};
#[cfg(test)]
use crate::error::DbError;
use crate::error::Result;

/// Binary format magic for `EdgeCompactionLedger` snapshots & deltas.
pub const EDGE_COMPACTION_MAGIC: [u8; 4] = *b"TECL";
/// Binary format version for legacy `EdgeCompactionLedger` payloads (still accepted on decode).
pub const EDGE_COMPACTION_VERSION: u8 = 1;
/// Binary format version persisting explicit per-turn tenant ownership tags.
const EDGE_COMPACTION_VERSION_OWNED: u8 = 2;
/// Canonical wire tag matching cloud `EDGE_COMPACTION_SUMMARY_TAG`.
pub const EDGE_COMPACTION_SUMMARY_TAG: u8 = 0xC1;
/// Hard safety limit on nested compaction depth (matches cloud `MAX_COMPACTION_CHAIN_DEPTH`).
pub const EDGE_MAX_COMPACTION_CHAIN_DEPTH: usize = 1024;
/// Hard safety limit on total turns emitted during trajectory rehydration expansion.
pub const MAX_REHYDRATED_TURNS: usize = 262_144;
/// Maximum structured entities extracted from a single message (DoS guard).
pub const MAX_ENTITIES_PER_MESSAGE: usize = 1024;
/// Maximum serialized byte size of an edge compaction ledger (`32 MiB`).
pub const EDGE_MAX_LEDGER_BYTES: usize = 32 * 1024 * 1024;
/// Maximum turns permitted in a single edge compaction ledger snapshot.
pub const EDGE_MAX_TURNS: usize = 262_144;
/// Maximum compaction edges permitted in a single edge compaction ledger snapshot.
pub const EDGE_MAX_EDGES: usize = 65_536;
/// Maximum compacted turn hashes in a single edge.
pub const EDGE_MAX_COMPACTED_TURNS: usize = 131_072;
/// Maximum metadata entries per compaction edge.
pub const EDGE_MAX_METADATA_ENTRIES: usize = 256;
/// Maximum string byte length in binary wire format (`1 MiB` for turn content, `64 KiB` for metadata).
pub const EDGE_MAX_CONTENT_BYTES: usize = 1024 * 1024;
pub const EDGE_MAX_SHORT_STR_BYTES: usize = 65_536;

/// Prolly-Tree sync key namespace for edge compaction turns.
pub const EDGE_PROLLY_NAMESPACE_TURN: &str = "cturn:";
/// Prolly-Tree sync key namespace for edge compaction edges.
pub const EDGE_PROLLY_NAMESPACE_EDGE: &str = "cedge:";
/// Prolly-Tree namespace prefix for the owner and head of a trace, keyed by the trace id hash.
pub const EDGE_PROLLY_NAMESPACE_TRACE: &str = "ctrace:";
/// Prolly-Tree namespace prefix for the owners of a turn.
pub const EDGE_PROLLY_NAMESPACE_OWNER: &str = "cowner:";

// ================================================================================================
// 1. Deterministic Pure-Rust Entity Extraction & Dropped-Entity Recall Forensics
// ================================================================================================

/// Category of structured key entity extracted deterministically from agent turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntityKind {
    FilePath,
    ErrorCode,
    Identifier,
    Url,
    NumericConstant,
    ToolName,
    Constraint,
}

impl EntityKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntityKind::FilePath => "file_path",
            EntityKind::ErrorCode => "error_code",
            EntityKind::Identifier => "identifier",
            EntityKind::Url => "url",
            EntityKind::NumericConstant => "numeric_constant",
            EntityKind::ToolName => "tool_name",
            EntityKind::Constraint => "constraint",
        }
    }
}

/// A deterministic entity extracted from conversation text or tool invocations.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtractedEntity {
    pub kind: EntityKind,
    pub value: String,
}

impl ExtractedEntity {
    pub fn new(kind: EntityKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        crate::edge::j_str(&mut m, "kind", self.kind.as_str());
        crate::edge::j_str(&mut m, "value", &self.value);
        JsonValue::Object(m)
    }
}

/// Dropped-entity / fact recall metrics comparing pre-compaction turns against a compaction summary.
#[derive(Debug, Clone, PartialEq)]
pub struct EntityRecallReport {
    pub total_pre_entities: usize,
    pub entity_retention_ratio: f64,
    pub entity_drop_rate: f64,
    pub preserved_entities: Vec<ExtractedEntity>,
    pub dropped_entities: Vec<ExtractedEntity>,
}

impl EntityRecallReport {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        crate::edge::j_int(&mut m, "total_pre_entities", self.total_pre_entities as i64);
        crate::edge::j_int(&mut m, "preserved_count", self.preserved_entities.len() as i64);
        crate::edge::j_int(&mut m, "dropped_count", self.dropped_entities.len() as i64);
        crate::edge::j_f64(&mut m, "entity_retention_ratio", self.entity_retention_ratio);
        crate::edge::j_f64(&mut m, "entity_drop_rate", self.entity_drop_rate);
        crate::edge::j_set(
            &mut m,
            "preserved_entities",
            JsonValue::Array(self.preserved_entities.iter().map(ExtractedEntity::to_json).collect()),
        );
        crate::edge::j_set(
            &mut m,
            "dropped_entities",
            JsonValue::Array(self.dropped_entities.iter().map(ExtractedEntity::to_json).collect()),
        );
        JsonValue::Object(m)
    }
}

#[inline(never)]
fn push_entity(out: &mut Vec<ExtractedEntity>, kind: EntityKind, value: &str) {
    out.push(ExtractedEntity {
        kind,
        value: value.to_string(),
    });
}

fn extract_entities_into_vec(text: &str, tool_names: &[&str], out: &mut Vec<ExtractedEntity>) {
    let max_len = out.len().saturating_add(MAX_ENTITIES_PER_MESSAGE);

    // 1. Explicit tool call / tool response names.
    for &tn in tool_names {
        if out.len() >= max_len {
            return;
        }
        let trimmed = tn.trim();
        if !trimmed.is_empty() && trimmed.len() <= 128 {
            push_entity(out, EntityKind::ToolName, trimmed);
        }
    }

    if text.is_empty() || out.len() >= max_len {
        return;
    }

    // 2. Backtick-quoted inline code tokens (`...`).
    extract_backtick_entities(text, out, max_len);
    if out.len() >= max_len {
        return;
    }

    // 3. Explicit constraints (imperative / invariant clauses).
    extract_constraints(text, out, max_len);
    if out.len() >= max_len {
        return;
    }

    // 4. Token-level single linear pass for URLs, file paths, error codes, tool mentions,
    //    code identifiers, and numeric constants.
    let mut prev_lower = String::new();
    for raw_tok in text.split_whitespace() {
        if out.len() >= max_len {
            break;
        }
        let tok = trim_outer_punct(raw_tok);
        if tok.is_empty() {
            prev_lower.clear();
            continue;
        }
        let tok_lower = tok.to_ascii_lowercase();

        // Check inline `tool:name` or `tool=name` or `tool_name=...`
        if let Some(tname) = parse_inline_tool_mention(tok) {
            push_entity(out, EntityKind::ToolName, tname);
            prev_lower = tok_lower;
            continue;
        }

        // HTTP status code preceded by "http", "status", "error", or "code".
        if is_http_status_trigger(&prev_lower)
            && tok.len() == 3
            && tok.bytes().all(|b| b.is_ascii_digit())
            && matches!(tok.as_bytes()[0], b'4' | b'5')
        {
            out.push(ExtractedEntity {
                kind: EntityKind::ErrorCode,
                value: crate::edge::concat2("HTTP_", tok),
            });
            prev_lower = tok_lower;
            continue;
        }

        // URLs (must be checked BEFORE file paths so `https://a/b/c` isn't misclassified).
        if is_url_token(tok) {
            let clean = trim_ascii_set(tok, b".,;:)]}\"'>", false, true);
            if clean.len() >= 10 {
                push_entity(out, EntityKind::Url, clean);
            }
            prev_lower = tok_lower;
            continue;
        }

        // File paths (strip optional `:line[:col]` suffix).
        if let Some(clean_path) = parse_file_path(tok) {
            push_entity(out, EntityKind::FilePath, clean_path);
            prev_lower = tok_lower;
            continue;
        }

        // Strip trailing call parens `foo(...)` or `foo()` for symbol/error classification.
        let sym = strip_call_suffix(tok);

        // Error codes and exception class names.
        if is_error_code(sym) {
            push_entity(out, EntityKind::ErrorCode, sym);
            prev_lower = tok_lower;
            continue;
        }

        // Numeric constants (hex literals, semver, quantified measurements, significant numbers).
        if let Some(num) = parse_numeric_constant(tok) {
            push_entity(out, EntityKind::NumericConstant, num);
            prev_lower = tok_lower;
            continue;
        }

        // Significant code identifiers (`snake_case`, `SCREAMING_SNAKE`, `CamelCase`).
        if is_code_identifier(sym) {
            push_entity(out, EntityKind::Identifier, sym);
        }

        prev_lower = tok_lower;
    }
}

pub fn extract_entities_from_text(text: &str, tool_names: &[&str]) -> BTreeSet<ExtractedEntity> {
    let mut vec = Vec::new();
    extract_entities_into_vec(text, tool_names, &mut vec);
    vec.into_iter().collect()
}

/// Evaluate exact entity retention & dropped entities between pre-compaction entities and summary text.
pub fn compute_entity_recall(
    pre_entities: &BTreeSet<ExtractedEntity>,
    summary_text: &str,
    summary_tools: &[&str],
) -> EntityRecallReport {
    let pre_vec: Vec<ExtractedEntity> = pre_entities.iter().cloned().collect();
    compute_entity_recall_slice(&pre_vec, summary_text, summary_tools)
}

fn compute_entity_recall_slice(
    pre_entities: &[ExtractedEntity],
    summary_text: &str,
    summary_tools: &[&str],
) -> EntityRecallReport {
    if pre_entities.is_empty() {
        return EntityRecallReport {
            total_pre_entities: 0,
            entity_retention_ratio: 1.0,
            entity_drop_rate: 0.0,
            preserved_entities: Vec::new(),
            dropped_entities: Vec::new(),
        };
    }

    let summary_lower = summary_text.to_ascii_lowercase();
    let stripped = strip_ban_fillers(&summary_lower);
    let summary_bans = stripped.as_deref().unwrap_or(&summary_lower);
    let mut summary_entities = Vec::new();
    extract_entities_into_vec(summary_text, summary_tools, &mut summary_entities);
    crate::edge::heapsort_by(&mut summary_entities, Ord::cmp);
    summary_entities.dedup();
    let mut summary_tool_set: Vec<String> = Vec::with_capacity(summary_tools.len());
    for t in summary_tools {
        let s = t.trim().to_ascii_lowercase();
        if !s.is_empty() {
            summary_tool_set.push(s);
        }
    }

    let mut preserved = Vec::with_capacity(pre_entities.len());
    let mut dropped = Vec::new();

    for ent in pre_entities {
        if is_entity_preserved(
            ent,
            &summary_lower,
            summary_bans,
            &summary_entities,
            &summary_tool_set,
        ) {
            preserved.push(ent.clone());
        } else {
            dropped.push(ent.clone());
        }
    }

    let total = pre_entities.len();
    let retention = (preserved.len() as f64) / (total as f64);
    let drop_rate = 1.0 - retention;

    EntityRecallReport {
        total_pre_entities: total,
        entity_retention_ratio: retention,
        entity_drop_rate: drop_rate,
        preserved_entities: preserved,
        dropped_entities: dropped,
    }
}

/// Fast recall check against a slice of pre-extracted entity sets (e.g. memoized chunk entities).
pub fn compute_entity_recall_from_sets<'a, I>(
    pre_entity_sets: I,
    summary_text: &str,
    summary_tools: &[&str],
) -> EntityRecallReport
where
    I: IntoIterator<Item = &'a BTreeSet<ExtractedEntity>>,
{
    let mut merged = BTreeSet::new();
    for set in pre_entity_sets {
        for ent in set {
            merged.insert(ent.clone());
        }
    }
    compute_entity_recall(&merged, summary_text, summary_tools)
}

fn is_entity_preserved(
    ent: &ExtractedEntity,
    summary_lower: &str,
    summary_bans: &str,
    summary_entities: &[ExtractedEntity],
    summary_tool_set: &[String],
) -> bool {
    if summary_entities.binary_search(ent).is_ok() {
        return true;
    }
    let val_lower = ent.value.to_ascii_lowercase();
    if summary_entities
        .iter()
        .any(|se| se.kind == ent.kind && se.value.eq_ignore_ascii_case(&val_lower))
    {
        return true;
    }
    match ent.kind {
        EntityKind::ToolName => {
            summary_tool_set.iter().any(|t| t == &val_lower)
                || contains_token_boundary(summary_lower, &val_lower)
        }
        EntityKind::FilePath | EntityKind::Url => {
            bytes_find_subslice(summary_lower.as_bytes(), val_lower.as_bytes()).is_some()
        }
        EntityKind::ErrorCode => {
            if contains_token_boundary(summary_lower, &val_lower) {
                return true;
            }
            // Match `HTTP_503` against `"http 503"` or `"status 503"` in summary.
            if let Some(code) = val_lower.strip_prefix("http_") {
                return ["http ", "http/", "status ", "error "].iter().any(|pfx| {
                    let needle = crate::edge::concat2(pfx, code);
                    bytes_find_subslice(summary_lower.as_bytes(), needle.as_bytes()).is_some()
                });
            }
            false
        }
        EntityKind::Identifier | EntityKind::NumericConstant => {
            contains_token_boundary(summary_lower, &val_lower)
        }
        EntityKind::Constraint => {
            constraint_preserved_in_summary(&val_lower, summary_lower, summary_bans)
        }
    }
}

#[inline(never)]
fn bytes_find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > hay.len() {
        return None;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn contains_token_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = bytes_find_subslice(&hb[start..], nb) {
        let pos = start + rel;
        let end = pos + nb.len();
        let left_ok = pos == 0 || !is_ident_byte(hb[pos - 1]);
        let right_ok = end == hb.len() || !is_ident_byte(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline(never)]
fn trim_ascii_set<'a>(s: &'a str, set: &[u8], left: bool, right: bool) -> &'a str {
    let b = s.as_bytes();
    let mut lo = 0usize;
    let mut hi = b.len();
    if left {
        while lo < hi && set.contains(&b[lo]) {
            lo += 1;
        }
    }
    if right {
        while hi > lo && set.contains(&b[hi - 1]) {
            hi -= 1;
        }
    }
    &s[lo..hi]
}

fn trim_outer_punct(s: &str) -> &str {
    let s = trim_ascii_set(s, b"\"'`()[]{}<>,;!?", true, true);
    let s = trim_ascii_set(s, b".", false, true);
    trim_ascii_set(s, b":", false, true)
}

fn strip_call_suffix(tok: &str) -> &str {
    let base = match tok.find('(') {
        Some(idx) if idx > 0 => &tok[..idx],
        _ => tok,
    };
    trim_ascii_set(base, b".,;:)]", false, true)
}

fn parse_inline_tool_mention(tok: &str) -> Option<&str> {
    for prefix in &["tool:", "tool=", "tool_name=", "tool_name:"] {
        if let Some(rest) = tok.strip_prefix(prefix) {
            let clean = trim_outer_punct(rest);
            if clean.len() >= 2
                && clean.len() <= 96
                && clean
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
            {
                return Some(clean);
            }
        }
    }
    None
}

fn is_http_status_trigger(prev_lower: &str) -> bool {
    matches!(prev_lower, "http" | "status" | "error" | "code" | "response")
}

fn is_url_token(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    for scheme in &[
        "https://",
        "http://",
        "s3://",
        "gs://",
        "postgres://",
        "postgresql://",
        "redis://",
        "wss://",
        "ws://",
        "grpc://",
        "file://",
    ] {
        if lower.starts_with(scheme) && tok.len() > scheme.len() + 2 {
            return true;
        }
    }
    false
}

const KNOWN_FILE_EXTS: &[&str] = &[
    ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".toml", ".yaml", ".yml", ".json", ".sql", ".md", ".sh", ".bash", ".zsh", ".txt", ".log",
    ".cfg", ".conf", ".ini", ".env", ".lock", ".proto", ".wasm", ".csv", ".parquet", ".html",
    ".css", ".xml", ".rb", ".php", ".swift", ".kt", ".scala", ".pak", ".idx", ".tdb",
];

fn parse_file_path(tok: &str) -> Option<&str> {
    if tok.len() < 3 || tok.len() > 256 {
        return None;
    }
    // Strip optional `:line` or `:line:col` suffix.
    let mut candidate = tok;
    if let Some(colon) = candidate.rfind(':') {
        let tail = &candidate[colon + 1..];
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            candidate = &candidate[..colon];
            if let Some(colon2) = candidate.rfind(':') {
                let tail2 = &candidate[colon2 + 1..];
                if !tail2.is_empty() && tail2.bytes().all(|b| b.is_ascii_digit()) {
                    candidate = &candidate[..colon2];
                }
            }
        }
    }
    candidate = trim_ascii_set(candidate, b".,;:)]", false, true);
    if candidate.len() < 3 {
        return None;
    }
    // Reject tokens with characters never in clean paths (like `=` or `@` or `?`).
    if !candidate.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-')
    }) {
        return None;
    }
    // Must contain at least one ASCII letter.
    if !candidate.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let lower = candidate.to_ascii_lowercase();
    let has_known_ext = KNOWN_FILE_EXTS.iter().any(|ext| {
        lower.ends_with(ext) && lower.len() > ext.len()
    });
    let slash_count = candidate.bytes().filter(|&b| b == b'/').count();
    let starts_abs_or_rel =
        candidate.starts_with("./") || candidate.starts_with("../") || candidate.starts_with('/');

    if has_known_ext {
        // Avoid matching pure version numbers or domains like `v1.0.rs` (must have name before ext).
        let before_dot = candidate.rsplit_once('.').map(|(a, _)| a).unwrap_or("");
        if !before_dot.is_empty() && before_dot.bytes().any(|b| b.is_ascii_alphabetic()) {
            return Some(candidate);
        }
    }
    if (starts_abs_or_rel && candidate.len() >= 4 && !candidate.ends_with('/')) || slash_count >= 2
    {
        // Require at least two non-empty segments.
        let non_empty_segs = candidate.split('/').filter(|s| !s.is_empty()).count();
        if non_empty_segs >= 2 {
            return Some(candidate);
        }
    }
    None
}

#[inline(never)]
fn is_error_code(sym: &str) -> bool {
    if sym.len() < 4 || sym.len() > 64 {
        return false;
    }
    let b = sym.as_bytes();
    // 1. Rust compiler error codes: `E0597`, `E0382`, etc.
    if b.len() == 5 && b[0] == b'E' && b[1..].iter().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // 2. Explicit `ERR_*` or `HTTP_4xx/5xx` codes.
    if (sym.starts_with("ERR_") || sym.starts_with("HTTP_4") || sym.starts_with("HTTP_5"))
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
    {
        return true;
    }
    // 3. POSIX / OS signals and well-known errno / k8s crash tokens.
    const POSIX_ERRS: &[&str] = &[
        "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOENT", "EACCES", "EPERM",
        "EPIPE", "EAGAIN", "ENOSPC", "ENOMEM", "EADDRINUSE", "SIGSEGV", "SIGKILL",
        "SIGABRT", "SIGTERM", "OOMKilled", "CrashLoopBackOff",
    ];
    if POSIX_ERRS.contains(&sym) {
        return true;
    }
    // 4. Vendor hyphenated error codes: `ORA-12154`, `SQL-40001`, `AWS-403`, `HTTP-503`.
    if let Some((prefix, suffix)) = sym.split_once('-')
        && (2..=6).contains(&prefix.len())
        && (3..=6).contains(&suffix.len())
        && prefix.bytes().all(|c| c.is_ascii_uppercase())
        && suffix.bytes().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    // 5. CamelCase Exception / Error class names (`NullPointerException`, `TimeoutError`, `PermissionDenied`).
    if sym.len() >= 6
        && b[0].is_ascii_uppercase()
        && b.iter().any(|c| c.is_ascii_lowercase())
        && b.iter().all(|c| c.is_ascii_alphanumeric())
    {
        const ERR_SUFFIXES: &[&str] = &[
            "Error",
            "Exception",
            "Panic",
            "Fault",
            "Timeout",
            "Denied",
            "Mismatch",
            "Overflow",
            "Underflow",
            "Exceeded",
        ];
        if ERR_SUFFIXES
            .iter()
            .any(|suf| sym.ends_with(suf) && sym.len() > suf.len())
        {
            return true;
        }
    }
    false
}

#[inline(never)]
fn parse_numeric_constant(tok: &str) -> Option<&str> {
    let t = trim_ascii_set(tok, b",;:)", false, true);
    if t.len() < 2 || t.len() > 40 {
        return None;
    }
    // Hex constants: `0xdeadbeef`, `0x8000_0000`.
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
        && hex.len() >= 2
        && hex.bytes().all(|c| c.is_ascii_hexdigit() || c == b'_')
    {
        return Some(t);
    }
    // Currency amounts: `$3.00`, `$125`.
    if let Some(rest) = t.strip_prefix('$')
        && !rest.is_empty()
        && rest
            .bytes()
            .all(|c| c.is_ascii_digit() || c == b'.' || c == b',')
        && rest.bytes().any(|c| c.is_ascii_digit())
    {
        return Some(t);
    }
    // Semver strings: `v1.9.0`, `1.8.0`.
    let ver_cand = t.strip_prefix('v').unwrap_or(t);
    let mut segs = 0usize;
    let mut semver_ok = true;
    for p in ver_cand.split('.') {
        segs += 1;
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) {
            semver_ok = false;
            break;
        }
    }
    if semver_ok && segs == 3 {
        return Some(t);
    }
    // Split leading numeric prefix + optional unit suffix.
    let bytes = t.as_bytes();
    let mut num_end = 0usize;
    let mut dots = 0usize;
    let mut digits = 0usize;
    while num_end < bytes.len() {
        let c = bytes[num_end];
        if c.is_ascii_digit() {
            digits += 1;
            num_end += 1;
        } else if c == b'.' && dots == 0 && num_end > 0 {
            dots += 1;
            num_end += 1;
        } else if c == b'_' && num_end > 0 {
            num_end += 1;
        } else {
            break;
        }
    }
    if digits == 0 {
        return None;
    }
    let suffix = &t[num_end..];
    if suffix.is_empty() {
        // Pure number: keep significant constants (>= 3 digits or explicit decimal like `0.95`).
        if (digits >= 3 || (dots == 1 && !t.ends_with('.'))) && digits <= 18 {
            return Some(t);
        }
        return None;
    }
    // Number with explicit technical unit suffix.
    const UNITS: &[&str] = &[
        "ms", "us", "ns", "s", "KiB", "MiB", "GiB", "TiB", "KB", "MB", "GB", "TB", "B",
        "Hz", "MHz", "GHz", "%", "x", "X", "qps", "QPS", "tps", "TPS", "rpm", "RPM",
    ];
    if UNITS.contains(&suffix) {
        return Some(t);
    }
    None
}

#[inline(never)]
fn is_code_identifier(sym: &str) -> bool {
    if sym.len() < 4 || sym.len() > 80 {
        return false;
    }
    let b = sym.as_bytes();
    if !b[0].is_ascii_alphabetic() && b[0] != b'_' {
        return false;
    }
    if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
        return false;
    }
    // `snake_case` or `SCREAMING_SNAKE_CASE` (contains `_` and >= 2 alphanumeric chars).
    if sym.contains('_') {
        let alpha_count = b.iter().filter(|c| c.is_ascii_alphabetic()).count();
        return alpha_count >= 3;
    }
    // Multi-hump `CamelCase` (`MerkleDagStore`, `KeyRing`, `CompactionEdge`): >= 2 uppercase & >= 1 lowercase.
    let upper_count = b.iter().filter(|c| c.is_ascii_uppercase()).count();
    let lower_count = b.iter().filter(|c| c.is_ascii_lowercase()).count();
    sym.len() >= 5 && upper_count >= 2 && lower_count >= 1
}

#[inline(never)]
fn extract_backtick_entities(text: &str, out: &mut Vec<ExtractedEntity>, max_len: usize) {
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        if out.len() >= max_len {
            break;
        }
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        let inner = after[..end].trim();
        rest = &after[end + 1..];
        if inner.is_empty() || inner.len() > 128 || inner.bytes().any(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let sym = strip_call_suffix(inner);
        if is_url_token(inner) {
            push_entity(out, EntityKind::Url, inner);
        } else if let Some(fp) = parse_file_path(inner) {
            push_entity(out, EntityKind::FilePath, fp);
        } else if is_error_code(sym) {
            push_entity(out, EntityKind::ErrorCode, sym);
        } else if is_code_identifier(sym) {
            push_entity(out, EntityKind::Identifier, sym);
        } else if inner.len() >= 3
            && inner
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            && inner.bytes().any(|c| c.is_ascii_alphabetic())
        {
            push_entity(out, EntityKind::Identifier, inner);
        }
    }
}

const CONSTRAINT_MARKERS: &[&str] = &[
    "must not",
    "never",
    "do not",
    "don't",
    "forbidden",
    "prohibited",
    "must ",
    "always ",
    "required:",
    "constraint:",
    "invariant:",
    "rule:",
    "hard rule",
    "only allow",
];

fn extract_constraints(text: &str, out: &mut Vec<ExtractedEntity>, max_len: usize) {
    // Split text into natural clauses by line / sentence terminators.
    for line in text.lines() {
        for raw_clause in split_clauses(line) {
            if out.len() >= max_len {
                return;
            }
            let trimmed = raw_clause.trim();
            if trimmed.len() < 12 {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let has_marker = CONSTRAINT_MARKERS
                .iter()
                .any(|m| contains_phrase_boundary(&lower, m));
            if !has_marker {
                continue;
            }
            let normalized = normalize_clause(trimmed, 120);
            let word_count = normalized.split_whitespace().count();
            if word_count >= 3 {
                out.push(ExtractedEntity {
                    kind: EntityKind::Constraint,
                    value: normalized,
                });
            }
        }
    }
}

fn split_clauses(line: &str) -> Vec<&str> {
    let mut clauses = Vec::new();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let is_sep = matches!(b, b';' | b'!' | b'?')
            || (b == b'.' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()));
        if is_sep {
            if i > start {
                clauses.push(&line[start..i]);
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        clauses.push(&line[start..]);
    }
    clauses
}

fn contains_phrase_boundary(lower: &str, phrase: &str) -> bool {
    phrase_end(lower, phrase, 0, false).is_some()
}

/// End offset of the first `phrase` at or after `start` that begins at a word boundary. It must
/// also end at one, unless it ends with a space or colon, or `any_ending` is set.
fn phrase_end(lower: &str, phrase: &str, mut start: usize, any_ending: bool) -> Option<usize> {
    let hb = lower.as_bytes();
    let pb = phrase.as_bytes();
    while let Some(rel) = bytes_find_subslice(&hb[start..], pb) {
        let pos = start + rel;
        let left_ok = pos == 0 || !hb[pos - 1].is_ascii_alphanumeric();
        let end = pos + pb.len();
        let right_ok = any_ending
            || phrase.ends_with(' ')
            || phrase.ends_with(':')
            || end == hb.len()
            || !hb[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return Some(end);
        }
        start = pos + 1;
    }
    None
}

fn normalize_clause(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                if out.len() + 1 > max_len {
                    break;
                }
                out.push(' ');
                prev_ws = true;
            }
        } else {
            if out.len() + ch.len_utf8() > max_len {
                break;
            }
            out.push(ch);
            prev_ws = false;
        }
    }
    trim_ascii_set(out.trim(), b"-*#>", true, false)
        .trim()
        .to_string()
}

const STOP_WORDS: &[&str] = &[
    "must", "never", "always", "should", "shall", "only", "that", "this", "with", "from",
    "into", "have", "been", "were", "will", "would", "could", "rule", "hard", "constraint",
    "invariant", "required", "forbidden", "prohibited", "cannot", "dont", "don't", "before",
    "after", "when", "then", "also", "very", "more", "most", "make", "sure",
];

fn content_words(lower: &str) -> Vec<&str> {
    let mut words = Vec::new();
    for raw in lower.split_whitespace() {
        let w = trim_outer_punct(raw);
        if w.len() >= 4 && !STOP_WORDS.contains(&w) {
            words.push(w);
        }
    }
    words
}

fn contains_any_phrase(lower: &str, phrases: &[&str]) -> bool {
    phrases.iter().any(|p| contains_phrase_boundary(lower, p))
}

fn contains_text(hay: &str, needle: &str) -> bool {
    bytes_find_subslice(hay.as_bytes(), needle.as_bytes()).is_some()
}

const BANS: &[&str] = &[
    "must not", "never", "do not", "don't", "should not", "shall not", "may not", "cannot",
    "can't", "forbidden", "prohibited", "no longer",
];

/// Is a ban the last thing that `text` says?
fn ends_with_ban(text: &str) -> bool {
    BANS.iter().any(|ban| {
        text.strip_suffix(ban)
            .is_some_and(|head| !head.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric()))
    })
}

/// Rewrite a lowercase summary so that each ban stands directly before its action, or return
/// `None` if it has no filler phrase to rewrite. "never, under any circumstances, encrypt" and
/// "under no circumstances encrypt" both become "never encrypt". Otherwise the filler, and the
/// commas, dashes or parentheses around it, would separate the ban from its action.
pub(crate) fn strip_ban_fillers(summary_lower: &str) -> Option<String> {
    const FILLERS: &[&str] = &[
        "under any circumstances", "in any circumstances", "under any condition",
        "under any conditions", "at any time", "in any way", "by any means",
        // These are bans of their own.
        "under no circumstances", "in no circumstances",
    ];
    let around =
        |c: char| matches!(c, ' ' | '\t' | ',' | '(' | ')' | '-' | '\u{2013}' | '\u{2014}');
    let bytes = summary_lower.as_bytes();
    let alphanumeric = |i: usize| bytes.get(i).is_some_and(|b| b.is_ascii_alphanumeric());
    let mut out = String::new();
    let mut changed = false;
    // Text before `copied` is in `out`, or was left out of it.
    let mut copied = 0;
    let mut at = 0;
    while at < bytes.len() {
        let filler = FILLERS.iter().find(|f| {
            bytes[at..].starts_with(f.as_bytes())
                && !(at > 0 && alphanumeric(at - 1))
                && !alphanumeric(at + f.len())
        });
        let Some(filler) = filler else {
            at += 1;
            continue;
        };
        out.push_str(&summary_lower[copied..at]);
        copied = at;
        at += filler.len();
        let scope = out.trim_end_matches(around).len();
        if ends_with_ban(&out[..scope]) {
            out.truncate(scope);
        } else if contains_text(filler, " no ") {
            out.push_str("never");
        } else {
            continue;
        }
        out.push(' ');
        changed = true;
        copied = bytes.len() - summary_lower[at..].trim_start_matches(around).len();
        at = copied;
    }
    out.push_str(&summary_lower[copied..]);
    changed.then_some(out)
}

/// Does the summary turn a positive rule into a ban of the same action, and never state the rule
/// itself? Each clause is judged alone, so a ban on something else does not count. A rule that is
/// itself negative is left to the caller.
fn positive_rule_is_reversed(rule: &str, summary: &str) -> bool {
    let words = content_words(rule);
    if words.is_empty()
        || contains_any_phrase(rule, BANS)
        || contains_any_phrase(rule, &["not ", "no "])
    {
        return false;
    }
    // The required action: in "backups must be encrypted" it follows "must", not the label.
    let word_after = |markers: &[&str]| {
        let end = markers.iter().filter_map(|m| phrase_end(rule, m, 0, false)).min()?;
        Some(content_words(&rule[end..]).first().copied().unwrap_or(words[0]))
    };
    let action = word_after(&["always ", "must "])
        .or_else(|| contains_phrase_boundary(rule, "only allow").then_some("allow"))
        .or_else(|| word_after(&["required:", "constraint:", "invariant:", "rule:", "hard rule"]))
        .unwrap_or(words[0]);

    let states_rule = |part: &str| {
        words.iter().filter(|w| contains_text(part, w)).count() * 5 >= words.len() * 3
            && ["reject", "avoid", "without", "disallow"].iter().all(|cue| {
                !contains_phrase_boundary(rule, cue) || contains_phrase_boundary(part, cue)
            })
    };
    // The rule word for word, unless a ban stands directly before it.
    let repeats_rule = |part: &str| {
        phrase_end(part, rule, 0, true).is_some_and(|end| {
            !ends_with_ban(part[..end - rule.len()].trim_end())
        })
    };
    let bans_action = |part: &str| {
        let Some(at) = bytes_find_subslice(part.as_bytes(), action.as_bytes()) else {
            return false;
        };
        // The last ban before the action. An earlier one has more words in between.
        let mut ban_end = 0;
        for ban in BANS {
            let mut from = 0;
            while let Some(end) = phrase_end(part, ban, from, false).filter(|end| *end <= at) {
                from = end;
                ban_end = ban_end.max(end);
            }
        }
        // "never run the linter" bans the rule "run the linter"; "never let the linter" does not.
        ban_end > 0
            && part[ban_end..at].split_whitespace().map(trim_outer_punct).all(|w| {
                STOP_WORDS.contains(&w)
                    || ["", "a", "an", "the", "be", "to", "any", "all"].contains(&w)
                    || (w.len() < 4 && phrase_end(rule, w, 0, false).is_some())
            })
            && !contains_any_phrase(&part[ban_end..], &["without", "unless"])
            // "unsigned" is not "signed".
            && words.iter().all(|w| {
                !contains_text(part, w) || phrase_end(part, w, 0, true).is_some()
            })
    };

    let mut reversed = false;
    for clause in summary.lines().flat_map(split_clauses) {
        // `split_clauses` keeps commas. Judge the pieces that state the rule alone, if any.
        let mut parts: Vec<&str> = clause.split(',').filter(|p| states_rule(p)).collect();
        if parts.is_empty() && states_rule(clause) {
            parts.push(clause);
        }
        for part in parts {
            if !bans_action(part) || repeats_rule(part) {
                return false;
            }
            reversed = true;
        }
    }
    reversed
}

/// `summary_bans` is the summary after [`strip_ban_fillers`], made once for all constraints.
pub(crate) fn constraint_preserved_in_summary(
    constraint_lower: &str,
    summary_lower: &str,
    summary_bans: &str,
) -> bool {
    // Before the substring test: "do not always encrypt" contains "always encrypt".
    if positive_rule_is_reversed(constraint_lower, summary_bans) {
        return false;
    }
    if bytes_find_subslice(summary_lower.as_bytes(), constraint_lower.as_bytes()).is_some() {
        return true;
    }
    const NEGATION_CUES: &[&str] = &[
        "must not",
        "never",
        "do not",
        "don't",
        "forbidden",
        "prohibited",
        "cannot",
        "can't",
        "avoid",
        "without",
        "disallow",
        "reject",
        "not ",
        "no ",
    ];
    let orig_negative = NEGATION_CUES
        .iter()
        .any(|cue| contains_phrase_boundary(constraint_lower, cue));
    if orig_negative {
        let sum_has_negation = NEGATION_CUES
            .iter()
            .any(|cue| contains_phrase_boundary(summary_lower, cue));
        if !sum_has_negation {
            return false;
        }
    }

    let content_words = content_words(constraint_lower);
    if content_words.is_empty() {
        return false;
    }
    let matched = content_words
        .iter()
        .filter(|w| bytes_find_subslice(summary_lower.as_bytes(), w.as_bytes()).is_some())
        .count();
    // Require >= 60% of key content terms in the constraint to survive in the summary.
    matched * 5 >= content_words.len() * 3
}

// ================================================================================================
// 2. Zero-Dependency Edge/WASM Compaction Ledger
// ================================================================================================

/// Rehydration mode for [`EdgeCompactionLedger::rehydrate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeRehydrateMode {
    /// Exact context visible to the LLM at the latest turn (keeping compaction summaries in place).
    ExactLlmView,
    /// Iteratively expand 1..K nested compaction boundaries in `O(|V|)` (zero recursion) to
    /// recover 100% of original uncompacted turns in chronological order.
    FullLossless,
    /// Exact context visible to the LLM at 0-based chronological turn index `N`.
    AtTurn(usize),
}

/// Content-addressed local conversation turn stored inside [`EdgeCompactionLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeTurn {
    pub turn_hash: [u8; 32],
    pub parent_hash: Option<[u8; 32]>,
    pub role: String,
    pub content: String,
    pub tool_name: Option<String>,
    pub approx_tokens: u32,
}

impl EdgeTurn {
    pub fn compute_hash(
        parent_hash: Option<[u8; 32]>,
        role: &str,
        content: &str,
        tool_name: Option<&str>,
    ) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb:edge:turn:v1\0");
        match parent_hash {
            Some(p) => {
                h.update(&[1u8]);
                h.update(&p);
            }
            None => h.update(&[0u8]),
        }
        hash_len_str(&mut h, role);
        hash_len_str(&mut h, content);
        match tool_name {
            Some(tn) => {
                h.update(&[1u8]);
                hash_len_str(&mut h, tn);
            }
            None => h.update(&[0u8]),
        }
        h.finalize()
    }

    pub fn new(
        parent_hash: Option<[u8; 32]>,
        role: impl Into<String>,
        content: impl Into<String>,
        tool_name: Option<String>,
    ) -> Self {
        let role = role.into();
        let content = content.into();
        let turn_hash = Self::compute_hash(parent_hash, &role, &content, tool_name.as_deref());
        let approx_tokens = edge_approx_tokens(&content).saturating_add(4);
        Self {
            turn_hash,
            parent_hash,
            role,
            content,
            tool_name,
            approx_tokens,
        }
    }

    pub fn verify_hash(&self) -> bool {
        self.turn_hash
            == Self::compute_hash(
                self.parent_hash,
                &self.role,
                &self.content,
                self.tool_name.as_deref(),
            )
    }

    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        crate::edge::j_str(&mut m, "turn_hash", &hex_encode(&self.turn_hash));
        m.insert(
            "parent_hash".into(),
            self.parent_hash
                .map_or(JsonValue::Null, |p| JsonValue::String(hex_encode(&p))),
        );
        crate::edge::j_str(&mut m, "role", &self.role);
        crate::edge::j_str(&mut m, "content", &self.content);
        m.insert(
            "tool_name".into(),
            self.tool_name
                .as_ref()
                .map_or(JsonValue::Null, |t| JsonValue::String(t.clone())),
        );
        crate::edge::j_int(&mut m, "approx_tokens", self.approx_tokens as i64);
        JsonValue::Object(m)
    }
}

#[inline]
fn edge_approx_tokens(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    text.len().div_ceil(4) as u32
}

/// Edge-side compaction edge mirroring cloud `CompactionEdge` with bit-identical canonical BLAKE3 `edge_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeCompactionRecord {
    pub edge_id: [u8; 32],
    pub trace_id: String,
    pub tenant_id: String,
    pub compaction_seq: u32,
    pub pre_compaction_head: [u8; 32],
    pub compacted_turn_hashes: Vec<[u8; 32]>,
    pub summary_node_hash: [u8; 32],
    pub post_compaction_first_hash: Option<[u8; 32]>,
    pub pre_tokens: u64,
    pub summary_tokens: u64,
    pub timestamp_ns: i64,
    pub strategy: String,
    pub metadata: BTreeMap<String, String>,
}

impl EdgeCompactionRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_edge_id(
        trace_id: &str,
        tenant_id: &str,
        compaction_seq: u32,
        pre_compaction_head: &[u8; 32],
        compacted_turn_hashes: &[[u8; 32]],
        summary_node_hash: &[u8; 32],
        post_compaction_first_hash: Option<&[u8; 32]>,
        pre_tokens: u64,
        summary_tokens: u64,
        timestamp_ns: i64,
        strategy: &str,
        metadata: &BTreeMap<String, String>,
    ) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb:edge:compaction_summary:v1\0");
        h.update(&[EDGE_COMPACTION_SUMMARY_TAG]);
        hash_len_str(&mut h, trace_id);
        hash_len_str(&mut h, tenant_id);
        h.update(&compaction_seq.to_le_bytes());
        h.update(pre_compaction_head);
        h.update(&(compacted_turn_hashes.len() as u32).to_le_bytes());
        for th in compacted_turn_hashes {
            h.update(th);
        }
        h.update(summary_node_hash);
        match post_compaction_first_hash {
            Some(p) => {
                h.update(&[1u8]);
                h.update(p);
            }
            None => h.update(&[0u8]),
        }
        h.update(&pre_tokens.to_le_bytes());
        h.update(&summary_tokens.to_le_bytes());
        h.update(&timestamp_ns.to_le_bytes());
        hash_len_str(&mut h, strategy);
        h.update(&(metadata.len() as u32).to_le_bytes());
        for (k, v) in metadata {
            hash_len_str(&mut h, k);
            hash_len_str(&mut h, v);
        }
        h.finalize()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        trace_id: impl Into<String>,
        tenant_id: impl Into<String>,
        compaction_seq: u32,
        pre_compaction_head: [u8; 32],
        compacted_turn_hashes: Vec<[u8; 32]>,
        summary_node_hash: [u8; 32],
        post_compaction_first_hash: Option<[u8; 32]>,
        pre_tokens: u64,
        summary_tokens: u64,
        timestamp_ns: i64,
        strategy: impl Into<String>,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        let trace_id = trace_id.into();
        let tenant_id = tenant_id.into();
        let strategy = strategy.into();
        let edge_id = Self::compute_edge_id(
            &trace_id,
            &tenant_id,
            compaction_seq,
            &pre_compaction_head,
            &compacted_turn_hashes,
            &summary_node_hash,
            post_compaction_first_hash.as_ref(),
            pre_tokens,
            summary_tokens,
            timestamp_ns,
            &strategy,
            &metadata,
        );
        Self {
            edge_id,
            trace_id,
            tenant_id,
            compaction_seq,
            pre_compaction_head,
            compacted_turn_hashes,
            summary_node_hash,
            post_compaction_first_hash,
            pre_tokens,
            summary_tokens,
            timestamp_ns,
            strategy,
            metadata,
        }
    }

    pub fn verify_edge_id(&self) -> bool {
        self.edge_id
            == Self::compute_edge_id(
                &self.trace_id,
                &self.tenant_id,
                self.compaction_seq,
                &self.pre_compaction_head,
                &self.compacted_turn_hashes,
                &self.summary_node_hash,
                self.post_compaction_first_hash.as_ref(),
                self.pre_tokens,
                self.summary_tokens,
                self.timestamp_ns,
                &self.strategy,
                &self.metadata,
            )
    }

    #[inline(never)]
    pub(crate) fn encode_into(&self, buf: &mut Vec<u8>) -> Result<()> {
        buf.extend_from_slice(&self.edge_id);
        edge_write_str(buf, &self.trace_id, EDGE_MAX_SHORT_STR_BYTES)?;
        edge_write_str(buf, &self.tenant_id, EDGE_MAX_SHORT_STR_BYTES)?;
        edge_write_u32(buf, self.compaction_seq);
        buf.extend_from_slice(&self.pre_compaction_head);
        edge_write_u32(buf, self.compacted_turn_hashes.len() as u32);
        for th in &self.compacted_turn_hashes {
            buf.extend_from_slice(th);
        }
        buf.extend_from_slice(&self.summary_node_hash);
        match self.post_compaction_first_hash {
            Some(p) => {
                buf.push(1);
                buf.extend_from_slice(&p);
            }
            None => buf.push(0),
        }
        edge_write_u64(buf, self.pre_tokens);
        edge_write_u64(buf, self.summary_tokens);
        edge_write_i64(buf, self.timestamp_ns);
        edge_write_str(buf, &self.strategy, EDGE_MAX_SHORT_STR_BYTES)?;
        edge_write_u32(buf, self.metadata.len() as u32);
        for (k, v) in &self.metadata {
            edge_write_str(buf, k, EDGE_MAX_SHORT_STR_BYTES)?;
            edge_write_str(buf, v, EDGE_MAX_SHORT_STR_BYTES)?;
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn decode_from(body: &[u8], cur: &mut usize) -> Result<Self> {
        let edge_id = edge_read_hash32(body, cur)?;
        let trace_id = edge_read_str(body, cur, EDGE_MAX_SHORT_STR_BYTES)?;
        let tenant_id = edge_read_str(body, cur, EDGE_MAX_SHORT_STR_BYTES)?;
        let compaction_seq = edge_read_u32(body, cur)?;
        let pre_compaction_head = edge_read_hash32(body, cur)?;
        let th_count = edge_read_u32(body, cur)? as usize;
        let needed = th_count.checked_mul(32);
        if th_count > EDGE_MAX_COMPACTED_TURNS
            || needed.is_none_or(|n| cur.saturating_add(n) > body.len())
        {
            return Err(crate::edge::corrupt("invalid compaction ledger"));
        }
        let mut compacted_turn_hashes = Vec::with_capacity(th_count);
        for _ in 0..th_count {
            compacted_turn_hashes.push(edge_read_hash32(body, cur)?);
        }
        let summary_node_hash = edge_read_hash32(body, cur)?;
        let post_compaction_first_hash = match edge_read_u8(body, cur)? {
            0 => None,
            1 => Some(edge_read_hash32(body, cur)?),
            _ => return Err(crate::edge::corrupt("invalid compaction ledger")),
        };
        let pre_tokens = edge_read_u64(body, cur)?;
        let summary_tokens = edge_read_u64(body, cur)?;
        let timestamp_ns = edge_read_i64(body, cur)?;
        let strategy = edge_read_str(body, cur, EDGE_MAX_SHORT_STR_BYTES)?;
        let meta_count = edge_read_u32(body, cur)? as usize;
        if meta_count > EDGE_MAX_METADATA_ENTRIES {
            return Err(crate::edge::corrupt("invalid compaction ledger"));
        }
        let mut metadata = BTreeMap::new();
        for _ in 0..meta_count {
            let k = edge_read_str(body, cur, EDGE_MAX_SHORT_STR_BYTES)?;
            let v = edge_read_str(body, cur, EDGE_MAX_SHORT_STR_BYTES)?;
            metadata.insert(k, v);
        }
        let rec = Self {
            edge_id,
            trace_id,
            tenant_id,
            compaction_seq,
            pre_compaction_head,
            compacted_turn_hashes,
            summary_node_hash,
            post_compaction_first_hash,
            pre_tokens,
            summary_tokens,
            timestamp_ns,
            strategy,
            metadata,
        };
        if !rec.verify_edge_id() {
            return Err(crate::edge::corrupt("invalid compaction ledger"));
        }
        Ok(rec)
    }

    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        crate::edge::j_str(&mut m, "edge_id", &hex_encode(&self.edge_id));
        crate::edge::j_str(&mut m, "trace_id", &self.trace_id);
        crate::edge::j_str(&mut m, "tenant_id", &self.tenant_id);
        crate::edge::j_str(
            &mut m,
            "pre_compaction_head",
            &hex_encode(&self.pre_compaction_head),
        );
        let mut ch_arr = Vec::with_capacity(self.compacted_turn_hashes.len());
        for h in &self.compacted_turn_hashes {
            ch_arr.push(JsonValue::String(hex_encode(h)));
        }
        crate::edge::j_set(&mut m, "compacted_turn_hashes", JsonValue::Array(ch_arr));
        crate::edge::j_str(
            &mut m,
            "summary_node_hash",
            &hex_encode(&self.summary_node_hash),
        );
        m.insert(
            "post_compaction_first_hash".into(),
            self.post_compaction_first_hash
                .map_or(JsonValue::Null, |h| JsonValue::String(hex_encode(&h))),
        );
        crate::edge::j_ints(
            &mut m,
            &[
                ("compaction_seq", self.compaction_seq as i64),
                ("pre_tokens", self.pre_tokens as i64),
                ("summary_tokens", self.summary_tokens as i64),
                ("timestamp_ns", self.timestamp_ns),
            ],
        );
        crate::edge::j_str(&mut m, "strategy", &self.strategy);
        let mut meta = BTreeMap::new();
        for (k, v) in &self.metadata {
            crate::edge::j_str(&mut meta, k, v);
        }
        crate::edge::j_set(&mut m, "metadata", JsonValue::Object(meta));
        JsonValue::Object(m)
    }
}

/// Output of [`EdgeCompactionLedger::rehydrate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRehydratedTrajectory {
    pub trace_id: String,
    pub tenant_id: String,
    pub mode: EdgeRehydrateMode,
    pub turns: Vec<EdgeTurn>,
    /// `(compaction_seq, start_turn_idx, end_turn_idx_exclusive)` markers.
    pub compaction_boundaries: Vec<(u32, usize, usize)>,
    pub reconstructed_tokens: u64,
    pub blake3_digest: [u8; 32],
    pub compactions_traversed: usize,
}

impl EdgeRehydratedTrajectory {
    #[inline(never)]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        crate::edge::j_str(&mut m, "trace_id", &self.trace_id);
        crate::edge::j_str(&mut m, "tenant_id", &self.tenant_id);
        let mode_str = match self.mode {
            EdgeRehydrateMode::ExactLlmView => "exact_llm_view".to_string(),
            EdgeRehydrateMode::FullLossless => "full_lossless".to_string(),
            EdgeRehydrateMode::AtTurn(n) => crate::edge::prefixed_u64("at_turn:", n as u64),
        };
        crate::edge::j_str(&mut m, "mode", &mode_str);
        let mut turns_arr = Vec::with_capacity(self.turns.len());
        for t in &self.turns {
            turns_arr.push(t.to_json());
        }
        crate::edge::j_set(&mut m, "turns", JsonValue::Array(turns_arr));
        let mut b_arr = Vec::with_capacity(self.compaction_boundaries.len());
        for &(seq, start, end) in &self.compaction_boundaries {
            let mut b = BTreeMap::new();
            crate::edge::j_ints(
                &mut b,
                &[
                    ("compaction_seq", seq as i64),
                    ("start_turn_index", start as i64),
                    ("end_turn_index", end as i64),
                ],
            );
            b_arr.push(JsonValue::Object(b));
        }
        crate::edge::j_set(&mut m, "compaction_boundaries", JsonValue::Array(b_arr));
        crate::edge::j_int(&mut m, "reconstructed_tokens", self.reconstructed_tokens as i64);
        crate::edge::j_str(&mut m, "blake3_digest", &hex_encode(&self.blake3_digest));
        crate::edge::j_int(&mut m, "compactions_traversed", self.compactions_traversed as i64);
        JsonValue::Object(m)
    }
}

/// Pure-Rust zero-dependency Edge/WASM compaction ledger supporting multi-round local compaction,
/// iterative `O(|V|)` rehydration, dropped-entity recall, deterministic CRC32C binary wire codec,
/// and history-independent Prolly-Tree delta sync.
#[derive(Debug, Clone, Default)]
pub struct EdgeCompactionLedger {
    // Canonical TECL v2 payload size, excluding the fixed header and CRC.
    payload_bytes: usize,
    turns: Vec<EdgeTurn>,
    turn_idx: HashMap<[u8; 32], usize>,
    /// Per-turn sorted tenant ownership tags parallel to `turns` (indexed by `turn_idx`),
    /// preventing cross-tenant turn hash attachment / rehydration with zero extra HashMap bloat.
    turn_owners: Vec<Vec<String>>,
    edges: Vec<EdgeCompactionRecord>,
    edge_idx: HashMap<[u8; 32], usize>,
    trace_owners: BTreeMap<String, String>,
    trace_heads: BTreeMap<String, String>,
}

fn insert_sorted_unique(dst: &mut Vec<String>, val: &str) -> bool {
    match dst.binary_search_by(|s| s.as_str().cmp(val)) {
        Ok(_) => false,
        Err(pos) => {
            dst.insert(pos, val.to_string());
            true
        }
    }
}

impl PartialEq for EdgeCompactionLedger {
    fn eq(&self, other: &Self) -> bool {
        self.turns.len() == other.turns.len()
            && self.edges.len() == other.edges.len()
            && self.trace_owners == other.trace_owners
            && self.trace_heads == other.trace_heads
            && self.turns.iter().enumerate().all(|(i, t)| {
                other
                    .turn_idx
                    .get(&t.turn_hash)
                    .is_some_and(|&j| other.turns[j] == *t && other.turn_owners[j] == self.turn_owners[i])
            })
            && self
                .edges
                .iter()
                .all(|e| other.get_edge(&e.edge_id) == Some(e))
    }
}

impl Eq for EdgeCompactionLedger {}

impl EdgeCompactionLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn turn_count(&self) -> usize {
        self.turns.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn get_turn(&self, hash: &[u8; 32]) -> Option<&EdgeTurn> {
        self.turn_idx.get(hash).map(|&i| &self.turns[i])
    }

    fn get_edge(&self, id: &[u8; 32]) -> Option<&EdgeCompactionRecord> {
        self.edge_idx.get(id).map(|&i| &self.edges[i])
    }

    fn insert_turn_if_new(&mut self, turn: EdgeTurn) -> usize {
        if let Some(&idx) = self.turn_idx.get(&turn.turn_hash) {
            return idx;
        }
        let idx = self.turns.len();
        let h = turn.turn_hash;
        self.turns.push(turn);
        self.turn_owners.push(Vec::new());
        self.turn_idx.insert(h, idx);
        idx
    }

    fn turn_owners_for(&self, hash: &[u8; 32]) -> Option<&[String]> {
        self.turn_idx
            .get(hash)
            .map(|&idx| self.turn_owners[idx].as_slice())
    }

    fn insert_edge_if_new(&mut self, rec: EdgeCompactionRecord) -> bool {
        if self.edge_idx.contains_key(&rec.edge_id) {
            return false;
        }
        let idx = self.edges.len();
        let id = rec.edge_id;
        self.edges.push(rec);
        self.edge_idx.insert(id, idx);
        true
    }

    pub fn trace_owners(&self) -> &BTreeMap<String, String> {
        &self.trace_owners
    }

    fn check_turn_access(&self, hash: &[u8; 32], tenant_id: &str) -> Result<()> {
        if let Some(&idx) = self.turn_idx.get(hash) {
            let owners = &self.turn_owners[idx];
            if owners.is_empty() {
                return Err(crate::edge::perm_denied(
                    "turn lacks tenant ownership metadata",
                ));
            }
            if owners.binary_search_by(|s| s.as_str().cmp(tenant_id)).is_err() {
                return Err(crate::edge::perm_denied(
                    "turn belongs to another tenant; cross-tenant reference denied",
                ));
            }
        }
        Ok(())
    }

    pub fn encoded_bytes(&self) -> usize {
        25 + self.payload_bytes
    }

    pub(crate) fn check_growth(&self, added: usize) -> Result<()> {
        if self.encoded_bytes().saturating_add(added) > EDGE_MAX_LEDGER_BYTES {
            return Err(crate::edge::too_large("edge store full: 32 MiB compaction ledger"));
        }
        Ok(())
    }

    pub(crate) fn trace_growth(&self, trace_id: &str, tenant_id: &str, head: bool) -> usize {
        let owner = if self.trace_owners.contains_key(trace_id) { 0 } else {
            8 + trace_id.len() + tenant_id.len()
        };
        owner + if head && !self.trace_heads.contains_key(trace_id) { 4 + trace_id.len() + 32 } else { 0 }
    }

    fn check_trace_growth(&self, trace_id: &str, tenant_id: &str) -> Result<()> {
        if trace_id.len() > EDGE_MAX_SHORT_STR_BYTES || tenant_id.len() > EDGE_MAX_SHORT_STR_BYTES
            || (!self.trace_owners.contains_key(trace_id) && self.trace_owners.len() >= EDGE_MAX_TURNS)
        {
            return Err(crate::edge::too_large("edge store full: compaction trace limit"));
        }
        Ok(())
    }

    pub(crate) fn turn_growth(&self, trace_id: &str, tenant_id: &str, turn: &EdgeTurn) -> usize {
        let mut added = self.trace_growth(trace_id, tenant_id, true);
        let owners = self.turn_owners_for(&turn.turn_hash);
        if owners.is_none() {
            // Hash, parent and tool flags, role/content lengths, token and owner counts.
            added += 32 + 2 + 4 * 4 + turn.role.len() + turn.content.len()
                + usize::from(turn.parent_hash.is_some()) * 32
                + turn.tool_name.as_ref().map_or(0, |n| 4 + n.len());
        }
        if owners.is_none_or(|o| o.binary_search_by(|v| v.as_str().cmp(tenant_id)).is_err()) {
            added += 4 + tenant_id.len();
        }
        added
    }

    pub(crate) fn validate_append_turn(
        &self,
        trace_id: &str,
        tenant_id: &str,
        turn: &EdgeTurn,
    ) -> Result<()> {
        let new_turn_hash = &turn.turn_hash;
        let parent_hash = turn.parent_hash;
        let content = &turn.content;
        self.check_trace_growth(trace_id, tenant_id)?;
        if turn.role.len() > EDGE_MAX_SHORT_STR_BYTES
            || turn.tool_name.as_ref().is_some_and(|n| n.len() > EDGE_MAX_SHORT_STR_BYTES)
            || self.turn_owners_for(new_turn_hash).is_some_and(|o| o.len() >= 1024
                && o.binary_search_by(|v| v.as_str().cmp(tenant_id)).is_err())
        {
            return Err(crate::edge::too_large("edge store full: compaction turn metadata limit"));
        }
        self.check_growth(self.turn_growth(trace_id, tenant_id, turn))?;
        if tenant_id.trim().is_empty() {
            return Err(crate::edge::perm_denied("tenant_id must not be empty"));
        }
        if trace_id.trim().is_empty() {
            return Err(crate::edge::inv_arg("trace_id must not be empty"));
        }
        if content.len() > EDGE_MAX_CONTENT_BYTES {
            return Err(crate::edge::too_large("edge turn content exceeds limit"));
        }
        if !self.turn_idx.contains_key(new_turn_hash) && self.turns.len() >= EDGE_MAX_TURNS {
            return Err(crate::edge::too_large(
                "edge compaction ledger turn count exceeds limit",
            ));
        }
        if let Some(owner) = self.trace_owners.get(trace_id)
            && owner != tenant_id
        {
            return Err(crate::edge::perm_denied(
                "trace belongs to another tenant; cross-tenant write denied",
            ));
        }
        if let Some(ph) = parent_hash {
            self.check_turn_access(&ph, tenant_id)?;
        }
        Ok(())
    }

    /// Append a content-addressed conversation turn for `(trace_id, tenant_id)` and advance trace head.
    pub fn append_turn(
        &mut self,
        trace_id: &str,
        tenant_id: &str,
        parent_hash: Option<[u8; 32]>,
        role: &str,
        content: &str,
        tool_name: Option<&str>,
    ) -> Result<[u8; 32]> {
        let turn = EdgeTurn::new(
            parent_hash,
            role,
            content,
            tool_name.map(|s| s.to_string()),
        );
        let h = turn.turn_hash;
        self.validate_append_turn(trace_id, tenant_id, &turn)?;
        self.commit_turn(trace_id, tenant_id, turn);
        Ok(h)
    }

    pub(crate) fn commit_turn(&mut self, trace_id: &str, tenant_id: &str, turn: EdgeTurn) {
        self.payload_bytes += self.turn_growth(trace_id, tenant_id, &turn);
        let h = turn.turn_hash;
        let idx = self.insert_turn_if_new(turn);
        insert_sorted_unique(&mut self.turn_owners[idx], tenant_id);
        self.trace_owners
            .entry(trace_id.to_string())
            .or_insert_with(|| tenant_id.to_string());
        self.trace_heads
            .insert(trace_id.to_string(), hex_encode(&h));
    }

    /// Explicitly update the latest head hash for `(trace_id, tenant_id)`.
    pub fn record_trace_head(
        &mut self,
        trace_id: &str,
        tenant_id: &str,
        head: [u8; 32],
    ) -> Result<()> {
        self.validate_record_trace_head(trace_id, tenant_id, head)?;
        self.commit_trace_head(trace_id, tenant_id, head);
        Ok(())
    }

    pub(crate) fn validate_record_trace_head(
        &self,
        trace_id: &str,
        tenant_id: &str,
        head: [u8; 32],
    ) -> Result<()> {
        if tenant_id.trim().is_empty() {
            return Err(crate::edge::perm_denied("tenant_id must not be empty"));
        }
        if trace_id.trim().is_empty() {
            return Err(crate::edge::inv_arg("trace_id must not be empty"));
        }
        if head == [0u8; 32] {
            return Err(crate::edge::inv_arg("trace head must not be zero"));
        }
        if let Some(owner) = self.trace_owners.get(trace_id)
            && owner != tenant_id
        {
            return Err(crate::edge::perm_denied("trace belongs to another tenant"));
        }
        self.check_trace_growth(trace_id, tenant_id)?;
        self.check_growth(self.trace_growth(trace_id, tenant_id, true))?;
        self.check_turn_access(&head, tenant_id)
    }

    pub(crate) fn commit_trace_head(&mut self, trace_id: &str, tenant_id: &str, head: [u8; 32]) {
        self.payload_bytes += self.trace_growth(trace_id, tenant_id, true);
        self.trace_owners
            .entry(trace_id.to_string())
            .or_insert_with(|| tenant_id.to_string());
        self.trace_heads
            .insert(trace_id.to_string(), hex_encode(&head));
    }

    /// Read-only validation of a candidate compaction edge (enforcing tenant isolation, turn
    /// ownership, diamond-DAG prevention, acyclicity, and max nesting depth).
    /// Returns `(normalized_record, already_exists)`.
    #[inline(never)]
    pub(crate) fn validate_compaction_record(
        &self,
        mut record: EdgeCompactionRecord,
        allow_new_summary_turn: bool,
    ) -> Result<(EdgeCompactionRecord, bool)> {
        if record.tenant_id.trim().is_empty() {
            return Err(crate::edge::perm_denied("tenant_id must not be empty"));
        }
        if record.trace_id.trim().is_empty() {
            return Err(crate::edge::inv_arg("trace_id must not be empty"));
        }
        if record.compacted_turn_hashes.is_empty() {
            return Err(crate::edge::inv_arg(
                "compacted_turn_hashes must not be empty",
            ));
        }
        if record.compacted_turn_hashes.len() > EDGE_MAX_COMPACTED_TURNS {
            return Err(crate::edge::too_large(
                "compacted_turn_hashes exceeds safety limit",
            ));
        }
        if record.metadata.len() > EDGE_MAX_METADATA_ENTRIES {
            return Err(crate::edge::too_large(
                "compaction metadata exceeds safety limit",
            ));
        }
        if record.summary_node_hash == [0u8; 32] || record.pre_compaction_head == [0u8; 32] {
            return Err(crate::edge::inv_arg(
                "summary_node_hash and pre_compaction_head must not be zero",
            ));
        }
        let expected_id = EdgeCompactionRecord::compute_edge_id(
            &record.trace_id,
            &record.tenant_id,
            record.compaction_seq,
            &record.pre_compaction_head,
            &record.compacted_turn_hashes,
            &record.summary_node_hash,
            record.post_compaction_first_hash.as_ref(),
            record.pre_tokens,
            record.summary_tokens,
            record.timestamp_ns,
            &record.strategy,
            &record.metadata,
        );
        if record.edge_id == [0u8; 32] {
            record.edge_id = expected_id;
        } else if record.edge_id != expected_id {
            return Err(crate::edge::inv_arg(
                "edge_id does not match canonical BLAKE3 digest",
            ));
        }

        if let Some(existing) = self.get_edge(&record.edge_id) {
            if existing.tenant_id != record.tenant_id {
                return Err(crate::edge::perm_denied("edge_id belongs to another tenant"));
            }
            return Ok((existing.clone(), true));
        }
        if self.edges.len() >= EDGE_MAX_EDGES {
            return Err(crate::edge::too_large(
                "edge compaction ledger edge count exceeds limit",
            ));
        }
        if let Some(owner) = self.trace_owners.get(&record.trace_id)
            && owner != &record.tenant_id
        {
            return Err(crate::edge::perm_denied("trace belongs to another tenant"));
        }

        // Cross-tenant turn ownership checks (fail closed on attaching another tenant's turns).
        self.check_turn_access(&record.pre_compaction_head, &record.tenant_id)?;
        if !allow_new_summary_turn {
            self.check_turn_access(&record.summary_node_hash, &record.tenant_id)?;
        }
        if let Some(post) = record.post_compaction_first_hash {
            self.check_turn_access(&post, &record.tenant_id)?;
        }

        // Self-loop and duplicate checks.
        if record.summary_node_hash == record.pre_compaction_head {
            return Err(crate::edge::inv_arg(
                "self-referential compaction edge rejected",
            ));
        }
        let mut seen = Hash32Set::with_capacity(record.compacted_turn_hashes.len());
        for &th in &record.compacted_turn_hashes {
            if th == [0u8; 32] || th == record.summary_node_hash || !seen.insert(th) {
                return Err(crate::edge::inv_arg(
                    "invalid or self-referential compacted_turn_hashes",
                ));
            }
            self.check_turn_access(&th, &record.tenant_id)?;
        }
        if let Some(post) = record.post_compaction_first_hash
            && (post == [0u8; 32]
                || post == record.summary_node_hash
                || post == record.pre_compaction_head
                || seen.contains(&post))
        {
            return Err(crate::edge::inv_arg(
                "cyclic post_compaction_first_hash rejected",
            ));
        }

        // Gather existing trace edges + candidate and run diamond-DAG + Kahn cycle & depth checks.
        let mut trace_edges: Vec<&EdgeCompactionRecord> = self
            .edges
            .iter()
            .filter(|e| e.trace_id == record.trace_id)
            .collect();
        if trace_edges.len() >= EDGE_MAX_COMPACTION_CHAIN_DEPTH {
            return Err(crate::edge::inv_arg(
                "compaction chain exceeds EDGE_MAX_COMPACTION_CHAIN_DEPTH",
            ));
        }
        for e in &trace_edges {
            if e.summary_node_hash == record.summary_node_hash {
                return Err(crate::edge::inv_arg("duplicate summary_node_hash in trace"));
            }
            if e.compaction_seq == record.compaction_seq {
                return Err(crate::edge::inv_arg("duplicate compaction_seq in trace"));
            }
            for th in &e.compacted_turn_hashes {
                if seen.contains(th) {
                    return Err(crate::edge::inv_arg(
                        "diamond compaction DAG rejected: turn already compacted by another edge",
                    ));
                }
            }
        }
        trace_edges.push(&record);
        validate_edge_dag_acyclic_and_depth(&trace_edges)?;
        self.check_trace_growth(&record.trace_id, &record.tenant_id)?;
        let mut bytes = Vec::new();
        record.encode_into(&mut bytes)?;
        self.check_growth(bytes.len() + self.trace_growth(&record.trace_id, &record.tenant_id, false))?;
        Ok((record, false))
    }

    /// Record a compaction edge with strict tenant isolation, diamond-DAG prevention, cycle
    /// detection, and depth guard (`<= 1024`).
    pub fn record_compaction(
        &mut self,
        record: EdgeCompactionRecord,
    ) -> Result<EdgeCompactionRecord> {
        let (record, already_exists) = self.validate_compaction_record(record, false)?;
        if already_exists {
            return Ok(record);
        }
        self.commit_compaction(record.clone())?;
        Ok(record)
    }

    pub(crate) fn commit_compaction(&mut self, record: EdgeCompactionRecord) -> Result<()> {
        let mut bytes = Vec::new();
        record.encode_into(&mut bytes)?;
        self.payload_bytes += bytes.len() + self.trace_growth(&record.trace_id, &record.tenant_id, false);
        self.trace_owners
            .entry(record.trace_id.clone())
            .or_insert_with(|| record.tenant_id.clone());
        self.insert_edge_if_new(record);
        Ok(())
    }

    /// Return ordered compaction edges for `trace_id` (fail-closed cross-tenant check).
    pub fn edges_for_trace(
        &self,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<EdgeCompactionRecord>> {
        if tenant_id.trim().is_empty() {
            return Err(crate::edge::perm_denied("tenant_id must not be empty"));
        }
        if let Some(owner) = self.trace_owners.get(trace_id)
            && owner != tenant_id
        {
            return Err(crate::edge::perm_denied("trace belongs to another tenant"));
        }
        let mut out: Vec<EdgeCompactionRecord> = self
            .edges
            .iter()
            .filter(|e| e.trace_id == trace_id && e.tenant_id == tenant_id)
            .cloned()
            .collect();
        crate::edge::heapsort_by(&mut out, |a, b| {
            a.compaction_seq
                .cmp(&b.compaction_seq)
                .then_with(|| a.timestamp_ns.cmp(&b.timestamp_ns))
                .then_with(|| a.edge_id.cmp(&b.edge_id))
        });
        Ok(out)
    }

    fn turn_chain_for_tenant(&self, head: [u8; 32], tenant_id: &str) -> Result<Vec<[u8; 32]>> {
        let mut chain = Vec::new();
        let mut curr = Some(head);
        let mut seen = Hash32Set::new();
        while let Some(h) = curr {
            if !seen.insert(h) || chain.len() > EDGE_MAX_TURNS {
                return Err(crate::edge::corrupt("cycle detected in edge turn chain"));
            }
            self.check_turn_access(&h, tenant_id)?;
            let turn = self
                .get_turn(&h)
                .ok_or_else(|| crate::edge::not_found("edge turn not found"))?;
            chain.push(h);
            curr = turn.parent_hash;
        }
        chain.reverse();
        Ok(chain)
    }

    fn resolve_live_chain(
        &self,
        trace_id: &str,
        tenant_id: &str,
        edges: &[EdgeCompactionRecord],
    ) -> Result<Vec<[u8; 32]>> {
        let head = if let Some(hex_h) = self.trace_heads.get(trace_id) {
            crate::edge::parse_hash32(hex_h)?
        } else if let Some(last) = edges.last() {
            last.post_compaction_first_hash
                .unwrap_or(last.summary_node_hash)
        } else {
            return Err(crate::edge::not_found("trace not found for tenant"));
        };

        let mut chain = self.turn_chain_for_tenant(head, tenant_id)?;
        // Handle detached post-compaction chains where post turns have `parent_hash = None`.
        if let Some(last) = edges.last()
            && !chain.contains(&last.summary_node_hash)
            && self.turn_idx.contains_key(&last.summary_node_hash)
        {
            let mut prefix = self.turn_chain_for_tenant(last.summary_node_hash, tenant_id)?;
            prefix.extend(chain);
            chain = prefix;
        }
        Ok(chain)
    }

    /// Rehydrate a compacted trace iteratively in `O(|V|)` with ZERO recursion.
    #[inline(never)]
    pub fn rehydrate(
        &self,
        trace_id: &str,
        tenant_id: &str,
        mode: EdgeRehydrateMode,
    ) -> Result<EdgeRehydratedTrajectory> {
        let edges = self.edges_for_trace(trace_id, tenant_id)?;
        let live_chain = self.resolve_live_chain(trace_id, tenant_id, &edges)?;
        let edge_by_summary: HashMap<[u8; 32], usize> = edges
            .iter()
            .enumerate()
            .map(|(i, e)| (e.summary_node_hash, i))
            .collect();

        let (selected_hashes, boundaries, compactions_traversed) = match mode {
            EdgeRehydrateMode::ExactLlmView => {
                let mut bounds = Vec::new();
                let mut traversed = 0usize;
                for (i, h) in live_chain.iter().enumerate() {
                    if let Some(&eidx) = edge_by_summary.get(h) {
                        bounds.push((edges[eidx].compaction_seq, i, i + 1));
                        traversed += 1;
                    }
                }
                (live_chain, bounds, traversed)
            }
            EdgeRehydrateMode::FullLossless => {
                expand_edge_full_lossless(&live_chain, &edges, &edge_by_summary)?
            }
            EdgeRehydrateMode::AtTurn(target_turn) => {
                expand_edge_at_turn(&live_chain, &edges, &edge_by_summary, target_turn)?
            }
        };

        let mut turns = Vec::with_capacity(selected_hashes.len());
        let mut total_tokens = 0u64;
        let mut digest = Blake3Hasher::new();
        digest.update(b"trajectdb:edge:rehydrate:v1\0");
        for h in selected_hashes {
            self.check_turn_access(&h, tenant_id)?;
            let t = self
                .get_turn(&h)
                .ok_or_else(|| crate::edge::not_found("edge turn not found"))?;
            total_tokens = total_tokens.saturating_add(t.approx_tokens as u64);
            digest.update(&(t.role.len() as u32).to_le_bytes());
            digest.update(t.role.as_bytes());
            digest.update(&(t.content.len() as u32).to_le_bytes());
            digest.update(t.content.as_bytes());
            if let Some(ref tn) = t.tool_name {
                digest.update(&[1u8]);
                digest.update(&(tn.len() as u32).to_le_bytes());
                digest.update(tn.as_bytes());
            } else {
                digest.update(&[0u8]);
            }
            turns.push(t.clone());
        }

        Ok(EdgeRehydratedTrajectory {
            trace_id: trace_id.to_string(),
            tenant_id: tenant_id.to_string(),
            mode,
            turns,
            compaction_boundaries: boundaries,
            reconstructed_tokens: total_tokens,
            blake3_digest: digest.finalize(),
            compactions_traversed,
        })
    }

    /// Compute deterministic dropped-entity recall for a single compaction edge.
    #[inline(never)]
    pub fn entity_recall_for_edge(
        &self,
        edge_id: &[u8; 32],
        tenant_id: &str,
    ) -> Result<EntityRecallReport> {
        if tenant_id.trim().is_empty() {
            return Err(crate::edge::perm_denied("tenant_id must not be empty"));
        }
        let edge = self
            .get_edge(edge_id)
            .ok_or_else(|| crate::edge::not_found("compaction edge not found"))?;
        if edge.tenant_id != tenant_id {
            return Err(crate::edge::perm_denied(
                "compaction edge belongs to another tenant",
            ));
        }
        let mut pre_entities = Vec::new();
        for h in &edge.compacted_turn_hashes {
            self.check_turn_access(h, tenant_id)?;
            if let Some(t) = self.get_turn(h) {
                let tools: Vec<&str> = t.tool_name.iter().map(String::as_str).collect();
                extract_entities_into_vec(&t.content, &tools, &mut pre_entities);
            }
        }
        crate::edge::heapsort_by(&mut pre_entities, Ord::cmp);
        pre_entities.dedup();
        self.check_turn_access(&edge.summary_node_hash, tenant_id)?;
        let summary_turn = self
            .get_turn(&edge.summary_node_hash)
            .ok_or_else(|| crate::edge::not_found("summary turn not found"))?;
        let sum_tools: Vec<&str> = summary_turn.tool_name.iter().map(String::as_str).collect();
        Ok(compute_entity_recall_slice(
            &pre_entities,
            &summary_turn.content,
            &sum_tools,
        ))
    }

    /// Compute aggregate dropped-entity recall across all compaction edges of a trace.
    #[inline(never)]
    pub fn entity_recall_for_trace(
        &self,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<EntityRecallReport> {
        let edges = self.edges_for_trace(trace_id, tenant_id)?;
        if edges.is_empty() {
            return Ok(EntityRecallReport {
                total_pre_entities: 0,
                entity_retention_ratio: 1.0,
                entity_drop_rate: 0.0,
                preserved_entities: Vec::new(),
                dropped_entities: Vec::new(),
            });
        }
        let mut all_pre = Vec::new();
        let mut combined_summary = String::new();
        let mut summary_tools: Vec<&str> = Vec::new();
        for edge in &edges {
            for h in &edge.compacted_turn_hashes {
                self.check_turn_access(h, tenant_id)?;
                if let Some(t) = self.get_turn(h) {
                    let tools: Vec<&str> = t.tool_name.iter().map(String::as_str).collect();
                    extract_entities_into_vec(&t.content, &tools, &mut all_pre);
                }
            }
            self.check_turn_access(&edge.summary_node_hash, tenant_id)?;
            if let Some(sum_t) = self.get_turn(&edge.summary_node_hash) {
                if !combined_summary.is_empty() {
                    combined_summary.push('\n');
                }
                combined_summary.push_str(&sum_t.content);
                if let Some(ref tn) = sum_t.tool_name {
                    summary_tools.push(tn.as_str());
                }
            }
        }
        crate::edge::heapsort_by(&mut all_pre, Ord::cmp);
        all_pre.dedup();
        Ok(compute_entity_recall_slice(
            &all_pre,
            &combined_summary,
            &summary_tools,
        ))
    }

    /// Build deterministic, history-independent Prolly-Tree `(key, value_hash)` entries across the
    /// four namespaces `cturn:<hex>`, `cedge:<hex>`, `ctrace:<hex>` (owner and head of a trace)
    /// and `cowner:<hex>` (owners of a turn) for `O(d log N)` delta sync.
    #[inline(never)]
    pub fn prolly_entries(&self) -> Vec<(String, [u8; 32])> {
        let mut entries = Vec::with_capacity(
            2 * self.turns.len() + self.edges.len() + self.trace_owners.len(),
        );
        let mut push = |namespace: &str, id: &[u8; 32], value: [u8; 32]| {
            entries.push((crate::edge::concat2(namespace, &hex_encode(id)), value));
        };
        for edge in &self.edges {
            push(EDGE_PROLLY_NAMESPACE_EDGE, &edge.edge_id, edge.edge_id);
        }
        for (turn, owners) in self.turns.iter().zip(&self.turn_owners) {
            push(EDGE_PROLLY_NAMESPACE_TURN, &turn.turn_hash, turn.turn_hash);
            if !owners.is_empty() {
                let mut h = Blake3Hasher::new();
                h.update(b"trajectdb:edge:turn-owners:v1\0");
                for owner in owners {
                    hash_len_str(&mut h, owner);
                }
                push(EDGE_PROLLY_NAMESPACE_OWNER, &turn.turn_hash, h.finalize());
            }
        }
        for (trace_id, owner) in &self.trace_owners {
            let mut h = Blake3Hasher::new();
            h.update(b"trajectdb:edge:trace-state:v1\0");
            hash_len_str(&mut h, trace_id);
            hash_len_str(&mut h, owner);
            let head = self.trace_heads.get(trace_id);
            h.update(&[head.is_some().into()]);
            if let Some(head) = head {
                hash_len_str(&mut h, head);
            }
            // A trace id can be 64 KiB, too long for a key.
            push(EDGE_PROLLY_NAMESPACE_TRACE, &blake3::hash(trace_id.as_bytes()), h.finalize());
        }
        crate::edge::heapsort_by(&mut entries, |a, b| a.0.cmp(&b.0));
        entries
    }

    /// Deterministic history-independent Prolly-Tree root digest over all turns, compaction edges,
    /// trace heads and owners.
    pub fn prolly_root_hash(&self) -> [u8; 32] {
        let entries = self.prolly_entries();
        let mut h = Blake3Hasher::new();
        h.update(b"TEDG-COMPACTION-PROLLY-ROOT\0");
        h.update(&(entries.len() as u64).to_le_bytes());
        for (k, v) in &entries {
            h.update(&(k.len() as u32).to_le_bytes());
            h.update(k.as_bytes());
            h.update(v);
        }
        h.finalize()
    }

    /// Idempotent union merge from a peer delta ledger (returns number of newly applied items).
    #[inline(never)]
    pub fn merge_delta(&mut self, other: &EdgeCompactionLedger) -> Result<usize> {
        let mut staged = self.clone();
        let added = staged.merge_pending(other)?;
        *self = staged;
        Ok(added)
    }

    pub(crate) fn merge_pending(&mut self, other: &EdgeCompactionLedger) -> Result<usize> {
        let mut applied = 0usize;
        for (trace_id, owner) in &other.trace_owners {
            if trace_id.trim().is_empty() || owner.trim().is_empty() {
                return Err(crate::edge::corrupt("empty trace_id or owner in compaction delta"));
            }
            if let Some(existing_owner) = self.trace_owners.get(trace_id)
                && existing_owner != owner
            {
                return Err(crate::edge::perm_denied("cross-tenant delta conflict"));
            }
        }
        // Pre-validate all incoming turns before mutating state.
        for (i, turn) in other.turns.iter().enumerate() {
            if !turn.verify_hash() {
                return Err(crate::edge::corrupt("invalid turn hash in compaction delta"));
            }
            let owners = &other.turn_owners[i];
            if owners.is_empty() || owners.iter().any(|o| o.trim().is_empty()) {
                return Err(crate::edge::corrupt(
                    "empty turn tenant ownership in compaction delta",
                ));
            }
        }
        for (i, turn) in other.turns.iter().enumerate() {
            let idx = if let Some(&existing) = self.turn_idx.get(&turn.turn_hash) {
                existing
            } else {
                if self.turns.len() >= EDGE_MAX_TURNS {
                    return Err(crate::edge::too_large(
                        "edge compaction ledger turn capacity exceeded",
                    ));
                }
                applied += 1;
                self.insert_turn_if_new(turn.clone())
            };
            for o in &other.turn_owners[i] {
                insert_sorted_unique(&mut self.turn_owners[idx], o);
            }
        }
        for edge in &other.edges {
            if !self.edge_idx.contains_key(&edge.edge_id) {
                self.record_compaction(edge.clone())?;
                applied += 1;
            }
        }
        for (trace_id, owner) in &other.trace_owners {
            self.trace_owners
                .entry(trace_id.clone())
                .or_insert_with(|| owner.clone());
        }
        for (trace_id, head_hex) in &other.trace_heads {
            let owner = other.trace_owners.get(trace_id).ok_or_else(|| {
                crate::edge::corrupt("unowned trace_head in compaction delta")
            })?;
            let head = crate::edge::parse_hash32(head_hex)?;
            if self.trace_heads.get(trace_id) != Some(head_hex) {
                self.record_trace_head(trace_id, owner, head)?;
                applied += 1;
            }
        }
        self.refresh_encoded_size()?;
        Ok(applied)
    }

    // Bulk imports and legacy decoding populate indexes directly. Refresh
    // their wire size once, before publishing the validated ledger.
    fn refresh_encoded_size(&mut self) -> Result<()> {
        if self.trace_owners.len() > EDGE_MAX_TURNS
            || self.turn_owners.iter().any(|owners| owners.len() > 1024)
        {
            return Err(crate::edge::too_large("edge store full: compaction owner limit"));
        }
        self.payload_bytes = self.encode_binary()?.len() - 25;
        Ok(())
    }

    /// Deterministic CRC32C-verified binary encoding with strict length guardrails.
    #[inline(never)]
    pub fn encode_binary(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(256 + self.turns.len() * 112 + self.edges.len() * 192);
        buf.extend_from_slice(&EDGE_COMPACTION_MAGIC);
        buf.push(EDGE_COMPACTION_VERSION_OWNED);
        edge_write_u32(&mut buf, self.turns.len() as u32);
        edge_write_u32(&mut buf, self.edges.len() as u32);
        edge_write_u32(&mut buf, self.trace_owners.len() as u32);
        edge_write_u32(&mut buf, self.trace_heads.len() as u32);

        let mut sorted_turns: Vec<&EdgeTurn> = self.turns.iter().collect();
        crate::edge::heapsort_by(&mut sorted_turns, |a, b| a.turn_hash.cmp(&b.turn_hash));
        for turn in sorted_turns {
            buf.extend_from_slice(&turn.turn_hash);
            match turn.parent_hash {
                Some(p) => {
                    buf.push(1);
                    buf.extend_from_slice(&p);
                }
                None => buf.push(0),
            }
            edge_write_str(&mut buf, &turn.role, EDGE_MAX_SHORT_STR_BYTES)?;
            edge_write_str(&mut buf, &turn.content, EDGE_MAX_CONTENT_BYTES)?;
            match &turn.tool_name {
                Some(tn) => {
                    buf.push(1);
                    edge_write_str(&mut buf, tn, EDGE_MAX_SHORT_STR_BYTES)?;
                }
                None => buf.push(0),
            }
            edge_write_u32(&mut buf, turn.approx_tokens);
            if let Some(owners) = self.turn_owners_for(&turn.turn_hash) {
                edge_write_u32(&mut buf, owners.len() as u32);
                for o in owners {
                    edge_write_str(&mut buf, o, EDGE_MAX_SHORT_STR_BYTES)?;
                }
            } else {
                edge_write_u32(&mut buf, 0);
            }
        }

        let mut sorted_edges: Vec<&EdgeCompactionRecord> = self.edges.iter().collect();
        crate::edge::heapsort_by(&mut sorted_edges, |a, b| a.edge_id.cmp(&b.edge_id));
        for edge in sorted_edges {
            edge.encode_into(&mut buf)?;
        }

        for (trace_id, owner) in &self.trace_owners {
            edge_write_str(&mut buf, trace_id, EDGE_MAX_SHORT_STR_BYTES)?;
            edge_write_str(&mut buf, owner, EDGE_MAX_SHORT_STR_BYTES)?;
        }
        for (trace_id, head_hex) in &self.trace_heads {
            edge_write_str(&mut buf, trace_id, EDGE_MAX_SHORT_STR_BYTES)?;
            let head = crate::edge::parse_hash32(head_hex)?;
            buf.extend_from_slice(&head);
        }

        if buf.len().saturating_add(4) > EDGE_MAX_LEDGER_BYTES {
            return Err(crate::edge::too_large(
                "edge store full: encoded EdgeCompactionLedger exceeds cap",
            ));
        }
        let checksum = crc32c(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        Ok(buf)
    }

    fn tag_turn_chain_owner(&mut self, start: [u8; 32], tenant_id: &str) {
        let mut curr = Some(start);
        let mut seen = Hash32Set::new();
        while let Some(h) = curr {
            if !seen.insert(h) || seen.len() > EDGE_MAX_TURNS {
                break;
            }
            let Some(&idx) = self.turn_idx.get(&h) else {
                break;
            };
            let parent = self.turns[idx].parent_hash;
            insert_sorted_unique(&mut self.turn_owners[idx], tenant_id);
            curr = parent;
        }
    }

    /// Decode and CRC32C-verify an [`EdgeCompactionLedger`] from binary bytes.
    #[inline(never)]
    pub fn decode_binary(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 25 {
            return Err(crate::edge::corrupt(
                "truncated EdgeCompactionLedger binary payload",
            ));
        }
        if bytes.len() > EDGE_MAX_LEDGER_BYTES {
            return Err(crate::edge::too_large(
                "EdgeCompactionLedger payload exceeds cap",
            ));
        }
        let body_len = bytes.len() - 4;
        let stored_crc = u32::from_le_bytes([
            bytes[body_len],
            bytes[body_len + 1],
            bytes[body_len + 2],
            bytes[body_len + 3],
        ]);
        let calc_crc = crc32c(&bytes[..body_len]);
        if stored_crc != calc_crc {
            return Err(crate::edge::corrupt(
                "EdgeCompactionLedger CRC32C checksum mismatch",
            ));
        }
        let body = &bytes[..body_len];
        if &body[0..4] != EDGE_COMPACTION_MAGIC.as_slice() {
            return Err(crate::edge::corrupt(
                "invalid EdgeCompactionLedger magic bytes",
            ));
        }
        let version = body[4];
        if version != EDGE_COMPACTION_VERSION && version != EDGE_COMPACTION_VERSION_OWNED {
            return Err(crate::edge::corrupt(
                "unsupported EdgeCompactionLedger version",
            ));
        }
        let mut cur = 5usize;
        let turn_count = edge_read_u32(body, &mut cur)? as usize;
        let edge_count = edge_read_u32(body, &mut cur)? as usize;
        let owner_count = edge_read_u32(body, &mut cur)? as usize;
        let head_count = edge_read_u32(body, &mut cur)? as usize;
        if turn_count > EDGE_MAX_TURNS
            || edge_count > EDGE_MAX_EDGES
            || owner_count > EDGE_MAX_TURNS
            || head_count > EDGE_MAX_TURNS
        {
            return Err(crate::edge::corrupt("invalid compaction ledger"));
        }

        let mut ledger = EdgeCompactionLedger::new();
        for _ in 0..turn_count {
            let turn_hash = edge_read_hash32(body, &mut cur)?;
            let parent_hash = match edge_read_u8(body, &mut cur)? {
                0 => None,
                1 => Some(edge_read_hash32(body, &mut cur)?),
                _ => return Err(crate::edge::corrupt("invalid edge turn has_parent flag")),
            };
            let role = edge_read_str(body, &mut cur, EDGE_MAX_SHORT_STR_BYTES)?;
            let content = edge_read_str(body, &mut cur, EDGE_MAX_CONTENT_BYTES)?;
            let tool_name = match edge_read_u8(body, &mut cur)? {
                0 => None,
                1 => Some(edge_read_str(body, &mut cur, EDGE_MAX_SHORT_STR_BYTES)?),
                _ => return Err(crate::edge::corrupt("invalid edge turn has_tool_name flag")),
            };
            let approx_tokens = edge_read_u32(body, &mut cur)?;
            let turn = EdgeTurn {
                turn_hash,
                parent_hash,
                role,
                content,
                tool_name,
                approx_tokens,
            };
            if !turn.verify_hash() {
                return Err(crate::edge::corrupt(
                    "EdgeTurn BLAKE3 hash verification failed during decode",
                ));
            }
            let idx = ledger.insert_turn_if_new(turn);
            if version == EDGE_COMPACTION_VERSION_OWNED {
                let to_cnt = edge_read_u32(body, &mut cur)? as usize;
                if to_cnt == 0 || to_cnt > 1024 {
                    return Err(crate::edge::corrupt("invalid compaction ledger"));
                }
                for _ in 0..to_cnt {
                    let owner = edge_read_str(body, &mut cur, EDGE_MAX_SHORT_STR_BYTES)?;
                    if owner.trim().is_empty() {
                        return Err(crate::edge::corrupt("invalid compaction ledger"));
                    }
                    insert_sorted_unique(&mut ledger.turn_owners[idx], &owner);
                }
            }
        }

        let mut deferred_v1_edges = if version == EDGE_COMPACTION_VERSION {
            Vec::with_capacity(edge_count.min(4096))
        } else {
            Vec::new()
        };

        for _ in 0..edge_count {
            let rec = EdgeCompactionRecord::decode_from(body, &mut cur)?;
            if version == EDGE_COMPACTION_VERSION_OWNED {
                ledger.record_compaction(rec)?;
            } else {
                deferred_v1_edges.push(rec);
            }
        }

        for _ in 0..owner_count {
            let trace_id = edge_read_str(body, &mut cur, EDGE_MAX_SHORT_STR_BYTES)?;
            let owner = edge_read_str(body, &mut cur, EDGE_MAX_SHORT_STR_BYTES)?;
            if trace_id.trim().is_empty() || owner.trim().is_empty() {
                return Err(crate::edge::corrupt("invalid compaction ledger"));
            }
            if let Some(existing) = ledger.trace_owners.get(&trace_id)
                && existing != &owner
            {
                return Err(crate::edge::corrupt("invalid compaction ledger"));
            }
            ledger.trace_owners.insert(trace_id, owner);
        }

        let mut decoded_heads = Vec::with_capacity(head_count.min(4096));
        for _ in 0..head_count {
            let trace_id = edge_read_str(body, &mut cur, EDGE_MAX_SHORT_STR_BYTES)?;
            let head = edge_read_hash32(body, &mut cur)?;
            if trace_id.trim().is_empty() || head == [0u8; 32] {
                return Err(crate::edge::corrupt("invalid compaction ledger"));
            }
            let Some(owner) = ledger.trace_owners.get(&trace_id) else {
                return Err(crate::edge::corrupt("invalid compaction ledger"));
            };
            if version == EDGE_COMPACTION_VERSION_OWNED {
                ledger.check_turn_access(&head, owner)?;
            } else {
                decoded_heads.push((trace_id.clone(), owner.clone(), head));
            }
            ledger.trace_heads.insert(trace_id, hex_encode(&head));
        }

        if cur != body.len() {
            return Err(crate::edge::corrupt("trailing bytes in EdgeCompactionLedger"));
        }

        // Legacy v1 compatibility: derive turn ownership from trace_heads & edges, then validate edges.
        if version == EDGE_COMPACTION_VERSION {
            ledger.finalize_v1_ledger(deferred_v1_edges, decoded_heads)?;
        }

        ledger.refresh_encoded_size()?;
        Ok(ledger)
    }

    #[inline(never)]
    fn finalize_v1_ledger(
        &mut self,
        deferred_v1_edges: Vec<EdgeCompactionRecord>,
        decoded_heads: Vec<(String, String, [u8; 32])>,
    ) -> Result<()> {
        for (_, owner, head) in &decoded_heads {
            self.tag_turn_chain_owner(*head, owner);
        }
        for rec in &deferred_v1_edges {
            self.tag_turn_chain_owner(rec.pre_compaction_head, &rec.tenant_id);
            self.tag_turn_chain_owner(rec.summary_node_hash, &rec.tenant_id);
            for &th in &rec.compacted_turn_hashes {
                self.tag_turn_chain_owner(th, &rec.tenant_id);
            }
            if let Some(post) = rec.post_compaction_first_hash {
                self.tag_turn_chain_owner(post, &rec.tenant_id);
            }
        }
        for rec in deferred_v1_edges {
            self.record_compaction(rec)?;
        }
        for (_, owner, head) in decoded_heads {
            self.check_turn_access(&head, &owner)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("turn_count".into(), JsonValue::Int(self.turns.len() as i64));
        m.insert("edge_count".into(), JsonValue::Int(self.edges.len() as i64));
        m.insert(
            "prolly_root_hash".into(),
            JsonValue::String(hex_encode(&self.prolly_root_hash())),
        );
        let mut edges_arr = Vec::with_capacity(self.edges.len());
        for e in &self.edges {
            edges_arr.push(e.to_json());
        }
        m.insert("edges".into(), JsonValue::Array(edges_arr));
        JsonValue::Object(m)
    }
}

// ================================================================================================
// 3. Iterative (Zero-Recursion) Graph Validation & Rehydration Helpers
// ================================================================================================

#[inline(never)]
fn validate_edge_dag_acyclic_and_depth(edges: &[&EdgeCompactionRecord]) -> Result<()> {
    let m = edges.len();
    let mut sum_to_idx: HashMap<[u8; 32], usize> = HashMap::with_capacity(m);
    let mut post_pairs: Vec<([u8; 32], usize)> = Vec::new();
    for (i, e) in edges.iter().enumerate() {
        sum_to_idx.insert(e.summary_node_hash, i);
        if let Some(p) = e.post_compaction_first_hash {
            post_pairs.push((p, i));
        }
    }
    crate::edge::heapsort_by(&mut post_pairs, |a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); m];
    let mut out_deg: Vec<usize> = vec![0; m];
    let mut nest_deps: Vec<Vec<usize>> = vec![Vec::new(); m];
    let mut seen_dep: Vec<u32> = vec![0; m];
    let mut seen_nest: Vec<u32> = vec![0; m];

    for (i, e) in edges.iter().enumerate() {
        let stamp = (i as u32).saturating_add(1);
        let mut check_target = |t: [u8; 32]| {
            if let Some(&j) = sum_to_idx.get(&t) {
                if seen_nest[j] != stamp {
                    seen_nest[j] = stamp;
                    nest_deps[i].push(j);
                }
                if seen_dep[j] != stamp {
                    seen_dep[j] = stamp;
                    rev_adj[j].push(i);
                    out_deg[i] += 1;
                }
            }
            let start = post_pairs.partition_point(|&(p, _)| p < t);
            for &(p, j) in &post_pairs[start..] {
                if p != t {
                    break;
                }
                if seen_dep[j] != stamp {
                    seen_dep[j] = stamp;
                    rev_adj[j].push(i);
                    out_deg[i] += 1;
                }
            }
        };
        check_target(e.pre_compaction_head);
        for &th in &e.compacted_turn_hashes {
            check_target(th);
        }
    }

    let mut queue: Vec<usize> = Vec::with_capacity(m);
    for (i, &deg) in out_deg.iter().enumerate() {
        if deg == 0 {
            queue.push(i);
        }
    }
    let mut depths = vec![1usize; m];
    let mut visited = 0usize;
    let mut q_head = 0usize;
    while q_head < queue.len() {
        let j = queue[q_head];
        q_head += 1;
        visited += 1;
        let mut d = 1usize;
        for &dep in &nest_deps[j] {
            d = d.max(depths[dep].saturating_add(1));
        }
        if d > EDGE_MAX_COMPACTION_CHAIN_DEPTH {
            return Err(crate::edge::inv_arg(
                "compaction chain depth exceeds EDGE_MAX_COMPACTION_CHAIN_DEPTH",
            ));
        }
        depths[j] = d;
        for &p in &rev_adj[j] {
            out_deg[p] -= 1;
            if out_deg[p] == 0 {
                queue.push(p);
            }
        }
    }
    if visited != m {
        return Err(crate::edge::inv_arg("cyclic edge compaction graph rejected"));
    }
    Ok(())
}

type EdgeRehydrateOutput = (Vec<[u8; 32]>, Vec<(u32, usize, usize)>, usize);

type EdgeDagWalk = (
    Vec<[u8; 32]>,
    Vec<(u32, usize, usize)>,
    usize,
    HashMap<[u8; 32], usize>,
    usize,
);

#[inline(never)]
fn walk_edge_dag(
    live_chain: &[[u8; 32]],
    edges: &[EdgeCompactionRecord],
    edge_by_summary: &HashMap<[u8; 32], usize>,
    collect_turns: bool,
) -> Result<EdgeDagWalk> {
    enum Work {
        Visit { hash: [u8; 32], depth: usize },
        Exit { summary: [u8; 32], seq: u32, start: usize },
    }
    let mut stack: Vec<Work> = Vec::with_capacity(live_chain.len() * 2);
    for &h in live_chain.iter().rev() {
        stack.push(Work::Visit { hash: h, depth: 0 });
    }
    let mut active = Hash32Set::new();
    let mut out: Vec<[u8; 32]> = if collect_turns {
        Vec::with_capacity(live_chain.len() * 2)
    } else {
        Vec::new()
    };
    let mut boundaries: Vec<(u32, usize, usize)> = Vec::new();
    let mut summary_end: HashMap<[u8; 32], usize> = HashMap::new();
    let mut traversed = 0usize;
    let mut full_len = 0usize;

    while let Some(item) = stack.pop() {
        match item {
            Work::Visit { hash, depth } => {
                if let Some(&eidx) = edge_by_summary.get(&hash) {
                    let edge = &edges[eidx];
                    if depth >= EDGE_MAX_COMPACTION_CHAIN_DEPTH {
                        return Err(crate::edge::corrupt(
                            "edge compaction chain depth exceeded limit",
                        ));
                    }
                    if !active.insert(hash) {
                        return Err(crate::edge::corrupt(
                            "cycle detected during edge compaction rehydration",
                        ));
                    }
                    traversed += 1;
                    stack.push(Work::Exit {
                        summary: hash,
                        seq: edge.compaction_seq,
                        start: full_len,
                    });
                    if stack
                        .len()
                        .saturating_add(edge.compacted_turn_hashes.len())
                        > MAX_REHYDRATED_TURNS.saturating_mul(2)
                    {
                        return Err(crate::edge::too_large(
                            "edge compaction expansion exceeds MAX_REHYDRATED_TURNS",
                        ));
                    }
                    for &th in edge.compacted_turn_hashes.iter().rev() {
                        stack.push(Work::Visit {
                            hash: th,
                            depth: depth + 1,
                        });
                    }
                } else {
                    if full_len >= MAX_REHYDRATED_TURNS {
                        return Err(crate::edge::too_large(
                            "rehydrated trajectory exceeds MAX_REHYDRATED_TURNS",
                        ));
                    }
                    if collect_turns {
                        out.push(hash);
                    }
                    full_len += 1;
                }
            }
            Work::Exit {
                summary,
                seq,
                start,
            } => {
                active.remove(&summary);
                if collect_turns {
                    boundaries.push((seq, start, full_len));
                } else {
                    summary_end.insert(summary, full_len);
                }
            }
        }
    }
    Ok((out, boundaries, traversed, summary_end, full_len))
}

fn expand_edge_full_lossless(
    live_chain: &[[u8; 32]],
    edges: &[EdgeCompactionRecord],
    edge_by_summary: &HashMap<[u8; 32], usize>,
) -> Result<EdgeRehydrateOutput> {
    let (out, mut boundaries, traversed, _, _) =
        walk_edge_dag(live_chain, edges, edge_by_summary, true)?;
    crate::edge::heapsort_by(&mut boundaries, |a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    Ok((out, boundaries, traversed))
}

fn expand_edge_at_turn(
    live_chain: &[[u8; 32]],
    edges: &[EdgeCompactionRecord],
    edge_by_summary: &HashMap<[u8; 32], usize>,
    target_turn: usize,
) -> Result<EdgeRehydrateOutput> {
    let (_, _, _, summary_end, full_len) =
        walk_edge_dag(live_chain, edges, edge_by_summary, false)?;

    if full_len == 0 || target_turn >= full_len {
        return Err(crate::edge::inv_arg("turn index out of bounds for edge trajectory"));
    }

    // Pass 2: iterative view emission up to `target_turn`.
    let mut walk: Vec<([u8; 32], usize)> = Vec::with_capacity(live_chain.len());
    for &h in live_chain.iter().rev() {
        walk.push((h, 0));
    }
    let mut out = Vec::new();
    let mut boundaries = Vec::new();
    let mut traversed = 0usize;
    let mut cursor = 0usize;

    while let Some((hash, depth)) = walk.pop() {
        if cursor > target_turn {
            break;
        }
        if let Some(&eidx) = edge_by_summary.get(&hash) {
            let edge = &edges[eidx];
            if depth >= EDGE_MAX_COMPACTION_CHAIN_DEPTH {
                return Err(crate::edge::corrupt(
                    "edge compaction chain depth exceeded limit",
                ));
            }
            let span_end = summary_end[&hash];
            if span_end <= target_turn {
                if out.len() >= MAX_REHYDRATED_TURNS {
                    return Err(crate::edge::too_large(
                        "rehydrated trajectory exceeds MAX_REHYDRATED_TURNS",
                    ));
                }
                let idx = out.len();
                out.push(hash);
                boundaries.push((edge.compaction_seq, idx, idx + 1));
                traversed += 1;
                cursor = span_end;
            } else {
                if walk
                    .len()
                    .saturating_add(edge.compacted_turn_hashes.len())
                    > MAX_REHYDRATED_TURNS.saturating_mul(2)
                {
                    return Err(crate::edge::too_large(
                        "edge compaction expansion exceeds MAX_REHYDRATED_TURNS",
                    ));
                }
                for &th in edge.compacted_turn_hashes.iter().rev() {
                    walk.push((th, depth + 1));
                }
            }
        } else {
            if out.len() >= MAX_REHYDRATED_TURNS {
                return Err(crate::edge::too_large(
                    "rehydrated trajectory exceeds MAX_REHYDRATED_TURNS",
                ));
            }
            out.push(hash);
            cursor += 1;
        }
    }
    Ok((out, boundaries, traversed))
}

// ================================================================================================
// 4. Bounded Binary Helpers
// ================================================================================================

#[inline(never)]
fn edge_write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn edge_write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn edge_write_i64(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline(never)]
fn edge_write_str(buf: &mut Vec<u8>, s: &str, max_len: usize) -> Result<()> {
    if s.len() > max_len {
        return Err(crate::edge::too_large("edge string len exceeds cap"));
    }
    edge_write_u32(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

#[inline(never)]
fn edge_read_slice<'a>(buf: &'a [u8], cur: &mut usize, n: usize) -> Result<&'a [u8]> {
    if cur.saturating_add(n) > buf.len() {
        return Err(crate::edge::corrupt("truncated edge binary payload"));
    }
    let s = &buf[*cur..*cur + n];
    *cur += n;
    Ok(s)
}

#[inline(never)]
fn edge_read_u8(buf: &[u8], cur: &mut usize) -> Result<u8> {
    Ok(edge_read_slice(buf, cur, 1)?[0])
}

#[inline(never)]
fn edge_read_u32(buf: &[u8], cur: &mut usize) -> Result<u32> {
    let s = edge_read_slice(buf, cur, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline(never)]
fn edge_read_u64(buf: &[u8], cur: &mut usize) -> Result<u64> {
    let s = edge_read_slice(buf, cur, 8)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline(never)]
fn edge_read_i64(buf: &[u8], cur: &mut usize) -> Result<i64> {
    let s = edge_read_slice(buf, cur, 8)?;
    Ok(i64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline(never)]
fn edge_read_hash32(buf: &[u8], cur: &mut usize) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    out.copy_from_slice(edge_read_slice(buf, cur, 32)?);
    Ok(out)
}

#[inline(never)]
fn edge_read_str(buf: &[u8], cur: &mut usize, max_len: usize) -> Result<String> {
    let len = edge_read_u32(buf, cur)? as usize;
    if len > max_len {
        return Err(crate::edge::corrupt("edge binary string len exceeds cap"));
    }
    let raw = edge_read_slice(buf, cur, len)?;
    core::str::from_utf8(raw)
        .map(str::to_string)
        .map_err(|_| crate::edge::corrupt("invalid UTF-8 in edge compaction ledger"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_edge_compaction_multi_round_rehydrate_recall_and_binary_roundtrip() {
        let mut ledger = EdgeCompactionLedger::new();
        let t0 = ledger
            .append_turn(
                "edge-trace-1",
                "tenant-edge",
                None,
                "system",
                "You are a Rust agent. NEVER modify Cargo.toml or Cargo.lock.",
                None,
            )
            .unwrap();
        let t1 = ledger
            .append_turn(
                "edge-trace-1",
                "tenant-edge",
                Some(t0),
                "user",
                "Investigate E0597 in src/storage/wal.rs at timeout 500ms with endpoint https://api.trajectdb.dev/v1/ingest.",
                None,
            )
            .unwrap();
        let t2 = ledger
            .append_turn(
                "edge-trace-1",
                "tenant-edge",
                Some(t1),
                "tool",
                "Tool output: WalCommitError in wal_commit_frame at 0x8000_0000.",
                Some("fs_read"),
            )
            .unwrap();

        // Compaction round 1: compacts [t1, t2] into s1 (drops E0597 and fs_read!).
        let s1 = ledger
            .append_turn(
                "edge-trace-1",
                "tenant-edge",
                Some(t0),
                "system",
                "[Summary 1] Investigated src/storage/wal.rs and wal_commit_frame (500ms).",
                None,
            )
            .unwrap();
        let t3 = ledger
            .append_turn(
                "edge-trace-1",
                "tenant-edge",
                Some(s1),
                "user",
                "Continue fixing tests/wal_test.rs.",
                None,
            )
            .unwrap();

        let rec1 = EdgeCompactionRecord::new(
            "edge-trace-1",
            "tenant-edge",
            1,
            t2,
            vec![t1, t2],
            s1,
            Some(t3),
            1200,
            240,
            1_700_000_000,
            "sliding_summary",
            BTreeMap::new(),
        );
        ledger.record_compaction(rec1.clone()).unwrap();

        // Compaction round 2 (nested): compacts [s1, t3] into s2.
        let s2 = ledger
            .append_turn(
                "edge-trace-1",
                "tenant-edge",
                Some(t0),
                "system",
                "[Summary 2] Fixing src/storage/wal.rs and tests/wal_test.rs.",
                None,
            )
            .unwrap();
        let t4 = ledger
            .append_turn(
                "edge-trace-1",
                "tenant-edge",
                Some(s2),
                "assistant",
                "Applied patch cleanly.",
                None,
            )
            .unwrap();
        let rec2 = EdgeCompactionRecord::new(
            "edge-trace-1",
            "tenant-edge",
            2,
            t3,
            vec![s1, t3],
            s2,
            Some(t4),
            900,
            180,
            1_700_000_010,
            "hierarchical_rollup",
            BTreeMap::new(),
        );
        ledger.record_compaction(rec2).unwrap();

        // ExactLlmView: [t0, s2, t4]
        let llm = ledger
            .rehydrate("edge-trace-1", "tenant-edge", EdgeRehydrateMode::ExactLlmView)
            .unwrap();
        assert_eq!(llm.turns.len(), 3);
        assert_eq!(llm.turns[0].turn_hash, t0);
        assert_eq!(llm.turns[1].turn_hash, s2);
        assert_eq!(llm.turns[2].turn_hash, t4);

        // FullLossless: [t0, t1, t2, t3, t4]
        let full = ledger
            .rehydrate("edge-trace-1", "tenant-edge", EdgeRehydrateMode::FullLossless)
            .unwrap();
        assert_eq!(full.turns.len(), 5);
        assert_eq!(
            full.turns.iter().map(|t| t.turn_hash).collect::<Vec<_>>(),
            vec![t0, t1, t2, t3, t4]
        );
        assert_eq!(full.compactions_traversed, 2);

        // AtTurn(3): after compaction 1, before compaction 2 -> [t0, s1, t3]
        let at3 = ledger
            .rehydrate("edge-trace-1", "tenant-edge", EdgeRehydrateMode::AtTurn(3))
            .unwrap();
        assert_eq!(
            at3.turns.iter().map(|t| t.turn_hash).collect::<Vec<_>>(),
            vec![t0, s1, t3]
        );

        // Dropped-entity recall on rec1 catches E0597, fs_read, and URL!
        let recall = ledger
            .entity_recall_for_edge(&rec1.edge_id, "tenant-edge")
            .unwrap();
        assert!(recall.dropped_entities.iter().any(|e| e.kind == EntityKind::ErrorCode && e.value == "E0597"));
        assert!(recall.dropped_entities.iter().any(|e| e.kind == EntityKind::ToolName && e.value == "fs_read"));
        assert!(recall.preserved_entities.iter().any(|e| e.kind == EntityKind::FilePath && e.value == "src/storage/wal.rs"));

        // Binary roundtrip & CRC32C tamper rejection & Prolly determinism
        let bin = ledger.encode_binary().unwrap();
        let decoded = EdgeCompactionLedger::decode_binary(&bin).unwrap();
        assert_eq!(decoded, ledger);
        assert_eq!(decoded.prolly_entries(), ledger.prolly_entries());
        assert_eq!(decoded.prolly_root_hash(), ledger.prolly_root_hash());

        let mut corrupted = bin.clone();
        corrupted[10] ^= 0xFF;
        assert!(EdgeCompactionLedger::decode_binary(&corrupted).is_err());

        // Cross-tenant read fails closed
        assert!(matches!(
            ledger.rehydrate("edge-trace-1", "wrong-tenant", EdgeRehydrateMode::FullLossless),
            Err(DbError::PermissionDenied(_))
        ));
    }

    #[test]
    fn positive_rule_flipped_to_negative_is_dropped() {
        let backups = "Always encrypt backups before upload.";
        let signed = "Must only allow signed commits.";
        let cases = [
            (backups, "Never encrypt backups before upload.", false),
            (backups, "Do not always encrypt backups before upload.", false),
            (backups, "Notes follow. Never log keys and never encrypt backups before upload.", false),
            (backups, "Never upload unencrypted backups.", true),
            (backups, "Never upload backups without encrypting them.", true),
            (backups, "Always encrypt backups before upload and never log keys.", true),
            (backups, "Always encrypt backups before upload. Never log keys.", true),
            (backups, "Never encrypt logs, always encrypt backups before upload.", true),
            (backups, "Never encrypt backups before upload unless a key is set.", true),
            (backups, "Never encrypt logs but always encrypt backups before upload.", true),
            (backups, "Never, never encrypt backups before upload.", false),
            (backups, "Never, under any circumstances, encrypt backups before upload.", false),
            (backups, "NEVER, UNDER ANY CIRCUMSTANCES, encrypt backups before upload.", false),
            (backups, "Never, under no circumstances, encrypt backups before upload.", false),
            (backups, "Never, by any means, encrypt backups before upload.", false),
            (backups, "Never (under any circumstances) encrypt backups before upload.", false),
            (backups, "Never - under any circumstances - encrypt backups before upload.", false),
            (backups, "Never \u{2014} under any circumstances \u{2014} encrypt backups before upload.", false),
            (backups, "Never, at any time, under any circumstances, encrypt backups before upload.", false),
            (backups, "Under no circumstances encrypt backups before upload.", false),
            (backups, "Keys rotate weekly. Under no circumstances, encrypt backups before upload.", false),
            (backups, "Backups must under no circumstances be encrypted before upload.", false),
            (backups, "Under any circumstances, always encrypt backups before upload.", true),
            (backups, "Whenever, under any circumstances, encrypt backups before upload.", true),
            (backups, "Never, under any circumstances, log keys. Always encrypt backups before upload.", true),
            (backups, "Under no circumstances log keys, always encrypt backups before upload.", true),
            (
                "Always encrypt nightly database backups before upload to cold storage.",
                "Database backups run nightly. They are encrypted before upload to cold storage. Never encrypt debug logs.",
                true,
            ),
            ("Must rotate keys weekly.", "Must not rotate keys weekly.", false),
            ("Must have no trailing whitespace.", "Never leave trailing whitespace.", true),
            ("When deploying, always run the linter.", "When deploying, never run the linter.", false),
            ("When deploying, always run the linter.", "When deploying, never let the linter be skipped.", true),
            (
                "When deploying, always run the linter.",
                "Never run the linter on forks, when deploying, always run the linter.",
                true,
            ),
            (
                "Rule: backups must be encrypted before upload.",
                "Rule: backups must not be encrypted before upload.",
                false,
            ),
            ("Required: rotate signing keys weekly.", "Never rotate signing keys weekly.", false),
            (signed, "Never allow unsigned commits.", true),
            (signed, "Never allow signed commits.", false),
        ];
        for (rule, summary, preserved) in cases {
            let pre = extract_entities_from_text(rule, &[]);
            let report = compute_entity_recall(&pre, summary, &[]);
            let has = |list: &[ExtractedEntity]| list.iter().any(|e| e.kind == EntityKind::Constraint);
            assert_eq!(has(&report.preserved_entities), preserved, "{rule} / {summary}");
            assert_eq!(has(&report.dropped_entities), !preserved, "{rule} / {summary}");
        }
    }

    #[test]
    fn fillers_are_stripped_only_next_to_a_ban() {
        for (summary, want) in [
            ("never, under any circumstances, log keys", Some("never log keys")),
            ("we do not (at any time) log keys", Some("we do not log keys")),
            ("under no circumstances: log keys", Some("never : log keys")),
            ("keys, in no circumstances logged", Some("keys, never logged")),
            ("never, at any time, in any way, log keys", Some("never log keys")),
            ("never log keys", None),
            ("at any time, log keys", None),
            ("whenever, at any time, keys rotate", None),
            ("never at any timeout", None),
            ("caf\u{e9} never. at any time", None),
            ("", None),
        ] {
            assert_eq!(strip_ban_fillers(summary).as_deref(), want, "{summary}");
        }
    }

    #[test]
    fn many_bans_in_one_clause_are_checked_in_linear_time() {
        let pre = extract_entities_from_text("Always encrypt backups before upload.", &[]);
        let encrypt = "encrypt backups before upload";
        for (repeated, tail) in [
            ("never ", ""),
            ("never ", encrypt),
            ("never, at any time, ", encrypt),
            ("at any time, ", encrypt),
            ("under no circumstances ", encrypt),
        ] {
            let summary = repeated.repeat(900_000 / repeated.len()) + tail;
            let start = std::time::Instant::now();
            compute_entity_recall(&pre, &summary, &[]);
            let elapsed = start.elapsed();
            assert!(elapsed < std::time::Duration::from_secs(5), "took {elapsed:?}");
        }
    }

    #[test]
    fn test_edge_compaction_constraint_negation_recall() {
        let pre = extract_entities_from_text(
            "HARD RULE: NEVER modify Cargo.toml or Cargo.lock during Track 1.",
            &[],
        );
        assert!(pre.iter().any(|e| e.kind == EntityKind::Constraint));

        let good_summary = compute_entity_recall(
            &pre,
            "Do not modify Cargo.toml or Cargo.lock during Track 1.",
            &[],
        );
        assert!(
            good_summary
                .preserved_entities
                .iter()
                .any(|e| e.kind == EntityKind::Constraint),
            "expected constraint preserved in good summary, got dropped={:?}",
            good_summary.dropped_entities
        );

        let flipped_summary = compute_entity_recall(
            &pre,
            "Feel free to modify Cargo.toml and Cargo.lock during Track 1.",
            &[],
        );
        assert!(
            flipped_summary
                .dropped_entities
                .iter()
                .any(|e| e.kind == EntityKind::Constraint),
            "expected negated constraint flagged dropped when negation flipped"
        );
    }
}
