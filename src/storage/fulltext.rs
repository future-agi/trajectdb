//! Full-Text BM25 & Flattened JSON-Path Inverted Index (`.tidx`).
//! Supports code/identifier-aware tokenization, delta-varint postings persistence,
//! Okapi BM25 ranking, prefix queries, boolean AND/OR/NOT, and exact JSON-path filtering.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{SpanId, TraceId};

const TIDX_MAGIC: &[u8; 4] = b"TIDX";
const TIDX_ZSTD_MAGIC: &[u8; 4] = b"TIZ2";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DocRef {
    pub trace_id: TraceId,
    pub span_id: SpanId,
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub doc_id: u32,
    pub doc_ref: DocRef,
    pub score: f64,
}

/// Inverted full-text + JSON-path index with Okapi BM25 scoring.
#[derive(Debug, Default, Clone)]
pub struct FullTextIndex {
    docs: Vec<DocRef>,
    doc_lengths: Vec<u32>,
    doc_lookup: HashMap<(TraceId, SpanId), u32>,
    deleted_docs: HashSet<u32>,
    total_tokens: u64,
    /// term -> sorted list of (doc_id, term_freq)
    postings: BTreeMap<String, Vec<(u32, u32)>>,
}

impl FullTextIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn doc_count(&self) -> usize {
        self.docs.len().saturating_sub(self.deleted_docs.len())
    }

    pub fn term_count(&self) -> usize {
        self.postings.len()
    }

    /// O(1) logical tombstone removal of `(trace_id, span_id)` from BM25 search results
    /// without scanning or rebuilding postings. Compacted out automatically on `save()`.
    pub fn remove_document(&mut self, trace_id: TraceId, span_id: SpanId) -> bool {
        let Some(doc_id) = self.doc_lookup.remove(&(trace_id, span_id)) else {
            return false;
        };
        if self.deleted_docs.insert(doc_id) {
            let dl = self.doc_lengths.get(doc_id as usize).copied().unwrap_or(0) as u64;
            self.total_tokens = self.total_tokens.saturating_sub(dl);
            true
        } else {
            false
        }
    }

    /// Index a span's text fields and flattened JSON paths.
    pub fn index_document(
        &mut self,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> u32 {
        if let Some(&existing) = self.doc_lookup.get(&(trace_id, span_id)) {
            return existing;
        }
        let doc_id = self.docs.len() as u32;
        self.docs.push(DocRef { trace_id, span_id });
        self.doc_lookup.insert((trace_id, span_id), doc_id);

        let mut tf_map: HashMap<String, u32> = HashMap::new();
        let mut total_len = 0u32;

        for chunk in text_chunks {
            for tok in tokenize(chunk) {
                *tf_map.entry(tok).or_insert(0) += 1;
                total_len += 1;
            }
        }

        // Index flattened JSON paths as both exact `path=val` tokens and searchable text tokens
        for (path, val) in json_paths {
            let p_lower = path.to_ascii_lowercase();
            let v_lower = val.to_ascii_lowercase();
            if v_lower.len() <= 128 {
                let exact_tok = format!("jp:{p_lower}={v_lower}");
                *tf_map.entry(exact_tok).or_insert(0) += 1;
            }
            for tok in tokenize(val) {
                let field_tok = format!("jp:{p_lower}:{tok}");
                *tf_map.entry(field_tok).or_insert(0) += 1;
                *tf_map.entry(tok).or_insert(0) += 1;
                total_len += 1;
            }
        }

        self.doc_lengths.push(total_len.max(1));
        self.total_tokens += total_len.max(1) as u64;

        for (term, tf) in tf_map {
            self.postings.entry(term).or_default().push((doc_id, tf));
        }

        doc_id
    }

    /// Append additional searchable tokens (e.g., linked audio transcripts, OCR captions,
    /// or computer-use click selectors) onto an existing document or create a new one.
    pub fn append_to_document(
        &mut self,
        trace_id: TraceId,
        span_id: SpanId,
        text_chunks: &[&str],
        json_paths: &[(String, String)],
    ) -> u32 {
        let Some(&doc_id) = self.doc_lookup.get(&(trace_id, span_id)) else {
            return self.index_document(trace_id, span_id, text_chunks, json_paths);
        };
        let mut tf_map: HashMap<String, u32> = HashMap::new();
        let mut added_len = 0u32;
        for chunk in text_chunks {
            for tok in tokenize(chunk) {
                *tf_map.entry(tok).or_insert(0) += 1;
                added_len += 1;
            }
        }
        for (path, val) in json_paths {
            let p_lower = path.to_ascii_lowercase();
            let v_lower = val.to_ascii_lowercase();
            if v_lower.len() <= 128 {
                let exact_tok = format!("jp:{p_lower}={v_lower}");
                *tf_map.entry(exact_tok).or_insert(0) += 1;
            }
            for tok in tokenize(val) {
                let field_tok = format!("jp:{p_lower}:{tok}");
                *tf_map.entry(field_tok).or_insert(0) += 1;
                *tf_map.entry(tok).or_insert(0) += 1;
                added_len += 1;
            }
        }
        if let Some(dl) = self.doc_lengths.get_mut(doc_id as usize) {
            *dl = dl.saturating_add(added_len);
        }
        self.total_tokens += added_len as u64;
        for (term, tf) in tf_map {
            let list = self.postings.entry(term).or_default();
            match list.binary_search_by_key(&doc_id, |&(id, _)| id) {
                Ok(idx) => list[idx].1 = list[idx].1.saturating_add(tf),
                Err(ins) => list.insert(ins, (doc_id, tf)),
            }
        }
        doc_id
    }

    /// Execute an Okapi BM25 query.
    /// Supports:
    /// - Space-separated terms (scored by BM25, boosting docs matching all terms)
    /// - Prefix terms ending with `*` (e.g. `time*`)
    /// - Negated terms starting with `-` (e.g. `error -timeout`)
    /// - Exact JSON path predicates `path=value` (e.g. `error.code=429`)
    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        let live_docs = self.doc_count();
        if live_docs == 0 || query.trim().is_empty() {
            return Vec::new();
        }
        let n = live_docs as f64;
        let avgdl = (self.total_tokens as f64 / n).max(1.0);
        let k1 = 1.2;
        let b = 0.75;

        let mut scores: HashMap<u32, f64> = HashMap::new();
        let mut excluded: HashSet<u32> = HashSet::new();
        let mut must_match_sets: Vec<HashSet<u32>> = Vec::new();

        for raw_part in query.split_whitespace() {
            if let Some(neg) = raw_part.strip_prefix('-') {
                let exact_neg = neg.to_ascii_lowercase();
                if let Some(list) = self.postings.get(&exact_neg) {
                    for &(doc_id, _) in list {
                        excluded.insert(doc_id);
                    }
                }
                continue;
            }

            if raw_part.contains('=') && !raw_part.starts_with('=') {
                let exact = format!("jp:{}", raw_part.to_ascii_lowercase());
                let mut matched = HashSet::new();
                if let Some(list) = self.postings.get(&exact) {
                    let df = list.len() as f64;
                    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                    for &(doc_id, tf) in list {
                        let dl = self.doc_lengths[doc_id as usize] as f64;
                        let tf_f = tf as f64;
                        let s = idf * (tf_f * (k1 + 1.0)) / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                        *scores.entry(doc_id).or_insert(0.0) += s * 1.5;
                        matched.insert(doc_id);
                    }
                }
                must_match_sets.push(matched);
                continue;
            }

            if let Some(prefix) = raw_part.strip_suffix('*') {
                let p = prefix.to_ascii_lowercase();
                if p.is_empty() {
                    continue;
                }
                for (term, list) in self.postings.range(p.clone()..) {
                    if !term.starts_with(&p) {
                        break;
                    }
                    let df = list.len() as f64;
                    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                    for &(doc_id, tf) in list {
                        let dl = self.doc_lengths[doc_id as usize] as f64;
                        let tf_f = tf as f64;
                        let s = idf * (tf_f * (k1 + 1.0)) / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                        *scores.entry(doc_id).or_insert(0.0) += s;
                    }
                }
                continue;
            }

            for tok in tokenize(raw_part) {
                if let Some(list) = self.postings.get(&tok) {
                    let df = list.len() as f64;
                    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                    for &(doc_id, tf) in list {
                        let dl = self.doc_lengths[doc_id as usize] as f64;
                        let tf_f = tf as f64;
                        let s = idf * (tf_f * (k1 + 1.0)) / (tf_f + k1 * (1.0 - b + b * dl / avgdl));
                        *scores.entry(doc_id).or_insert(0.0) += s;
                    }
                }
            }
        }

        let mut hits: Vec<SearchHit> = scores
            .into_iter()
            .filter(|(doc_id, _)| {
                !self.deleted_docs.contains(doc_id)
                    && !excluded.contains(doc_id)
                    && must_match_sets.iter().all(|set| set.contains(doc_id))
            })
            .map(|(doc_id, score)| SearchHit {
                doc_id,
                doc_ref: self.docs[doc_id as usize].clone(),
                score,
            })
            .collect();

        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        hits.truncate(limit);
        hits
    }

    /// Fast O(log V + K) prefix + bounded Levenshtein (<= 2) fuzzy term completion over the BM25
    /// `BTreeMap` lexicon, returning `(term, doc_freq)` sorted by relevance and document frequency.
    pub fn suggest_terms(&self, raw_prefix: &str, limit: usize) -> Vec<(String, usize)> {
        let limit = limit.clamp(1, 200);
        let q = raw_prefix.trim().to_ascii_lowercase();
        let mut results: Vec<(String, usize, u8)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        if q.is_empty() {
            for (term, list) in self.postings.iter().take(4096) {
                if !term.contains('=') && term.len() >= 2 {
                    results.push((term.clone(), list.len(), 0));
                }
            }
            results.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            return results.into_iter().take(limit).map(|(t, c, _)| (t, c)).collect();
        }

        // 1. Exact prefix scan in O(log V + K) using BTreeMap range!
        for (term, list) in self.postings.range(q.clone()..) {
            if !term.starts_with(&q) {
                break;
            }
            if term.contains('=') {
                continue;
            }
            if seen.insert(term.clone()) {
                results.push((term.clone(), list.len(), 0));
            }
            if results.len() >= limit.saturating_mul(4) {
                break;
            }
        }

        // 2. Bounded Levenshtein edit-distance <= 2 fuzzy fallback if prefix hits < limit
        if results.len() < limit && q.len() >= 3 {
            let max_dist = if q.len() <= 4 { 1 } else { 2 };
            let q_chars: Vec<char> = q.chars().collect();
            for (term, list) in self.postings.iter().take(20_000) {
                if term.contains('=') || seen.contains(term) {
                    continue;
                }
                let tlen = term.len();
                if tlen.abs_diff(q.len()) > max_dist {
                    continue;
                }
                let d = bounded_levenshtein(&q_chars, term, max_dist);
                if d <= max_dist && seen.insert(term.clone()) {
                    results.push((term.clone(), list.len(), d as u8));
                }
            }
        }

        // Sort: exact prefix first (dist=0), then smaller edit distance, then higher doc_freq
        results.sort_by(|a, b| {
            a.2.cmp(&b.2)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        results.into_iter().take(limit).map(|(t, c, _)| (t, c)).collect()
    }

    /// Serialize inverted index to `.tidx` bytes in RAM (delta-varint postings + Zstd `TIZ2` + CRC32C).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        if self.deleted_docs.is_empty() {
            varint::encode_u64(self.docs.len() as u64, &mut raw);
            varint::encode_u64(self.total_tokens, &mut raw);
            for (doc, &dlen) in self.docs.iter().zip(&self.doc_lengths) {
                raw.extend_from_slice(&doc.trace_id.0);
                raw.extend_from_slice(&doc.span_id.0);
                varint::encode_u64(dlen as u64, &mut raw);
            }
            varint::encode_u64(self.postings.len() as u64, &mut raw);
            for (term, list) in &self.postings {
                varint::encode_u64(term.len() as u64, &mut raw);
                raw.extend_from_slice(term.as_bytes());
                varint::encode_u64(list.len() as u64, &mut raw);
                let mut prev_doc = 0u32;
                for &(doc_id, tf) in list {
                    let delta = doc_id - prev_doc;
                    varint::encode_u64(delta as u64, &mut raw);
                    varint::encode_u64(tf as u64, &mut raw);
                    prev_doc = doc_id;
                }
            }
        } else {
            // Compact out tombstoned docs into dense 0..live_count IDs (100% wire-compatible!).
            let mut remap: Vec<Option<u32>> = vec![None; self.docs.len()];
            let mut live_docs: Vec<(&DocRef, u32)> = Vec::with_capacity(self.doc_count());
            let mut live_tokens: u64 = 0;
            for (old_id, (doc, &dlen)) in self.docs.iter().zip(&self.doc_lengths).enumerate() {
                if !self.deleted_docs.contains(&(old_id as u32)) {
                    let new_id = live_docs.len() as u32;
                    remap[old_id] = Some(new_id);
                    live_docs.push((doc, dlen));
                    live_tokens = live_tokens.saturating_add(dlen as u64);
                }
            }
            varint::encode_u64(live_docs.len() as u64, &mut raw);
            varint::encode_u64(live_tokens, &mut raw);
            for (doc, dlen) in &live_docs {
                raw.extend_from_slice(&doc.trace_id.0);
                raw.extend_from_slice(&doc.span_id.0);
                varint::encode_u64(*dlen as u64, &mut raw);
            }
            let mut compacted_terms: Vec<(&str, Vec<(u32, u32)>)> = Vec::new();
            for (term, list) in &self.postings {
                let mut live_list: Vec<(u32, u32)> = Vec::new();
                for &(old_id, tf) in list {
                    if let Some(new_id) = remap.get(old_id as usize).and_then(|x| *x) {
                        live_list.push((new_id, tf));
                    }
                }
                if !live_list.is_empty() {
                    compacted_terms.push((term.as_str(), live_list));
                }
            }
            varint::encode_u64(compacted_terms.len() as u64, &mut raw);
            for (term, list) in compacted_terms {
                varint::encode_u64(term.len() as u64, &mut raw);
                raw.extend_from_slice(term.as_bytes());
                varint::encode_u64(list.len() as u64, &mut raw);
                let mut prev_doc = 0u32;
                for (doc_id, tf) in list {
                    let delta = doc_id - prev_doc;
                    varint::encode_u64(delta as u64, &mut raw);
                    varint::encode_u64(tf as u64, &mut raw);
                    prev_doc = doc_id;
                }
            }
        }
        let comp_res = zstd::bulk::compress(&raw, 3)
            .map_err(|e| DbError::Codec(format!("zstd compress .tidx failed: {e}")));
        crate::crypto::aead::zeroize_bytes(&mut raw);
        let comp = comp_res?;
        let mut out = Vec::with_capacity(12 + comp.len());
        out.extend_from_slice(TIDX_ZSTD_MAGIC);
        out.extend_from_slice(&comp);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Deserialize inverted index from `.tidx` bytes in RAM (supports Zstd `TIZ2` and legacy LZ4 `TIDX`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 || (&bytes[0..4] != TIDX_MAGIC && &bytes[0..4] != TIDX_ZSTD_MAGIC) {
            return Err(DbError::Corruption("invalid .tidx magic".into()));
        }
        let stored_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32c(&bytes[..bytes.len() - 4]) != stored_crc {
            return Err(DbError::Corruption("CRC32C mismatch in .tidx".into()));
        }
        let mut raw = if &bytes[0..4] == TIDX_ZSTD_MAGIC {
            zstd::stream::decode_all(&bytes[4..bytes.len() - 4])
                .map_err(|e| DbError::Corruption(format!("zstd decompress .tidx failed: {e}")))?
        } else {
            lz4::decompress(&bytes[4..bytes.len() - 4])?
        };
        let res = (|| -> Result<Self> {
            let mut pos = 0;
            let doc_count = varint::decode_u64(&raw, &mut pos)? as usize;
            let total_tokens = varint::decode_u64(&raw, &mut pos)?;
            let mut docs = Vec::with_capacity(doc_count);
            let mut doc_lengths = Vec::with_capacity(doc_count);
            let mut doc_lookup = HashMap::with_capacity(doc_count);
            for i in 0..doc_count {
                if pos + 24 > raw.len() {
                    return Err(DbError::Corruption("truncated doc table in .tidx".into()));
                }
                let mut tid = [0u8; 16];
                tid.copy_from_slice(&raw[pos..pos + 16]);
                pos += 16;
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&raw[pos..pos + 8]);
                pos += 8;
                let dlen = varint::decode_u64(&raw, &mut pos)? as u32;
                let t = TraceId(tid);
                let s = SpanId(sid);
                docs.push(DocRef { trace_id: t, span_id: s });
                doc_lengths.push(dlen);
                doc_lookup.insert((t, s), i as u32);
            }
            let term_count = varint::decode_u64(&raw, &mut pos)? as usize;
            let mut postings = BTreeMap::new();
            for _ in 0..term_count {
                let tlen = varint::decode_u64(&raw, &mut pos)? as usize;
                let tend = pos
                    .checked_add(tlen)
                    .ok_or_else(|| DbError::Corruption("tidx term len overflow".into()))?;
                if tend > raw.len() {
                    return Err(DbError::Corruption("truncated term in .tidx".into()));
                }
                let term = String::from_utf8(raw[pos..tend].to_vec())
                    .map_err(|e| DbError::Corruption(e.to_string()))?;
                pos = tend;
                let plen = varint::decode_u64(&raw, &mut pos)? as usize;
                let mut list = Vec::with_capacity(plen.min(doc_count));
                let mut doc_id = 0u32;
                for _ in 0..plen {
                    let delta = varint::decode_u64(&raw, &mut pos)? as u32;
                    let tf = varint::decode_u64(&raw, &mut pos)? as u32;
                    doc_id = doc_id
                        .checked_add(delta)
                        .ok_or_else(|| DbError::Corruption("tidx doc_id overflow".into()))?;
                    if (doc_id as usize) >= doc_count {
                        return Err(DbError::Corruption("tidx doc_id out of bounds".into()));
                    }
                    list.push((doc_id, tf));
                }
                postings.insert(term, list);
            }
            Ok(Self {
                docs,
                doc_lengths,
                doc_lookup,
                deleted_docs: HashSet::new(),
                total_tokens,
                postings,
            })
        })();
        crate::crypto::aead::zeroize_bytes(&mut raw);
        res
    }

    /// Persist inverted index to `.tidx` with delta-varint postings compression & CRC32C.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let out = self.to_bytes()?;
        let tmp = path.with_extension("tidx.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&out)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Load inverted index from `.tidx` (supports both Zstd `TIZ2` and legacy LZ4 `TIDX`).
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let data = fs::read(path.as_ref())?;
        Self::from_bytes(&data)
    }
}

/// Code & agent-aware tokenizer: splits on non-alphanumeric separators AND splits camelCase
/// while also keeping useful compound tokens (like `rate_limit` -> `rate_limit`, `rate`, `limit`).
pub fn bounded_levenshtein(a: &[char], b_str: &str, max_dist: usize) -> usize {
    let b: Vec<char> = b_str.chars().collect();
    let m = a.len();
    let n = b.len();
    if m.abs_diff(n) > max_dist {
        return max_dist + 1;
    }
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        let mut row_min = curr[0];
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
            if curr[j] < row_min {
                row_min = curr[j];
            }
        }
        if row_min > max_dist {
            return max_dist + 1;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut curr = String::new();

    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            curr.push(ch);
        } else if !curr.is_empty() {
            emit_identifier_tokens(&curr, &mut tokens);
            curr.clear();
        }
    }
    if !curr.is_empty() {
        emit_identifier_tokens(&curr, &mut tokens);
    }
    tokens
}

fn emit_identifier_tokens(raw: &str, out: &mut Vec<String>) {
    let lower = raw.to_ascii_lowercase();
    if lower.len() <= 64 {
        out.push(lower.clone());
    }
    // Split snake_case sub-tokens
    if raw.contains('_') {
        for part in raw.split('_') {
            if !part.is_empty() && part.len() != raw.len() {
                out.push(part.to_ascii_lowercase());
            }
        }
    } else {
        // Split camelCase sub-tokens
        let mut sub = String::new();
        let mut prev_lower = false;
        let mut splits = 0usize;
        for ch in raw.chars() {
            if ch.is_uppercase() && prev_lower && !sub.is_empty() {
                out.push(sub.to_ascii_lowercase());
                sub.clear();
                splits += 1;
            }
            prev_lower = ch.is_lowercase();
            sub.push(ch);
        }
        if splits > 0 && !sub.is_empty() {
            out.push(sub.to_ascii_lowercase());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bm25_and_json_path_search() {
        let mut idx = FullTextIndex::new();
        let t1 = TraceId::new_random();
        let s1 = SpanId::new_random();
        let t2 = TraceId::new_random();
        let s2 = SpanId::new_random();

        idx.index_document(
            t1,
            s1,
            &["RateLimitError: HTTP 429 too many requests from Anthropic API"],
            &[("error.code".into(), "429".into())],
        );
        idx.index_document(
            t2,
            s2,
            &["Successfully compiled Rust project with zero warnings"],
            &[("status".into(), "ok".into())],
        );

        let hits = idx.search("rate limit 429", 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_ref.trace_id, t1);

        let jp_hits = idx.search("error.code=429", 5);
        assert_eq!(jp_hits.len(), 1);
        assert_eq!(jp_hits[0].doc_ref.span_id, s1);

        // Persistence roundtrip
        let p = std::env::temp_dir().join(format!("tidx_test_{}.tidx", SpanId::new_random().to_hex()));
        idx.save(&p).unwrap();
        let loaded = FullTextIndex::load(&p).unwrap();
        assert_eq!(loaded.search("anthropic", 5).len(), 1);
        let _ = fs::remove_file(&p);
    }
}
