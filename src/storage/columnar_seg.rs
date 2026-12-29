//! Immutable Columnar Analytical Segment Store (`.tseg`) with Zonemaps, Bloom Filters,
//! Column Projection, Atomic Manifest Commits, and Size-Tiered Compaction.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use crate::codec::columnar::{
    decode_f64_column, decode_f64_column_compressed, decode_i64_column, decode_i64_column_as_u8,
    decode_string_column, decode_string_column_dict, decode_u64_column, decode_u64_column_rle,
    encode_f64_column_with_profile, encode_i64_column_with_profile, encode_string_column_fast_fsst,
    encode_string_column_with_profile, encode_u64_column_fast, DecodedF64Col, DecodedStringCol,
    DecodedU64Col,
};
use crate::codec::compress::CompressionProfile;
use crate::codec::lz4;
use crate::codec::varint;
use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{SpanId, TraceId};
use crate::model::span::{
    Span, SpanIdentity, SpanKind, SpanLwwKey, SpanLwwMerger, SpanStatus, OTLP_USER_ID_KEYS,
};
use crate::storage::attr_store::{
    DecodedAttrColumn, ShreddedAttrBlock, DEFAULT_MAX_DYNAMIC_PATHS,
};
use crate::storage::bloom::BloomFilter;
use crate::storage::deletion_vec::{DeletionVector, staged_tdv_path_for_segment, tdv_path_for_segment};
use crate::storage::disk_index::LazySegmentCatalog;
use crate::storage::fst_index::{
    intersect_sorted_u32, tidx_key_for_segment_key, tidx_path_for_segment, FstQueryScope,
    SegmentFstIndex,
};
use crate::storage::object_store::ObjectStore;

/// Verified substring and exact-word row sets returned by [`ColumnarSegment::fst_search_substring_and_exact_verified`].
pub type FstSubstringVerifiedRows = (Vec<u32>, Vec<u32>, Option<Vec<u32>>);

/// Options controlling how [`ColumnarSegment`] writes a `.tseg` file and optional `.tidx` sidecar.
#[derive(Clone)]
pub struct SegmentWriteOptions<'a> {
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub key_ring: Option<KeyRing>,
    pub merkle_handle: Option<&'a crate::storage::merkle_dag::MerkleReadHandle>,
    pub allow_mmap: bool,
    pub build_fst: bool,
    pub profile: CompressionProfile,
    /// Original segment ID when rewriting a single segment alone in write-order mode.
    /// `None` for normal flushes, multi-segment merges/compactions, and shard stores.
    pub replaces_segment_id: Option<u64>,
}

/// Options shared across recursively split bounded segment writes.
pub(crate) struct BoundedSegmentWriteOptions<'a> {
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub key_ring: Option<KeyRing>,
    pub merkle_handle: Option<&'a crate::storage::merkle_dag::MerkleReadHandle>,
    pub profile: CompressionProfile,
    pub replaces_segment_id: Option<u64>,
}

#[inline]
fn le_u16(slice: &[u8]) -> Result<u16> {
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| DbError::Corruption("truncated u16 field in .tseg".into()))?;
    Ok(u16::from_le_bytes(arr))
}

#[inline]
fn le_u32(slice: &[u8]) -> Result<u32> {
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| DbError::Corruption("truncated u32 field in .tseg".into()))?;
    Ok(u32::from_le_bytes(arr))
}

#[inline]
fn le_u64(slice: &[u8]) -> Result<u64> {
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| DbError::Corruption("truncated u64 field in .tseg".into()))?;
    Ok(u64::from_le_bytes(arr))
}

#[inline]
fn le_f64(slice: &[u8]) -> Result<f64> {
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| DbError::Corruption("truncated f64 field in .tseg".into()))?;
    Ok(f64::from_le_bytes(arr))
}

const SEG_MAGIC: &[u8; 4] = b"TSEG";
const SEG_VERSION: u32 = 2;
/// Independent compressed row-group row limit inside `.tseg` files (enables partial byte-range GETs,
/// row-group pruning on time/trace_id, streaming early-stop LIMIT, and sub-ms random point-fetches!).
pub const ROW_GROUP_ROWS: usize = 512;
/// Maximum raw uncompressed bytes packed into one `.tseg` row group (`rg_i`) before starting a new
/// row group — LZ4's sliding window is 64 KiB so 1 MiB compresses identically to 32 MiB while making
/// `read_trace_spans` and `read_spans_at_rows` 10×-16× faster!
pub const ROW_GROUP_MAX_RAW_BYTES: usize = 1024 * 1024;
/// ClickHouse-style primary-key sparse granule stride inside `.tseg` (`8,192` rows per granule).
pub const GRANULE_ROWS: usize = 8_192;
/// Maximum parallel worker threads when opening remote `.tseg` + `.tidx` segments during cold boot.
const REMOTE_SEGMENT_OPEN_CONCURRENCY: usize = 16;
/// Durable, crash-safe deferred GDPR purge ledger file stored alongside `MANIFEST`.
/// Encrypted via AEAD `KeyRing` whenever TDE is active so zero plaintext `user_id` or `trace_id`
/// values ever appear on disk.
pub const DEFERRED_GDPR_LEDGER_FILE: &str = "deferred_gdpr_purges.ledger";
const DEFERRED_GDPR_LEDGER_MAGIC_V1: &[u8; 8] = b"TGDPL001";
const DEFERRED_GDPR_LEDGER_MAGIC_V2: &[u8; 8] = b"TGDPL002";
const DEFERRED_GDPR_LEDGER_AAD: &[u8] = b"trajectdb:deferred_gdpr_purges:v1";

mod tape_purges;
use tape_purges::TapePurges;

/// Section framing mode byte for Zstd-compressed `.tseg` sections (`[2u8][orig_len: 4B LE][zstd]`).
/// Gated strictly behind explicit `CompressionProfile::MaxRatio` opt-in AND `.tseg` format version
/// `SEG_VERSION_ZSTD` (`3`) so default `Balanced` and `Fast` `.tseg` segments stay format version `2`
/// with mode `0`/`1` LZ4 framing readable by earlier releases, while older binaries fail immediately
/// with an explicit `"unsupported .tseg version 3"` error on `MaxRatio` v3 segments.
const SEG_VERSION_ZSTD: u32 = 3;
const SECTION_CODEC_ZSTD: u8 = 2;
const MAX_SECTION_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
/// Fixed-length footer marker section names persisting the actual `CompressionProfile` used to
/// encode a `.tseg` segment (identical byte length across all profiles; zero extra I/O on open).
const CODEC_PROFILE_FAST_SECTION: &str = "codec_profile_0";
const CODEC_PROFILE_BALANCED_SECTION: &str = "codec_profile_1";
const CODEC_PROFILE_MAX_RATIO_SECTION: &str = "codec_profile_2";

pub(crate) const MANIFEST_CHECKSUM_PREFIX: &str = "checksum_blake3=";

fn compress_section_with_profile(raw: &[u8], profile: CompressionProfile) -> Vec<u8> {
    let mut best = lz4::compress(raw);
    if profile == CompressionProfile::Fast || raw.len() < 64 {
        return best;
    }
    // `lz4_hc_compress` emits standard mode `0`/`1` framing readable by earlier releases while
    // improving ratio over fast LZ4 on structured span row groups and ID/index sections.
    let hc = crate::codec::compress::lz4_hc_compress(raw);
    if hc.len() < best.len() {
        best = hc;
    }
    if profile != CompressionProfile::MaxRatio {
        return best;
    }
    let Ok(orig_len) = u32::try_from(raw.len()) else {
        return best;
    };
    let mut try_zstd = |level: i32| {
        if let Ok(z) = zstd::bulk::compress(raw, level)
            && 5usize.saturating_add(z.len()) < best.len()
        {
            let mut framed = Vec::with_capacity(5 + z.len());
            framed.push(SECTION_CODEC_ZSTD);
            framed.extend_from_slice(&orig_len.to_le_bytes());
            framed.extend_from_slice(&z);
            best = framed;
        }
    };
    try_zstd(3);
    try_zstd(10);
    best
}

fn decompress_section_bounded(input: &[u8], max_decompressed: usize) -> Result<Vec<u8>> {
    if input.len() < 5 {
        return Err(DbError::Codec("section frame too short".into()));
    }
    match input[0] {
        0 | 1 => lz4::decompress_bounded(input, max_decompressed),
        SECTION_CODEC_ZSTD => {
            let orig_len = u32::from_le_bytes([input[1], input[2], input[3], input[4]]) as usize;
            let cap = max_decompressed.min(MAX_SECTION_DECOMPRESSED_BYTES);
            if orig_len > cap {
                return Err(DbError::Codec(format!(
                    "Zstd section declared output size {orig_len} exceeds safety limit {cap}"
                )));
            }
            if orig_len == 0 {
                return Ok(Vec::new());
            }
            let decoded = crate::codec::compress::zstd_decompress_bounded(&input[5..], orig_len)?;
            if decoded.len() != orig_len {
                return Err(DbError::Codec(format!(
                    "Zstd section decoded length {} != expected {orig_len}",
                    decoded.len()
                )));
            }
            Ok(decoded)
        }
        other => Err(DbError::Codec(format!(
            "unknown section compression mode {other}"
        ))),
    }
}

fn decompress_section(input: &[u8]) -> Result<Vec<u8>> {
    decompress_section_bounded(input, MAX_SECTION_DECOMPRESSED_BYTES)
}

fn encode_u64_column_with_profile(values: &[u64], profile: CompressionProfile) -> Vec<u8> {
    if profile == CompressionProfile::Fast {
        encode_u64_column_fast(values)
    } else {
        let as_i64: Vec<i64> = values.iter().map(|&v| v as i64).collect();
        encode_i64_column_with_profile(&as_i64, profile)
    }
}

fn blake3_hex_lower(bytes: &[u8]) -> String {
    let mut h = crate::crypto::blake3::Blake3Hasher::new();
    h.update(bytes);
    let digest = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Append a verifiable `checksum_blake3=<64-hex>\n` footer line over `body`.
pub(crate) fn append_manifest_checksum(body: &str) -> String {
    let digest = blake3_hex_lower(body.as_bytes());
    let mut out = String::with_capacity(body.len() + MANIFEST_CHECKSUM_PREFIX.len() + 65);
    out.push_str(body);
    out.push_str(MANIFEST_CHECKSUM_PREFIX);
    out.push_str(&digest);
    out.push('\n');
    out
}

/// Verify the optional trailing `checksum_blake3=<64-hex>` footer line on a plaintext manifest
/// and return `(body_slice, has_valid_checksum)`.
///
/// Pre-checksum legacy manifests without a `checksum_blake3=` line return `(content, false)` so
/// callers can still validate every line strictly while preserving backward compatibility. Any
/// tampered, duplicated, misplaced, or malformed checksum line is rejected fail-closed with
/// `DbError::Corruption`.
pub(crate) fn verify_and_strip_manifest_checksum<'a>(
    content: &'a str,
    manifest_label: &str,
) -> Result<(&'a str, bool)> {
    let mut checksum_span: Option<(usize, &str)> = None;
    let mut offset = 0usize;
    for raw_line in content.split_inclusive('\n') {
        let line_start = offset;
        offset += raw_line.len();
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(hex) = trimmed.strip_prefix(MANIFEST_CHECKSUM_PREFIX) {
            if checksum_span.is_some() {
                return Err(DbError::Corruption(format!(
                    "{manifest_label}: duplicate checksum_blake3 line"
                )));
            }
            checksum_span = Some((line_start, hex));
        } else if checksum_span.is_some() {
            return Err(DbError::Corruption(format!(
                "{manifest_label}: unexpected content after checksum_blake3 footer"
            )));
        }
    }
    let Some((checksum_offset, stored_hex)) = checksum_span else {
        return Ok((content, false));
    };
    if stored_hex.len() != 64 || !stored_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DbError::Corruption(format!(
            "{manifest_label}: malformed checksum_blake3 value {stored_hex:?}"
        )));
    }
    let body = &content[..checksum_offset];
    let computed = blake3_hex_lower(body.as_bytes());
    if !stored_hex.eq_ignore_ascii_case(&computed) {
        return Err(DbError::Corruption(format!(
            "{manifest_label}: BLAKE3 checksum mismatch (stored {stored_hex}, expected {computed})"
        )));
    }
    Ok((body, true))
}

#[derive(Debug, Default)]
pub(crate) struct ParsedSegmentsManifest {
    pub flushed_lsn: u64,
    pub next_segment_id: u64,
    pub local_seg_fnames: Vec<String>,
    pub pending_cold: Vec<(String, String, u64)>,
    pub pending_remote_deletes: Vec<String>,
    pub held_remote_deletes: Vec<String>,
    pub pending_cold_purge_users: Vec<(String, u64)>,
    pub pending_cold_purge_traces: Vec<(TraceId, u64)>,
    pub legacy_manifest_deferred: bool,
    pub has_valid_checksum: bool,
}

fn is_valid_manifest_filename(fname: &str) -> bool {
    !fname.is_empty() && !fname.contains('/') && !fname.contains('\\') && fname != "." && fname != ".."
}

/// Strictly parse `segments/MANIFEST` (verifying `checksum_blake3=` when present and rejecting
/// ANY unknown or malformed non-empty line fail-closed with `DbError::Corruption`).
pub(crate) fn parse_segments_manifest_strict(content: &str) -> Result<ParsedSegmentsManifest> {
    if content.trim().is_empty() {
        return Err(DbError::Corruption(
            "corrupt empty segments/MANIFEST: refusing to open store as empty; restore from backup or inspect segment files before restarting"
                .into(),
        ));
    }
    if !content.ends_with('\n') {
        return Err(DbError::Corruption(
            "corrupt truncated segments/MANIFEST: missing trailing newline; restore from backup or inspect segment files before restarting"
                .into(),
        ));
    }
    let (body, has_valid_checksum) =
        verify_and_strip_manifest_checksum(content, "segments/MANIFEST")?;
    let mut parsed = ParsedSegmentsManifest {
        next_segment_id: 1,
        has_valid_checksum,
        ..ParsedSegmentsManifest::default()
    };
    let mut saw_flushed_lsn = false;
    let mut saw_next_seg = false;
    for (idx, raw_line) in body.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("flushed_lsn=") {
            parsed.flushed_lsn = rest.parse::<u64>().map_err(|e| {
                DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: invalid flushed_lsn {rest:?}: {e}"
                ))
            })?;
            saw_flushed_lsn = true;
        } else if let Some(rest) = line.strip_prefix("next_seg=") {
            parsed.next_segment_id = rest.parse::<u64>().map_err(|e| {
                DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: invalid next_seg {rest:?}: {e}"
                ))
            })?;
            if parsed.next_segment_id == 0 {
                return Err(DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: next_seg must be >= 1"
                )));
            }
            saw_next_seg = true;
        } else if let Some(fname) = line.strip_prefix("seg=") {
            if !is_valid_manifest_filename(fname) {
                return Err(DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: invalid segment filename {fname:?}"
                )));
            }
            parsed.local_seg_fnames.push(fname.to_string());
        } else if let Some(rest) = line.strip_prefix("cold_seg=") {
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 3 || !is_valid_manifest_filename(parts[0]) || parts[1].is_empty() {
                return Err(DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: malformed cold_seg entry {rest:?}"
                )));
            }
            let sz = parts[2].parse::<u64>().map_err(|e| {
                DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: invalid cold_seg size {:?}: {e}",
                    parts[2]
                ))
            })?;
            parsed
                .pending_cold
                .push((parts[0].to_string(), parts[1].to_string(), sz));
        } else if let Some(key) = line.strip_prefix("retired_remote_tseg=") {
            if key.is_empty() {
                return Err(DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: empty retired_remote_tseg key"
                )));
            }
            if !parsed.pending_remote_deletes.iter().any(|k| k == key) {
                parsed.pending_remote_deletes.push(key.to_string());
            }
        } else if let Some(key) = line.strip_prefix("held_remote_tseg=") {
            if key.is_empty() {
                return Err(DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: empty held_remote_tseg key"
                )));
            }
            if !parsed.held_remote_deletes.iter().any(|k| k == key) {
                parsed.held_remote_deletes.push(key.to_string());
            }
        } else if let Some(uid) = line.strip_prefix("deferred_purge_user=") {
            if uid.is_empty() {
                return Err(DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: empty deferred_purge_user"
                )));
            }
            parsed.legacy_manifest_deferred = true;
            upsert_deferred_user(&mut parsed.pending_cold_purge_users, uid, u64::MAX);
        } else if let Some(tid_hex) = line.strip_prefix("deferred_purge_trace=") {
            let tid = TraceId::parse_flexible(tid_hex).map_err(|e| {
                DbError::Corruption(format!(
                    "segments/MANIFEST line {line_no}: invalid deferred_purge_trace {tid_hex:?}: {e}"
                ))
            })?;
            parsed.legacy_manifest_deferred = true;
            upsert_deferred_trace(&mut parsed.pending_cold_purge_traces, tid, u64::MAX);
        } else {
            return Err(DbError::Corruption(format!(
                "segments/MANIFEST line {line_no}: unrecognized or malformed entry {line:?}"
            )));
        }
    }
    if !saw_flushed_lsn || !saw_next_seg {
        return Err(DbError::Corruption(
            "corrupt truncated segments/MANIFEST: missing required flushed_lsn= or next_seg= header; restore from backup or inspect segment files before restarting"
                .into(),
        ));
    }
    Ok(parsed)
}

/// Primary-key sparse index mark for one `8,192`-row granule inside a tenant-sorted `.tseg` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GranuleMark {
    pub first_row: u32,
    pub row_count: u32,
    pub min_start_ns: u64,
    pub max_start_ns: u64,
    pub min_trace_id: TraceId,
    pub max_trace_id: TraceId,
    pub min_project: String,
    pub max_project: String,
}

impl GranuleMark {
    fn encode_list(marks: &[Self]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + marks.len() * 80);
        varint::encode_u64(marks.len() as u64, &mut out);
        for m in marks {
            varint::encode_u64(m.first_row as u64, &mut out);
            varint::encode_u64(m.row_count as u64, &mut out);
            out.extend_from_slice(&m.min_start_ns.to_le_bytes());
            out.extend_from_slice(&m.max_start_ns.to_le_bytes());
            out.extend_from_slice(&m.min_trace_id.0);
            out.extend_from_slice(&m.max_trace_id.0);
            varint::encode_u64(m.min_project.len() as u64, &mut out);
            out.extend_from_slice(m.min_project.as_bytes());
            varint::encode_u64(m.max_project.len() as u64, &mut out);
            out.extend_from_slice(m.max_project.as_bytes());
        }
        out
    }

    fn decode_list(data: &[u8]) -> Result<Vec<Self>> {
        let mut pos = 0usize;
        let count = varint::decode_u64(data, &mut pos)? as usize;
        let mut out = Vec::with_capacity(count.min(65_536));
        for _ in 0..count {
            let first_row = varint::decode_u64(data, &mut pos)? as u32;
            let row_count = varint::decode_u64(data, &mut pos)? as u32;
            if pos + 48 > data.len() {
                return Err(DbError::Corruption("truncated granule mark".into()));
            }
            let min_start_ns = le_u64(&data[pos..pos + 8])?;
            pos += 8;
            let max_start_ns = le_u64(&data[pos..pos + 8])?;
            pos += 8;
            let mut min_t = [0u8; 16];
            min_t.copy_from_slice(&data[pos..pos + 16]);
            pos += 16;
            let mut max_t = [0u8; 16];
            max_t.copy_from_slice(&data[pos..pos + 16]);
            pos += 16;
            let min_plen = varint::decode_u64(data, &mut pos)? as usize;
            let min_pend = pos
                .checked_add(min_plen)
                .ok_or_else(|| DbError::Corruption("granule min_project overflow".into()))?;
            if min_pend > data.len() {
                return Err(DbError::Corruption("truncated granule min_project".into()));
            }
            let min_project = String::from_utf8(data[pos..min_pend].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = min_pend;
            let max_plen = varint::decode_u64(data, &mut pos)? as usize;
            let max_pend = pos
                .checked_add(max_plen)
                .ok_or_else(|| DbError::Corruption("granule max_project overflow".into()))?;
            if max_pend > data.len() {
                return Err(DbError::Corruption("truncated granule max_project".into()));
            }
            let max_project = String::from_utf8(data[pos..max_pend].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = max_pend;
            out.push(Self {
                first_row,
                row_count,
                min_start_ns,
                max_start_ns,
                min_trace_id: TraceId(min_t),
                max_trace_id: TraceId(max_t),
                min_project,
                max_project,
            });
        }
        Ok(out)
    }
}
/// Default maximum number of `.tseg` segments memory-mapped concurrently (safely below Linux
/// `vm.max_map_count = 65530`; excess segments automatically read via zero-mmap `pread`!).
pub const DEFAULT_MAX_MMAP_SEGMENTS: usize = 4_096;
/// Default maximum full `SegmentZoneMap`s resident in `LazySegmentCatalog`'s bounded LRU cache.
pub const DEFAULT_MAX_CACHED_ZONEMAPS: usize = 4_096;

/// Metadata for one independently compressed & encrypted row group inside a `.tseg` segment,
/// carrying per-row-group min/max statistics for fine-grained time, trace, latency, and cost pruning!
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RowGroupMeta {
    pub rg_idx: u32,
    pub start_row: u32,
    pub row_count: u32,
    pub min_start_ns: u64,
    pub max_start_ns: u64,
    pub min_duration_ns: u64,
    pub max_duration_ns: u64,
    pub min_cost_usd: f64,
    pub max_cost_usd: f64,
    pub min_trace_id: TraceId,
    pub max_trace_id: TraceId,
}

impl RowGroupMeta {
    fn encode_list(rgs: &[RowGroupMeta]) -> Vec<u8> {
        let mut out = Vec::with_capacity(rgs.len() * 92 + 8);
        varint::encode_u64(rgs.len() as u64, &mut out);
        for rg in rgs {
            out.extend_from_slice(&rg.rg_idx.to_le_bytes());
            out.extend_from_slice(&rg.start_row.to_le_bytes());
            out.extend_from_slice(&rg.row_count.to_le_bytes());
            out.extend_from_slice(&rg.min_start_ns.to_le_bytes());
            out.extend_from_slice(&rg.max_start_ns.to_le_bytes());
            out.extend_from_slice(&rg.min_duration_ns.to_le_bytes());
            out.extend_from_slice(&rg.max_duration_ns.to_le_bytes());
            out.extend_from_slice(&rg.min_cost_usd.to_le_bytes());
            out.extend_from_slice(&rg.max_cost_usd.to_le_bytes());
            out.extend_from_slice(&rg.min_trace_id.0);
            out.extend_from_slice(&rg.max_trace_id.0);
        }
        out
    }

    fn decode_list(data: &[u8]) -> Result<Vec<RowGroupMeta>> {
        let mut pos = 0usize;
        let count = varint::decode_u64(data, &mut pos)? as usize;
        if count > 65_536 {
            return Err(DbError::Corruption("excessive row group count in .tseg".into()));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if pos + 92 > data.len() {
                return Err(DbError::Corruption("truncated rg_dir entry in .tseg".into()));
            }
            let rg_idx = le_u32(&data[pos..pos + 4])?;
            let start_row = le_u32(&data[pos + 4..pos + 8])?;
            let row_count = le_u32(&data[pos + 8..pos + 12])?;
            let min_start_ns = le_u64(&data[pos + 12..pos + 20])?;
            let max_start_ns = le_u64(&data[pos + 20..pos + 28])?;
            let min_duration_ns = le_u64(&data[pos + 28..pos + 36])?;
            let max_duration_ns = le_u64(&data[pos + 36..pos + 44])?;
            let min_cost_usd = le_f64(&data[pos + 44..pos + 52])?;
            let max_cost_usd = le_f64(&data[pos + 52..pos + 60])?;
            let mut min_tid = [0u8; 16];
            min_tid.copy_from_slice(&data[pos + 60..pos + 76]);
            let mut max_tid = [0u8; 16];
            max_tid.copy_from_slice(&data[pos + 76..pos + 92]);
            pos += 92;
            out.push(RowGroupMeta {
                rg_idx,
                start_row,
                row_count,
                min_start_ns,
                max_start_ns,
                min_duration_ns,
                max_duration_ns,
                min_cost_usd,
                max_cost_usd,
                min_trace_id: TraceId(min_tid),
                max_trace_id: TraceId(max_tid),
            });
        }
        Ok(out)
    }

    pub fn overlaps_time_range(&self, min_ns: Option<u64>, max_ns: Option<u64>) -> bool {
        if let Some(lo) = min_ns
            && self.max_start_ns < lo
        {
            return false;
        }
        if let Some(hi) = max_ns
            && self.min_start_ns > hi
        {
            return false;
        }
        true
    }
}

/// Refcounted deferred unlink guard: keeps a retired local `.tseg` file alive on disk while any
/// concurrent lock-free reader still holds an `Arc<ColumnarSegment>`, and unlinks it immediately
/// once the last reference drops!
#[derive(Default)]
struct SegmentGuardState {
    count: usize,
    retired: bool,
}

static ACTIVE_SEGMENT_GUARDS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<(PathBuf, String), SegmentGuardState>>,
> = std::sync::OnceLock::new();

fn active_segment_guards(
) -> &'static std::sync::Mutex<HashMap<(PathBuf, String), SegmentGuardState>> {
    ACTIVE_SEGMENT_GUARDS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn segment_guard_key(path: &Path) -> Option<(PathBuf, String)> {
    let fname = path.file_name()?.to_str()?.to_string();
    let parent = path.parent()?;
    let canon_dir = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    Some((canon_dir, fname))
}

/// Return `true` if `fname` in `dir` is currently owned by a live, staged, or pending-unlink
/// `ColumnarSegment` in this process (so live scrubbers never falsely flag in-flight merge
/// outputs or deferred-unlink retired segments as orphaned `.tseg` files).
pub(crate) fn is_active_segment_guard(dir: &Path, fname: &str) -> bool {
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let guard = active_segment_guards()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard
        .get(&(canon_dir, fname.to_string()))
        .is_some_and(|state| state.count > 0)
}

fn remove_segment_files(path: &Path) {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let tdv = tdv_path_for_segment(path);
    if tdv.exists() {
        let _ = fs::remove_file(&tdv);
    }
    let staged_tdv = staged_tdv_path_for_segment(path);
    if staged_tdv.exists() {
        let _ = fs::remove_file(&staged_tdv);
    }
    let tidx = tidx_path_for_segment(path);
    if tidx.exists() {
        let _ = fs::remove_file(&tidx);
    }
}

pub(crate) struct SegmentDropGuard {
    path: PathBuf,
    guard_key: Option<(PathBuf, String)>,
    unlink_on_drop: AtomicBool,
}

impl SegmentDropGuard {
    pub(crate) fn acquire(path: &Path) -> Self {
        Self::acquire_with_clear(path, false)
    }

    fn acquire_clearing_retired(path: &Path) -> Self {
        Self::acquire_with_clear(path, true)
    }

    fn acquire_with_clear(path: &Path, clear_retired: bool) -> Self {
        let guard_key = segment_guard_key(path);
        if let Some(ref key) = guard_key {
            let mut reg = active_segment_guards()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let state = reg.entry(key.clone()).or_default();
            state.count += 1;
            if clear_retired {
                state.retired = false;
            }
        }
        Self {
            path: path.to_path_buf(),
            guard_key,
            unlink_on_drop: AtomicBool::new(false),
        }
    }

    pub(crate) fn mark_retired(&self) {
        if let Some(ref key) = self.guard_key {
            let mut reg = active_segment_guards()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(state) = reg.get_mut(key) {
                state.retired = true;
            }
        } else {
            self.unlink_on_drop.store(true, Ordering::Release);
        }
    }

    pub(crate) fn clear_retired(&self) {
        if let Some(ref key) = self.guard_key {
            let mut reg = active_segment_guards()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(state) = reg.get_mut(key) {
                state.retired = false;
            }
        } else {
            self.unlink_on_drop.store(false, Ordering::Release);
        }
    }
}

impl Drop for SegmentDropGuard {
    fn drop(&mut self) {
        if let Some(ref key) = self.guard_key {
            let mut reg = active_segment_guards()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let should_unlink = if let Some(state) = reg.get_mut(key) {
                if state.count <= 1 {
                    let retired = state.retired;
                    reg.remove(key);
                    retired
                } else {
                    state.count -= 1;
                    false
                }
            } else {
                false
            };
            if should_unlink {
                remove_segment_files(&self.path);
            }
            drop(reg);
        } else if self.unlink_on_drop.load(Ordering::Acquire) {
            remove_segment_files(&self.path);
        }
    }
}

/// Compaction partition key under active plain `FROM spans` Iceberg refresh watermarks.
///
/// Segments straddling any barrier `w` (`min_lsn <= w && max_lsn > w`) or missing segment LSN
/// bounds while barriers are active return `None` so compaction never merges already-exported rows
/// (`max_lsn <= w`) into a segment with `max_lsn > w` (which would bypass `min_lsn_exclusive`).
pub(crate) fn segment_watermark_bucket(
    min_lsn: u64,
    max_lsn: u64,
    barriers: &[u64],
) -> Option<usize> {
    if barriers.is_empty() {
        return Some(0);
    }
    if max_lsn == 0 || barriers.iter().any(|&w| min_lsn <= w && max_lsn > w) {
        return None;
    }
    Some(barriers.partition_point(|&w| max_lsn > w))
}

/// Canonical write-order key `(max_lsn, origin_segment_id, segment_id)` for equal-version span
/// ordering.
///
/// Compaction and single-file rewrites preserve the rewritten input's `max_lsn` while allocating a
/// new, higher `segment_id`. A single-file rewrite also records its original segment ID in
/// [`SegmentZoneMap::replaces_segment_id`], so `origin_segment_id` keeps a rewritten file in its
/// original slot within an equal-`max_lsn` group while the trailing `segment_id` keeps every key
/// strictly unique.
/// `(max_lsn, origin_segment_id, segment_id)` write-order rank key.
pub(crate) type SegmentWriteOrderKey = (u64, u64, u64);

#[inline]
pub(crate) fn segment_write_order_key(seg: &ColumnarSegment) -> SegmentWriteOrderKey {
    (
        seg.zonemap.max_lsn,
        seg.zonemap
            .replaces_segment_id
            .unwrap_or(seg.zonemap.segment_id),
        seg.zonemap.segment_id,
    )
}

/// Single rule for whether a write-order merge batch `[first ..= last]` may end before `next`.
///
/// Never stop inside a chain of segments sharing `min_lsn` unless the batch also started in that
/// chain, and never stop while `next` shares `last.max_lsn`.
#[inline]
pub(crate) fn may_end_write_order_batch(
    first: (u64, u64),
    last: (u64, u64),
    next: Option<(u64, u64)>,
) -> bool {
    let Some((next_min, next_max)) = next else {
        return true;
    };
    next_max > last.1 && (next_min != last.0 || first.0 == last.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WriteOrderOverlapExample {
    pub prev_seg_id: u64,
    pub prev_min_lsn: u64,
    pub prev_max_lsn: u64,
    pub seg_id: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WriteOrderRunIssues {
    pub overlap_count: usize,
    pub first_overlap: Option<WriteOrderOverlapExample>,
    pub overlap_stopped_merge: bool,
}

impl WriteOrderRunIssues {
    pub(crate) fn log_if_overlap_stopped_merge(&self, planner: &str) {
        if !self.overlap_stopped_merge {
            return;
        }
        if let Some(ex) = self.first_overlap {
            eprintln!(
                "[trajectdb] compaction ({planner}): {cnt} overlapping LSN range(s) prevented merging across a gap (example: seg {pseg} [{pmin}, {pmax}] and seg {seg} [{min}, {max}])",
                cnt = self.overlap_count,
                pseg = ex.prev_seg_id,
                pmin = ex.prev_min_lsn,
                pmax = ex.prev_max_lsn,
                seg = ex.seg_id,
                min = ex.min_lsn,
                max = ex.max_lsn,
            );
        }
    }
}

/// Count overlapping LSN ranges across `segments` in write order using the exact rule of
/// [`write_order_runs`] (`min_lsn <= prev_max_lsn && min_lsn != prev_min_lsn`).
pub(crate) fn scan_write_order_overlaps(segments: &[Arc<ColumnarSegment>]) -> WriteOrderRunIssues {
    let (_, _, issues) = write_order_runs(
        segments,
        |s| (s.zonemap.min_lsn, segment_write_order_key(s)),
        |_| Some(()),
    );
    issues
}

/// Partition segment descriptors into maximal contiguous write-order runs.
///
/// `key_of` returns `(min_lsn, (max_lsn, origin_segment_id, segment_id))`. Returns
/// `(sorted_indices, runs, issues)` where `sorted_indices` lists every item index sorted by the
/// write-order key and each `(start, end)` in `runs` indexes `sorted_indices`.
///
/// A run ends (and the item is excluded) on any item whose `bucket_of` returns `None`, whose
/// `max_lsn == 0`, or whose `min_lsn > max_lsn`. A run also ends between adjacent items whose
/// `[min_lsn, max_lsn]` ranges overlap with a different `min_lsn` (`min_lsn <= pmax && min_lsn != pmin`),
/// or when `bucket_of` changes. This function prints nothing; callers log once per pass if needed.
pub(crate) fn write_order_runs<T, B, FKey, FBucket>(
    items: &[T],
    key_of: FKey,
    bucket_of: FBucket,
) -> (Vec<usize>, Vec<(usize, usize)>, WriteOrderRunIssues)
where
    B: PartialEq,
    FKey: Fn(&T) -> (u64, SegmentWriteOrderKey),
    FBucket: Fn(&T) -> Option<B>,
{
    let mut sorted: Vec<usize> = (0..items.len()).collect();
    sorted.sort_by_key(|&idx| key_of(&items[idx]).1);

    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut issues = WriteOrderRunIssues::default();
    let mut run_start: Option<usize> = None;
    let mut run_bucket: Option<B> = None;
    let mut prev_range: Option<(u64, u64, u64)> = None;

    for (pos, &idx) in sorted.iter().enumerate() {
        let (min_lsn, (max_lsn, _, seg_id)) = key_of(&items[idx]);
        if max_lsn == 0 || min_lsn > max_lsn {
            if let Some(rs) = run_start.take() {
                runs.push((rs, pos));
            }
            run_bucket = None;
            prev_range = None;
            continue;
        }

        let curr_bucket = bucket_of(&items[idx]);
        if let Some((pmin, pmax, pseg)) = prev_range
            && min_lsn <= pmax
            && min_lsn != pmin
        {
            issues.overlap_count += 1;
            if issues.first_overlap.is_none() {
                issues.first_overlap = Some(WriteOrderOverlapExample {
                    prev_seg_id: pseg,
                    prev_min_lsn: pmin,
                    prev_max_lsn: pmax,
                    seg_id,
                    min_lsn,
                    max_lsn,
                });
            }
            if run_start.is_some()
                && curr_bucket.is_some()
                && run_bucket.as_ref() == curr_bucket.as_ref()
            {
                issues.overlap_stopped_merge = true;
            }
            if let Some(rs) = run_start.take() {
                runs.push((rs, pos));
            }
            run_bucket = None;
        }
        prev_range = Some((min_lsn, max_lsn, seg_id));

        let Some(bucket) = curr_bucket else {
            if let Some(rs) = run_start.take() {
                runs.push((rs, pos));
            }
            run_bucket = None;
            continue;
        };

        if let Some(rs) = run_start {
            if run_bucket.as_ref() != Some(&bucket) {
                runs.push((rs, pos));
                run_start = Some(pos);
                run_bucket = Some(bucket);
            }
        } else {
            run_start = Some(pos);
            run_bucket = Some(bucket);
        }
    }
    if let Some(rs) = run_start {
        runs.push((rs, sorted.len()));
    }
    (sorted, runs, issues)
}

/// Shared local write-order batch planner used by hot merge, local unpinned compaction, and both
/// per-tenant compaction planners.
///
/// Within each contiguous run `(run_start, run_end)`, greedily packs segments within
/// `(max_rows, max_bytes, max_tidx_bytes)` and closes a batch only at an end satisfying
/// [`may_end_write_order_batch`], cutting back to the start of any `min_lsn` chain otherwise.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_bounded_write_order_batches<F>(
    segments: &[Arc<ColumnarSegment>],
    all_sorted: &[usize],
    runs: &[(usize, usize)],
    min_batch_len: usize,
    max_rows: usize,
    max_bytes: u64,
    max_tidx_bytes: u64,
    tidx_bytes_of: F,
) -> Vec<Vec<usize>>
where
    F: Fn(&ColumnarSegment) -> u64,
{
    let lsn_of = |pos: usize| {
        let z = &segments[all_sorted[pos]].zonemap;
        (z.min_lsn, z.max_lsn)
    };
    let mut batches: Vec<Vec<usize>> = Vec::new();
    for &(run_start, run_end) in runs {
        let mut pos = run_start;
        while pos < run_end {
            let batch_start = pos;
            let first = lsn_of(batch_start);
            let mut rows = 0usize;
            let mut bytes = 0u64;
            let mut tidx = 0u64;
            let mut last_valid_end: Option<usize> = None;

            for end in (batch_start + 1)..=run_end {
                let seg = &segments[all_sorted[end - 1]];
                let next_rows = rows.saturating_add(seg.zonemap.row_count as usize);
                let next_bytes = bytes.saturating_add(seg.file_size_bytes);
                let next_tidx = tidx.saturating_add(tidx_bytes_of(seg));
                if end > batch_start + 1
                    && (next_rows > max_rows || next_bytes > max_bytes || next_tidx > max_tidx_bytes)
                {
                    break;
                }
                rows = next_rows;
                bytes = next_bytes;
                tidx = next_tidx;
                let last = (seg.zonemap.min_lsn, seg.zonemap.max_lsn);
                let next = (end < all_sorted.len()).then(|| lsn_of(end));
                if may_end_write_order_batch(first, last, next) {
                    last_valid_end = Some(end);
                }
            }

            if let Some(valid_end) = last_valid_end {
                if valid_end.saturating_sub(batch_start) >= min_batch_len {
                    batches.push(all_sorted[batch_start..valid_end].to_vec());
                }
                pos = valid_end;
            } else {
                pos = batch_start + 1;
            }
        }
    }
    batches
}

/// Segment-level statistics & min/max zonemap for predicate pushdown and segment pruning.
#[derive(Debug, Clone)]
pub struct SegmentZoneMap {
    pub segment_id: u64,
    pub row_count: u32,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub min_start_ns: u64,
    pub max_start_ns: u64,
    pub min_duration_ns: u64,
    pub max_duration_ns: u64,
    pub min_cost_usd: f64,
    pub max_cost_usd: f64,
    pub min_input_tokens: u64,
    pub max_input_tokens: u64,
    pub min_output_tokens: u64,
    pub max_output_tokens: u64,
    pub models: BTreeSet<String>,
    pub providers: BTreeSet<String>,
    pub agents: BTreeSet<String>,
    pub tools: BTreeSet<String>,
    pub experiments: BTreeSet<String>,
    pub kinds: BTreeSet<u8>,
    pub statuses: BTreeSet<u8>,
    pub trace_bloom: BloomFilter,
    pub span_bloom: BloomFilter,
    pub tool_bloom: BloomFilter,
    pub experiment_bloom: BloomFilter,
    pub user_bloom: BloomFilter,
    pub conversation_bloom: BloomFilter,
    /// Optional O(1) multi-tenant Bloom filter over `project_id` / `org_id` / `workspace_id`
    /// attributes so 100k+ customer queries prune 99.99% of segments BEFORE touching `.tseg` I/O!
    pub project_bloom: Option<BloomFilter>,
    /// Exact set of `project_id` / `org_id` / `workspace_id` values present in this segment when
    /// `<= 256` distinct values exist — guarantees 0.00% false-positive tenant segment pruning!
    pub exact_projects: Option<BTreeSet<String>>,
    /// Optional ClickHouse-style `ngrambf_v1` Split-Block trigram Bloom over core string columns
    /// (`user_id`, `name`, `model`, `provider`, `agent_name`, `tool_name`, `conversation_id`,
    /// `session_id`) for O(1) segment pruning on `LIKE`/`ILIKE '%needle%'` substring queries!
    pub trigram_bloom: Option<BloomFilter>,
    /// Optional ClickHouse `mapValues` Split-Block Bloom over lowercased `(attr_key\0attr_val)`
    /// pairs so `WHERE attributes->'k' = 'v'` prunes 99% of segments BEFORE opening `.tseg`!
    pub attr_val_bloom: Option<BloomFilter>,
    /// Optional ClickHouse `ngrambf_v1` Split-Block trigram Bloom over string attribute values
    /// so `WHERE attributes->'k' ILIKE '%needle%'` prunes 95%+ of segments in O(1)!
    pub attr_trigram_bloom: Option<BloomFilter>,
    /// Per-key skip-index exception set (lowercased keys whose values overflowed `attr_val_bloom`
    /// or contained arrays/objects — keeps 99.7% pruning active for ALL other scalar keys!).
    pub unindexed_attr_val_keys: BTreeSet<String>,
    /// Optional Split-Block trigram Bloom over unparsed payload text (`output_text`, `status_message`,
    /// `tool_args`, `tool_result`, latest `input_messages`) for O(1) segment pruning on unparsed search!
    pub payload_trigram_bloom: Option<BloomFilter>,
    pub unique_attr_keys: u32,
    pub shredded_attr_keys: u32,
    /// `true` if any string in this segment contains a Unicode character whose `.to_uppercase()`
    /// expands to multiple chars or crosses the ASCII boundary (e.g. `ß` -> `SS`, `İ`/`ı`).
    /// Covers inline fields and the Merkle-offloaded payloads the `.tidx` indexes; also `true`
    /// when an offloaded payload could not be checked. Defaults to `true` on legacy segments
    /// without TLV tag 9, and on 1-byte tag 9 payloads written before offloaded text was covered.
    pub has_upper_case_expansion: bool,
    /// `true` on segments whose trigram/attr Bloom filters were built with Unicode case folding.
    /// Defaults to `false` on legacy segments without TLV tag 10.
    pub unicode_folded_blooms: bool,
    /// `true` on segments whose `payload_trigram_bloom` indexes the text `input_text` reads for
    /// each input message (`ChatMessage::effective_text`), not only its stored `content`.
    /// Defaults to `false` on segments without TLV tag 11. Text filters that can match input
    /// text are not pruned through the payload Bloom of such segments.
    pub payload_bloom_effective_text: bool,
    /// `true` if this segment may contain duplicate `(trace_id, span_id)` pairs internally.
    /// Computed exactly at segment write time (`false` when all rows in this segment have
    /// distinct `(trace_id, span_id)` pairs). Defaults to `true` on legacy segments without
    /// TLV tag 12.
    pub may_have_duplicate_span_ids: bool,
    /// Original segment ID carried forward when a single segment is rewritten alone in standalone
    /// write-order mode (TLV tag 14, written before tag 9 only when `Some`). `None` for normal
    /// flushes, multi-segment merges/compactions, shard stores, and files predating tag 14.
    pub replaces_segment_id: Option<u64>,
}

/// Returns `true` if `s` contains any non-ASCII character whose Unicode uppercase mapping expands
/// to multiple characters or crosses the ASCII/non-ASCII boundary (e.g. `ß` -> `SS`, `ı` -> `I`).
#[inline]
pub fn str_has_upper_case_expansion(s: &str) -> bool {
    if s.is_ascii() {
        return false;
    }
    s.chars().any(|c| {
        if c.is_ascii() {
            return false;
        }
        let mut u = c.to_uppercase();
        let first = u.next();
        u.next().is_some() || first.is_some_and(|f| f.is_ascii() != c.is_ascii())
    })
}

fn json_has_upper_case_expansion(v: &crate::codec::json::JsonValue) -> bool {
    match v {
        crate::codec::json::JsonValue::String(s) => str_has_upper_case_expansion(s),
        crate::codec::json::JsonValue::Array(arr) => arr.iter().any(json_has_upper_case_expansion),
        crate::codec::json::JsonValue::Object(map) => map
            .iter()
            .any(|(k, val)| str_has_upper_case_expansion(k) || json_has_upper_case_expansion(val)),
        _ => false,
    }
}

fn span_has_upper_case_expansion(sp: &Span) -> bool {
    [
        sp.name.as_str(),
        sp.session_id.as_str(),
        sp.model.as_str(),
        sp.provider.as_str(),
        sp.agent_name.as_str(),
        sp.tool_name.as_str(),
        sp.user_id.as_str(),
        sp.conversation_id.as_str(),
        sp.experiment_id.as_str(),
        sp.generation_id.as_str(),
        sp.status_message.as_str(),
        sp.output_text.as_str(),
        sp.tool_args.as_str(),
        sp.tool_result.as_str(),
    ]
    .into_iter()
    .any(str_has_upper_case_expansion)
        || sp
            .input_messages
            .iter()
            // The text `input_text` reads, as the payload Bloom indexes it.
            .any(|m| {
                str_has_upper_case_expansion(&m.role)
                    || str_has_upper_case_expansion(&m.effective_text())
            })
        || sp
            .attributes
            .iter()
            .any(|(k, v)| str_has_upper_case_expansion(k) || json_has_upper_case_expansion(v))
}

/// Second byte of the TLV tag 9 payload: the upper-fold flag also covers Merkle-offloaded
/// payload text (`output_text`, `tool_args`, `tool_result`, `input_messages`, FastCDC
/// attributes), which ingest clears from the spans a segment is built from. A 1-byte
/// tag 9 was computed from inline fields only, so readers treat it as `true`.
const UPPER_FLAG_COVERS_OFFLOADED: u8 = 1;

/// `true` when `sp` references payload text that lives only in the Merkle store.
fn span_has_offloaded_text(sp: &Span) -> bool {
    sp.output_blob_ref.is_some()
        || sp.tool_args_ref.is_some()
        || sp.tool_result_ref.is_some()
        || sp.context_dag_head.is_some()
        || sp.attributes.values().any(|v| {
            matches!(v, crate::codec::json::JsonValue::String(s)
                if s.starts_with(crate::engine::ATTR_CDC_STR_PREFIX)
                    || s.starts_with(crate::engine::ATTR_CDC_JSON_PREFIX))
        })
}

/// Segment-only zonemap extension. Missing on pre-upgrade files; an empty payload proves
/// there are no retained integer users outside `col_user`. Rewrites of old data can still
/// contain such rows, so index their original integers independently of attr skip limits.
const LEGACY_USER_INDEX_TAG: u8 = 8;

/// Zonemap TLV tag of [`SegmentZoneMap::payload_bloom_effective_text`] (one byte). Readers that
/// predate it skip it, like any unknown tag.
const PAYLOAD_EFFECTIVE_TEXT_TAG: u8 = 11;

/// Zonemap TLV tag of [`SegmentZoneMap::may_have_duplicate_span_ids`] (one byte). Readers that
/// predate it skip it, like any unknown tag.
const MAY_HAVE_DUP_SPAN_IDS_TAG: u8 = 12;

/// Zonemap TLV tag of [`SegmentZoneMap::replaces_segment_id`] (8-byte little-endian `u64`,
/// written before tag 9 only when `Some`). Tag 13 is reserved by an existing zonemap extension;
/// readers that predate tag 14 skip it like any unknown length-prefixed tag.
const REPLACES_SEGMENT_ID_TAG: u8 = 14;

#[derive(Clone)]
enum LegacyUserIndex {
    Unknown(OnceLock<bool>),
    Empty,
    Bloom(Arc<BloomFilter>),
}

/// `DELETE FROM spans WHERE user_id = ...` compares only the stored column. `DELETE USER`
/// additionally recovers the integer identity of older spans whose column was left empty.
#[derive(Clone, Copy)]
pub(crate) struct SpanUserMatch<'a> {
    pub(crate) id: &'a str,
    legacy: Option<i64>,
}

impl<'a> SpanUserMatch<'a> {
    pub(crate) fn column(id: &'a str) -> Self {
        Self { id, legacy: None }
    }

    pub(crate) fn purge(id: &'a str) -> Self {
        // Match the exact decimal spelling, never a different string ID like "007" or "+7".
        let legacy = if id.starts_with('+') || id.starts_with("-0") || (id.len() > 1 && id.starts_with('0')) {
            None
        } else {
            id.parse::<i64>().ok()
        };
        Self { id, legacy }
    }

    pub(crate) fn matches(self, span: &Span) -> bool {
        span.user_id == self.id
            || self.legacy.is_some_and(|id| purge_identity(span) == SpanIdentity::Integer(id))
    }

    pub(crate) fn may_match_legacy(self, seg: &ColumnarSegment) -> bool {
        let Some(id) = self.legacy else { return false };
        match &seg.legacy_users {
            LegacyUserIndex::Empty => false,
            LegacyUserIndex::Bloom(bloom) => bloom.may_contain(&id.to_le_bytes()),
            LegacyUserIndex::Unknown(has_empty) => {
                // Only unmarked files need the general attribute filter. Even when it overflowed,
                // a single USER projection can rule out a full cold read for all future IDs.
                OTLP_USER_ID_KEYS.iter().any(|key| seg.zonemap.may_match_attr_value(key, self.id))
                    && *has_empty.get_or_init(|| {
                        let Ok(proj) = seg.read_projected_columns(ColMask(ColMask::USER)) else {
                            return true; // Missing metadata is never proof of absence.
                        };
                        let Some(users) = proj.user_ids else { return true };
                        let mut mask = vec![0; users.len().div_ceil(64)];
                        users.eval_eq_mask("", true, &mut mask);
                        mask.iter().any(|&word| word != 0)
                    })
            }
        }
    }

    pub(crate) fn may_match(self, seg: &ColumnarSegment) -> bool {
        seg.zonemap.may_match_user(self.id) || self.may_match_legacy(seg)
    }
}

pub(crate) fn purge_identity(span: &Span) -> SpanIdentity<'_> {
    if span.user_id.is_empty()
        && let Some(id @ SpanIdentity::Integer(_)) =
            SpanIdentity::from_attrs(&span.attributes, OTLP_USER_ID_KEYS)
    {
        return id;
    }
    SpanIdentity::Text(&span.user_id)
}

fn deferred_user_map(users: &[(String, u64)]) -> HashMap<SpanIdentity<'_>, u64> {
    let mut map = HashMap::with_capacity(users.len());
    for (user, lsn) in users {
        map.insert(SpanIdentity::Text(user), *lsn);
        if let Some(id) = SpanUserMatch::purge(user).legacy {
            map.insert(SpanIdentity::Integer(id), *lsn);
        }
    }
    map
}

fn wrong_primary_prefix_for_waiting_erasure_err(remote_key: &str, prefix: &str) -> DbError {
    DbError::InvalidArgument(format!(
        "waiting erasure cannot reconcile cold segment '{remote_key}' against object-store manifest prefix '{prefix}' without primary mode and the matching prefix; restart with --object-store-primary and --object-store-prefix '{prefix}' (see docs/operations/troubleshooting.md#waiting-erasure-on-mount)"
    ))
}

fn mixed_waiting_erasure_err(remote_key: &str, min_lsn: u64, max_lsn: u64) -> DbError {
    DbError::InvalidArgument(format!(
        "waiting erasure cannot be applied safely to remote segment '{remote_key}' (LSN range {min_lsn}..={max_lsn}) because the segment spans rows from both before and after the erasure; stop the server, move segments/{DEFERRED_GDPR_LEDGER_FILE} aside, start the server, and repeat each waiting erasure at once (erased rows stay readable until then, and repeating an erasure also erases newer rows; see docs/operations/troubleshooting.md#waiting-erasure-on-mount)"
    ))
}

fn waiting_erasure_effective_lsn(
    span: &Span,
    user_map: &HashMap<SpanIdentity<'_>, u64>,
    trace_map: &HashMap<TraceId, u64>,
) -> Option<u64> {
    let u_lsn = user_map.get(&purge_identity(span)).copied();
    let t_lsn = trace_map.get(&span.trace_id).copied();
    match (u_lsn, t_lsn) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn check_straddling_segments_for_waiting_erasures(
    segments: &[Arc<ColumnarSegment>],
    users: &[(String, u64)],
    traces: &[(TraceId, u64)],
    user_map: &HashMap<SpanIdentity<'_>, u64>,
    trace_map: &HashMap<TraceId, u64>,
    clean_keys: &mut HashSet<String>,
) -> Result<()> {
    for seg in segments {
        let Some(rk) = seg.remote_key.as_deref() else {
            continue;
        };
        if clean_keys.contains(rk) {
            continue;
        }
        let seg_min = seg.zonemap.min_lsn;
        let seg_max = seg.zonemap.max_lsn;
        let may_straddle = users.iter().any(|(u, lsn)| {
            seg_min <= *lsn
                && seg_max > *lsn
                && (seg.legacy_crc_pending() || SpanUserMatch::purge(u).may_match(seg))
        }) || traces.iter().any(|(t, lsn)| {
            seg_min <= *lsn
                && seg_max > *lsn
                && (seg.legacy_crc_pending() || seg.zonemap.may_match_trace(t))
        });
        if !may_straddle {
            continue;
        }
        let spans = seg.read_all_spans()?;
        let mut any_drop = false;
        for s in &spans {
            if let Some(e_lsn) = waiting_erasure_effective_lsn(s, user_map, trace_map) {
                if seg_max <= e_lsn {
                    any_drop = true;
                } else if seg_min <= e_lsn {
                    return Err(mixed_waiting_erasure_err(rk, seg_min, seg_max));
                }
            }
        }
        if !any_drop {
            clean_keys.insert(rk.to_string());
        }
    }
    Ok(())
}

struct WaitingErasureFilterResult {
    kept: Vec<Span>,
    dropped: usize,
    dropped_ids: Vec<([u8; 24], u64)>,
}

fn filter_segment_for_waiting_erasures(
    seg: &ColumnarSegment,
    remote_key: &str,
    users: &[(String, u64)],
    traces: &[(TraceId, u64)],
    user_map: &HashMap<SpanIdentity<'_>, u64>,
    trace_map: &HashMap<TraceId, u64>,
) -> Result<WaitingErasureFilterResult> {
    let seg_min = seg.zonemap.min_lsn;
    let seg_max = seg.zonemap.max_lsn;
    let may_match = seg.legacy_crc_pending()
        || users
            .iter()
            .any(|(u, lsn)| seg_min <= *lsn && SpanUserMatch::purge(u).may_match(seg))
        || traces
            .iter()
            .any(|(t, lsn)| seg_min <= *lsn && seg.zonemap.may_match_trace(t));
    if !may_match {
        return Ok(WaitingErasureFilterResult {
            kept: Vec::new(),
            dropped: 0,
            dropped_ids: Vec::new(),
        });
    }
    let spans = seg.read_all_spans()?;
    let mut kept = Vec::with_capacity(spans.len());
    let mut dropped = 0usize;
    let mut dropped_ids = Vec::new();
    for s in spans {
        if let Some(e_lsn) = waiting_erasure_effective_lsn(&s, user_map, trace_map) {
            if seg_max <= e_lsn {
                let mut packed = [0u8; 24];
                packed[..16].copy_from_slice(&s.trace_id.0);
                packed[16..24].copy_from_slice(&s.span_id.0);
                dropped_ids.push((packed, e_lsn));
                dropped += 1;
                continue;
            } else if seg_min <= e_lsn {
                return Err(mixed_waiting_erasure_err(remote_key, seg_min, seg_max));
            }
        }
        kept.push(s);
    }
    Ok(WaitingErasureFilterResult {
        kept,
        dropped,
        dropped_ids,
    })
}

impl SegmentZoneMap {
    pub fn may_match_trace(&self, trace_id: &TraceId) -> bool {
        self.trace_bloom.may_contain(&trace_id.0)
    }

    pub fn may_match_span(&self, span_id: &SpanId) -> bool {
        self.span_bloom.may_contain(&span_id.0)
    }

    pub fn may_match_user(&self, user_id: &str) -> bool {
        self.user_bloom.may_contain(user_id.as_bytes())
    }

    pub fn may_match_conversation(&self, conv_id: &str) -> bool {
        self.conversation_bloom.may_contain(conv_id.as_bytes())
    }

    pub fn may_match_project(&self, project_or_org: &str) -> bool {
        if project_or_org.is_empty() {
            return true;
        }
        if let Some(ref exact) = self.exact_projects {
            return exact.contains(project_or_org);
        }
        match &self.project_bloom {
            Some(bf) => bf.may_contain(project_or_org.as_bytes()),
            None => true,
        }
    }

    /// O(1) ClickHouse `ngrambf_v1` substring skip check for core string columns (`user_id`, `name`, etc.).
    pub fn may_match_core_trigrams(&self, needle: &str) -> bool {
        match &self.trigram_bloom {
            Some(bf) => bf.may_contain_trigrams(needle),
            None => true,
        }
    }

    /// An object may be stored as one FastCDC reference. In that case the
    /// original child values neither appear in the Bloom nor in subcolumns.
    fn may_have_offloaded_parent(&self, key_lower: &str) -> bool {
        self.attr_trigram_bloom.is_none()
            && !self.unindexed_attr_val_keys.is_empty()
            && key_lower.match_indices('.').any(|(idx, _)| {
                self.unindexed_attr_val_keys.contains(&key_lower[..idx])
            })
    }

    /// O(1) ClickHouse `mapValues` attribute equality skip check (`attributes->'k' = 'v'`).
    pub fn may_match_attr_value(&self, key: &str, val: &str) -> bool {
        let k_low = key.to_ascii_lowercase();
        if self.unindexed_attr_val_keys.contains(&k_low) || self.may_have_offloaded_parent(&k_low) {
            return true;
        }
        match &self.attr_val_bloom {
            Some(bf) => {
                let mut pair = String::with_capacity(k_low.len() + 1 + val.len());
                pair.push_str(&k_low);
                pair.push('\0');
                pair.push_str(&val.to_ascii_lowercase());
                let hit = bf.may_contain(pair.as_bytes());
                // Legacy value Blooms normalized floating -0 to the spelling "0".
                if !hit && val == "-0" {
                    pair.truncate(k_low.len() + 1);
                    pair.push('0');
                    return bf.may_contain(pair.as_bytes());
                }
                hit
            }
            None => true,
        }
    }

    /// O(1) ClickHouse `ngrambf_v1` substring skip check for `attributes->'k' ILIKE '%needle%'`.
    pub fn may_match_attr_trigrams(&self, needle: &str) -> bool {
        match &self.attr_trigram_bloom {
            Some(bf) => bf.may_contain_trigrams(needle),
            None => true,
        }
    }

    /// O(1) Split-Block trigram skip check for unparsed payload text (`output_text`, `input_messages`, `status_message`).
    pub fn may_match_payload_trigrams(&self, needle: &str) -> bool {
        match &self.payload_trigram_bloom {
            Some(bf) => bf.may_contain_trigrams(needle),
            None => true,
        }
    }

    /// [`Self::may_match_payload_trigrams`] for a needle that can match input message text.
    /// Always `true` on segments whose payload Bloom indexed only the stored `content` of input
    /// messages (`!payload_bloom_effective_text`): `input_text` can read text from `parts` there.
    pub fn may_match_input_text_payload_trigrams(&self, needle: &str) -> bool {
        !self.payload_bloom_effective_text || self.may_match_payload_trigrams(needle)
    }

    pub fn may_match_time_range(&self, min_ns: Option<u64>, max_ns: Option<u64>) -> bool {
        if self.row_count > 0 && self.min_start_ns > self.max_start_ns {
            return true;
        }
        if let Some(lo) = min_ns
            && self.max_start_ns < lo {
                return false;
            }
        if let Some(hi) = max_ns
            && self.min_start_ns > hi {
                return false;
            }
        true
    }

    pub fn may_match_model(&self, model: &str) -> bool {
        self.models.contains(model)
    }

    pub fn may_match_tool(&self, tool: &str) -> bool {
        self.tool_bloom.may_contain(tool.as_bytes()) && self.tools.contains(tool)
    }

    pub fn may_match_experiment(&self, exp: &str) -> bool {
        self.experiment_bloom.may_contain(exp.as_bytes()) && self.experiments.contains(exp)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(&self.segment_id.to_le_bytes());
        out.extend_from_slice(&self.row_count.to_le_bytes());
        out.extend_from_slice(&self.min_lsn.to_le_bytes());
        out.extend_from_slice(&self.max_lsn.to_le_bytes());
        out.extend_from_slice(&self.min_start_ns.to_le_bytes());
        out.extend_from_slice(&self.max_start_ns.to_le_bytes());
        out.extend_from_slice(&self.min_duration_ns.to_le_bytes());
        out.extend_from_slice(&self.max_duration_ns.to_le_bytes());
        out.extend_from_slice(&self.min_cost_usd.to_le_bytes());
        out.extend_from_slice(&self.max_cost_usd.to_le_bytes());
        out.extend_from_slice(&self.min_input_tokens.to_le_bytes());
        out.extend_from_slice(&self.max_input_tokens.to_le_bytes());
        out.extend_from_slice(&self.min_output_tokens.to_le_bytes());
        out.extend_from_slice(&self.max_output_tokens.to_le_bytes());
        write_string_set(&self.models, &mut out);
        write_string_set(&self.providers, &mut out);
        write_string_set(&self.agents, &mut out);
        write_string_set(&self.tools, &mut out);
        write_string_set(&self.experiments, &mut out);
        write_u8_set(&self.kinds, &mut out);
        write_u8_set(&self.statuses, &mut out);
        write_bytes(&self.trace_bloom.encode(), &mut out);
        write_bytes(&self.span_bloom.encode(), &mut out);
        write_bytes(&self.tool_bloom.encode(), &mut out);
        write_bytes(&self.experiment_bloom.encode(), &mut out);
        write_bytes(&self.user_bloom.encode(), &mut out);
        write_bytes(&self.conversation_bloom.encode(), &mut out);
        out.extend_from_slice(&self.unique_attr_keys.to_le_bytes());
        out.extend_from_slice(&self.shredded_attr_keys.to_le_bytes());
        if let Some(ref pbf) = self.project_bloom {
            out.push(1);
            write_bytes(&pbf.encode(), &mut out);
        }
        if let Some(ref tbf) = self.trigram_bloom {
            out.push(2);
            write_bytes(&tbf.encode(), &mut out);
        }
        if let Some(ref avbf) = self.attr_val_bloom {
            out.push(3);
            write_bytes(&avbf.encode(), &mut out);
        }
        if let Some(ref atbf) = self.attr_trigram_bloom {
            out.push(4);
            write_bytes(&atbf.encode(), &mut out);
        }
        if !self.unindexed_attr_val_keys.is_empty() {
            out.push(5);
            let mut ks = Vec::new();
            write_string_set(&self.unindexed_attr_val_keys, &mut ks);
            write_bytes(&ks, &mut out);
        }
        if let Some(ref ptbf) = self.payload_trigram_bloom {
            out.push(6);
            write_bytes(&ptbf.encode(), &mut out);
        }
        if let Some(ref exact_p) = self.exact_projects {
            out.push(7);
            let mut ps = Vec::new();
            write_string_set(exact_p, &mut ps);
            write_bytes(&ps, &mut out);
        }
        if let Some(replaces_id) = self.replaces_segment_id {
            out.push(REPLACES_SEGMENT_ID_TAG);
            write_bytes(&replaces_id.to_le_bytes(), &mut out);
        }
        out.push(9);
        write_bytes(
            &[u8::from(self.has_upper_case_expansion), UPPER_FLAG_COVERS_OFFLOADED],
            &mut out,
        );
        // Written before tag 11 and tag 10, which stay the last two TLVs.
        out.push(MAY_HAVE_DUP_SPAN_IDS_TAG);
        write_bytes(&[u8::from(self.may_have_duplicate_span_ids)], &mut out);
        // Written before tag 10, which stays the last TLV.
        out.push(PAYLOAD_EFFECTIVE_TEXT_TAG);
        write_bytes(&[u8::from(self.payload_bloom_effective_text)], &mut out);
        out.push(10);
        write_bytes(&[u8::from(self.unicode_folded_blooms)], &mut out);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::decode_with_legacy_users(data).map(|(zm, _)| zm)
    }

    fn decode_with_legacy_users(data: &[u8]) -> Result<(Self, LegacyUserIndex)> {
        let mut pos = 0usize;
        if data.len() < 108 {
            return Err(DbError::Corruption("truncated zonemap header".into()));
        }
        let segment_id = read_u64_le(data, &mut pos)?;
        let row_count = read_u32_le(data, &mut pos)?;
        let min_lsn = read_u64_le(data, &mut pos)?;
        let max_lsn = read_u64_le(data, &mut pos)?;
        let min_start_ns = read_u64_le(data, &mut pos)?;
        let max_start_ns = read_u64_le(data, &mut pos)?;
        let min_duration_ns = read_u64_le(data, &mut pos)?;
        let max_duration_ns = read_u64_le(data, &mut pos)?;
        let min_cost_usd = f64::from_le_bytes(read_8(data, &mut pos)?);
        let max_cost_usd = f64::from_le_bytes(read_8(data, &mut pos)?);
        let min_input_tokens = read_u64_le(data, &mut pos)?;
        let max_input_tokens = read_u64_le(data, &mut pos)?;
        let min_output_tokens = read_u64_le(data, &mut pos)?;
        let max_output_tokens = read_u64_le(data, &mut pos)?;
        let models = read_string_set(data, &mut pos)?;
        let providers = read_string_set(data, &mut pos)?;
        let agents = read_string_set(data, &mut pos)?;
        let tools = read_string_set(data, &mut pos)?;
        let experiments = read_string_set(data, &mut pos)?;
        let kinds = read_u8_set(data, &mut pos)?;
        let statuses = read_u8_set(data, &mut pos)?;
        let trace_bloom = BloomFilter::decode(&read_bytes(data, &mut pos)?)?;
        let span_bloom = BloomFilter::decode(&read_bytes(data, &mut pos)?)?;
        let tool_bloom = BloomFilter::decode(&read_bytes(data, &mut pos)?)?;
        let experiment_bloom = BloomFilter::decode(&read_bytes(data, &mut pos)?)?;
        let user_bloom = BloomFilter::decode(&read_bytes(data, &mut pos)?)?;
        let conversation_bloom = BloomFilter::decode(&read_bytes(data, &mut pos)?)?;
        let unique_attr_keys = read_u32_le(data, &mut pos)?;
        let shredded_attr_keys = read_u32_le(data, &mut pos)?;
        let mut project_bloom = None;
        let mut trigram_bloom = None;
        let mut attr_val_bloom = None;
        let mut attr_trigram_bloom = None;
        let mut unindexed_attr_val_keys = BTreeSet::new();
        let mut payload_trigram_bloom = None;
        let mut exact_projects = None;
        let mut legacy_users = LegacyUserIndex::Unknown(OnceLock::new());
        let mut has_upper_case_expansion = true;
        let mut unicode_folded_blooms = false;
        let mut payload_bloom_effective_text = false;
        let mut may_have_duplicate_span_ids = true;
        let mut replaces_segment_id = None;
        while pos < data.len() {
            let tag = data[pos];
            pos += 1;
            match tag {
                1 => project_bloom = Some(BloomFilter::decode(&read_bytes(data, &mut pos)?)?),
                2 => trigram_bloom = Some(BloomFilter::decode(&read_bytes(data, &mut pos)?)?),
                3 => attr_val_bloom = Some(BloomFilter::decode(&read_bytes(data, &mut pos)?)?),
                4 => attr_trigram_bloom = Some(BloomFilter::decode(&read_bytes(data, &mut pos)?)?),
                5 => {
                    let ks_bytes = read_bytes(data, &mut pos)?;
                    let mut kpos = 0usize;
                    unindexed_attr_val_keys = read_string_set(&ks_bytes, &mut kpos)?;
                }
                6 => {
                    payload_trigram_bloom = Some(BloomFilter::decode(&read_bytes(data, &mut pos)?)?)
                }
                7 => {
                    let ps_bytes = read_bytes(data, &mut pos)?;
                    let mut ppos = 0usize;
                    exact_projects = Some(read_string_set(&ps_bytes, &mut ppos)?);
                }
                LEGACY_USER_INDEX_TAG => {
                    let bytes = read_bytes(data, &mut pos)?;
                    legacy_users = if bytes.is_empty() {
                        LegacyUserIndex::Empty
                    } else {
                        LegacyUserIndex::Bloom(Arc::new(BloomFilter::decode(&bytes)?))
                    };
                }
                9 => {
                    let bytes = read_bytes(data, &mut pos)?;
                    // A 1-byte payload saw inline text only and may miss offloaded `ß`/`ﬁ`.
                    has_upper_case_expansion = match bytes.as_slice() {
                        [flag, covers, ..] if *covers >= UPPER_FLAG_COVERS_OFFLOADED => *flag != 0,
                        _ => true,
                    };
                }
                10 => {
                    let bytes = read_bytes(data, &mut pos)?;
                    unicode_folded_blooms = bytes.first().copied().unwrap_or(0) != 0;
                }
                PAYLOAD_EFFECTIVE_TEXT_TAG => {
                    let bytes = read_bytes(data, &mut pos)?;
                    payload_bloom_effective_text = bytes.first().copied().unwrap_or(0) != 0;
                }
                MAY_HAVE_DUP_SPAN_IDS_TAG => {
                    let bytes = read_bytes(data, &mut pos)?;
                    may_have_duplicate_span_ids = bytes.first().copied().unwrap_or(1) != 0;
                }
                REPLACES_SEGMENT_ID_TAG => {
                    let bytes = read_bytes(data, &mut pos)?;
                    let arr: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
                        DbError::Corruption(format!(
                            "invalid replaces_segment_id TLV length: {} (expected 8)",
                            bytes.len()
                        ))
                    })?;
                    replaces_segment_id = Some(u64::from_le_bytes(arr));
                }
                0 => break,
                _ => {
                    let _ = read_bytes(data, &mut pos)?;
                }
            }
        }
        let zonemap = Self {
            segment_id,
            row_count,
            min_lsn,
            max_lsn,
            min_start_ns,
            max_start_ns,
            min_duration_ns,
            max_duration_ns,
            min_cost_usd,
            max_cost_usd,
            min_input_tokens,
            max_input_tokens,
            min_output_tokens,
            max_output_tokens,
            models,
            providers,
            agents,
            tools,
            experiments,
            kinds,
            statuses,
            trace_bloom,
            span_bloom,
            tool_bloom,
            experiment_bloom,
            user_bloom,
            conversation_bloom,
            project_bloom,
            exact_projects,
            trigram_bloom,
            attr_val_bloom,
            attr_trigram_bloom,
            unindexed_attr_val_keys,
            payload_trigram_bloom,
            unique_attr_keys,
            shredded_attr_keys,
            has_upper_case_expansion,
            unicode_folded_blooms,
            payload_bloom_effective_text,
            may_have_duplicate_span_ids,
            replaces_segment_id,
        };
        Ok((zonemap, legacy_users))
    }
}

/// Fast column-projected analytical slice (avoids reading full span payload blocks or Merkle-DAG!).
#[derive(Debug, Clone)]
pub struct AnalyticalProjection {
    pub trace_ids: Vec<TraceId>,
    pub span_ids: Vec<SpanId>,
    pub names: Vec<String>,
    pub user_ids: Vec<String>,
    pub conversation_ids: Vec<String>,
    pub session_ids: Vec<String>,
    pub generation_ids: Vec<String>,
    pub embodiment_ids: Vec<String>,
    pub models: Vec<String>,
    pub providers: Vec<String>,
    pub agents: Vec<String>,
    pub tools: Vec<String>,
    pub experiments: Vec<String>,
    pub kinds: Vec<SpanKind>,
    pub statuses: Vec<SpanStatus>,
    pub start_ns: Vec<u64>,
    pub duration_ns: Vec<u64>,
    pub input_tokens: Vec<u64>,
    pub output_tokens: Vec<u64>,
    pub cache_read_tokens: Vec<u64>,
    pub cost_usd: Vec<f64>,
    pub step_indices: Vec<u64>,
}

/// Compact bitmask specifying the EXACT minimal set of core columnar sections needed by a query
/// (DuckDB / ClickHouse true column projection pushdown: reads 1-2 columns instead of all 22!).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ColMask(pub u32);

impl ColMask {
    pub const MODEL: u32 = 1 << 0;
    pub const PROVIDER: u32 = 1 << 1;
    pub const AGENT: u32 = 1 << 2;
    pub const TOOL: u32 = 1 << 3;
    pub const USER: u32 = 1 << 4;
    pub const CONV: u32 = 1 << 5;
    pub const EXPERIMENT: u32 = 1 << 6;
    pub const GENERATION: u32 = 1 << 7;
    pub const KIND: u32 = 1 << 8;
    pub const STATUS: u32 = 1 << 9;
    pub const START_NS: u32 = 1 << 10;
    pub const DURATION_NS: u32 = 1 << 11;
    pub const INPUT_TOKENS: u32 = 1 << 12;
    pub const OUTPUT_TOKENS: u32 = 1 << 13;
    pub const CACHE_READ_TOKENS: u32 = 1 << 14;
    pub const COST_USD: u32 = 1 << 15;
    pub const STEP_INDEX: u32 = 1 << 16;
    pub const TRACE_ID: u32 = 1 << 17;
    pub const SPAN_ID: u32 = 1 << 18;
    pub const NAME: u32 = 1 << 19;
    pub const SESSION_ID: u32 = 1 << 20;
    pub const PARENT_SPAN_ID: u32 = 1 << 21;

    #[inline]
    pub fn add(&mut self, bit: u32) {
        self.0 |= bit;
    }

    #[inline]
    pub fn has(self, bit: u32) -> bool {
        (self.0 & bit) != 0
    }

    #[inline]
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub fn without(self, other: ColMask) -> ColMask {
        ColMask(self.0 & !other.0)
    }

    #[inline]
    pub fn union_with(&mut self, other: ColMask) {
        self.0 |= other.0;
    }

    #[inline]
    pub fn add_col_name(&mut self, col: &str) {
        match col {
            "trace_id" => self.add(Self::TRACE_ID),
            "span_id" => self.add(Self::SPAN_ID),
            "parent_span_id" | "parent_id" => self.add(Self::PARENT_SPAN_ID),
            "name" => self.add(Self::NAME),
            "session_id" => self.add(Self::SESSION_ID),
            "model" => self.add(Self::MODEL),
            "provider" => self.add(Self::PROVIDER),
            "agent_name" => self.add(Self::AGENT),
            "tool_name" => self.add(Self::TOOL),
            "user_id" => self.add(Self::USER),
            "conversation_id" => self.add(Self::CONV),
            "experiment_id" => self.add(Self::EXPERIMENT),
            "generation_id" => self.add(Self::GENERATION),
            "kind" => self.add(Self::KIND),
            "status" => self.add(Self::STATUS),
            "start_ns" => self.add(Self::START_NS),
            "duration_ms" | "duration_ns" => self.add(Self::DURATION_NS),
            "input_tokens" => self.add(Self::INPUT_TOKENS),
            "output_tokens" => self.add(Self::OUTPUT_TOKENS),
            "cache_read_tokens" => self.add(Self::CACHE_READ_TOKENS),
            "total_tokens" => {
                self.add(Self::INPUT_TOKENS);
                self.add(Self::OUTPUT_TOKENS);
            }
            "cost_usd" => self.add(Self::COST_USD),
            "step_index" => self.add(Self::STEP_INDEX),
            _ => {}
        }
    }
}

/// Zero-copy Arc-backed lazy columnar projection returned by `ColumnarSegment::read_projected_columns`.
/// Only columns explicitly requested in `ColMask` are populated; dictionary-encoded strings keep
/// compact `Vec<u32>` IDs for hardware SIMD filtering & L1-cache flat-array `GROUP BY`!
#[derive(Debug, Default, Clone)]
pub struct ProjectedColumns {
    pub row_count: usize,
    pub trace_ids: Option<Arc<Vec<TraceId>>>,
    pub span_ids: Option<Arc<Vec<SpanId>>>,
    pub parent_span_ids: Option<Arc<Vec<Option<SpanId>>>>,
    pub names: Option<Arc<DecodedStringCol>>,
    pub session_ids: Option<Arc<DecodedStringCol>>,
    pub models: Option<Arc<DecodedStringCol>>,
    pub providers: Option<Arc<DecodedStringCol>>,
    pub agents: Option<Arc<DecodedStringCol>>,
    pub tools: Option<Arc<DecodedStringCol>>,
    pub user_ids: Option<Arc<DecodedStringCol>>,
    pub conversation_ids: Option<Arc<DecodedStringCol>>,
    pub experiments: Option<Arc<DecodedStringCol>>,
    pub generation_ids: Option<Arc<DecodedStringCol>>,
    pub kinds: Option<Arc<Vec<u8>>>,
    pub statuses: Option<Arc<Vec<u8>>>,
    pub start_ns: Option<Arc<DecodedU64Col>>,
    pub duration_ns: Option<Arc<DecodedU64Col>>,
    pub input_tokens: Option<Arc<DecodedU64Col>>,
    pub output_tokens: Option<Arc<DecodedU64Col>>,
    pub cache_read_tokens: Option<Arc<DecodedU64Col>>,
    pub cost_usd: Option<Arc<Vec<f64>>>,
    /// Compressed-domain ALP / dense `f64` column (`DecodedF64Col::Alp`) cached directly in the
    /// CLOCK-LRU column buffer pool (~2 B/row vs 8 B/row dense) for compressed-domain evaluation.
    pub cost_usd_col: Option<Arc<DecodedF64Col>>,
    pub step_indices: Option<Arc<DecodedU64Col>>,
}

impl ProjectedColumns {
    #[inline]
    pub fn str_col(&self, col: &str) -> Option<&DecodedStringCol> {
        match col {
            "name" => self.names.as_deref(),
            "session_id" => self.session_ids.as_deref(),
            "model" => self.models.as_deref(),
            "provider" => self.providers.as_deref(),
            "agent_name" => self.agents.as_deref(),
            "tool_name" => self.tools.as_deref(),
            "user_id" => self.user_ids.as_deref(),
            "conversation_id" => self.conversation_ids.as_deref(),
            "experiment_id" => self.experiments.as_deref(),
            "generation_id" => self.generation_ids.as_deref(),
            _ => None,
        }
    }

    /// Merge lazily-loaded additional columns into `self` (used by predicate-first late
    /// materialization so SELECT/GROUP BY/aggregate columns are skipped on zero-hit segments!).
    pub fn merge_from(&mut self, other: ProjectedColumns) {
        if self.row_count == 0 {
            self.row_count = other.row_count;
        }
        macro_rules! take_if {
            ($f:ident) => {
                if other.$f.is_some() {
                    self.$f = other.$f;
                }
            };
        }
        take_if!(trace_ids);
        take_if!(span_ids);
        take_if!(parent_span_ids);
        take_if!(names);
        take_if!(session_ids);
        take_if!(models);
        take_if!(providers);
        take_if!(agents);
        take_if!(tools);
        take_if!(user_ids);
        take_if!(conversation_ids);
        take_if!(experiments);
        take_if!(generation_ids);
        take_if!(kinds);
        take_if!(statuses);
        take_if!(start_ns);
        take_if!(duration_ns);
        take_if!(input_tokens);
        take_if!(output_tokens);
        take_if!(cache_read_tokens);
        take_if!(cost_usd);
        take_if!(cost_usd_col);
        take_if!(step_indices);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ColCacheKey {
    seg_fp: u64,
    col_hash: u64,
}

impl ColCacheKey {
    #[inline]
    fn core(seg_fp: u64, bit: u32) -> Self {
        Self {
            seg_fp,
            col_hash: bit as u64,
        }
    }

    #[inline]
    fn attr(seg_fp: u64, attr_key: &str) -> Self {
        let h = crate::crypto::blake3::hash(attr_key.as_bytes());
        let hi = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]) | (1u64 << 63);
        Self {
            seg_fp,
            col_hash: hi,
        }
    }

    #[inline]
    fn proof_leaves(seg_fp: u64, tenant_id: &str) -> Self {
        let mut h = crate::crypto::blake3::Blake3Hasher::new();
        h.update(b"\0plv1\0");
        h.update(tenant_id.as_bytes());
        let digest = h.finalize();
        let hi = (u64::from_le_bytes([digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]]) & !(1u64 << 63))
            | (1u64 << 62);
        Self {
            seg_fp,
            col_hash: hi,
        }
    }

    #[inline]
    fn shard_idx(&self) -> usize {
        ((self.seg_fp ^ self.col_hash.rotate_left(17)) as usize) & (COL_CACHE_SHARDS - 1)
    }
}

pub type TraceIndexTable = Vec<([u8; 16], u32, u32)>;

const PROOF_LEAVES_MAGIC: &[u8; 4] = b"PLV1";

/// Pre-computed per-trace Merkle leaf summary stored inside a segment's optional `proof_leaves`
/// section so `PROVE TRACE` can assemble a tenant's Merkle tree without decoding full span rows
/// from interleaved multi-tenant segments.
#[derive(Debug, Clone)]
pub(crate) struct SegProofLeaf {
    pub trace_id: TraceId,
    pub display_trace_id: String,
    pub start_row: u32,
    pub row_count: u32,
    pub span_count: u64,
    pub sealed_at_ns: u64,
    pub content_hash: [u8; 32],
}

thread_local! {
    static THREAD_DECODED_SPAN_ROWS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline]
fn record_decoded_span_rows(count: usize) {
    if count > 0 {
        THREAD_DECODED_SPAN_ROWS.with(|c| c.set(c.get().wrapping_add(count as u64)));
    }
}

/// Cumulative count of columnar segment span rows decoded on the current thread via
/// `Span::decode_bin` (used by regression tests to verify targeted row decoding).
#[doc(hidden)]
pub fn thread_decoded_span_rows() -> u64 {
    THREAD_DECODED_SPAN_ROWS.with(std::cell::Cell::get)
}

#[derive(Clone)]
enum CachedCol {
    Str(Arc<DecodedStringCol>),
    U64(Arc<DecodedU64Col>),
    F64(Arc<DecodedF64Col>),
    U8(Arc<Vec<u8>>),
    TraceIds(Arc<Vec<TraceId>>),
    SpanIds(Arc<Vec<SpanId>>),
    ParentSpanIds(Arc<Vec<Option<SpanId>>>),
    TraceIndex(Arc<TraceIndexTable>),
    TraceHll(Arc<crate::cluster::hll::HllSketch>),
    ShreddedAttr(Arc<DecodedAttrColumn>),
    Sa02Dir(Arc<crate::storage::attr_store::Sa02RemoteDir>),
    ProofLeaves(String, Arc<Vec<SegProofLeaf>>),
    AttrAbsent,
}

const COL_CACHE_SHARDS: usize = 16;
/// 256 MiB bounded CLOCK-LRU decoded-column buffer pool (16 MiB per shard, up to 8 MiB single column) —
/// keeps hot high-cardinality columns resident in RAM while bounding memory strictly at petabyte scale!
const COL_CACHE_MAX_BYTES_PER_SHARD: usize = 16 * 1024 * 1024;

struct ColCacheEntry {
    val: CachedCol,
    bytes: usize,
    ref_bit: bool,
}

struct ColCacheShard {
    entries: HashMap<ColCacheKey, ColCacheEntry>,
    clock: VecDeque<ColCacheKey>,
    used_bytes: usize,
}

impl ColCacheShard {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            clock: VecDeque::new(),
            used_bytes: 0,
        }
    }
}

struct ColumnBufferPool {
    shards: Vec<Mutex<ColCacheShard>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl ColumnBufferPool {
    fn new() -> Self {
        let mut shards = Vec::with_capacity(COL_CACHE_SHARDS);
        for _ in 0..COL_CACHE_SHARDS {
            shards.push(Mutex::new(ColCacheShard::new()));
        }
        Self {
            shards,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    #[inline]
    fn get(&self, key: &ColCacheKey) -> Option<CachedCol> {
        let mut shard = self.shards[key.shard_idx()].lock().ok()?;
        if let Some(entry) = shard.entries.get_mut(key) {
            entry.ref_bit = true; // Second-chance CLOCK-LRU hit marker (O(1)!)
            self.hits.fetch_add(1, Ordering::Relaxed);
            Some(entry.val.clone())
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    fn insert(&self, key: ColCacheKey, val: CachedCol, approx_bytes: usize) {
        if approx_bytes > COL_CACHE_MAX_BYTES_PER_SHARD / 2 {
            return; // Oversized single column (>8 MiB) bypasses pool so hot columns aren't thrashed
        }
        let Ok(mut shard) = self.shards[key.shard_idx()].lock() else {
            return;
        };
        if let Some(old) = shard.entries.remove(&key) {
            shard.used_bytes = shard.used_bytes.saturating_sub(old.bytes);
        }
        // True CLOCK-LRU eviction: hot entries (`ref_bit == true`) get a second chance!
        let mut spins = shard.clock.len().saturating_mul(2).max(1);
        while shard.used_bytes.saturating_add(approx_bytes) > COL_CACHE_MAX_BYTES_PER_SHARD
            && spins > 0
        {
            spins -= 1;
            let Some(cand) = shard.clock.pop_front() else {
                shard.used_bytes = 0;
                shard.entries.clear();
                break;
            };
            let keep = if let Some(e) = shard.entries.get_mut(&cand) {
                if e.ref_bit {
                    e.ref_bit = false;
                    true
                } else {
                    false
                }
            } else {
                continue;
            };
            if keep {
                shard.clock.push_back(cand);
            } else if let Some(evicted) = shard.entries.remove(&cand) {
                shard.used_bytes = shard.used_bytes.saturating_sub(evicted.bytes);
            }
        }
        shard.used_bytes = shard.used_bytes.saturating_add(approx_bytes);
        shard.entries.insert(
            key,
            ColCacheEntry {
                val,
                bytes: approx_bytes,
                ref_bit: true,
            },
        );
        shard.clock.push_back(key);
    }
}

static GLOBAL_COL_POOL: OnceLock<ColumnBufferPool> = OnceLock::new();

#[inline]
fn global_column_pool() -> &'static ColumnBufferPool {
    GLOBAL_COL_POOL.get_or_init(ColumnBufferPool::new)
}

/// Return `(hits, misses, used_bytes)` for the global bounded decoded-column buffer pool.
pub fn column_cache_stats() -> (u64, u64, usize) {
    let pool = global_column_pool();
    let used: usize = pool
        .shards
        .iter()
        .filter_map(|s| s.lock().ok().map(|g| g.used_bytes))
        .sum();
    (
        pool.hits.load(Ordering::Relaxed),
        pool.misses.load(Ordering::Relaxed),
        used,
    )
}

/// Column directory offsets inside a `.tseg` file.
#[derive(Debug, Clone)]
struct SegmentFooter {
    section_offsets: BTreeMap<String, (u64, u32)>,
    section_crcs: BTreeMap<String, u32>,
    // Immutable legacy files have no per-section CRCs. Clones share a single
    // pending check. Leave it pending on error so a transient read can retry.
    pending_legacy_crc: Option<Arc<Mutex<Option<u32>>>>,
}

impl SegmentFooter {
    fn metadata_only(
        section_offsets: BTreeMap<String, (u64, u32)>,
        section_crcs: BTreeMap<String, u32>,
        tail: &[u8],
    ) -> Self {
        let pending_legacy_crc = (!section_offsets.contains_key("section_crcs")).then(|| {
            let expected = tail
                .get(12..16)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map(u32::from_le_bytes);
            Arc::new(Mutex::new(expected))
        });
        Self {
            section_offsets,
            section_crcs,
            pending_legacy_crc,
        }
    }
}

type RemoteFallback = Arc<RwLock<Option<(String, Arc<dyn ObjectStore>)>>>;

/// 128-bit collision-resistant hash for distinct string cardinality tracking in `/metrics` and `stats()`.
#[inline]
pub fn stats_str_hash128(s: &str) -> [u8; 16] {
    let h = crate::crypto::blake3::hash(s.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

/// Cached exact distinct trace/user/conversation IDs for one `.tseg` segment at a given `.tdv`
/// deletion count. Populated at flush time and before cold-tier transition so
/// `/metrics`, `/api/v1/stats`, and SQL `STATS` never decode columns under `DbInner::read()` and
/// remain exact above 16 segments and across cold remote segments.
#[derive(Debug, Clone)]
pub struct SegmentCardinalitySummary {
    pub deleted_count: u64,
    pub trace_ids: Vec<TraceId>,
    pub user_hashes: Vec<[u8; 16]>,
    pub conversation_hashes: Vec<[u8; 16]>,
}

/// Handle to an immutable `.tseg` columnar segment — either local hot NVMe OR cold remote
/// ObjectStore-backed (queried transparently via byte-range GETs like ClickHouse SharedMergeTree!).
#[derive(Clone)]
pub struct ColumnarSegment {
    pub path: PathBuf,
    pub zonemap: SegmentZoneMap,
    legacy_users: LegacyUserIndex,
    pub file_size_bytes: u64,
    footer: SegmentFooter,
    /// When offloaded to cold S3/ObjectStore, holds the remote object key & store handle for byte-range column reads.
    pub remote_key: Option<String>,
    remote_store: Option<Arc<dyn ObjectStore>>,
    /// Live remote fallback updated before unlinking a local segment during cold-tier transition,
    /// so concurrent lock-free readers holding an existing `Arc<ColumnarSegment>` never hit ENOENT!
    remote_fallback: RemoteFallback,
    /// Zero-copy read-only `mmap` of the local `.tseg` file (eliminates per-block `open`/`seek`/`read` syscalls!).
    mmap: Option<Arc<crate::storage::kernel_io::MmapRegion>>,
    drop_guard: Arc<SegmentDropGuard>,
    key_ring: Option<KeyRing>,
    /// Optional local row mask loaded from `<seg_path>.tdv`. The engine first scans
    /// candidate segments under its exclusive write lock to identify rows to mask.
    pub deletion_vec: Option<Arc<DeletionVector>>,
    /// Monotonic in-memory revision incremented on non-LWW `.tdv` mutations (explicit
    /// SQL/GDPR deletes, range deletes, reloads) so off-lock compactors abort and retry
    /// for those deletes while carrying forward concurrent LWW supersession `.tdv` deltas.
    non_lww_tdv_revision: u64,
    /// Optional Row-ID-aligned FST + 128-row Block-Bitpacked Inverted Index loaded from `.tidx`
    /// (`None` for legacy `.tseg` segments without a `.tidx` sidecar or AEAD-encrypted segments).
    pub fst_index: Option<Arc<SegmentFstIndex>>,
    /// Lazily-cached `SA02` shredded attribute catalog (`key -> AttrZoneMap`, ~1-2 KiB/segment)
    /// so high-cardinality scalar numeric/boolean subcolumns are distinguished in O(1) from
    /// non-scalar nested objects/arrays or FastCDC-offloaded attribute blobs!
    attr_catalog_cache:
        Arc<std::sync::OnceLock<BTreeMap<String, crate::storage::attr_store::AttrZoneMap>>>,
    /// Pre-loaded `SA02` sub-column directory (coalesced alongside `zonemap` on remote open so
    /// Cold S3/GCS attribute queries take ZERO `128 KiB` directory prefix HTTP RTTs!).
    sa02_dir: Option<Arc<crate::storage::attr_store::Sa02RemoteDir>>,
    /// Lazily-cached (and boot-coalesced on remote S3/GCS!) `8,192`-row primary-key sparse `GranuleMark`s.
    granule_marks_cache: Arc<std::sync::OnceLock<Option<Arc<Vec<GranuleMark>>>>>,
    /// Cached exact distinct `(trace_id, user_id, conversation_id)` summary keyed by `.tdv`
    /// deleted row count so `/metrics` and `stats()` stay O(1)-I/O at >16 segments and cold tier.
    cardinality_cache: Arc<RwLock<Option<Arc<SegmentCardinalitySummary>>>>,
}

impl std::fmt::Debug for ColumnarSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColumnarSegment")
            .field("path", &self.path)
            .field("segment_id", &self.zonemap.segment_id)
            .field("row_count", &self.zonemap.row_count)
            .field("deleted_rows", &self.deleted_row_count())
            .field("has_fst_index", &self.fst_index.is_some())
            .field("file_size_bytes", &self.file_size_bytes)
            .field("remote_key", &self.remote_key)
            .finish()
    }
}

impl ColumnarSegment {
    fn new_drop_guard(path: &Path) -> Arc<SegmentDropGuard> {
        Arc::new(SegmentDropGuard::acquire(path))
    }

    fn new_drop_guard_clearing_retired(path: &Path) -> Arc<SegmentDropGuard> {
        Arc::new(SegmentDropGuard::acquire_clearing_retired(path))
    }

    pub(crate) fn non_lww_tdv_revision(&self) -> u64 {
        self.non_lww_tdv_revision
    }

    pub(crate) fn mark_unlink_on_drop(&self) {
        self.drop_guard.mark_retired();
    }

    pub(crate) fn has_remote_store(&self) -> bool {
        self.remote_store.is_some()
    }

    pub(crate) fn remote_handle(&self) -> Option<(String, Arc<dyn ObjectStore>)> {
        self.remote_key.clone().zip(self.remote_store.clone())
    }

    pub(crate) fn set_remote_fallback(&self, key: String, store: Arc<dyn ObjectStore>) {
        if let Ok(mut guard) = self.remote_fallback.write() {
            *guard = Some((key, store));
        }
    }

    /// Returns `true` if this segment currently holds an active OS `mmap` mapping.
    #[inline]
    pub fn is_mmapped(&self) -> bool {
        self.mmap.is_some()
    }

    /// Release this segment's OS `mmap` mapping immediately (subsequent reads transparently use
    /// zero-mmap `pread` against `self.path` with zero data loss!).
    pub fn drop_mmap(&mut self) {
        self.mmap = None;
    }

    /// Write a sorted slice of spans into a new immutable `.tseg` file on disk.
    pub fn write(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
    ) -> Result<Self> {
        Self::write_with_keyring(dir, segment_id, min_lsn, max_lsn, spans_in, None)
    }

    /// Write a sorted slice of spans into a `.tseg` file with optional single-key AEAD encryption.
    pub fn write_with_encryption(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::write_with_keyring(
            dir,
            segment_id,
            min_lsn,
            max_lsn,
            spans_in,
            KeyRing::from_optional_key(encryption_key),
        )
    }

    /// Write a sorted slice of spans into a `.tseg` file with row-group chunking (`ROW_GROUP_ROWS`)
    /// and optional multi-key `KeyRing` AEAD encryption!
    pub fn write_with_keyring(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        Self::write_with_keyring_and_merkle(dir, segment_id, min_lsn, max_lsn, spans_in, key_ring, None)
    }

    /// Write a `.tseg` file with optional `MerkleDagStore` access so Merkle-offloaded unparsed
    /// payloads (`output_text`, `input_messages`, `tool_args`, `tool_result`) are trigram-indexed
    /// into `SegmentZoneMap.payload_trigram_bloom` for O(1) segment skipping!
    pub fn write_with_keyring_and_merkle(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
        key_ring: Option<KeyRing>,
        merkle: Option<&crate::storage::merkle_dag::MerkleDagStore>,
    ) -> Result<Self> {
        let rh = merkle.map(|m| m.read_handle());
        Self::write_with_segment_options(
            dir,
            segment_id,
            spans_in,
            SegmentWriteOptions {
                min_lsn,
                max_lsn,
                key_ring,
                merkle_handle: rh.as_ref(),
                allow_mmap: true,
                build_fst: true,
                profile: CompressionProfile::Balanced,
                replaces_segment_id: None,
            },
        )
    }

    /// Write a `.tseg` columnar segment configured via a typed [`SegmentWriteOptions`] bundle.
    pub fn write_with_segment_options(
        dir: &Path,
        segment_id: u64,
        spans_in: &[Span],
        opts: SegmentWriteOptions<'_>,
    ) -> Result<Self> {
        Self::write_with_options_handle_ext(dir, segment_id, spans_in, opts, false)
    }

    /// Write a `.tseg` columnar segment with explicit control over whether intra-trace row
    /// sorting uses pure `start_ns` order (`start_order_only = true`) or preserves input copy
    /// order among repeated [`Span::lww_key`] rows (`start_order_only = false`).
    pub(crate) fn write_with_segment_options_order(
        dir: &Path,
        segment_id: u64,
        spans_in: &[Span],
        opts: SegmentWriteOptions<'_>,
        start_order_only: bool,
    ) -> Result<Self> {
        Self::write_with_options_handle_ext(dir, segment_id, spans_in, opts, start_order_only)
    }

    /// Write a `.tseg` file with explicit control over whether the resulting segment maps itself
    /// via `mmap` (`allow_mmap = false` enforces bounded `max_mmap_segments` with zero `mmap` syscalls!).
    #[allow(clippy::too_many_arguments)]
    pub fn write_with_options(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
        key_ring: Option<KeyRing>,
        merkle: Option<&crate::storage::merkle_dag::MerkleDagStore>,
        allow_mmap: bool,
    ) -> Result<Self> {
        let rh = merkle.map(|m| m.read_handle());
        Self::write_with_segment_options(
            dir,
            segment_id,
            spans_in,
            SegmentWriteOptions {
                min_lsn,
                max_lsn,
                key_ring,
                merkle_handle: rh.as_ref(),
                allow_mmap,
                build_fst: true,
                profile: CompressionProfile::Balanced,
                replaces_segment_id: None,
            },
        )
    }

    /// Write a `.tseg` columnar segment directly without building a `.tidx` full-text sidecar
    /// (for high-throughput analytical bulk loads that rely on `.tseg` ZoneMaps, Bloom filters,
    /// shredded subcolumns, and HLL sketches; `.tidx` can be built later via `rebuild-fst`).
    pub fn write_without_fst(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
    ) -> Result<Self> {
        Self::write_with_options_handle_ext(
            dir,
            segment_id,
            spans_in,
            SegmentWriteOptions {
                min_lsn,
                max_lsn,
                key_ring: None,
                merkle_handle: None,
                allow_mmap: false,
                build_fst: false,
                profile: CompressionProfile::Fast,
                replaces_segment_id: None,
            },
            false,
        )
    }

    /// Write a `.tseg` columnar segment honoring an explicit [`CompressionProfile`] (`Fast`,
    /// `Balanced`, or `MaxRatio`, enabling `ZDF3` trained Zstd dictionary tiled string blocks on
    /// high-cardinality strings and ALP/Chimp128 float encoding under `Balanced`/`MaxRatio`).
    pub fn write_with_profile(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
        key_ring: Option<KeyRing>,
        profile: CompressionProfile,
    ) -> Result<Self> {
        Self::write_with_options_handle_ext(
            dir,
            segment_id,
            spans_in,
            SegmentWriteOptions {
                min_lsn,
                max_lsn,
                key_ring,
                merkle_handle: None,
                allow_mmap: true,
                build_fst: true,
                profile,
                replaces_segment_id: None,
            },
            false,
        )
    }

    /// Lock-free segment writer taking an optional `MerkleReadHandle` (used by background
    /// immutable memtable flushes so writers NEVER stall during `.tseg` + `.tidx` creation!).
    #[allow(clippy::too_many_arguments)]
    pub fn write_with_options_handle(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
        key_ring: Option<KeyRing>,
        merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
        allow_mmap: bool,
    ) -> Result<Self> {
        Self::write_with_segment_options(
            dir,
            segment_id,
            spans_in,
            SegmentWriteOptions {
                min_lsn,
                max_lsn,
                key_ring,
                merkle_handle,
                allow_mmap,
                build_fst: true,
                profile: CompressionProfile::Balanced,
                replaces_segment_id: None,
            },
        )
    }

    /// Write `spans_in` into one or more segments whose `.tidx` sidecars each stay within the
    /// shared [`crate::storage::fst_index::max_tidx_file_bytes`] reader/writer cap. When a chunk's
    /// `.tidx` exceeds the cap, recursively splits the chunk in half while slots remain; if a
    /// single span alone exceeds the cap (or no extra slot is available), writes the segment
    /// without a `.tidx` sidecar so readers can always open it cleanly.
    pub(crate) fn write_bounded_segments<F>(
        dir: &Path,
        spans_in: &[Span],
        opts: BoundedSegmentWriteOptions<'_>,
        alloc_slot: F,
    ) -> Result<Vec<Self>>
    where
        F: FnMut() -> Result<Option<(u64, bool)>>,
    {
        Self::write_bounded_segments_returning_order(dir, spans_in, opts, alloc_slot)
            .map(|pairs| pairs.into_iter().map(|(seg, _)| seg).collect())
    }

    /// Like [`Self::write_bounded_segments`], also returning for each emitted segment the
    /// index vector `order` mapping each physical output row back to its index in `spans_in`.
    pub(crate) fn write_bounded_segments_returning_order<F>(
        dir: &Path,
        spans_in: &[Span],
        opts: BoundedSegmentWriteOptions<'_>,
        mut alloc_slot: F,
    ) -> Result<Vec<(Self, Vec<usize>)>>
    where
        F: FnMut() -> Result<Option<(u64, bool)>>,
    {
        fn write_rec(
            dir: &Path,
            spans: &[Span],
            base_offset: usize,
            opts: &BoundedSegmentWriteOptions<'_>,
            alloc_slot: &mut dyn FnMut() -> Result<Option<(u64, bool)>>,
            out: &mut Vec<(ColumnarSegment, Vec<usize>)>,
        ) -> Result<()> {
            if spans.is_empty() {
                return Ok(());
            }
            let Some((seg_id, allow_mmap)) = alloc_slot()? else {
                return Err(DbError::Storage(
                    "segment ID reservation exhausted during bounded write".into(),
                ));
            };
            match ColumnarSegment::write_with_options_handle_returning_order(
                dir,
                seg_id,
                spans,
                SegmentWriteOptions {
                    min_lsn: opts.min_lsn,
                    max_lsn: opts.max_lsn,
                    key_ring: opts.key_ring.clone(),
                    merkle_handle: opts.merkle_handle,
                    allow_mmap,
                    build_fst: true,
                    profile: opts.profile,
                    replaces_segment_id: opts.replaces_segment_id,
                },
            ) {
                Ok((seg, mut order)) => {
                    for idx in &mut order {
                        *idx += base_offset;
                    }
                    out.push((seg, order));
                    Ok(())
                }
                Err(e) if crate::storage::fst_index::is_tidx_cap_exceeded(&e) => {
                    if spans.len() > 1 {
                        let mid = spans.len() / 2;
                        let (left, right) = spans.split_at(mid);
                        // The failed write already unlinked its `.tseg` and `.tidx`, so `seg_id`
                        // can be reused for the left split without consuming an extra ID.
                        let mut reused = Some((seg_id, allow_mmap));
                        let mut next_slot = || -> Result<Option<(u64, bool)>> {
                            if let Some(slot) = reused.take() {
                                Ok(Some(slot))
                            } else {
                                alloc_slot()
                            }
                        };
                        let before_len = out.len();
                        let split_res =
                            write_rec(dir, left, base_offset, opts, &mut next_slot, out).and_then(
                                |()| {
                                    write_rec(
                                        dir,
                                        right,
                                        base_offset + mid,
                                        opts,
                                        &mut next_slot,
                                        out,
                                    )
                                },
                            );
                        match split_res {
                            Ok(()) => Ok(()),
                            Err(split_err) => {
                                for (seg, _) in out.drain(before_len..) {
                                    seg.mark_unlink_on_drop();
                                }
                                // If slot reservation was exhausted, fall back to a no-FST segment
                                // using the original slot so compaction still completes safely.
                                if split_err.to_string().contains("reservation exhausted") {
                                    let (seg, mut order) =
                                        ColumnarSegment::write_with_options_handle_ext_with_order(
                                            dir,
                                            seg_id,
                                            spans,
                                            SegmentWriteOptions {
                                                min_lsn: opts.min_lsn,
                                                max_lsn: opts.max_lsn,
                                                key_ring: opts.key_ring.clone(),
                                                merkle_handle: opts.merkle_handle,
                                                allow_mmap,
                                                build_fst: false,
                                                profile: opts.profile,
                                                replaces_segment_id: opts.replaces_segment_id,
                                            },
                                            false,
                                        )?;
                                    for idx in &mut order {
                                        *idx += base_offset;
                                    }
                                    out.push((seg, order));
                                    Ok(())
                                } else {
                                    Err(split_err)
                                }
                            }
                        }
                    } else {
                        let (seg, mut order) =
                            ColumnarSegment::write_with_options_handle_ext_with_order(
                                dir,
                                seg_id,
                                spans,
                                SegmentWriteOptions {
                                    min_lsn: opts.min_lsn,
                                    max_lsn: opts.max_lsn,
                                    key_ring: opts.key_ring.clone(),
                                    merkle_handle: opts.merkle_handle,
                                    allow_mmap,
                                    build_fst: false,
                                    profile: opts.profile,
                                    replaces_segment_id: opts.replaces_segment_id,
                                },
                                false,
                            )?;
                        for idx in &mut order {
                            *idx += base_offset;
                        }
                        out.push((seg, order));
                        Ok(())
                    }
                }
                Err(e) => Err(e),
            }
        }

        let mut out = Vec::new();
        if let Err(e) = write_rec(dir, spans_in, 0, &opts, &mut alloc_slot, &mut out) {
            for (seg, _) in out {
                seg.mark_unlink_on_drop();
            }
            return Err(e);
        }
        Ok(out)
    }

    /// Lock-free segment writer that also returns `order`, where `order[out_row]` is the
    /// index in `spans_in` written at physical row `out_row` of the resulting `.tseg`.
    /// Honors an explicit [`CompressionProfile`] like [`Self::write_with_options_handle_profile`].
    pub(crate) fn write_with_options_handle_returning_order(
        dir: &Path,
        segment_id: u64,
        spans_in: &[Span],
        opts: SegmentWriteOptions<'_>,
    ) -> Result<(Self, Vec<usize>)> {
        Self::write_with_options_handle_ext_with_order(dir, segment_id, spans_in, opts, false)
    }

    /// Lock-free segment writer with explicit [`CompressionProfile`] control.
    #[allow(clippy::too_many_arguments)]
    pub fn write_with_options_handle_profile(
        dir: &Path,
        segment_id: u64,
        min_lsn: u64,
        max_lsn: u64,
        spans_in: &[Span],
        key_ring: Option<KeyRing>,
        merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
        allow_mmap: bool,
        profile: CompressionProfile,
    ) -> Result<Self> {
        Self::write_with_segment_options(
            dir,
            segment_id,
            spans_in,
            SegmentWriteOptions {
                min_lsn,
                max_lsn,
                key_ring,
                merkle_handle,
                allow_mmap,
                build_fst: true,
                profile,
                replaces_segment_id: None,
            },
        )
    }

    fn write_with_options_handle_ext(
        dir: &Path,
        segment_id: u64,
        spans_in: &[Span],
        opts: SegmentWriteOptions<'_>,
        start_order_only: bool,
    ) -> Result<Self> {
        Self::write_with_options_handle_ext_with_order(
            dir,
            segment_id,
            spans_in,
            opts,
            start_order_only,
        )
        .map(|(seg, _)| seg)
    }

    fn write_with_options_handle_ext_with_order(
        dir: &Path,
        segment_id: u64,
        spans_in: &[Span],
        opts: SegmentWriteOptions<'_>,
        start_order_only: bool,
    ) -> Result<(Self, Vec<usize>)> {
        let SegmentWriteOptions {
            min_lsn,
            max_lsn,
            key_ring,
            merkle_handle,
            allow_mmap,
            build_fst,
            profile,
            replaces_segment_id,
        } = opts;
        if spans_in.is_empty() {
            return Err(DbError::InvalidArgument("cannot write empty segment".into()));
        }
        // Sort physically by 4-level tenant hierarchy
        // `(project_id, org_id, workspace_id, customer_id, trace_id, start_ns, span_id)`:
        // - Assigns each trace a single primary tenant tuple so EVERY span of a trace stays 100%
        //   contiguous even if individual spans have mixed tags
        // - Makes `project_id`, `org_id`, `workspace_id`, `customer_id` 99.99% RLE (`DictStrRle`)
        //   and clusters multi-tenant traces contiguously in granules & row groups!
        fn tenant_tuple(s: &Span) -> (&str, &str, &str, &str) {
            let get = |k: &str| {
                s.attributes
                    .get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
            };
            let proj = get("project_id");
            let org = get("org_id");
            let ws = get("workspace_id");
            let cust = get("customer_id");
            let primary = if !proj.is_empty() {
                proj
            } else if !org.is_empty() {
                org
            } else {
                ws
            };
            (primary, org, ws, cust)
        }
        let mut trace_tenant: HashMap<TraceId, (&str, &str, &str, &str)> =
            HashMap::with_capacity(spans_in.len() / 4 + 1);
        for s in spans_in {
            let tt = tenant_tuple(s);
            trace_tenant
                .entry(s.trace_id)
                .and_modify(|cur| {
                    if cur.0.is_empty() && !tt.0.is_empty() {
                        cur.0 = tt.0;
                    }
                    if cur.1.is_empty() && !tt.1.is_empty() {
                        cur.1 = tt.1;
                    }
                    if cur.2.is_empty() && !tt.2.is_empty() {
                        cur.2 = tt.2;
                    }
                    if cur.3.is_empty() && !tt.3.is_empty() {
                        cur.3 = tt.3;
                    }
                })
                .or_insert(tt);
        }
        let mut order: Vec<usize> = (0..spans_in.len()).collect();
        order.sort_by(|&ia, &ib| {
            let a = &spans_in[ia];
            let b = &spans_in[ib];
            let ta = trace_tenant
                .get(&a.trace_id)
                .copied()
                .unwrap_or(("", "", "", ""));
            let tb = trace_tenant
                .get(&b.trace_id)
                .copied()
                .unwrap_or(("", "", "", ""));
            ta.cmp(&tb)
                .then_with(|| a.trace_id.cmp(&b.trace_id))
                .then_with(|| a.start_ns.cmp(&b.start_ns))
                .then_with(|| a.span_id.cmp(&b.span_id))
        });
        if !start_order_only {
            let mut dup_pairs: HashSet<(TraceId, SpanId)> = HashSet::new();
            let mut cur_trace: Option<TraceId> = None;
            let mut cur_spans: HashSet<SpanId> = HashSet::new();
            for &idx in &order {
                let s = &spans_in[idx];
                if s.span_id.is_zero() {
                    continue;
                }
                if cur_trace != Some(s.trace_id) {
                    cur_trace = Some(s.trace_id);
                    cur_spans.clear();
                    cur_spans.insert(s.span_id);
                } else if !cur_spans.insert(s.span_id) {
                    dup_pairs.insert((s.trace_id, s.span_id));
                }
            }
            if !dup_pairs.is_empty() {
                let mut max_start_by_key: HashMap<crate::model::span::SpanLwwKey, u64> =
                    HashMap::with_capacity(dup_pairs.len() * 2);
                let mut eff_start: Vec<u64> = Vec::with_capacity(spans_in.len());
                let mut any_adjusted = false;
                for s in spans_in {
                    if s.span_id.is_zero() || !dup_pairs.contains(&(s.trace_id, s.span_id)) {
                        eff_start.push(s.start_ns);
                    } else {
                        let best = max_start_by_key
                            .entry(s.lww_key())
                            .and_modify(|m| *m = (*m).max(s.start_ns))
                            .or_insert(s.start_ns);
                        if *best != s.start_ns {
                            any_adjusted = true;
                        }
                        eff_start.push(*best);
                    }
                }
                if any_adjusted {
                    order.sort_by(|&ia, &ib| {
                        let a = &spans_in[ia];
                        let b = &spans_in[ib];
                        let ta = trace_tenant
                            .get(&a.trace_id)
                            .copied()
                            .unwrap_or(("", "", "", ""));
                        let tb = trace_tenant
                            .get(&b.trace_id)
                            .copied()
                            .unwrap_or(("", "", "", ""));
                        ta.cmp(&tb)
                            .then_with(|| a.trace_id.cmp(&b.trace_id))
                            .then_with(|| eff_start[ia].cmp(&eff_start[ib]))
                            .then_with(|| a.span_id.cmp(&b.span_id))
                            .then_with(|| ia.cmp(&ib))
                    });
                }
            }
        }
        let sorted: Vec<&Span> = order.iter().map(|&i| &spans_in[i]).collect();

        let n = sorted.len();
        // Adaptive Bloom sizing: collect unique keys FIRST so low-cardinality columns (`tools`,
        // `experiments`, `projects`, `users`, `conversations`, `traces`) NEVER waste 160 KB × 6
        // of RAM per segment (shrinks `SegmentZoneMap` 8×–15× at petabyte scale!).
        let mut span_bloom = BloomFilter::with_capacity(n.max(16), 10);
        let mut unique_users_bloom: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(64);
        let mut unique_convs_bloom: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(64);
        let mut unique_projects_bloom: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(16);

        let mut min_start = u64::MAX;
        let mut max_start = 0u64;
        let mut min_dur = u64::MAX;
        let mut max_dur = 0u64;
        let mut min_cost = f64::INFINITY;
        let mut max_cost = f64::NEG_INFINITY;
        let mut min_in = u64::MAX;
        let mut max_in = 0u64;
        let mut min_out = u64::MAX;
        let mut max_out = 0u64;

        let mut models_set = BTreeSet::new();
        let mut providers_set = BTreeSet::new();
        let mut agents_set = BTreeSet::new();
        let mut tools_set = BTreeSet::new();
        let mut exps_set = BTreeSet::new();
        let mut kinds_set = BTreeSet::new();
        let mut statuses_set = BTreeSet::new();

        // Columnar vectors
        let mut col_trace_ids: Vec<u8> = Vec::with_capacity(n * 16);
        let mut col_span_ids: Vec<u8> = Vec::with_capacity(n * 8);
        let mut col_parent_present: Vec<u8> = vec![0u8; n.div_ceil(8)];
        let mut col_parent_span_ids: Vec<u8> = Vec::with_capacity(n * 8);
        let mut col_names = Vec::with_capacity(n);
        let mut col_users = Vec::with_capacity(n);
        let mut col_convs = Vec::with_capacity(n);
        let mut col_sessions = Vec::with_capacity(n);
        let mut col_gens = Vec::with_capacity(n);
        let mut col_embodiments = Vec::with_capacity(n);
        let mut col_models = Vec::with_capacity(n);
        let mut col_providers = Vec::with_capacity(n);
        let mut col_agents = Vec::with_capacity(n);
        let mut col_tools = Vec::with_capacity(n);
        let mut col_experiments = Vec::with_capacity(n);
        let mut col_kinds = Vec::with_capacity(n);
        let mut col_statuses = Vec::with_capacity(n);
        let mut col_start_ns = Vec::with_capacity(n);
        let mut col_duration_ns = Vec::with_capacity(n);
        let mut col_input_tokens = Vec::with_capacity(n);
        let mut col_output_tokens = Vec::with_capacity(n);
        let mut col_cache_read_tokens = Vec::with_capacity(n);
        let mut col_cost_usd = Vec::with_capacity(n);
        let mut col_step_indices = Vec::with_capacity(n);

        // Build dynamic shredded attribute subcolumns + ClickHouse-style skip indexes in one pass!
        let attr_refs: Vec<&BTreeMap<String, crate::codec::json::JsonValue>> =
            sorted.iter().map(|s| &s.attributes).collect();
        let (shredded_attrs, attr_val_bloom, attr_trigram_bloom, unindexed_attr_val_keys) =
            ShreddedAttrBlock::build_with_skip_indexes(&attr_refs, DEFAULT_MAX_DYNAMIC_PATHS);
        // Probe the key bloom at most once per segment, only on the first anonymous row
        // with attributes. Truncation drops the value bloom, so don't trust negatives then.
        let mut check_legacy_users = None;
        let mut legacy_ids = Vec::new();

        // Deduplicated core-column trigram skip index (`user_id`, `name`, `model`, `provider`,
        // `agent_name`, `tool_name`, `conversation_id`, `session_id`) for O(1) `LIKE`/`ILIKE` pruning.
        let mut core_unique_strs: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(256);
        // Unparsed payload trigram skip index (`status_message`, `output_text`, `tool_args`,
        // `tool_result`, latest `input_messages`) for O(1) unparsed text pruning at 100M+ spans!
        let mut payload_tris: std::collections::HashSet<[u8; 3]> =
            std::collections::HashSet::with_capacity(1024);
        let mut payload_trigram_ok = true;
        let mut has_any_payload_text = false;

        // Trace index (trace_id -> (start_row, count))
        let mut trace_row_ranges: BTreeMap<TraceId, (u32, u32)> = BTreeMap::new();
        // Because `sorted` groups all rows of each `trace_id` contiguously, tracking seen
        // `span_id`s for the current `trace_id` detects intra-segment duplicates in O(n) time
        // and O(spans-per-trace) memory.
        let mut may_have_duplicate_span_ids = false;
        let mut cur_dup_trace: Option<TraceId> = None;
        let mut cur_dup_spans: HashSet<SpanId> = HashSet::new();

        for (idx, s) in sorted.iter().enumerate() {
            if !may_have_duplicate_span_ids {
                if cur_dup_trace != Some(s.trace_id) {
                    cur_dup_trace = Some(s.trace_id);
                    cur_dup_spans.clear();
                    cur_dup_spans.insert(s.span_id);
                } else if !cur_dup_spans.insert(s.span_id) {
                    may_have_duplicate_span_ids = true;
                }
            }
            span_bloom.insert(&s.span_id.0);
            for field in [
                s.name.as_str(),
                s.user_id.as_str(),
                s.conversation_id.as_str(),
                s.session_id.as_str(),
                s.model.as_str(),
                s.provider.as_str(),
                s.agent_name.as_str(),
                s.tool_name.as_str(),
            ] {
                if field.len() >= 3 || (!field.is_empty() && !field.is_ascii()) {
                    core_unique_strs.insert(field);
                }
            }
            if payload_trigram_ok {
                let mut add_payload_str = |ptxt: &str| -> bool {
                    if !ptxt.is_empty() {
                        has_any_payload_text = true;
                    }
                    if ptxt.is_ascii() {
                        if ptxt.len() >= 3 {
                            for win in ptxt.as_bytes().windows(3) {
                                if payload_tris.len() >= 32_768 {
                                    return false;
                                }
                                payload_tris.insert([
                                    win[0].to_ascii_lowercase(),
                                    win[1].to_ascii_lowercase(),
                                    win[2].to_ascii_lowercase(),
                                ]);
                            }
                        }
                    } else {
                        let lower = ptxt.to_lowercase();
                        if lower.len() >= 3 {
                            for win in lower.as_bytes().windows(3) {
                                if payload_tris.len() >= 32_768 {
                                    return false;
                                }
                                payload_tris.insert([win[0], win[1], win[2]]);
                            }
                        }
                    }
                    true
                };
                if !add_payload_str(&s.status_message) {
                    payload_trigram_ok = false;
                }
                if payload_trigram_ok {
                    if !s.output_text.is_empty() {
                        payload_trigram_ok = add_payload_str(&s.output_text);
                    } else if s.output_blob_ref.is_some() {
                        // Offloaded Merkle payloads are already indexed by per-segment `.tidx` FST!
                        // Avoid decompressing random 4 MiB solid blocks in `trace_id` order here.
                        payload_trigram_ok = false;
                    }
                }
                if payload_trigram_ok {
                    if !s.tool_args.is_empty() {
                        payload_trigram_ok = add_payload_str(&s.tool_args);
                    } else if s.tool_args_ref.is_some() {
                        payload_trigram_ok = false;
                    }
                }
                if payload_trigram_ok {
                    if !s.tool_result.is_empty() {
                        payload_trigram_ok = add_payload_str(&s.tool_result);
                    } else if s.tool_result_ref.is_some() {
                        payload_trigram_ok = false;
                    }
                }
                if payload_trigram_ok {
                    if !s.input_messages.is_empty() {
                        for msg in &s.input_messages {
                            // Index the text `input_text` reads: for an explicit empty
                            // `content` next to `parts`, the parts' text.
                            if !add_payload_str(&msg.effective_text()) {
                                payload_trigram_ok = false;
                                break;
                            }
                        }
                    } else if s.context_dag_head.is_some() {
                        payload_trigram_ok = false;
                    }
                }
            }
            if !s.tool_name.is_empty() {
                tools_set.insert(s.tool_name.clone());
            }
            if !s.experiment_id.is_empty() {
                exps_set.insert(s.experiment_id.clone());
            }
            if !s.user_id.is_empty() {
                unique_users_bloom.insert(s.user_id.as_str());
            } else if !s.attributes.is_empty()
                && *check_legacy_users.get_or_insert_with(|| {
                    attr_val_bloom.is_none()
                        || OTLP_USER_ID_KEYS.iter().any(|k| shredded_attrs.key_bloom.may_contain(k.as_bytes()))
                })
                && let SpanIdentity::Integer(id) = purge_identity(s)
            {
                legacy_ids.push(id);
            }
            if !s.conversation_id.is_empty() {
                unique_convs_bloom.insert(s.conversation_id.as_str());
            } else if !s.session_id.is_empty() {
                unique_convs_bloom.insert(s.session_id.as_str());
            }
            for tk in ["project_id", "org_id", "workspace_id"] {
                if let Some(crate::codec::json::JsonValue::String(tv)) = s.attributes.get(tk)
                    && !tv.is_empty()
                {
                    unique_projects_bloom.insert(tv.as_str());
                }
            }
            if !s.model.is_empty() {
                models_set.insert(s.model.clone());
            }
            if !s.provider.is_empty() {
                providers_set.insert(s.provider.clone());
            }
            if !s.agent_name.is_empty() {
                agents_set.insert(s.agent_name.clone());
            }
            kinds_set.insert(s.kind as u8);
            statuses_set.insert(s.status as u8);

            let dur = s.duration_ns();
            min_start = min_start.min(s.start_ns);
            max_start = max_start.max(s.start_ns);
            min_dur = min_dur.min(dur);
            max_dur = max_dur.max(dur);
            if s.cost_usd.is_nan() {
                min_cost = f64::NEG_INFINITY;
                max_cost = f64::INFINITY;
            } else {
                min_cost = min_cost.min(s.cost_usd);
                max_cost = max_cost.max(s.cost_usd);
            }
            min_in = min_in.min(s.input_tokens);
            max_in = max_in.max(s.input_tokens);
            min_out = min_out.min(s.output_tokens);
            max_out = max_out.max(s.output_tokens);

            col_trace_ids.extend_from_slice(&s.trace_id.0);
            col_span_ids.extend_from_slice(&s.span_id.0);
            if let Some(pid) = s.parent_span_id {
                col_parent_present[idx >> 3] |= 1u8 << (idx & 7);
                col_parent_span_ids.extend_from_slice(&pid.0);
            } else {
                col_parent_span_ids.extend_from_slice(&[0u8; 8]);
            }
            col_names.push(s.name.clone());
            col_users.push(s.user_id.clone());
            col_convs.push(if !s.conversation_id.is_empty() {
                s.conversation_id.clone()
            } else {
                s.session_id.clone()
            });
            col_sessions.push(s.session_id.clone());
            col_gens.push(s.generation_id.clone());
            col_embodiments.push(s.embodiment_id.clone());
            col_models.push(s.model.clone());
            col_providers.push(s.provider.clone());
            col_agents.push(s.agent_name.clone());
            col_tools.push(s.tool_name.clone());
            col_experiments.push(s.experiment_id.clone());
            col_kinds.push(s.kind as i64);
            col_statuses.push(s.status as i64);
            col_start_ns.push(s.start_ns);
            col_duration_ns.push(dur);
            col_input_tokens.push(s.input_tokens);
            col_output_tokens.push(s.output_tokens);
            col_cache_read_tokens.push(s.cache_read_tokens);
            col_cost_usd.push(s.cost_usd);
            col_step_indices.push(s.step_index as u64);

            trace_row_ranges
                .entry(s.trace_id)
                .and_modify(|(_, cnt)| *cnt += 1)
                .or_insert((idx as u32, 1));
        }

        // Encode independent compressed row groups (`rg_0`, `rg_1`, ...) + `rg_dir` directory,
        // splitting on BOTH `ROW_GROUP_ROWS` (512) AND `ROW_GROUP_MAX_RAW_BYTES` (1 MiB) and
        // LZ4-compressing row groups in parallel across CPU cores!
        let mut rg_metas: Vec<RowGroupMeta> = Vec::new();
        let mut rg_raw_blocks: Vec<(String, Vec<u8>)> = Vec::new();
        let mut row_cursor = 0usize;
        let mut rg_idx = 0usize;
        while row_cursor < sorted.len() {
            let start_row = row_cursor as u32;
            let mut rg_min_start = u64::MAX;
            let mut rg_max_start = 0u64;
            let mut rg_min_dur = u64::MAX;
            let mut rg_max_dur = 0u64;
            let mut rg_min_cost = f64::INFINITY;
            let mut rg_max_cost = f64::NEG_INFINITY;
            let mut min_trace_id = sorted[row_cursor].trace_id;
            let mut max_trace_id = min_trace_id;
            let mut rg_payload = Vec::new();
            let mut rg_rows = 0usize;

            while row_cursor < sorted.len() && rg_rows < ROW_GROUP_ROWS {
                let s = &sorted[row_cursor];
                let bin = s.encode_bin();
                if rg_rows > 0 && rg_payload.len().saturating_add(bin.len() + 8) > ROW_GROUP_MAX_RAW_BYTES {
                    break;
                }
                if s.trace_id < min_trace_id {
                    min_trace_id = s.trace_id;
                }
                if s.trace_id > max_trace_id {
                    max_trace_id = s.trace_id;
                }
                let dur = s.duration_ns();
                rg_min_start = rg_min_start.min(s.start_ns);
                rg_max_start = rg_max_start.max(s.start_ns);
                rg_min_dur = rg_min_dur.min(dur);
                rg_max_dur = rg_max_dur.max(dur);
                rg_min_cost = rg_min_cost.min(s.cost_usd);
                rg_max_cost = rg_max_cost.max(s.cost_usd);
                varint::encode_u64(bin.len() as u64, &mut rg_payload);
                rg_payload.extend_from_slice(&bin);
                rg_rows += 1;
                row_cursor += 1;
            }

            let mut raw_rg = Vec::with_capacity(rg_payload.len() + 10);
            varint::encode_u64(rg_rows as u64, &mut raw_rg);
            raw_rg.extend_from_slice(&rg_payload);

            rg_metas.push(RowGroupMeta {
                rg_idx: rg_idx as u32,
                start_row,
                row_count: rg_rows as u32,
                min_start_ns: rg_min_start,
                max_start_ns: rg_max_start,
                min_duration_ns: rg_min_dur,
                max_duration_ns: rg_max_dur,
                min_cost_usd: rg_min_cost,
                max_cost_usd: rg_max_cost,
                min_trace_id,
                max_trace_id,
            });
            rg_raw_blocks.push((format!("rg_{rg_idx}"), raw_rg));
            rg_idx += 1;
        }
        let rg_sections: Vec<(String, Vec<u8>)> = if rg_raw_blocks.len() >= 4 {
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .clamp(2, 8)
                .min(rg_raw_blocks.len());
            let chunk_sz = rg_raw_blocks.len().div_ceil(workers);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for ch in rg_raw_blocks.chunks(chunk_sz) {
                    handles.push(scope.spawn(move || {
                        ch.iter()
                            .map(|(name, raw)| {
                                (name.clone(), compress_section_with_profile(raw, profile))
                            })
                            .collect::<Vec<_>>()
                    }));
                }
                let mut out = Vec::with_capacity(rg_raw_blocks.len());
                for h in handles {
                    out.extend(h.join().expect("parallel rg compression worker panicked"));
                }
                out
            })
        } else {
            rg_raw_blocks
                .into_iter()
                .map(|(name, raw)| (name, compress_section_with_profile(&raw, profile)))
                .collect()
        };

        // Build adaptively-sized Split-Block Blooms (exact unique cardinality -> 8×-15× smaller RAM!)
        let mut trace_bloom = BloomFilter::with_capacity(trace_row_ranges.len().max(16), 10);
        for tid in trace_row_ranges.keys() {
            trace_bloom.insert(&tid.0);
        }
        let mut tool_bloom = BloomFilter::with_capacity(tools_set.len().max(16), 10);
        for t in &tools_set {
            tool_bloom.insert(t.as_bytes());
        }
        let mut experiment_bloom = BloomFilter::with_capacity(exps_set.len().max(16), 10);
        for e in &exps_set {
            experiment_bloom.insert(e.as_bytes());
        }
        let mut user_bloom = BloomFilter::with_capacity(unique_users_bloom.len().max(16), 10);
        for u in &unique_users_bloom {
            user_bloom.insert(u.as_bytes());
        }
        let mut conversation_bloom =
            BloomFilter::with_capacity(unique_convs_bloom.len().max(16), 10);
        for c in &unique_convs_bloom {
            conversation_bloom.insert(c.as_bytes());
        }
        let project_bloom = if !unique_projects_bloom.is_empty() {
            let mut pbf = BloomFilter::with_capacity(unique_projects_bloom.len().max(16), 10);
            for p in &unique_projects_bloom {
                pbf.insert(p.as_bytes());
            }
            Some(pbf)
        } else {
            None
        };
        let exact_projects = if !unique_projects_bloom.is_empty()
            && unique_projects_bloom.len() <= 256
        {
            Some(
                unique_projects_bloom
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect::<BTreeSet<String>>(),
            )
        } else {
            None
        };

        let trigram_bloom = if !core_unique_strs.is_empty() {
            let mut tris: std::collections::HashSet<[u8; 3]> =
                std::collections::HashSet::with_capacity(1024);
            let mut fit = true;
            'outer: for s in &core_unique_strs {
                if s.is_ascii() {
                    let b = s.as_bytes();
                    for win in b.windows(3) {
                        if tris.len() >= 65_536 {
                            fit = false;
                            break 'outer;
                        }
                        tris.insert([
                            win[0].to_ascii_lowercase(),
                            win[1].to_ascii_lowercase(),
                            win[2].to_ascii_lowercase(),
                        ]);
                    }
                } else {
                    let lower = s.to_lowercase();
                    for win in lower.as_bytes().windows(3) {
                        if tris.len() >= 65_536 {
                            fit = false;
                            break 'outer;
                        }
                        tris.insert([win[0], win[1], win[2]]);
                    }
                }
            }
            if fit && !tris.is_empty() {
                let mut bf = BloomFilter::with_capacity(tris.len().max(64), 12);
                for tri in &tris {
                    bf.insert(tri);
                }
                Some(bf)
            } else {
                None
            }
        } else {
            None
        };

        let payload_trigram_bloom = if payload_trigram_ok {
            let mut bf = BloomFilter::with_capacity(payload_tris.len().max(64), 12);
            if has_any_payload_text {
                for tri in &payload_tris {
                    bf.insert(tri);
                }
            }
            Some(bf)
        } else {
            None
        };

        // Ingest clears offloaded payloads (`output_text`, `tool_args`, `tool_result`,
        // `input_messages`) from the spans after interning them, but the `.tidx` indexes that
        // Merkle text. Build the `.tidx` image first so the upper-fold flag covers every byte it
        // can prune on; it is persisted after the `.tseg` below.
        let prebuilt_tidx = if build_fst {
            Some(SegmentFstIndex::build_bytes_with_handle_workers_flagged(
                segment_id,
                &sorted,
                merkle_handle,
                0,
            )?)
        } else {
            None
        };
        let has_upper_case_expansion = spans_in.iter().any(span_has_upper_case_expansion)
            || match &prebuilt_tidx {
                Some((_, tidx_upper)) => *tidx_upper,
                // A later `rebuild-fst` would index the offloaded text this writer cannot see.
                None => spans_in.iter().any(span_has_offloaded_text),
            };
        let zonemap = SegmentZoneMap {
            segment_id,
            row_count: n as u32,
            min_lsn,
            max_lsn,
            min_start_ns: min_start,
            max_start_ns: max_start,
            min_duration_ns: min_dur,
            max_duration_ns: max_dur,
            min_cost_usd: min_cost,
            max_cost_usd: max_cost,
            min_input_tokens: min_in,
            max_input_tokens: max_in,
            min_output_tokens: min_out,
            max_output_tokens: max_out,
            models: models_set,
            providers: providers_set,
            agents: agents_set,
            tools: tools_set,
            experiments: exps_set,
            kinds: kinds_set,
            statuses: statuses_set,
            trace_bloom,
            span_bloom,
            tool_bloom,
            experiment_bloom,
            user_bloom,
            conversation_bloom,
            project_bloom,
            exact_projects,
            trigram_bloom,
            attr_val_bloom,
            attr_trigram_bloom,
            unindexed_attr_val_keys,
            payload_trigram_bloom,
            unique_attr_keys: shredded_attrs.total_unique_keys,
            shredded_attr_keys: shredded_attrs.shredded_key_count,
            has_upper_case_expansion,
            unicode_folded_blooms: true,
            payload_bloom_effective_text: true,
            may_have_duplicate_span_ids,
            replaces_segment_id,
        };

        // Encode trace index section + pre-computed O(1) `trace_id_hll` sketch (~6 KiB LZ4) so
        // `SELECT count(), uniq(trace_id) FROM spans` merges 2 sketches in ~50µs instead of
        // decompressing `trace_index` and hashing 25k+ hex strings!
        let mut trace_idx_buf = Vec::with_capacity(trace_row_ranges.len() * 24 + 8);
        varint::encode_u64(trace_row_ranges.len() as u64, &mut trace_idx_buf);
        let mut trace_hll = crate::cluster::hll::HllSketch::new();
        const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
        for (tid, (start_row, count)) in &trace_row_ranges {
            trace_idx_buf.extend_from_slice(&tid.0);
            trace_idx_buf.extend_from_slice(&start_row.to_le_bytes());
            trace_idx_buf.extend_from_slice(&count.to_le_bytes());
            let mut hex = [0u8; 32];
            for i in 0..16 {
                let b = tid.0[i];
                hex[i * 2] = HEX_DIGITS[(b >> 4) as usize];
                hex[i * 2 + 1] = HEX_DIGITS[(b & 0x0f) as usize];
            }
            trace_hll.insert_bytes(&hex);
        }

        let mut col_parent_sec = Vec::with_capacity(col_parent_present.len() + col_parent_span_ids.len());
        col_parent_sec.extend_from_slice(&col_parent_present);
        col_parent_sec.extend_from_slice(&col_parent_span_ids);

        // Build 8,192-row primary-key sparse granule marks (`granule_marks`)!
        let mut granule_marks: Vec<GranuleMark> = Vec::with_capacity(n.div_ceil(GRANULE_ROWS));
        let mut g_start = 0usize;
        while g_start < n {
            let g_end = (g_start + GRANULE_ROWS).min(n);
            let mut g_min_ts = u64::MAX;
            let mut g_max_ts = 0u64;
            let mut g_min_tid = sorted[g_start].trace_id;
            let mut g_max_tid = sorted[g_start].trace_id;
            let first_p = sorted[g_start]
                .attributes
                .get("project_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let mut g_min_p = first_p;
            let mut g_max_p = first_p;
            for sp in &sorted[g_start..g_end] {
                if sp.start_ns < g_min_ts {
                    g_min_ts = sp.start_ns;
                }
                if sp.start_ns > g_max_ts {
                    g_max_ts = sp.start_ns;
                }
                if sp.trace_id.0 < g_min_tid.0 {
                    g_min_tid = sp.trace_id;
                }
                if sp.trace_id.0 > g_max_tid.0 {
                    g_max_tid = sp.trace_id;
                }
                let pk = sp
                    .attributes
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if pk < g_min_p {
                    g_min_p = pk;
                }
                if pk > g_max_p {
                    g_max_p = pk;
                }
            }
            granule_marks.push(GranuleMark {
                first_row: g_start as u32,
                row_count: (g_end - g_start) as u32,
                min_start_ns: g_min_ts,
                max_start_ns: g_max_ts,
                min_trace_id: g_min_tid,
                max_trace_id: g_max_tid,
                min_project: g_min_p.to_string(),
                max_project: g_max_p.to_string(),
            });
            g_start = g_end;
        }

        // Pre-encode `shredded_attrs` and extract its compact `sa02_dir` (~1-3 KiB LZ4) placed
        // IMMEDIATELY after `zonemap` so remote Cold S3/GCS open fetches `zonemap + sa02_dir` in
        // ONE coalesced GET (zero `128 KiB` SA02 prefix RTT at query time!).
        let shredded_encoded = shredded_attrs.encode();
        let sa02_dir_arc: Option<Arc<crate::storage::attr_store::Sa02RemoteDir>> =
            match ShreddedAttrBlock::parse_sa02_remote_dir_from_prefix(
                &shredded_encoded,
                shredded_encoded.len() as u64,
            ) {
                Ok(crate::storage::attr_store::Sa02DirParseResult::Parsed(d)) => Some(Arc::new(d)),
                _ => None,
            };

        let mut sections: Vec<(String, Vec<u8>)> = Vec::with_capacity(32 + rg_sections.len());
        // Length-delimited like the other optional zonemap tags, so older readers skip it.
        let mut zm_bytes = zonemap.encode();
        zm_bytes.push(LEGACY_USER_INDEX_TAG);
        let legacy_users = if legacy_ids.is_empty() {
            write_bytes(&[], &mut zm_bytes);
            LegacyUserIndex::Empty
        } else {
            let mut bloom = BloomFilter::with_capacity(legacy_ids.len(), 12);
            for id in legacy_ids {
                bloom.insert(&id.to_le_bytes());
            }
            write_bytes(&bloom.encode(), &mut zm_bytes);
            LegacyUserIndex::Bloom(Arc::new(bloom))
        };
        sections.push(("zonemap".into(), lz4::compress(&zm_bytes)));
        drop(zm_bytes);
        if let Some(ref dir) = sa02_dir_arc {
            sections.push(("sa02_dir".into(), lz4::compress(&dir.encode())));
        }
        let enc_str = |vals: &[String]| -> Vec<u8> {
            match profile {
                CompressionProfile::Fast => encode_string_column_fast_fsst(vals),
                CompressionProfile::Balanced | CompressionProfile::MaxRatio => {
                    encode_string_column_with_profile(vals, profile)
                }
            }
        };
        sections.extend([
            (
                "granule_marks".into(),
                compress_section_with_profile(&GranuleMark::encode_list(&granule_marks), profile),
            ),
            (
                "trace_index".into(),
                compress_section_with_profile(&trace_idx_buf, profile),
            ),
            ("trace_id_hll".into(), trace_hll.to_bytes()),
            (
                "proof_leaves".into(),
                Self::encode_proof_leaves_section(&sorted, &trace_row_ranges),
            ),
            (
                "col_trace_ids".into(),
                compress_section_with_profile(&col_trace_ids, profile),
            ),
            (
                "col_span_ids".into(),
                compress_section_with_profile(&col_span_ids, profile),
            ),
            (
                "col_parent_span_ids".into(),
                compress_section_with_profile(&col_parent_sec, profile),
            ),
            ("col_name".into(), enc_str(&col_names)),
            ("col_user".into(), enc_str(&col_users)),
            ("col_conv".into(), enc_str(&col_convs)),
            ("col_session".into(), enc_str(&col_sessions)),
            ("col_gen".into(), enc_str(&col_gens)),
            ("col_embodiment".into(), enc_str(&col_embodiments)),
            ("col_model".into(), enc_str(&col_models)),
            ("col_provider".into(), enc_str(&col_providers)),
            ("col_agent".into(), enc_str(&col_agents)),
            ("col_tool".into(), enc_str(&col_tools)),
            ("col_experiment".into(), enc_str(&col_experiments)),
            (
                "col_kind".into(),
                encode_i64_column_with_profile(&col_kinds, profile),
            ),
            (
                "col_status".into(),
                encode_i64_column_with_profile(&col_statuses, profile),
            ),
            (
                "col_start_ns".into(),
                encode_u64_column_with_profile(&col_start_ns, profile),
            ),
            (
                "col_duration_ns".into(),
                encode_u64_column_with_profile(&col_duration_ns, profile),
            ),
            (
                "col_input_tokens".into(),
                encode_u64_column_with_profile(&col_input_tokens, profile),
            ),
            (
                "col_output_tokens".into(),
                encode_u64_column_with_profile(&col_output_tokens, profile),
            ),
            (
                "col_cache_read_tokens".into(),
                encode_u64_column_with_profile(&col_cache_read_tokens, profile),
            ),
            (
                "col_cost_usd".into(),
                encode_f64_column_with_profile(&col_cost_usd, profile),
            ),
            (
                "col_step_index".into(),
                encode_u64_column_with_profile(&col_step_indices, profile),
            ),
            ("shredded_attrs".into(), shredded_encoded),
            (
                "rg_dir".into(),
                compress_section_with_profile(&RowGroupMeta::encode_list(&rg_metas), profile),
            ),
        ]);
        let profile_marker = match profile {
            CompressionProfile::Fast => CODEC_PROFILE_FAST_SECTION,
            CompressionProfile::Balanced => CODEC_PROFILE_BALANCED_SECTION,
            CompressionProfile::MaxRatio => CODEC_PROFILE_MAX_RATIO_SECTION,
        };
        sections.push((profile_marker.into(), vec![1]));
        // A missing value Bloom used to erase the hydration exceptions and
        // could also indicate truncated paths. Only a complete writer may
        // certify a Bloom-less directory, without reading it on remote open.
        if zonemap.attr_val_bloom.is_none() && !shredded_attrs.paths_truncated {
            sections.push(("attr_paths_complete".into(), vec![1]));
        }
        // Prior writers coerced heterogeneous paths to String or Float64.
        // A footer marker lets readers recognize the lossless layout without
        // opening any attribute bodies (including remotely mounted segments).
        if zonemap.unique_attr_keys != 0 {
            sections.push(("typed_attr_values".into(), vec![1]));
        }
        sections.extend(rg_sections);

        let uses_zstd_section = sections.iter().any(|(name, raw_bytes)| {
            let is_framed = name.starts_with("rg_")
                || matches!(
                    name.as_str(),
                    "rg_dir"
                        | "granule_marks"
                        | "trace_index"
                        | "col_trace_ids"
                        | "col_span_ids"
                        | "col_parent_span_ids"
                );
            is_framed && raw_bytes.first().copied() == Some(SECTION_CODEC_ZSTD)
        });
        let seg_version = if uses_zstd_section {
            SEG_VERSION_ZSTD
        } else {
            SEG_VERSION
        };

        fs::create_dir_all(dir)?;
        let final_path = dir.join(format!("seg_{segment_id:08}.tseg"));
        let tmp_path = dir.join(format!("seg_{segment_id:08}.tseg.tmp"));

        let mut file_buf = Vec::new();
        file_buf.extend_from_slice(SEG_MAGIC);
        file_buf.extend_from_slice(&seg_version.to_le_bytes());

        let mut section_offsets = BTreeMap::new();
        let mut section_crcs = BTreeMap::new();
        for (name, raw_bytes) in sections {
            let bytes = if let Some(ref kr) = key_ring {
                let aad = format!("tseg:{segment_id}:{name}");
                kr.encrypt(aad.as_bytes(), &raw_bytes)?
            } else {
                raw_bytes
            };
            let sec_crc = crc32c(&bytes);
            let offset = file_buf.len() as u64;
            let len = u32::try_from(bytes.len()).map_err(|_| {
                DbError::Storage(format!(
                    "columnar section '{name}' exceeds u32::MAX (4 GiB); split into smaller segments"
                ))
            })?;
            file_buf.extend_from_slice(&bytes);
            section_offsets.insert(name.clone(), (offset, len));
            section_crcs.insert(name, sec_crc);
        }
        // Write per-section CRC32C directory (`section_crcs`) so every section read (local mmap,
        // local pread, and cold remote range-GET) enforces hardware CRC32C on decode.
        {
            let raw_scrc = encode_section_crcs(&section_crcs);
            let bytes = if let Some(ref kr) = key_ring {
                let aad = format!("tseg:{segment_id}:section_crcs");
                kr.encrypt(aad.as_bytes(), &raw_scrc)?
            } else {
                raw_scrc
            };
            let offset = file_buf.len() as u64;
            let len = u32::try_from(bytes.len())
                .map_err(|_| DbError::Storage(".tseg section_crcs exceeds u32::MAX".into()))?;
            file_buf.extend_from_slice(&bytes);
            section_offsets.insert("section_crcs".to_string(), (offset, len));
        }

        // Write footer directory
        let footer_offset = file_buf.len() as u64;
        varint::encode_u64(section_offsets.len() as u64, &mut file_buf);
        for (name, (off, len)) in &section_offsets {
            varint::encode_u64(name.len() as u64, &mut file_buf);
            file_buf.extend_from_slice(name.as_bytes());
            file_buf.extend_from_slice(&off.to_le_bytes());
            file_buf.extend_from_slice(&len.to_le_bytes());
        }
        let footer_len = u32::try_from(file_buf.len() as u64 - footer_offset)
            .map_err(|_| DbError::Storage(".tseg footer exceeds u32::MAX".into()))?;
        file_buf.extend_from_slice(&footer_offset.to_le_bytes());
        file_buf.extend_from_slice(&footer_len.to_le_bytes());
        let crc = crc32c(&file_buf);
        file_buf.extend_from_slice(&crc.to_le_bytes());
        file_buf.extend_from_slice(SEG_MAGIC);

        let file_size_bytes = file_buf.len() as u64;
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&file_buf)?;
            f.sync_data()?;
        }
        let drop_guard = Self::new_drop_guard_clearing_retired(&final_path);
        remove_file_ignoring_not_found(&tdv_path_for_segment(&final_path))?;
        remove_file_ignoring_not_found(&staged_tdv_path_for_segment(&final_path))?;
        fs::rename(&tmp_path, &final_path)?;
        crate::storage::kernel_io::sync_dir(dir)?;

        let fst_index = if let Some((tix1_bytes, _)) = prebuilt_tidx {
            let tidx_path = tidx_path_for_segment(&final_path);
            match SegmentFstIndex::save_prebuilt_with_keyring(
                &tidx_path,
                segment_id,
                tix1_bytes,
                key_ring.as_ref(),
            ) {
                Ok(idx) => Some(Arc::new(idx)),
                Err(e) => {
                    let _ = fs::remove_file(&final_path);
                    let _ = fs::remove_file(&tidx_path);
                    return Err(e);
                }
            }
        } else {
            None
        };

        let mmap = if allow_mmap {
            File::open(&final_path).ok().and_then(|f| {
                crate::storage::kernel_io::hint_segment_read(&f);
                // SAFETY: Newly atomically renamed `.tseg` segment files are strictly immutable
                // and guarded from unlink until all readers drop via `DeferredUnlinkGuard`.
                unsafe {
                    crate::storage::kernel_io::MmapRegion::map_file_readonly(
                        &f,
                        file_size_bytes as usize,
                    )
                }
                .ok()
                .map(Arc::new)
            })
        } else {
            None
        };
        let gm_cache = Arc::new(std::sync::OnceLock::new());
        let _ = gm_cache.set(Some(Arc::new(granule_marks)));
        let mut init_traces: std::collections::HashSet<TraceId> =
            std::collections::HashSet::with_capacity(trace_row_ranges.len());
        let mut init_users: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
        let mut init_convs: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
        for s in &sorted {
            init_traces.insert(s.trace_id);
            if !s.user_id.is_empty() {
                init_users.insert(stats_str_hash128(&s.user_id));
            }
            let conv = if !s.conversation_id.is_empty() {
                s.conversation_id.as_str()
            } else {
                s.session_id.as_str()
            };
            if !conv.is_empty() {
                init_convs.insert(stats_str_hash128(conv));
            }
        }
        let init_cardinality = Arc::new(SegmentCardinalitySummary {
            deleted_count: 0,
            trace_ids: init_traces.into_iter().collect(),
            user_hashes: init_users.into_iter().collect(),
            conversation_hashes: init_convs.into_iter().collect(),
        });
        let seg = Self {
            path: final_path,
            zonemap,
            file_size_bytes,
            legacy_users,
            footer: SegmentFooter {
                section_offsets,
                section_crcs,
                pending_legacy_crc: None,
            },
            remote_key: None,
            remote_store: None,
            remote_fallback: Arc::new(RwLock::new(None)),
            mmap,
            drop_guard,
            key_ring,
            deletion_vec: None,
            non_lww_tdv_revision: 0,
            fst_index,
            attr_catalog_cache: Arc::new(std::sync::OnceLock::new()),
            sa02_dir: sa02_dir_arc,
            granule_marks_cache: gm_cache,
            cardinality_cache: Arc::new(RwLock::new(Some(init_cardinality))),
        };
        Ok((seg, order))
    }

    /// Parse footer section directory & zonemap from raw footer + zonemap slices.
    fn parse_footer_sections(
        fslice: &[u8],
        footer_offset: u64,
    ) -> Result<BTreeMap<String, (u64, u32)>> {
        let mut pos = 0;
        let count = varint::decode_u64(fslice, &mut pos)? as usize;
        if count > 8192 {
            return Err(DbError::Corruption("excessive section count in .tseg".into()));
        }
        let mut section_offsets = BTreeMap::new();
        for _ in 0..count {
            let nlen = varint::decode_u64(fslice, &mut pos)? as usize;
            let name_end = pos
                .checked_add(nlen)
                .ok_or_else(|| DbError::Corruption("section name length overflow".into()))?;
            if name_end > fslice.len() {
                return Err(DbError::Corruption("truncated section name in .tseg".into()));
            }
            let name = String::from_utf8(fslice[pos..name_end].to_vec())
                .map_err(|e| DbError::Corruption(e.to_string()))?;
            pos = name_end;
            let off = read_u64_le(fslice, &mut pos)?;
            let len = read_u32_le(fslice, &mut pos)?;
            let sec_end = off
                .checked_add(len as u64)
                .ok_or_else(|| DbError::Corruption("section offset overflow in .tseg".into()))?;
            if off < 8 || sec_end > footer_offset {
                return Err(DbError::Corruption(format!(
                    "invalid .tseg section bounds for '{name}'"
                )));
            }
            if section_offsets.insert(name, (off, len)).is_some() {
                return Err(DbError::Corruption("duplicate .tseg section name".into()));
            }
        }
        if pos != fslice.len() {
            return Err(DbError::Corruption("trailing bytes in .tseg footer".into()));
        }
        Ok(section_offsets)
    }

    /// O(1) Footer-Only Open: seeks directly to 8B header + 20B tail + footer + zonemap
    /// WITHOUT reading the entire segment into RAM (critical for PB-scale fast node startup!).
    pub fn open_footer_only(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_footer_only_with_keyring(path, None)
    }

    pub fn open_footer_only_with_encryption(
        path: impl AsRef<Path>,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_footer_only_with_keyring(path, KeyRing::from_optional_key(encryption_key))
    }

    pub fn open_footer_only_with_keyring(
        path: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        Self::open_footer_only_with_options(path, key_ring, true)
    }

    /// O(1) Footer-Only Open with explicit `allow_mmap` toggle so opening 100k+ segments NEVER
    /// exhausts `vm.max_map_count` (excess segments stay unmapped and read via `pread`!).
    pub fn open_footer_only_with_options(
        path: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        allow_mmap: bool,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut f = File::open(&path)?;
        let file_len = f.metadata()?.len();
        if file_len < 28 {
            return Err(DbError::Corruption(format!("truncated .tseg file {:?}", path)));
        }
        let mut head = [0u8; 8];
        f.read_exact(&mut head)?;
        if &head[0..4] != SEG_MAGIC {
            return Err(DbError::Corruption(format!("invalid .tseg magic in {:?}", path)));
        }
        let ver = le_u32(&head[4..8])?;
        if ver != SEG_VERSION && ver != SEG_VERSION_ZSTD {
            return Err(DbError::Corruption(format!("unsupported .tseg version {ver}")));
        }
        let mut tail = [0u8; 20];
        f.seek(SeekFrom::End(-20))?;
        f.read_exact(&mut tail)?;
        if &tail[16..20] != SEG_MAGIC {
            return Err(DbError::Corruption(format!("invalid .tseg trailing magic in {:?}", path)));
        }
        let footer_offset = le_u64(&tail[0..8])?;
        let footer_len = le_u32(&tail[8..12])? as u64;
        if footer_len == 0 || footer_offset.saturating_add(footer_len) > file_len - 20 {
            return Err(DbError::Corruption("invalid .tseg footer bounds".into()));
        }
        let mut fbuf = vec![0u8; footer_len as usize];
        f.seek(SeekFrom::Start(footer_offset))?;
        f.read_exact(&mut fbuf)?;
        let section_offsets = Self::parse_footer_sections(&fbuf, footer_offset)?;

        let (zm_off, zm_len) = *section_offsets
            .get("zonemap")
            .ok_or_else(|| DbError::Corruption("missing zonemap section".into()))?;
        let mut zbuf = vec![0u8; zm_len as usize];
        f.seek(SeekFrom::Start(zm_off))?;
        f.read_exact(&mut zbuf)?;

        let section_crcs = if let Some(&(sc_off, sc_len)) = section_offsets.get("section_crcs") {
            let mut sc_buf = vec![0u8; sc_len as usize];
            f.seek(SeekFrom::Start(sc_off))?;
            f.read_exact(&mut sc_buf)?;
            let sc_plain =
                maybe_decrypt_section(&path, None, "section_crcs", &sc_buf, key_ring.as_ref())?;
            let crcs = decode_checked_section_crcs(&sc_plain, &section_offsets)?;
            verify_section_crc_in_map(&crcs, &path, "zonemap", &zbuf)?;
            crcs
        } else {
            // Legacy .tseg without `section_crcs`: keep open metadata-only and stream
            // whole-file CRC32C once on first data read.
            BTreeMap::new()
        };

        let zplain = maybe_decrypt_section(&path, None, "zonemap", &zbuf, key_ring.as_ref())?;
        let zm_raw = lz4::decompress(&zplain)?;
        let (zonemap, legacy_users) = SegmentZoneMap::decode_with_legacy_users(&zm_raw)?;
        let footer = SegmentFooter::metadata_only(section_offsets, section_crcs, &tail);

        let drop_guard = Self::new_drop_guard(&path);
        let mmap = if allow_mmap {
            crate::storage::kernel_io::hint_segment_read(&f);
            // SAFETY: Published `.tseg` segment files are immutable write-once artifacts whose
            // inode stays valid for the lifetime of the `MmapRegion` via `DeferredUnlinkGuard`.
            unsafe {
                crate::storage::kernel_io::MmapRegion::map_file_readonly(&f, file_len as usize)
            }
            .ok()
            .map(Arc::new)
        } else {
            None
        };
        let deletion_vec = load_segment_deletion_vec(&path, zonemap.segment_id)?;
        let fst_index = load_segment_fst_index(
            &path,
            zonemap.segment_id,
            zonemap.row_count,
            false,
            key_ring.as_ref(),
        )?;
        Ok(Self {
            path,
            zonemap,
            file_size_bytes: file_len,
            legacy_users,
            footer,
            remote_key: None,
            remote_store: None,
            remote_fallback: Arc::new(RwLock::new(None)),
            mmap,
            drop_guard,
            key_ring,
            deletion_vec,
            non_lww_tdv_revision: 0,
            fst_index,
            attr_catalog_cache: Arc::new(std::sync::OnceLock::new()),
            sa02_dir: None,
            granule_marks_cache: Arc::new(std::sync::OnceLock::new()),
            cardinality_cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Decode all `col_user` values in this segment, including soft-deleted rows.
    pub fn raw_user_ids(&self) -> Result<Vec<String>> {
        decode_string_column(&self.read_section("col_user")?)
    }

    /// Return the LZ4-decoded payload of every stored span row section in this segment (each
    /// `rg_N` listed in `rg_dir`, or the legacy single `rows` section), INCLUDING rows that are
    /// soft-deleted in the `.tdv` deletion vector. Each buffer is one section's row block
    /// (`varint(count)`, then `varint(len) || Span::encode_bin` per row); its row framing is
    /// checked before it is returned, so a truncated block is an error, never a silent skip.
    ///
    /// GDPR erasure audits byte-scan these buffers next to [`Self::raw_user_ids`], so a purged id
    /// left in any field of any stored row is found even when `col_user` does not carry it
    /// .
    pub fn raw_row_section_payloads(&self) -> Result<Vec<Vec<u8>>> {
        let mut sections: Vec<(String, usize)> = Vec::new();
        if self.has_row_groups() {
            for rg in self.read_row_group_dir()? {
                sections.push((format!("rg_{}", rg.rg_idx), rg.start_row as usize));
            }
        } else {
            sections.push(("rows".to_string(), 0));
        }
        let mut out = Vec::with_capacity(sections.len());
        for (name, base_row) in sections {
            let raw = decompress_section(&self.read_section_cow(&name)?)?;
            let mut pos = 0usize;
            let count = varint::decode_u64(&raw, &mut pos)? as usize;
            Self::visit_span_rows(&raw, pos, count, base_row, None, |_, _| Ok(()))?;
            out.push(raw);
        }
        Ok(out)
    }

    /// Open an existing `.tseg` segment with full-file CRC32C integrity verification (used by scrubber & repair).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_keyring(path, None)
    }

    pub fn open_with_encryption(
        path: impl AsRef<Path>,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_with_keyring(path, KeyRing::from_optional_key(encryption_key))
    }

    /// Return the byte offset and length of a named section in this segment's footer (tests only).
    #[cfg(test)]
    pub(crate) fn section_offset(&self, name: &str) -> Option<(u64, u32)> {
        self.footer.section_offsets.get(name).copied()
    }

    /// Verify raw `.tseg` bytes in memory: magic, version, whole-file CRC32C, footer bounds,
    /// section offsets, and AEAD/LZ4 zonemap decoding under `key_ring`.
    pub fn verify_bytes_with_keyring(
        label: &str,
        data: &[u8],
        key_ring: Option<&KeyRing>,
    ) -> Result<()> {
        if data.len() < 28 || &data[0..4] != SEG_MAGIC || &data[data.len() - 4..] != SEG_MAGIC {
            return Err(DbError::Corruption(format!("invalid .tseg magic in '{label}'")));
        }
        let ver = le_u32(&data[4..8])?;
        if ver != SEG_VERSION && ver != SEG_VERSION_ZSTD {
            return Err(DbError::Corruption(format!(
                "unsupported .tseg version {ver} in '{label}'"
            )));
        }
        let stored_crc = le_u32(&data[data.len() - 8..data.len() - 4])?;
        let computed_crc = crc32c(&data[..data.len() - 8]);
        if stored_crc != computed_crc {
            return Err(DbError::Corruption(format!(
                "CRC32C mismatch in segment '{label}'"
            )));
        }
        let footer_offset =
            le_u64(&data[data.len() - 20..data.len() - 12])? as usize;
        let footer_len =
            le_u32(&data[data.len() - 12..data.len() - 8])? as usize;
        let footer_end = footer_offset
            .checked_add(footer_len)
            .ok_or_else(|| DbError::Corruption(format!("footer offset overflow in '{label}'")))?;
        if footer_len == 0 || footer_end > data.len() - 20 {
            return Err(DbError::Corruption(format!("invalid .tseg footer bounds in '{label}'")));
        }
        let section_offsets =
            Self::parse_footer_sections(&data[footer_offset..footer_end], data.len() as u64)?;
        let (zm_off, zm_len) = *section_offsets
            .get("zonemap")
            .ok_or_else(|| DbError::Corruption(format!("missing zonemap section in '{label}'")))?;
        let zm_start = zm_off as usize;
        let zm_end = zm_start
            .checked_add(zm_len as usize)
            .ok_or_else(|| DbError::Corruption(format!("zonemap offset overflow in '{label}'")))?;
        if zm_end > data.len() - 20 {
            return Err(DbError::Corruption(format!(
                "zonemap section out of bounds in '{label}'"
            )));
        }
        let dummy_path = PathBuf::from(label);
        let zplain = maybe_decrypt_section(&dummy_path, None, "zonemap", &data[zm_start..zm_end], key_ring)?;
        let zm_raw = lz4::decompress(&zplain)?;
        let _ = SegmentZoneMap::decode(&zm_raw)?;
        Ok(())
    }

    pub fn open_with_keyring(
        path: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let data = fs::read(&path)?;
        if data.len() < 28 || &data[0..4] != SEG_MAGIC || &data[data.len() - 4..] != SEG_MAGIC {
            return Err(DbError::Corruption(format!("invalid .tseg magic in {:?}", path)));
        }
        let ver = le_u32(&data[4..8])?;
        if ver != SEG_VERSION && ver != SEG_VERSION_ZSTD {
            return Err(DbError::Corruption(format!("unsupported .tseg version {ver}")));
        }
        let stored_crc = le_u32(&data[data.len() - 8..data.len() - 4])?;
        let computed_crc = crc32c(&data[..data.len() - 8]);
        if stored_crc != computed_crc {
            return Err(DbError::Corruption(format!(
                "CRC32C mismatch in segment {:?}",
                path
            )));
        }
        let footer_offset =
            le_u64(&data[data.len() - 20..data.len() - 12])? as usize;
        let footer_len =
            le_u32(&data[data.len() - 12..data.len() - 8])? as usize;
        let footer_end = footer_offset
            .checked_add(footer_len)
            .ok_or_else(|| DbError::Corruption("footer offset overflow in .tseg".into()))?;
        if footer_len == 0 || footer_end > data.len() - 20 {
            return Err(DbError::Corruption("invalid .tseg footer bounds".into()));
        }
        let section_offsets =
            Self::parse_footer_sections(&data[footer_offset..footer_end], footer_offset as u64)?;

        let (zm_off, zm_len) = *section_offsets
            .get("zonemap")
            .ok_or_else(|| DbError::Corruption("missing zonemap section".into()))?;
        let zm_start = zm_off as usize;
        let zm_end = zm_start
            .checked_add(zm_len as usize)
            .ok_or_else(|| DbError::Corruption("zonemap offset overflow".into()))?;
        if zm_end > data.len() - 20 {
            return Err(DbError::Corruption("zonemap section out of bounds".into()));
        }
        let zplain = maybe_decrypt_section(
            &path,
            None,
            "zonemap",
            &data[zm_start..zm_end],
            key_ring.as_ref(),
        )?;
        let zm_raw = lz4::decompress(&zplain)?;
        let (zonemap, legacy_users) = SegmentZoneMap::decode_with_legacy_users(&zm_raw)?;
        let section_crcs = if let Some(&(sc_off, sc_len)) = section_offsets.get("section_crcs") {
            let sc_start = sc_off as usize;
            let sc_end = sc_start
                .checked_add(sc_len as usize)
                .ok_or_else(|| DbError::Corruption("section_crcs offset overflow".into()))?;
            if sc_end > data.len() - 20 {
                return Err(DbError::Corruption(
                    "section_crcs section out of bounds".into(),
                ));
            }
            let sc_plain = maybe_decrypt_section(
                &path,
                Some(zonemap.segment_id),
                "section_crcs",
                &data[sc_start..sc_end],
                key_ring.as_ref(),
            )?;
            let crcs = decode_checked_section_crcs(&sc_plain, &section_offsets)?;
            verify_section_crc_in_map(&crcs, &path, "zonemap", &data[zm_start..zm_end])?;
            crcs
        } else {
            BTreeMap::new()
        };

        let drop_guard = Self::new_drop_guard(&path);
        let mmap = File::open(&path).ok().and_then(|f| {
            crate::storage::kernel_io::hint_segment_read(&f);
            // SAFETY: Published `.tseg` segment files are immutable write-once artifacts whose
            // inode stays valid for the lifetime of the `MmapRegion` via `DeferredUnlinkGuard`.
            unsafe { crate::storage::kernel_io::MmapRegion::map_file_readonly(&f, data.len()) }
                .ok()
                .map(Arc::new)
        });
        let deletion_vec = load_segment_deletion_vec(&path, zonemap.segment_id)?;
        let fst_index = load_segment_fst_index(
            &path,
            zonemap.segment_id,
            zonemap.row_count,
            true,
            key_ring.as_ref(),
        )?;
        Ok(Self {
            path,
            zonemap,
            file_size_bytes: data.len() as u64,
            legacy_users,
            footer: SegmentFooter {
                section_offsets,
                section_crcs,
                pending_legacy_crc: None,
            },
            remote_key: None,
            remote_store: None,
            remote_fallback: Arc::new(RwLock::new(None)),
            mmap,
            drop_guard,
            key_ring,
            deletion_vec,
            non_lww_tdv_revision: 0,
            fst_index,
            attr_catalog_cache: Arc::new(std::sync::OnceLock::new()),
            sa02_dir: None,
            granule_marks_cache: Arc::new(std::sync::OnceLock::new()),
            cardinality_cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Open a cold remote segment backed by ObjectStore (loads ONLY footer + zonemap metadata
    /// via validated byte-range GETs — zero full-segment download, zero underflow!).
    pub fn open_remote(
        local_placeholder_path: PathBuf,
        remote_key: String,
        file_size_bytes: u64,
        store: Arc<dyn ObjectStore>,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_remote_with_keyring(
            local_placeholder_path,
            remote_key,
            file_size_bytes,
            store,
            KeyRing::from_optional_key(encryption_key),
        )
    }

    pub fn open_remote_with_keyring(
        local_placeholder_path: PathBuf,
        remote_key: String,
        file_size_bytes: u64,
        store: Arc<dyn ObjectStore>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        if file_size_bytes < 28 {
            return Err(DbError::Corruption("remote .tseg shorter than 28 bytes".into()));
        }
        let tail = store.get_range(&remote_key, file_size_bytes - 20, file_size_bytes - 1)?;
        if tail.len() != 20 || &tail[16..20] != SEG_MAGIC {
            return Err(DbError::Corruption(format!(
                "invalid remote .tseg trailing magic for '{remote_key}'"
            )));
        }
        let footer_offset = le_u64(&tail[0..8])?;
        let footer_len = le_u32(&tail[8..12])? as u64;
        if footer_len == 0
            || footer_offset
                .checked_add(footer_len)
                .is_none_or(|end| end > file_size_bytes - 20)
        {
            return Err(DbError::Corruption(format!(
                "invalid remote .tseg footer bounds for '{remote_key}'"
            )));
        }
        // The writer places `section_crcs` immediately before the footer. Read one extra
        // footer length (bounded for older layouts) so `section_crcs` + footer arrive in ONE
        // single range GET (keeping remote opens at 3 range GETs total!).
        let range_start = footer_offset.saturating_sub(footer_len.min(64 * 1024));
        let range_end = footer_offset + footer_len;
        let footer_window = store.get_range(&remote_key, range_start, range_end - 1)?;
        if footer_window.len() as u64 != range_end - range_start {
            return Err(DbError::Corruption(format!(
                "short remote footer read for '{remote_key}'"
            )));
        }
        let fbuf = &footer_window[(footer_offset - range_start) as usize..];
        let section_offsets = Self::parse_footer_sections(fbuf, footer_offset)?;
        let (zm_off, zm_len) = *section_offsets
            .get("zonemap")
            .ok_or_else(|| DbError::Corruption("missing zonemap in remote .tseg".into()))?;
        if zm_len == 0
            || zm_off
                .checked_add(zm_len as u64)
                .is_none_or(|end| end > file_size_bytes - 20)
        {
            return Err(DbError::Corruption(format!(
                "invalid remote .tseg zonemap bounds for '{remote_key}'"
            )));
        }
        const MAX_SA02_DIR_BYTES: u32 = 16 * 1024 * 1024;
        if let Some(&(_, slen)) = section_offsets.get("sa02_dir")
            && slen > MAX_SA02_DIR_BYTES
        {
            return Err(DbError::Corruption(format!(
                "remote .tseg sa02_dir length {slen} exceeds max {MAX_SA02_DIR_BYTES} for '{remote_key}'"
            )));
        }
        let sa02_meta = section_offsets.get("sa02_dir").copied().filter(|&(off, len)| {
            len > 0
                && len <= MAX_SA02_DIR_BYTES
                && off
                    .checked_add(len as u64)
                    .is_some_and(|end| end <= file_size_bytes - 20)
        });
        let gm_meta = section_offsets
            .get("granule_marks")
            .copied()
            .filter(|&(off, len)| {
                len > 0
                    && len <= 2 * 1024 * 1024
                    && off
                        .checked_add(len as u64)
                        .is_some_and(|end| end <= file_size_bytes - 20)
            });
        // Coalesce contiguous `zonemap` + optional `sa02_dir` + optional `granule_marks` into ONE single GET!
        let mut coalesced_end = zm_off + (zm_len as u64);
        let sa02_in_coalesced = if let Some((s_off, s_len)) = sa02_meta
            && s_off == coalesced_end
        {
            coalesced_end += s_len as u64;
            true
        } else {
            false
        };
        let gm_in_coalesced = if let Some((g_off, g_len)) = gm_meta
            && g_off == coalesced_end
        {
            coalesced_end += g_len as u64;
            true
        } else {
            false
        };
        let total_coalesced = (coalesced_end - zm_off) as usize;
        let combined = store.get_range(&remote_key, zm_off, coalesced_end - 1)?;
        if combined.len() != total_coalesced {
            return Err(DbError::Corruption(format!(
                "short remote zonemap+metadata read for '{remote_key}'"
            )));
        }
        let zbuf = combined[..zm_len as usize].to_vec();
        let sa02_buf_opt = if let Some((s_off, s_len)) = sa02_meta.filter(|_| sa02_in_coalesced) {
            let rel = (s_off - zm_off) as usize;
            Some(combined[rel..rel + s_len as usize].to_vec())
        } else if let Some((s_off, s_len)) = sa02_meta {
            if key_ring.is_some() {
                let got = store.get_range(&remote_key, s_off, s_off + (s_len as u64) - 1)?;
                if got.len() != s_len as usize {
                    return Err(DbError::Corruption(format!(
                        "short remote sa02_dir read for '{remote_key}'"
                    )));
                }
                Some(got)
            } else {
                store
                    .get_range(&remote_key, s_off, s_off + (s_len as u64) - 1)
                    .ok()
                    .filter(|b| b.len() == s_len as usize)
            }
        } else {
            None
        };
        let gm_buf_opt = if let Some((g_off, g_len)) = gm_meta.filter(|_| gm_in_coalesced) {
            let rel = (g_off - zm_off) as usize;
            Some(combined[rel..rel + g_len as usize].to_vec())
        } else if let Some((g_off, g_len)) = gm_meta
            && key_ring.is_some()
        {
            let got = store.get_range(&remote_key, g_off, g_off + (g_len as u64) - 1)?;
            if got.len() != g_len as usize {
                return Err(DbError::Corruption(format!(
                    "short remote granule_marks read for '{remote_key}'"
                )));
            }
            Some(got)
        } else {
            None
        };
        // A missing directory denotes the legacy layout. Keep this open
        // metadata-only and stream its file CRC once on first use.
        let mut section_crcs = BTreeMap::new();
        let scrc_raw_opt = if let Some(&(sc_off, sc_len)) = section_offsets.get("section_crcs") {
            if sc_len == 0
                || sc_off
                    .checked_add(sc_len as u64)
                    .is_none_or(|end| end > file_size_bytes - 20)
            {
                return Err(DbError::Corruption(format!(
                    "invalid remote .tseg section_crcs bounds for '{remote_key}'"
                )));
            }
            let sc_end = sc_off + sc_len as u64;
            let got = if sc_off >= range_start && sc_end <= footer_offset {
                let start = (sc_off - range_start) as usize;
                footer_window[start..start + sc_len as usize].to_vec()
            } else {
                store.get_range(&remote_key, sc_off, sc_end - 1)?
            };
            if got.len() != sc_len as usize {
                return Err(DbError::Corruption(format!(
                    "short remote section_crcs read for '{remote_key}'"
                )));
            }
            Some(got)
        } else {
            None
        };
        if key_ring.is_none()
            && let Some(ref sc_buf) = scrc_raw_opt
        {
            let sc_plain = maybe_decrypt_section(
                &local_placeholder_path,
                None,
                "section_crcs",
                sc_buf,
                None,
            )?;
            section_crcs = decode_checked_section_crcs(&sc_plain, &section_offsets)?;
            verify_section_crc_in_map(&section_crcs, &local_placeholder_path, "zonemap", &zbuf)?;
        }
        let zplain = maybe_decrypt_section(
            &local_placeholder_path,
            None,
            "zonemap",
            &zbuf,
            key_ring.as_ref(),
        )?;
        let zm_raw = lz4::decompress(&zplain)?;
        let (zonemap, legacy_users) = SegmentZoneMap::decode_with_legacy_users(&zm_raw)?;
        if key_ring.is_some()
            && let Some(ref sc_buf) = scrc_raw_opt
        {
            let sc_plain = maybe_decrypt_section(
                &local_placeholder_path,
                Some(zonemap.segment_id),
                "section_crcs",
                sc_buf,
                key_ring.as_ref(),
            )?;
            section_crcs = decode_checked_section_crcs(&sc_plain, &section_offsets)?;
            verify_section_crc_in_map(&section_crcs, &local_placeholder_path, "zonemap", &zbuf)?;
        }
        if let Some(ref sbuf) = sa02_buf_opt {
            verify_section_crc_in_map(&section_crcs, &local_placeholder_path, "sa02_dir", sbuf)?;
        }
        if let Some(ref gbuf) = gm_buf_opt {
            verify_section_crc_in_map(
                &section_crcs,
                &local_placeholder_path,
                "granule_marks",
                gbuf,
            )?;
        }
        let sa02_dir = if let Some(sbuf) = sa02_buf_opt {
            match maybe_decrypt_section(
                &local_placeholder_path,
                Some(zonemap.segment_id),
                "sa02_dir",
                &sbuf,
                key_ring.as_ref(),
            ) {
                Ok(splain) => lz4::decompress_bounded(&splain, MAX_SA02_DIR_BYTES as usize)
                    .ok()
                    .and_then(|sraw| {
                        crate::storage::attr_store::Sa02RemoteDir::decode(&sraw)
                            .ok()
                            .map(Arc::new)
                    }),
                Err(e) if key_ring.is_some() || crate::crypto::aead::is_aead_envelope(&sbuf) => {
                    return Err(e);
                }
                Err(_) => None,
            }
        } else {
            None
        };
        let granule_marks_cache = Arc::new(std::sync::OnceLock::new());
        if let Some(gbuf) = gm_buf_opt {
            let gplain = match maybe_decrypt_section(
                &local_placeholder_path,
                Some(zonemap.segment_id),
                "granule_marks",
                &gbuf,
                key_ring.as_ref(),
            ) {
                Ok(gp) => Some(gp),
                Err(e) if key_ring.is_some() || crate::crypto::aead::is_aead_envelope(&gbuf) => {
                    return Err(e);
                }
                Err(_) => None,
            };
            let decoded_gm = gplain
                .and_then(|gp| decompress_section_bounded(&gp, 2 * 1024 * 1024).ok())
                .and_then(|gr| GranuleMark::decode_list(&gr).ok())
                .map(Arc::new);
            let _ = granule_marks_cache.set(decoded_gm);
        } else if gm_meta.is_none() {
            let _ = granule_marks_cache.set(None);
        }
        let drop_guard = Self::new_drop_guard(&local_placeholder_path);
        let remote_fallback = Arc::new(RwLock::new(Some((remote_key.clone(), store.clone()))));
        let deletion_vec = load_segment_deletion_vec(&local_placeholder_path, zonemap.segment_id)?;
        let tidx_key = tidx_key_for_segment_key(&remote_key);
        let fst_index = load_remote_segment_fst_index(
            tidx_key,
            store.clone(),
            zonemap.segment_id,
            zonemap.row_count,
            key_ring.as_ref(),
        )?;
        Ok(Self {
            path: local_placeholder_path,
            zonemap,
            file_size_bytes,
            legacy_users,
            footer: SegmentFooter::metadata_only(section_offsets, section_crcs, &tail),
            remote_key: Some(remote_key),
            remote_store: Some(store),
            remote_fallback,
            mmap: None,
            drop_guard,
            key_ring,
            deletion_vec,
            non_lww_tdv_revision: 0,
            fst_index,
            attr_catalog_cache: Arc::new(std::sync::OnceLock::new()),
            sa02_dir,
            granule_marks_cache,
            cardinality_cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Return the cached exact distinct `(trace_id, user_id, conversation_id)` summary for this
    /// segment. On cache miss (e.g., after restart or `.tdv` soft-delete), reads ONLY
    /// the 4 tiny identity columns (`col_trace_ids`, `col_user`, `col_conv`, `col_session`) once
    /// and caches the deduplicated result.
    pub fn cardinality_summary(&self) -> Result<Arc<SegmentCardinalitySummary>> {
        let cur_del = self.deleted_row_count();
        if let Ok(guard) = self.cardinality_cache.read()
            && let Some(ref cached) = *guard
            && cached.deleted_count == cur_del
        {
            return Ok(Arc::clone(cached));
        }
        if self.live_row_count() == 0 {
            let empty = Arc::new(SegmentCardinalitySummary {
                deleted_count: cur_del,
                trace_ids: Vec::new(),
                user_hashes: Vec::new(),
                conversation_hashes: Vec::new(),
            });
            if let Ok(mut guard) = self.cardinality_cache.write() {
                *guard = Some(Arc::clone(&empty));
            }
            return Ok(empty);
        }
        let tid_bytes = decompress_section(&self.read_section("col_trace_ids")?)?;
        let user_ids = decode_string_column(&self.read_section("col_user")?)?;
        let conversation_ids = decode_string_column(&self.read_section("col_conv")?)?;
        let session_ids = decode_string_column(&self.read_section("col_session")?)?;
        let has_del = cur_del > 0;
        let mut traces: std::collections::HashSet<TraceId> = std::collections::HashSet::new();
        let mut users: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
        let mut convs: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
        for (i, chunk) in tid_bytes.as_chunks::<16>().0.iter().enumerate() {
            if has_del && self.is_row_deleted(i) {
                continue;
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(chunk);
            traces.insert(TraceId(a));
            if let Some(u) = user_ids.get(i)
                && !u.is_empty()
            {
                users.insert(stats_str_hash128(u));
            }
            let conv = conversation_ids
                .get(i)
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| session_ids.get(i).map(String::as_str).filter(|s| !s.is_empty()));
            if let Some(c) = conv {
                convs.insert(stats_str_hash128(c));
            }
        }
        let summary = Arc::new(SegmentCardinalitySummary {
            deleted_count: cur_del,
            trace_ids: traces.into_iter().collect(),
            user_hashes: users.into_iter().collect(),
            conversation_hashes: convs.into_iter().collect(),
        });
        if let Ok(mut guard) = self.cardinality_cache.write() {
            *guard = Some(Arc::clone(&summary));
        }
        Ok(summary)
    }

    /// Sidecar path `<seg_path>.tdv` for this segment's Roaring Deletion Vector.
    #[inline]
    pub fn tdv_path(&self) -> PathBuf {
        tdv_path_for_segment(&self.path)
    }

    /// Sidecar path `.tidx` for this segment's Row-ID-aligned FST Inverted Index.
    #[inline]
    pub fn tidx_path(&self) -> PathBuf {
        tidx_path_for_segment(&self.path)
    }

    /// Returns `true` if a Row-ID-aligned `.tidx` FST Inverted Index sidecar is attached.
    #[inline]
    pub fn has_fst_index(&self) -> bool {
        self.fst_index.is_some()
    }

    /// Borrow the optional attached `SegmentFstIndex`.
    #[inline]
    pub fn fst_index(&self) -> Option<&Arc<SegmentFstIndex>> {
        self.fst_index.as_ref()
    }

    /// Filter a sorted candidate `row_idx: u32` list against this segment's `.tdv` Roaring
    /// Deletion Vector (O(1) no-op when no deletions exist!).
    #[inline]
    fn filter_live_candidate_rows(&self, mut rows: Vec<u32>) -> Vec<u32> {
        if let Some(ref dv) = self.deletion_vec {
            rows.retain(|&r| !dv.contains(r));
        }
        rows
    }

    /// exact substring search over this segment's `.tidx` FST inverted index.
    ///
    /// - Returns `Ok(None)` if this is a legacy segment without `.tidx` (or `needle` is `< 3` bytes
    ///   or non-ASCII, requiring full segment scan).
    /// - Returns `Ok(Some(live_candidate_rows))` strictly sorted ascending, guaranteed to contain
    ///   ZERO false negatives, and already filtered against `<seg_path>.tdv` soft-deletes!
    pub fn fst_search_rows(&self, needle: &str, scope: FstQueryScope) -> Result<Option<Vec<u32>>> {
        let Some(ref idx) = self.fst_index else {
            return Ok(None);
        };
        let Some(cands) = idx.search_substring_rows(needle, scope)? else {
            return Ok(None);
        };
        Ok(Some(self.filter_live_candidate_rows(cands)))
    }

    /// Exact whole-word AND token intersection over `.tidx`, already filtered against `.tdv`.
    /// Returns `Ok(None)` if this segment has no `.tidx` sidecar.
    pub fn fst_search_word_tokens(
        &self,
        words: &[&str],
        scope: FstQueryScope,
    ) -> Result<Option<Vec<u32>>> {
        let Some(ref idx) = self.fst_index else {
            return Ok(None);
        };
        let cands = idx.search_word_tokens(words, scope)?;
        Ok(Some(self.filter_live_candidate_rows(cands)))
    }

    /// Intersect multiple `AND`ed `(needle, scope)` substring predicates using `.tidx`, skipping
    /// any non-prunable needles (e.g. `< 3` bytes or non-ASCII) and filtering out `.tdv`-deleted rows.
    /// Returns `Ok(None)` if no `.tidx` is attached or no needle could be narrowed.
    pub fn fst_search_multi_substrings(
        &self,
        needles: &[(&str, FstQueryScope)],
    ) -> Result<Option<Vec<u32>>> {
        let Some(ref idx) = self.fst_index else {
            return Ok(None);
        };
        let mut acc: Option<Vec<u32>> = None;
        for &(needle, scope) in needles {
            if let Some(cands) = idx.search_substring_rows(needle, scope)? {
                acc = Some(match acc {
                    None => cands,
                    Some(prev) => intersect_sorted_u32(&prev, &cands),
                });
                if acc.as_ref().is_some_and(Vec::is_empty) {
                    return Ok(Some(Vec::new()));
                }
            }
        }
        Ok(acc.map(|rows| self.filter_live_candidate_rows(rows)))
    }

    /// Partitioned 100% sound substring search over `.tidx`, separating `(exact_trigram_rows, overflow_rows)`
    /// (both sorted ascending, disjoint, and filtered against `.tdv` soft-deletes) so unordered `LIMIT K`
    /// queries scan exact FST hits FIRST and avoid hydrating multi-MB overflow rows when `LIMIT K` is met!
    pub fn fst_search_multi_substrings_partitioned(
        &self,
        needles: &[(&str, FstQueryScope)],
    ) -> Result<Option<(Vec<u32>, Vec<u32>)>> {
        let Some(ref idx) = self.fst_index else {
            return Ok(None);
        };
        let mut acc_total: Option<Vec<u32>> = None;
        let mut acc_exact: Option<Vec<u32>> = None;
        for &(needle, scope) in needles {
            if let Some((exact, overflow)) = idx.search_substring_rows_partitioned(needle, scope)?.0 {
                let total = if overflow.is_empty() {
                    exact.clone()
                } else if exact.is_empty() {
                    overflow.clone()
                } else {
                    crate::storage::fst_index::union_sorted_u32(&exact, &overflow)
                };
                acc_total = Some(match acc_total {
                    None => total,
                    Some(prev) => intersect_sorted_u32(&prev, &total),
                });
                acc_exact = Some(match acc_exact {
                    None => exact,
                    Some(prev) => intersect_sorted_u32(&prev, &exact),
                });
                if acc_total.as_ref().is_some_and(Vec::is_empty) {
                    return Ok(Some((Vec::new(), Vec::new())));
                }
            }
        }
        let Some(total) = acc_total else {
            return Ok(None);
        };
        let exact = self.filter_live_candidate_rows(acc_exact.unwrap_or_default());
        let total = self.filter_live_candidate_rows(total);
        // overflow = total \ exact (both sorted ascending)
        let mut overflow = Vec::with_capacity(total.len().saturating_sub(exact.len()));
        let (mut ti, mut ei) = (0usize, 0usize);
        while ti < total.len() {
            let tv = total[ti];
            while ei < exact.len() && exact[ei] < tv {
                ei += 1;
            }
            if ei < exact.len() && exact[ei] == tv {
                ei += 1;
            } else {
                overflow.push(tv);
            }
            ti += 1;
        }
        Ok(Some((exact, overflow)))
    }

    /// Fused single-pass substring + exact whole-word `.tidx` search filtered against `.tdv`
    /// soft-deletes. Eliminates the redundant second `.tidx` round-trip when verifying exact-word
    /// `SEARCH_TEXT` / `ANY_ATTR_CONTAINS` queries!
    pub fn fst_search_substring_and_exact_verified(
        &self,
        needle: &str,
        scope: FstQueryScope,
        exact_word_low: Option<&str>,
    ) -> Result<Option<FstSubstringVerifiedRows>> {
        let Some(ref idx) = self.fst_index else {
            return Ok(None);
        };
        let Some((exact_raw, overflow_raw, verified_raw)) = idx
            .search_substring_and_exact_word_partitioned(needle, scope, exact_word_low)?
            .0
        else {
            return Ok(None);
        };
        let exact = self.filter_live_candidate_rows(exact_raw);
        let overflow = self.filter_live_candidate_rows(overflow_raw);
        let verified = verified_raw.map(|v| self.filter_live_candidate_rows(v));
        Ok(Some((exact, overflow, verified)))
    }

    /// Zero-false-positive exact whole-word posting intersection over `.tidx` (`NS_CORE_WORD ∪ NS_ATTR_WORD`),
    /// filtered against `.tdv` soft-deletes. Every returned `row_idx` is soundly guaranteed
    /// to contain ALL specified whole ASCII words without reading or decompressing any Merkle payloads!
    /// Returns `Ok(None)` if this segment has no `.tidx` or any needle is not a whole `[a-z0-9_]` word.
    pub fn fst_search_verified_words(
        &self,
        needles: &[(&str, FstQueryScope)],
    ) -> Result<Option<Vec<u32>>> {
        let Some(ref idx) = self.fst_index else {
            return Ok(None);
        };
        if needles.is_empty() {
            return Ok(None);
        }
        let mut acc: Option<Vec<u32>> = None;
        for &(word, scope) in needles {
            let Some(rows) = idx.search_exact_word_rows(word, scope)?.0 else {
                return Ok(None);
            };
            acc = Some(match acc {
                None => rows,
                Some(prev) => intersect_sorted_u32(&prev, &rows),
            });
            if acc.as_ref().is_some_and(Vec::is_empty) {
                return Ok(Some(Vec::new()));
            }
        }
        Ok(acc.map(|rows| self.filter_live_candidate_rows(rows)))
    }

    /// Atomically mark `rows` as soft-deleted in `<seg_path>.tdv` WITHOUT modifying or rewriting
    /// the immutable `.tseg` file! Returns the count of newly deleted rows.
    pub fn mark_deleted_rows(&mut self, rows: &[u32]) -> Result<u64> {
        self.mark_deleted_rows_inner(rows, false)
    }

    /// Atomically mark LWW-superseded `rows` in `<seg_path>.tdv` without bumping
    /// `non_lww_tdv_revision`, allowing concurrent off-lock compactions to carry forward
    /// the resulting delta mask onto newly built output segments.
    pub(crate) fn mark_lww_superseded_rows(&mut self, rows: &[u32]) -> Result<u64> {
        self.mark_deleted_rows_inner(rows, true)
    }

    /// Stage LWW-superseded `rows` for an unpublished compaction output segment under
    /// `<seg_path>.tdv.staged` (leaving `<seg_path>.tdv` untouched until `MANIFEST` commits)
    /// and update `self.deletion_vec` in memory.
    pub(crate) fn stage_lww_superseded_rows(&mut self, rows: &[u32]) -> Result<u64> {
        let total = self.zonemap.row_count;
        for &r in rows {
            if r >= total {
                return Err(DbError::InvalidArgument(format!(
                    "row index {r} out of bounds for segment {} (row_count={total})",
                    self.zonemap.segment_id
                )));
            }
        }
        if rows.is_empty() {
            return Ok(0);
        }
        let mut dv = match &self.deletion_vec {
            Some(existing) => (**existing).clone(),
            None => DeletionVector::new(self.zonemap.segment_id),
        };
        dv.seg_id = self.zonemap.segment_id;
        let before = dv.cardinality();
        for &r in rows {
            dv.bitmap.insert(r);
        }
        let after = dv.cardinality();
        let newly_deleted = after.saturating_sub(before);
        let staged_path = staged_tdv_path_for_segment(&self.path);
        if newly_deleted > 0 || !staged_path.exists() {
            let (seg_len, seg_fp) = segment_incarnation_fingerprint(&self.path)?
                .ok_or_else(|| DbError::Storage(format!("missing staged segment {:?}", self.path)))?;
            dv.revision = dv.revision.saturating_add(1);
            dv.bitmap.run_optimize();
            dv.save_staged_atomic(&staged_path, seg_len, seg_fp)?;
        }
        self.deletion_vec = Some(Arc::new(dv));
        Ok(newly_deleted)
    }

    fn mark_deleted_rows_inner(
        &mut self,
        rows: &[u32],
        is_lww_supersession: bool,
    ) -> Result<u64> {
        let total = self.zonemap.row_count;
        for &r in rows {
            if r >= total {
                return Err(DbError::InvalidArgument(format!(
                    "row index {r} out of bounds for segment {} (row_count={total})",
                    self.zonemap.segment_id
                )));
            }
        }
        if rows.is_empty() {
            return Ok(0);
        }
        let tdv_path = self.tdv_path();
        let mut dv = match &self.deletion_vec {
            Some(existing) => (**existing).clone(),
            None => match load_segment_deletion_vec(&self.path, self.zonemap.segment_id)? {
                Some(existing) => (*existing).clone(),
                None => DeletionVector::new(self.zonemap.segment_id),
            },
        };
        dv.seg_id = self.zonemap.segment_id;
        let before = dv.cardinality();
        for &r in rows {
            dv.bitmap.insert(r);
        }
        let after = dv.cardinality();
        let newly_deleted = after.saturating_sub(before);
        if newly_deleted > 0 || !tdv_path.exists() {
            dv.revision = dv.revision.saturating_add(1);
            dv.bitmap.run_optimize();
            dv.save_atomic(&tdv_path)?;
            let staged_path = staged_tdv_path_for_segment(&self.path);
            if staged_path.exists()
                && crate::fault_hooks::fail_point("hot_merge_tdv_remove_staged").is_ok()
            {
                let _ = fs::remove_file(&staged_path);
            }
        }
        if newly_deleted > 0 && !is_lww_supersession {
            self.non_lww_tdv_revision = self.non_lww_tdv_revision.saturating_add(1);
        }
        self.deletion_vec = Some(Arc::new(dv));
        Ok(newly_deleted)
    }

    /// Mark an inclusive range `[start_row..=end_row_inclusive]` deleted. Work depends on
    /// the number of affected containers and the serialized deletion vector size.
    pub fn mark_deleted_range(
        &mut self,
        start_row: u32,
        end_row_inclusive: u32,
    ) -> Result<u64> {
        if start_row > end_row_inclusive {
            return Ok(0);
        }
        let total = self.zonemap.row_count;
        if end_row_inclusive >= total {
            return Err(DbError::InvalidArgument(format!(
                "row range {start_row}..={end_row_inclusive} out of bounds for segment {} (row_count={total})",
                self.zonemap.segment_id
            )));
        }
        let tdv_path = self.tdv_path();
        let mut dv = match &self.deletion_vec {
            Some(existing) => (**existing).clone(),
            None => match load_segment_deletion_vec(&self.path, self.zonemap.segment_id)? {
                Some(existing) => (*existing).clone(),
                None => DeletionVector::new(self.zonemap.segment_id),
            },
        };
        dv.seg_id = self.zonemap.segment_id;
        let before = dv.cardinality();
        dv.bitmap.insert_range(start_row..=end_row_inclusive);
        let after = dv.cardinality();
        let newly_deleted = after.saturating_sub(before);
        if newly_deleted > 0 || !tdv_path.exists() {
            dv.revision = dv.revision.saturating_add(1);
            dv.bitmap.run_optimize();
            dv.save_atomic(&tdv_path)?;
            let staged_path = staged_tdv_path_for_segment(&self.path);
            if staged_path.exists()
                && crate::fault_hooks::fail_point("hot_merge_tdv_remove_staged").is_ok()
            {
                let _ = fs::remove_file(&staged_path);
            }
        }
        if newly_deleted > 0 {
            self.non_lww_tdv_revision = self.non_lww_tdv_revision.saturating_add(1);
        }
        self.deletion_vec = Some(Arc::new(dv));
        Ok(newly_deleted)
    }

    /// Reload `<seg_path>.tdv` from disk (picks up external/compactor `.tdv` updates).
    pub fn reload_deletion_vec(&mut self) -> Result<()> {
        self.deletion_vec = load_segment_deletion_vec(&self.path, self.zonemap.segment_id)?;
        self.non_lww_tdv_revision = self.non_lww_tdv_revision.saturating_add(1);
        Ok(())
    }

    /// Number of soft-deleted rows in this segment (O(containers)).
    #[inline]
    pub fn deleted_row_count(&self) -> u64 {
        self.deletion_vec
            .as_ref()
            .map_or(0, |dv| dv.cardinality().min(self.zonemap.row_count as u64))
    }

    /// Number of live (non-deleted) rows remaining in this segment.
    #[inline]
    pub fn live_row_count(&self) -> u64 {
        (self.zonemap.row_count as u64).saturating_sub(self.deleted_row_count())
    }

    /// O(log containers) point check whether physical row `row_idx` has been soft-deleted.
    #[inline]
    pub fn is_row_deleted(&self, row_idx: usize) -> bool {
        match (&self.deletion_vec, u32::try_from(row_idx)) {
            (Some(dv), Ok(r)) => dv.contains(r),
            _ => false,
        }
    }

    /// Return `true` if any physical row in `[start_row .. start_row + count)` is marked deleted
    /// in `<seg_path>.tdv`. Runs in O(1) when no deletion vector is present.
    #[inline]
    pub(crate) fn has_deleted_row_in_range(&self, start_row: u32, count: u32) -> bool {
        self.deletion_vec
            .as_ref()
            .is_some_and(|dv| dv.has_any_in_range(start_row, count))
    }

    /// Clear bits in packed 64-row SIMD selection bitmask `mask` for any soft-deleted rows in
    /// `[base_row .. base_row + n)`. Runs in O(1) no-op when no deletion vector exists and O(words)
    /// when a Roaring bitmap/run deletion vector is active (for vectorized `executor.rs` fast-paths!).
    #[inline]
    pub fn mask_live_rows(&self, base_row: usize, n: usize, mask: &mut [u64]) {
        if let Some(ref dv) = self.deletion_vec
            && let Ok(base_u32) = u32::try_from(base_row)
        {
            dv.mask_out_bitmask(base_u32, n, mask);
        }
    }

    pub fn is_cold_remote(&self) -> bool {
        self.remote_key.is_some() && !self.path.exists()
    }

    /// Returns `true` when `other` matches this segment's ID, file length, row count,
    /// start-time bounds, LSN bounds, and per-section CRC directory.
    pub(crate) fn matches_remote_metadata(&self, other: &ColumnarSegment) -> bool {
        self.zonemap.segment_id == other.zonemap.segment_id
            && self.file_size_bytes == other.file_size_bytes
            && self.zonemap.row_count == other.zonemap.row_count
            && self.zonemap.min_start_ns == other.zonemap.min_start_ns
            && self.zonemap.max_start_ns == other.zonemap.max_start_ns
            && self.zonemap.min_lsn == other.zonemap.min_lsn
            && self.zonemap.max_lsn == other.zonemap.max_lsn
            && self.footer.section_crcs == other.footer.section_crcs
    }

    /// Verify the deferred whole-file CRC32C on legacy `.tseg` segments that predate per-section
    /// CRCs. No-op once verified or on modern segments carrying `section_crcs`.
    pub fn verify_legacy_crc(&self) -> Result<()> {
        self.check_legacy_crc()
    }

    /// [`Self::verify_legacy_crc`] for a read that is about to trust this segment's zonemap or
    /// Bloom filters to skip it or answer from it. Skipped while a replicated log entry
    /// is applied, so a committed entry does the same on every replica and build.
    pub(crate) fn verify_legacy_crc_before_prune(&self) -> Result<()> {
        if crate::engine::in_replicated_apply()
            || crate::cluster::multi_raft::current_raft_apply_entry().is_some()
        {
            return Ok(());
        }
        self.check_legacy_crc()
    }

    /// `true` while this legacy segment's deferred whole-file CRC is unverified. Reads no file,
    /// and reports an in-progress or poisoned check as still pending.
    pub(crate) fn legacy_crc_pending(&self) -> bool {
        let Some(pending) = &self.footer.pending_legacy_crc else {
            return false;
        };
        match pending.try_lock() {
            Ok(expected) => expected.is_some(),
            Err(_) => true,
        }
    }

    #[cfg(test)]
    pub(crate) fn strip_section_crcs_bytes_for_test(&self) -> Result<Vec<u8>> {
        let original = fs::read(&self.path)?;
        let mut file = original[..8].to_vec();
        let mut footer = Vec::new();
        let kept: Vec<(&String, &(u64, u32))> = self
            .footer
            .section_offsets
            .iter()
            .filter(|(name, _)| name.as_str() != "section_crcs")
            .collect();
        varint::encode_u64(kept.len() as u64, &mut footer);
        for (name, &(offset, len)) in kept {
            let start = offset as usize;
            let section = &original[start..start + len as usize];
            write_bytes(name.as_bytes(), &mut footer);
            footer.extend_from_slice(&(file.len() as u64).to_le_bytes());
            footer.extend_from_slice(&(section.len() as u32).to_le_bytes());
            file.extend_from_slice(section);
        }
        let footer_offset = file.len() as u64;
        file.extend_from_slice(&footer);
        file.extend_from_slice(&footer_offset.to_le_bytes());
        file.extend_from_slice(&(footer.len() as u32).to_le_bytes());
        let crc = crc32c(&file);
        file.extend_from_slice(&crc.to_le_bytes());
        file.extend_from_slice(SEG_MAGIC);
        Ok(file)
    }

    fn check_legacy_crc(&self) -> Result<()> {
        let Some(pending) = &self.footer.pending_legacy_crc else {
            return Ok(());
        };
        let mut pending = pending
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(expected) = *pending else {
            return Ok(());
        };
        let len = self.file_size_bytes;
        if let Some(mm) = &self.mmap {
            let data = mm
                .slice(0, (len - 8) as usize)
                .ok_or_else(|| DbError::Corruption("short legacy .tseg mapping".into()))?;
            check_file_crc(crc32c(data), expected, &self.path)?;
        } else {
            match File::open(&self.path) {
                Ok(mut f) => verify_whole_file_crc_streaming(&mut f, len, expected, &self.path)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let (key, store) = self
                        .remote_fallback
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                        .clone()
                        .ok_or(e)?;
                    verify_remote_file_crc(store.as_ref(), &key, len, expected)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        *pending = None;
        Ok(())
    }

    #[inline]
    fn verify_section_crc(&self, name: &str, raw: &[u8]) -> Result<()> {
        self.check_legacy_crc()?;
        verify_section_crc_in_map(&self.footer.section_crcs, &self.path, name, raw)
    }

    /// Zero-copy section accessor: returns `Cow::Borrowed(mmap_slice)` directly from the kernel
    /// page tables when the segment is mmapped & plaintext (eliminating multi-MB `shredded_attrs`
    /// and column `memcpy` allocations on every cold query!).
    fn read_section_cow<'a>(&'a self, name: &str) -> Result<std::borrow::Cow<'a, [u8]>> {
        if self.key_ring.is_none()
            && let Some(&(off, len)) = self.footer.section_offsets.get(name)
            && let Some(ref mm) = self.mmap
            && let Some(slice) = mm.slice(off, len as usize)
        {
            if crate::crypto::aead::is_aead_envelope(slice) {
                return Err(DbError::Corruption(format!(
                    "encrypted section '{name}' in {:?} requires encryption key_ring",
                    self.path
                )));
            }
            self.verify_section_crc(name, slice)?;
            return Ok(std::borrow::Cow::Borrowed(slice));
        }
        self.read_section(name).map(std::borrow::Cow::Owned)
    }

    fn read_section(&self, name: &str) -> Result<Vec<u8>> {
        let &(off, len) = self
            .footer
            .section_offsets
            .get(name)
            .ok_or_else(|| DbError::Corruption(format!("missing section '{name}'")))?;
        // Fast path: zero-syscall slice directly from read-only kernel `mmap` page tables!
        if let Some(ref mm) = self.mmap
            && let Some(slice) = mm.slice(off, len as usize)
        {
            self.verify_section_crc(name, slice)?;
            return maybe_decrypt_section(
                &self.path,
                Some(self.zonemap.segment_id),
                name,
                slice,
                self.key_ring.as_ref(),
            );
        }
        let local_try = if self.path.exists() {
            match File::open(&self.path) {
                Ok(f) => {
                    let mut buf = vec![0u8; len as usize];
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::FileExt;
                        f.read_exact_at(&mut buf, off)?;
                    }
                    #[cfg(not(unix))]
                    {
                        let mut f = f;
                        f.seek(SeekFrom::Start(off))?;
                        f.read_exact(&mut buf)?;
                    }
                    Some(buf)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };
        let raw = if let Some(buf) = local_try {
            buf
        } else if let (Some(key), Some(store)) = (&self.remote_key, &self.remote_store) {
            if len == 0 {
                Vec::new()
            } else {
                let got = store.get_range(key, off, off + (len as u64) - 1)?;
                if got.len() != len as usize {
                    return Err(DbError::Corruption(format!(
                        "short remote section '{name}' read: expected {len}, got {}",
                        got.len()
                    )));
                }
                got
            }
        } else if let Some((key, store)) = self
            .remote_fallback
            .read()
            .ok()
            .and_then(|g| g.clone())
        {
            if len == 0 {
                Vec::new()
            } else {
                let got = store.get_range(&key, off, off + (len as u64) - 1)?;
                if got.len() != len as usize {
                    return Err(DbError::Corruption(format!(
                        "short remote fallback section '{name}' read: expected {len}, got {}",
                        got.len()
                    )));
                }
                got
            }
        } else {
            return Err(DbError::NotFound(format!(
                "segment {:?} missing locally and no cold ObjectStore attached",
                self.path
            )));
        };
        self.verify_section_crc(name, &raw)?;
        maybe_decrypt_section(
            &self.path,
            Some(self.zonemap.segment_id),
            name,
            &raw,
            self.key_ring.as_ref(),
        )
    }

    /// Read ONLY the compressed analytical columns (zero row-payload decompression or Merkle-DAG I/O!).
    pub fn read_analytical_projection(&self) -> Result<AnalyticalProjection> {
        let tid_bytes = decompress_section(&self.read_section("col_trace_ids")?)?;
        let mut trace_ids = Vec::with_capacity(tid_bytes.len() / 16);
        for chunk in tid_bytes.as_chunks::<16>().0 {
            let mut a = [0u8; 16];
            a.copy_from_slice(chunk);
            trace_ids.push(TraceId(a));
        }
        let sid_bytes = decompress_section(&self.read_section("col_span_ids")?)?;
        let mut span_ids = Vec::with_capacity(sid_bytes.len() / 8);
        for chunk in sid_bytes.as_chunks::<8>().0 {
            let mut a = [0u8; 8];
            a.copy_from_slice(chunk);
            span_ids.push(SpanId(a));
        }
        let names = decode_string_column(&self.read_section("col_name")?)?;
        let user_ids = decode_string_column(&self.read_section("col_user")?)?;
        let conversation_ids = decode_string_column(&self.read_section("col_conv")?)?;
        let session_ids = decode_string_column(&self.read_section("col_session")?)?;
        let generation_ids = decode_string_column(&self.read_section("col_gen")?)?;
        let embodiment_ids = decode_string_column(&self.read_section("col_embodiment")?)?;
        let models = decode_string_column(&self.read_section("col_model")?)?;
        let providers = decode_string_column(&self.read_section("col_provider")?)?;
        let agents = decode_string_column(&self.read_section("col_agent")?)?;
        let tools = decode_string_column(&self.read_section("col_tool")?)?;
        let experiments = decode_string_column(&self.read_section("col_experiment")?)?;
        let kinds = decode_i64_column(&self.read_section("col_kind")?)?
            .into_iter()
            .map(|v| SpanKind::from_u8(v as u8))
            .collect();
        let statuses = decode_i64_column(&self.read_section("col_status")?)?
            .into_iter()
            .map(|v| SpanStatus::from_u8(v as u8))
            .collect();
        let start_ns = decode_u64_column(&self.read_section("col_start_ns")?)?;
        let duration_ns = decode_u64_column(&self.read_section("col_duration_ns")?)?;
        let input_tokens = decode_u64_column(&self.read_section("col_input_tokens")?)?;
        let output_tokens = decode_u64_column(&self.read_section("col_output_tokens")?)?;
        let cache_read_tokens = decode_u64_column(&self.read_section("col_cache_read_tokens")?)?;
        let cost_usd = decode_f64_column(&self.read_section("col_cost_usd")?)?;
        let step_indices = decode_u64_column(&self.read_section("col_step_index")?)?;
        Ok(AnalyticalProjection {
            trace_ids,
            span_ids,
            names,
            user_ids,
            conversation_ids,
            session_ids,
            generation_ids,
            embodiment_ids,
            models,
            providers,
            agents,
            tools,
            experiments,
            kinds,
            statuses,
            start_ns,
            duration_ns,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cost_usd,
            step_indices,
        })
    }

    pub(crate) fn incomplete_attr_index(&self) -> bool {
        self.zonemap.unique_attr_keys != 0
            && self.zonemap.attr_val_bloom.is_none()
            && !self.footer.section_offsets.contains_key("attr_paths_complete")
    }

    #[inline]
    pub(crate) fn has_typed_attr_values(&self) -> bool {
        self.footer.section_offsets.contains_key("typed_attr_values")
    }

    #[inline]
    pub(crate) fn has_indexed_trace_lookup(&self) -> bool {
        self.footer.section_offsets.contains_key("trace_index") || self.has_row_groups()
    }

    #[inline]
    pub(crate) fn has_proof_leaves(&self) -> bool {
        self.footer.section_offsets.contains_key("proof_leaves")
    }

    /// Build the optional per-tenant `proof_leaves` section (`PLV1`) from `sorted` and
    /// `trace_row_ranges` using the exact intra-segment LWW merge order and leaf commitment hash.
    fn encode_proof_leaves_section(
        sorted: &[&Span],
        trace_row_ranges: &BTreeMap<TraceId, (u32, u32)>,
    ) -> Vec<u8> {
        let mut by_tenant: BTreeMap<String, Vec<SegProofLeaf>> = BTreeMap::new();
        for (&tid, &(start_row, row_count)) in trace_row_ranges {
            let start = start_row as usize;
            let end = start.saturating_add(row_count as usize).min(sorted.len());
            if start >= end {
                continue;
            }
            let slice = &sorted[start..end];
            if slice.len() == 1 {
                let sp = slice[0];
                if crate::engine::span_is_deleted(sp) {
                    continue;
                }
                let tenant = crate::engine::span_tenant_id(sp).into_owned();
                let disp = sp.display_trace_id().into_owned();
                let mut single = [sp];
                let (span_count, content_hash, sealed_at_ns) =
                    crate::crypto::proofs::compute_trace_leaf_commitment(&mut single);
                by_tenant.entry(tenant).or_default().push(SegProofLeaf {
                    trace_id: tid,
                    display_trace_id: disp,
                    start_row,
                    row_count,
                    span_count,
                    sealed_at_ns,
                    content_hash,
                });
                continue;
            }

            let mut winners: HashMap<crate::model::span::SpanLwwKey, (u64, bool, usize, &Span)> =
                HashMap::with_capacity(slice.len());
            for (rank, &sp) in slice.iter().enumerate() {
                let key = sp.lww_key();
                let in_ver = crate::engine::span_lww_version(sp);
                let in_del = crate::engine::span_is_deleted(sp);
                match winners.get_mut(&key) {
                    Some((ex_ver, ex_del, ex_rank, ex_sp)) => {
                        if crate::model::span::lww_winner_replaces(
                            *ex_ver, *ex_del, *ex_rank, in_ver, in_del, rank,
                        ) {
                            *ex_ver = in_ver;
                            *ex_del = in_del;
                            *ex_rank = rank;
                            *ex_sp = sp;
                        }
                    }
                    None => {
                        winners.insert(key, (in_ver, in_del, rank, sp));
                    }
                }
            }
            let mut grouped: BTreeMap<(String, String), Vec<&Span>> = BTreeMap::new();
            for (_, del, _, sp) in winners.into_values() {
                if del {
                    continue;
                }
                let tenant = crate::engine::span_tenant_id(sp).into_owned();
                let disp = sp.display_trace_id().into_owned();
                grouped.entry((tenant, disp)).or_default().push(sp);
            }
            for ((tenant, disp), mut t_spans) in grouped {
                let (span_count, content_hash, sealed_at_ns) =
                    crate::crypto::proofs::compute_trace_leaf_commitment(&mut t_spans);
                by_tenant.entry(tenant).or_default().push(SegProofLeaf {
                    trace_id: tid,
                    display_trace_id: disp,
                    start_row,
                    row_count,
                    span_count,
                    sealed_at_ns,
                    content_hash,
                });
            }
        }

        let mut dir_entries: Vec<(String, usize, u32, u32)> = Vec::with_capacity(by_tenant.len());
        let mut payload = Vec::new();
        for (tenant, mut leaves) in by_tenant {
            leaves.sort_by(|a, b| {
                a.display_trace_id
                    .cmp(&b.display_trace_id)
                    .then_with(|| a.trace_id.cmp(&b.trace_id))
            });
            let mut raw = Vec::with_capacity(leaves.len() * 68 + 8);
            varint::encode_u64(leaves.len() as u64, &mut raw);
            for leaf in &leaves {
                raw.extend_from_slice(&leaf.trace_id.0);
                raw.extend_from_slice(&leaf.start_row.to_le_bytes());
                raw.extend_from_slice(&leaf.row_count.to_le_bytes());
                varint::encode_u64(leaf.span_count, &mut raw);
                raw.extend_from_slice(&leaf.sealed_at_ns.to_le_bytes());
                raw.extend_from_slice(&leaf.content_hash);
                let hex = leaf.trace_id.to_hex();
                if leaf.display_trace_id == hex {
                    varint::encode_u64(0, &mut raw);
                } else {
                    varint::encode_u64(leaf.display_trace_id.len() as u64, &mut raw);
                    raw.extend_from_slice(leaf.display_trace_id.as_bytes());
                }
            }
            let comp = lz4::compress(&raw);
            let off = payload.len() as u32;
            let len = comp.len() as u32;
            payload.extend_from_slice(&comp);
            dir_entries.push((tenant, leaves.len(), off, len));
        }

        let mut out = Vec::with_capacity(16 + dir_entries.len() * 32 + payload.len());
        out.extend_from_slice(PROOF_LEAVES_MAGIC);
        varint::encode_u64(dir_entries.len() as u64, &mut out);
        for (tenant, entry_count, off, len) in &dir_entries {
            varint::encode_u64(tenant.len() as u64, &mut out);
            out.extend_from_slice(tenant.as_bytes());
            varint::encode_u64(*entry_count as u64, &mut out);
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
        }
        out.extend_from_slice(&payload);
        out
    }

    /// Read ONLY `tenant_id`'s pre-computed [`SegProofLeaf`] partition from `"proof_leaves"`,
    /// backed by the global bounded CLOCK-LRU column pool (zero `Span::decode_bin` calls).
    pub(crate) fn read_proof_leaves_for_tenant_cached(
        &self,
        tenant_id: &str,
    ) -> Result<Arc<Vec<SegProofLeaf>>> {
        self.check_legacy_crc()?;
        let key = ColCacheKey::proof_leaves(self.cache_fingerprint(), tenant_id);
        let pool = global_column_pool();
        if let Some(CachedCol::ProofLeaves(cached_t, arc)) = pool.get(&key)
            && cached_t == tenant_id
        {
            return Ok(arc);
        }
        let sec = self.read_section_cow("proof_leaves")?;
        if sec.len() < 4 || &sec[..4] != PROOF_LEAVES_MAGIC {
            return Err(DbError::Corruption("invalid proof_leaves magic".into()));
        }
        let mut pos = 4usize;
        let num_tenants = varint::decode_u64(&sec, &mut pos)? as usize;
        if num_tenants > crate::codec::columnar::MAX_COL_ROWS {
            return Err(DbError::Corruption(
                "proof_leaves tenant count exceeds cap".into(),
            ));
        }
        let mut matched: Option<(usize, u32, u32)> = None;
        for _ in 0..num_tenants {
            let tlen = varint::decode_u64(&sec, &mut pos)? as usize;
            let tend = pos
                .checked_add(tlen)
                .ok_or_else(|| DbError::Corruption("proof_leaves tenant len overflow".into()))?;
            if tend > sec.len() {
                return Err(DbError::Corruption("truncated proof_leaves directory".into()));
            }
            let tstr = std::str::from_utf8(&sec[pos..tend])
                .map_err(|_| DbError::Corruption("invalid UTF-8 in proof_leaves tenant".into()))?;
            pos = tend;
            let entry_count = varint::decode_u64(&sec, &mut pos)? as usize;
            let meta_end = pos
                .checked_add(8)
                .ok_or_else(|| DbError::Corruption("proof_leaves meta overflow".into()))?;
            if meta_end > sec.len() {
                return Err(DbError::Corruption("truncated proof_leaves offsets".into()));
            }
            let block_off = le_u32(&sec[pos..pos + 4])?;
            let block_len = le_u32(&sec[pos + 4..pos + 8])?;
            pos = meta_end;
            if tstr == tenant_id {
                matched = Some((entry_count, block_off, block_len));
            }
        }
        let payload_base = pos;
        let Some((expected_count, block_off, block_len)) = matched else {
            let empty = Arc::new(Vec::new());
            pool.insert(
                key,
                CachedCol::ProofLeaves(tenant_id.to_string(), empty.clone()),
                64 + tenant_id.len(),
            );
            return Ok(empty);
        };
        let b_start = payload_base
            .checked_add(block_off as usize)
            .ok_or_else(|| DbError::Corruption("proof_leaves block offset overflow".into()))?;
        let b_end = b_start
            .checked_add(block_len as usize)
            .ok_or_else(|| DbError::Corruption("proof_leaves block end overflow".into()))?;
        if b_end > sec.len() {
            return Err(DbError::Corruption(
                "proof_leaves tenant block out of bounds".into(),
            ));
        }
        let raw = lz4::decompress(&sec[b_start..b_end])?;
        let mut rpos = 0usize;
        let count = varint::decode_u64(&raw, &mut rpos)? as usize;
        if count != expected_count || count > crate::codec::columnar::MAX_COL_ROWS {
            return Err(DbError::Corruption(
                "proof_leaves entry count mismatch".into(),
            ));
        }
        let mut leaves = Vec::with_capacity(count.min(65_536));
        let mut approx_bytes = 64 + tenant_id.len();
        for _ in 0..count {
            let fixed_end = rpos
                .checked_add(24)
                .ok_or_else(|| DbError::Corruption("proof_leaves entry overflow".into()))?;
            if fixed_end > raw.len() {
                return Err(DbError::Corruption("truncated proof_leaves entry".into()));
            }
            let mut tid_bytes = [0u8; 16];
            tid_bytes.copy_from_slice(&raw[rpos..rpos + 16]);
            let trace_id = TraceId(tid_bytes);
            let start_row = le_u32(&raw[rpos + 16..rpos + 20])?;
            let row_count = le_u32(&raw[rpos + 20..rpos + 24])?;
            rpos = fixed_end;
            let row_end = start_row
                .checked_add(row_count)
                .ok_or_else(|| DbError::Corruption("proof_leaves row range overflow".into()))?;
            if row_end > self.zonemap.row_count {
                return Err(DbError::Corruption(
                    "proof_leaves row range exceeds segment row_count".into(),
                ));
            }
            let span_count = varint::decode_u64(&raw, &mut rpos)?;
            let tail_end = rpos
                .checked_add(40)
                .ok_or_else(|| DbError::Corruption("proof_leaves hash overflow".into()))?;
            if tail_end > raw.len() {
                return Err(DbError::Corruption("truncated proof_leaves hash".into()));
            }
            let sealed_at_ns = le_u64(&raw[rpos..rpos + 8])?;
            let mut content_hash = [0u8; 32];
            content_hash.copy_from_slice(&raw[rpos + 8..rpos + 40]);
            rpos = tail_end;
            let raw_disp_len = varint::decode_u64(&raw, &mut rpos)? as usize;
            let display_trace_id = if raw_disp_len == 0 {
                trace_id.to_hex()
            } else {
                let d_end = rpos
                    .checked_add(raw_disp_len)
                    .ok_or_else(|| DbError::Corruption("proof_leaves display len overflow".into()))?;
                if d_end > raw.len() {
                    return Err(DbError::Corruption(
                        "truncated proof_leaves display_trace_id".into(),
                    ));
                }
                let s = std::str::from_utf8(&raw[rpos..d_end])
                    .map_err(|_| {
                        DbError::Corruption("invalid UTF-8 in proof_leaves display_trace_id".into())
                    })?
                    .to_string();
                rpos = d_end;
                s
            };
            approx_bytes = approx_bytes
                .saturating_add(std::mem::size_of::<SegProofLeaf>())
                .saturating_add(display_trace_id.len());
            leaves.push(SegProofLeaf {
                trace_id,
                display_trace_id,
                start_row,
                row_count,
                span_count,
                sealed_at_ns,
                content_hash,
            });
        }
        let arc = Arc::new(leaves);
        pool.insert(
            key,
            CachedCol::ProofLeaves(tenant_id.to_string(), arc.clone()),
            approx_bytes,
        );
        Ok(arc)
    }

    /// For legacy segments lacking `proof_leaves`, compute the exact sorted candidate physical
    /// row IDs whose tenant attributes can match `tenant_id` (trimmed) using only shredded
    /// attribute columns, so callers decode ONLY matching rows via `read_spans_at_rows` instead
    /// of decoding unrelated interleaved tenants. Returns `Ok(None)` if the segment requires a
    /// full row scan (e.g., incomplete attribute index, untyped legacy columns, or default scope).
    pub(crate) fn read_tenant_candidate_rows_for_proof(
        &self,
        tenant_id: &str,
        tenant_keys: &[&str],
    ) -> Result<Option<Vec<u32>>> {
        if tenant_id.is_empty()
            || tenant_id == crate::storage::branching::DEFAULT_TENANT_ID
            || !self.has_row_groups()
            || self.incomplete_attr_index()
            || !self.has_typed_attr_values()
        {
            return Ok(None);
        }
        self.verify_legacy_crc_before_prune()?;
        if self.zonemap.unique_attr_keys == 0 || !self.zonemap.may_match_attr_trigrams(tenant_id) {
            return Ok(Some(Vec::new()));
        }
        let keys: Vec<String> = tenant_keys.iter().map(|&k| k.to_string()).collect();
        let cols = self.read_shredded_attributes_cached(&keys)?;
        let mut rows: Vec<u32> = Vec::new();
        for col in cols.values() {
            col.collect_trimmed_tenant_rows(tenant_id, &mut rows);
        }
        rows.sort_unstable();
        rows.dedup();
        Ok(Some(rows))
    }

    fn needs_attr_rows(&self, keys: &[String]) -> bool {
        use crate::storage::attr_store::AttrColType;
        if self.incomplete_attr_index() {
            return true;
        }
        if self.footer.section_offsets.contains_key("typed_attr_values") {
            return false;
        }
        // Old string and float columns lost the original row type. Recover
        // from the immutable span payload until normal compaction rewrites it.
        self.cached_attribute_catalog().is_none_or(|catalog| {
            keys.iter().any(|key| {
                catalog.get(key).is_some_and(|meta| {
                    matches!(meta.col_type, AttrColType::String | AttrColType::Float64)
                })
            })
        })
    }

    pub(crate) fn attrs_may_require_hydration(&self) -> bool {
        !self.zonemap.unindexed_attr_val_keys.is_empty() || self.incomplete_attr_index()
    }

    /// A partial directory can omit any path, including an earlier row's
    /// otherwise indexed key. Retain physical row numbers across deletions.
    fn visit_attr_rows(&self, mut f: impl FnMut(u32, Span)) -> Result<()> {
        let mut row_id = 0u32;
        self.for_each_row_group(None, None, |batch| {
            for sp in batch {
                while self.is_row_deleted(row_id as usize) {
                    row_id += 1;
                }
                f(row_id, sp);
                row_id += 1;
            }
            Ok(true)
        })?;
        Ok(())
    }

    fn read_attrs_from_rows(
        &self,
        keys: &[String],
        targets: Option<&[u32]>,
    ) -> Result<HashMap<String, DecodedAttrColumn>> {
        use crate::codec::json::JsonValue;
        let mut columns: HashMap<String, HashMap<u32, JsonValue>> = HashMap::new();
        self.visit_attr_rows(|id, sp| {
            if targets.is_some_and(|t| t.binary_search(&id).is_err()) {
                return;
            }
            let attrs = JsonValue::Object(sp.attributes);
            for key in keys {
                if let Some(v) = attrs.get(key).or_else(|| attrs.json_path(key))
                    && !matches!(v, JsonValue::Null)
                {
                    columns.entry(key.clone()).or_default().insert(id, v.clone());
                }
            }
        })?;
        Ok(columns
            .into_iter()
            .map(|(k, v)| (k, DecodedAttrColumn::from_map(v)))
            .collect())
    }

    /// Read ONLY requested shredded attribute subcolumns without decoding full span JSON!
    pub fn read_shredded_attributes(&self, keys: &[String]) -> Result<HashMap<String, DecodedAttrColumn>> {
        if keys.is_empty() || self.zonemap.unique_attr_keys == 0 {
            return Ok(HashMap::new());
        }
        if self.needs_attr_rows(keys) {
            return self.read_attrs_from_rows(keys, None);
        }
        let block = ShreddedAttrBlock::decode(&self.read_section("shredded_attrs")?)?;
        let mut out = HashMap::with_capacity(keys.len());
        for k in keys {
            if block.may_contain_key(k) {
                out.insert(k.clone(), block.read_attribute(k)?);
            }
        }
        Ok(out)
    }

    /// Stable immutable content fingerprint for sharded decoded-column LRU caching.
    #[inline]
    pub fn cache_fingerprint(&self) -> u64 {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&self.zonemap.segment_id.to_le_bytes());
        buf.extend_from_slice(&self.file_size_bytes.to_le_bytes());
        buf.extend_from_slice(&self.zonemap.row_count.to_le_bytes());
        buf.extend_from_slice(&self.zonemap.min_lsn.to_le_bytes());
        buf.extend_from_slice(&self.zonemap.max_lsn.to_le_bytes());
        buf.extend_from_slice(&self.zonemap.min_start_ns.to_le_bytes());
        buf.extend_from_slice(&self.zonemap.max_start_ns.to_le_bytes());
        buf.extend_from_slice(self.path.to_string_lossy().as_bytes());
        if let Some(ref rk) = self.remote_key {
            buf.extend_from_slice(rk.as_bytes());
        }
        let h = crate::crypto::blake3::hash(&buf);
        u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
    }

    /// True column-level projection pushdown + 128 MiB sharded LRU decoded-column buffer pool!
    /// Decodes ONLY the exact columns requested in `mask` (e.g. 1-2 columns instead of all 22!)
    /// and preserves dictionary IDs (`DecodedStringCol::Dict`) for zero-allocation SIMD filter & GROUP BY!
    pub fn read_projected_columns(&self, mask: ColMask) -> Result<ProjectedColumns> {
        self.check_legacy_crc()?;
        let fp = self.cache_fingerprint();
        let pool = global_column_pool();
        let mut out = ProjectedColumns {
            row_count: self.zonemap.row_count as usize,
            ..ProjectedColumns::default()
        };

        let expected_rows = out.row_count;

        #[derive(Clone, Copy)]
        enum CoreColKind {
            Str,
            U64,
            U8FromI64,
            TraceIds,
            SpanIds,
            ParentSpanIds,
            F64,
        }

        const CORE_COL_SPECS: &[(u32, &str, CoreColKind)] = &[
            (ColMask::NAME, "col_name", CoreColKind::Str),
            (ColMask::SESSION_ID, "col_session", CoreColKind::Str),
            (ColMask::MODEL, "col_model", CoreColKind::Str),
            (ColMask::PROVIDER, "col_provider", CoreColKind::Str),
            (ColMask::AGENT, "col_agent", CoreColKind::Str),
            (ColMask::TOOL, "col_tool", CoreColKind::Str),
            (ColMask::USER, "col_user", CoreColKind::Str),
            (ColMask::CONV, "col_conv", CoreColKind::Str),
            (ColMask::EXPERIMENT, "col_experiment", CoreColKind::Str),
            (ColMask::GENERATION, "col_gen", CoreColKind::Str),
            (ColMask::KIND, "col_kind", CoreColKind::U8FromI64),
            (ColMask::STATUS, "col_status", CoreColKind::U8FromI64),
            (ColMask::START_NS, "col_start_ns", CoreColKind::U64),
            (ColMask::DURATION_NS, "col_duration_ns", CoreColKind::U64),
            (ColMask::INPUT_TOKENS, "col_input_tokens", CoreColKind::U64),
            (ColMask::OUTPUT_TOKENS, "col_output_tokens", CoreColKind::U64),
            (
                ColMask::CACHE_READ_TOKENS,
                "col_cache_read_tokens",
                CoreColKind::U64,
            ),
            (ColMask::STEP_INDEX, "col_step_index", CoreColKind::U64),
            (ColMask::TRACE_ID, "col_trace_ids", CoreColKind::TraceIds),
            (ColMask::SPAN_ID, "col_span_ids", CoreColKind::SpanIds),
            (
                ColMask::PARENT_SPAN_ID,
                "col_parent_span_ids",
                CoreColKind::ParentSpanIds,
            ),
            (ColMask::COST_USD, "col_cost_usd", CoreColKind::F64),
        ];

        fn decode_core_col(
            kind: CoreColKind,
            sec_name: &str,
            raw_sec: &[u8],
            expected_rows: usize,
        ) -> Result<(CachedCol, usize)> {
            match kind {
                CoreColKind::Str => {
                    let dec = Arc::new(decode_string_column_dict(raw_sec)?);
                    if dec.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "column {} length {} != segment row_count {}",
                            sec_name,
                            dec.len(),
                            expected_rows
                        )));
                    }
                    let bytes = dec.approx_heap_bytes();
                    Ok((CachedCol::Str(dec), bytes))
                }
                CoreColKind::U64 => {
                    let dec = Arc::new(decode_u64_column_rle(raw_sec)?);
                    if dec.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "column {} length {} != segment row_count {}",
                            sec_name,
                            dec.len(),
                            expected_rows
                        )));
                    }
                    let bytes = dec.approx_heap_bytes();
                    Ok((CachedCol::U64(dec), bytes))
                }
                CoreColKind::U8FromI64 => {
                    let dec = decode_i64_column_as_u8(raw_sec)?;
                    if dec.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "column {} length {} != segment row_count {}",
                            sec_name,
                            dec.len(),
                            expected_rows
                        )));
                    }
                    let bytes = dec.len() + 24;
                    Ok((CachedCol::U8(Arc::new(dec)), bytes))
                }
                CoreColKind::TraceIds => {
                    let raw = decompress_section(raw_sec)?;
                    let (chunks, rem) = raw.as_chunks::<16>();
                    if !rem.is_empty() || chunks.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "col_trace_ids length {} != segment row_count {}",
                            chunks.len(),
                            expected_rows
                        )));
                    }
                    let mut tids = Vec::with_capacity(chunks.len());
                    for &b in chunks {
                        tids.push(TraceId(b));
                    }
                    let bytes = tids.len() * 16 + 24;
                    Ok((CachedCol::TraceIds(Arc::new(tids)), bytes))
                }
                CoreColKind::SpanIds => {
                    let raw = decompress_section(raw_sec)?;
                    let (chunks, rem) = raw.as_chunks::<8>();
                    if !rem.is_empty() || chunks.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "col_span_ids length {} != segment row_count {}",
                            chunks.len(),
                            expected_rows
                        )));
                    }
                    let mut sids = Vec::with_capacity(chunks.len());
                    for &b in chunks {
                        sids.push(SpanId(b));
                    }
                    let bytes = sids.len() * 8 + 24;
                    Ok((CachedCol::SpanIds(Arc::new(sids)), bytes))
                }
                CoreColKind::ParentSpanIds => {
                    let raw = decompress_section(raw_sec)?;
                    let bm_bytes = expected_rows.div_ceil(8);
                    let expected_len = bm_bytes.saturating_add(expected_rows.saturating_mul(8));
                    if raw.len() != expected_len {
                        return Err(DbError::Corruption(format!(
                            "col_parent_span_ids length {} != expected {}",
                            raw.len(),
                            expected_len
                        )));
                    }
                    let bm = &raw[..bm_bytes];
                    let (chunks, _) = raw[bm_bytes..].as_chunks::<8>();
                    let mut pids = Vec::with_capacity(expected_rows);
                    for (i, &b) in chunks.iter().enumerate() {
                        if (bm[i >> 3] & (1u8 << (i & 7))) != 0 {
                            pids.push(Some(SpanId(b)));
                        } else {
                            pids.push(None);
                        }
                    }
                    let bytes = pids.len() * std::mem::size_of::<Option<SpanId>>() + 24;
                    Ok((CachedCol::ParentSpanIds(Arc::new(pids)), bytes))
                }
                CoreColKind::F64 => {
                    let dec = Arc::new(decode_f64_column_compressed(raw_sec)?);
                    if dec.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "col_cost_usd length {} != segment row_count {}",
                            dec.len(),
                            expected_rows
                        )));
                    }
                    let bytes = dec.approx_heap_bytes();
                    Ok((CachedCol::F64(dec), bytes))
                }
            }
        }

        fn assign_projected_col(
            out: &mut ProjectedColumns,
            bit: u32,
            sec_name: &str,
            col: CachedCol,
            expected_rows: usize,
        ) -> Result<()> {
            match (bit, col) {
                (ColMask::NAME, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.names = Some(a);
                }
                (ColMask::SESSION_ID, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.session_ids = Some(a);
                }
                (ColMask::MODEL, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.models = Some(a);
                }
                (ColMask::PROVIDER, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.providers = Some(a);
                }
                (ColMask::AGENT, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.agents = Some(a);
                }
                (ColMask::TOOL, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.tools = Some(a);
                }
                (ColMask::USER, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.user_ids = Some(a);
                }
                (ColMask::CONV, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.conversation_ids = Some(a);
                }
                (ColMask::EXPERIMENT, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.experiments = Some(a);
                }
                (ColMask::GENERATION, CachedCol::Str(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.generation_ids = Some(a);
                }
                (ColMask::KIND, CachedCol::U8(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.kinds = Some(a);
                }
                (ColMask::STATUS, CachedCol::U8(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.statuses = Some(a);
                }
                (ColMask::START_NS, CachedCol::U64(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.start_ns = Some(a);
                }
                (ColMask::DURATION_NS, CachedCol::U64(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.duration_ns = Some(a);
                }
                (ColMask::INPUT_TOKENS, CachedCol::U64(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.input_tokens = Some(a);
                }
                (ColMask::OUTPUT_TOKENS, CachedCol::U64(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.output_tokens = Some(a);
                }
                (ColMask::CACHE_READ_TOKENS, CachedCol::U64(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.cache_read_tokens = Some(a);
                }
                (ColMask::STEP_INDEX, CachedCol::U64(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(format!(
                            "cached column {sec_name} length {} != segment row_count {expected_rows}",
                            a.len()
                        )));
                    }
                    out.step_indices = Some(a);
                }
                (ColMask::TRACE_ID, CachedCol::TraceIds(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(
                            "cached col_trace_ids length mismatch".into(),
                        ));
                    }
                    out.trace_ids = Some(a);
                }
                (ColMask::SPAN_ID, CachedCol::SpanIds(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(
                            "cached col_span_ids length mismatch".into(),
                        ));
                    }
                    out.span_ids = Some(a);
                }
                (ColMask::PARENT_SPAN_ID, CachedCol::ParentSpanIds(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(
                            "cached col_parent_span_ids length mismatch".into(),
                        ));
                    }
                    out.parent_span_ids = Some(a);
                }
                (ColMask::COST_USD, CachedCol::F64(a)) => {
                    if a.len() != expected_rows {
                        return Err(DbError::Corruption(
                            "cached col_cost_usd length mismatch".into(),
                        ));
                    }
                    out.cost_usd = Some(Arc::new(a.to_dense()));
                    out.cost_usd_col = Some(a);
                }
                _ => {
                    return Err(DbError::Corruption(format!(
                        "cached column type mismatch for {sec_name}"
                    )));
                }
            }
            Ok(())
        }

        // First probe LRU pool for all requested columns, recording misses once!
        let mut misses: Vec<(u32, &'static str, CoreColKind)> = Vec::new();
        for &(bit, sec_name, kind) in CORE_COL_SPECS {
            if !mask.has(bit) {
                continue;
            }
            if bit == ColMask::PARENT_SPAN_ID
                && !self.footer.section_offsets.contains_key("col_parent_span_ids")
            {
                continue;
            }
            if !self.footer.section_offsets.contains_key(sec_name) {
                return Err(DbError::Corruption(format!("missing section '{sec_name}'")));
            }
            let key = ColCacheKey::core(fp, bit);
            if let Some(cached) = pool.get(&key) {
                assign_projected_col(&mut out, bit, sec_name, cached, expected_rows)?;
            } else {
                misses.push((bit, sec_name, kind));
            }
        }

        if misses.is_empty() {
            return Ok(out);
        }

        // Coalesced single-RTT remote core-column fetch (`#418` P1 #1):
        // When backed by a cold remote object store and 2+ requested columns miss the LRU pool,
        // coalesce all missed section ranges into ONE `get_ranges_coalesced` HTTP GET, decrypt
        // each slice via `maybe_decrypt_section`, and decode in memory!
        let mut prefetched_remote: HashMap<&'static str, Vec<u8>> = HashMap::new();
        if self.is_remote() && misses.len() >= 2 {
            let remote_opt = if let (Some(k), Some(s)) = (&self.remote_key, &self.remote_store) {
                Some((k.clone(), s.clone()))
            } else {
                self.remote_fallback.read().ok().and_then(|g| g.clone())
            };
            if let Some((rkey, rstore)) = remote_opt {
                let mut miss_secs: Vec<(&'static str, u32)> = Vec::new();
                let mut miss_ranges: Vec<crate::storage::object_store::ByteRange> = Vec::new();
                for &(_bit, sec_name, _kind) in &misses {
                    if let Some(&(off, len)) = self.footer.section_offsets.get(sec_name)
                        && len > 0
                    {
                        miss_secs.push((sec_name, len));
                        miss_ranges
                            .push(crate::storage::object_store::ByteRange::new(off, len as u64));
                    }
                }
                if miss_ranges.len() >= 2 {
                    // On 20+ Gbps GCS/S3 links, reading a <= 1 MiB gap costs ~0.4ms vs 150ms+ for
                    // an extra HTTP Range-GET RTT, collapsing multi-column scans (e.g. C4) into 1–2 GETs.
                    let chunks = rstore.get_ranges_coalesced(
                        &rkey,
                        &miss_ranges,
                        1024 * 1024,
                        12 * 1024 * 1024,
                    )?;
                    if chunks.len() != miss_secs.len() {
                        return Err(DbError::Corruption(format!(
                            "coalesced remote column read returned {} chunks, expected {}",
                            chunks.len(),
                            miss_secs.len()
                        )));
                    }
                    prefetched_remote.reserve(miss_secs.len());
                    for ((sec_name, expected_len), raw_chunk) in
                        miss_secs.into_iter().zip(chunks)
                    {
                        if raw_chunk.len() != expected_len as usize {
                            return Err(DbError::Corruption(format!(
                                "short coalesced remote section '{sec_name}' read: expected {expected_len}, got {}",
                                raw_chunk.len()
                            )));
                        }
                        self.verify_section_crc(sec_name, &raw_chunk)?;
                        let plain = maybe_decrypt_section(
                            &self.path,
                            Some(self.zonemap.segment_id),
                            sec_name,
                            &raw_chunk,
                            self.key_ring.as_ref(),
                        )?;
                        prefetched_remote.insert(sec_name, plain);
                    }
                }
            }
        }
        // Local non-mmap batched NVMe column fetch (`io_uring` on Linux / positioned `pread`
        // fallback elsewhere): when reading 2+ missed columns from a local non-mmap `.tseg` file
        // (e.g. above `DEFAULT_MAX_MMAP_SEGMENTS`), open the file ONCE and submit all column byte
        // ranges in a single batched `io_uring_enter` syscall without touching mmap or remote GCS!
        let mut prefetched_local: HashMap<&'static str, Vec<u8>> = HashMap::new();
        if self.mmap.is_none()
            && misses.len() >= 2
            && self.path.exists()
            && let Ok(file) = File::open(&self.path)
        {
            let mut local_secs: Vec<&'static str> = Vec::with_capacity(misses.len());
            let mut local_ranges: Vec<(u64, usize)> = Vec::with_capacity(misses.len());
            for &(_bit, sec_name, _kind) in &misses {
                if let Some(&(off, len)) = self.footer.section_offsets.get(sec_name) {
                    local_secs.push(sec_name);
                    local_ranges.push((off, len as usize));
                }
            }
            if local_ranges.len() >= 2 {
                let raw_chunks =
                    crate::storage::io_uring_io::read_ranges_batched(&file, &local_ranges)?;
                prefetched_local.reserve(local_secs.len());
                for (sec_name, raw_chunk) in local_secs.into_iter().zip(raw_chunks) {
                    self.verify_section_crc(sec_name, &raw_chunk)?;
                    let plain = maybe_decrypt_section(
                        &self.path,
                        Some(self.zonemap.segment_id),
                        sec_name,
                        &raw_chunk,
                        self.key_ring.as_ref(),
                    )?;
                    prefetched_local.insert(sec_name, plain);
                }
            }
        }
        let get_sec = |sec_name: &str| -> Result<std::borrow::Cow<'_, [u8]>> {
            if let Some(buf) = prefetched_remote.get(sec_name) {
                Ok(std::borrow::Cow::Borrowed(buf.as_slice()))
            } else if let Some(buf) = prefetched_local.get(sec_name) {
                Ok(std::borrow::Cow::Borrowed(buf.as_slice()))
            } else {
                self.read_section_cow(sec_name)
            }
        };

        // Parallel multi-column decode (`C4`/`C7`/`C8`/`A2`): when `expected_rows >= 32_768`
        // and `>= 2` requested columns miss the LRU pool, batch `MADV_WILLNEED` readahead on local
        // mmap segments so the kernel issues concurrent NVMe DMA across all requested columns
        // before gathering raw slices and decoding in parallel across up to 4 threads.
        if expected_rows >= 32_768 && misses.len() >= 2 {
            #[cfg(unix)]
            if let Some(ref mmap) = self.mmap {
                for &(_bit, sec_name, _kind) in &misses {
                    if let Some(&(off, len)) = self.footer.section_offsets.get(sec_name)
                        && len > 0
                    {
                        mmap.advise_willneed(off, len as usize);
                    }
                }
            }
            let mut jobs: Vec<(u32, &'static str, CoreColKind, std::borrow::Cow<'_, [u8]>)> =
                Vec::with_capacity(misses.len());
            for (bit, sec_name, kind) in misses {
                jobs.push((bit, sec_name, kind, get_sec(sec_name)?));
            }
            type DecodedCoreSlot = Option<Result<(u32, &'static str, CachedCol, usize)>>;
            let workers = jobs.len().min(4);
            let chunk_size = jobs.len().div_ceil(workers);
            let mut decoded_slots: Vec<DecodedCoreSlot> =
                (0..jobs.len()).map(|_| None).collect();
            std::thread::scope(|s| {
                let jobs_ref = &jobs;
                for (ci, out_chunk) in decoded_slots.chunks_mut(chunk_size).enumerate() {
                    let start = ci * chunk_size;
                    s.spawn(move || {
                        for (off, slot) in out_chunk.iter_mut().enumerate() {
                            let (bit, sec_name, kind, ref raw) = jobs_ref[start + off];
                            *slot = Some(
                                decode_core_col(kind, sec_name, raw, expected_rows)
                                    .map(|(col, bytes)| (bit, sec_name, col, bytes)),
                            );
                        }
                    });
                }
            });
            for slot in decoded_slots {
                let (bit, sec_name, col, bytes) = slot.expect("parallel col worker populated slot")?;
                pool.insert(ColCacheKey::core(fp, bit), col.clone(), bytes);
                assign_projected_col(&mut out, bit, sec_name, col, expected_rows)?;
            }
        } else {
            for (bit, sec_name, kind) in misses {
                let raw = get_sec(sec_name)?;
                let (col, bytes) = decode_core_col(kind, sec_name, &raw, expected_rows)?;
                pool.insert(ColCacheKey::core(fp, bit), col.clone(), bytes);
                assign_projected_col(&mut out, bit, sec_name, col, expected_rows)?;
            }
        }

        Ok(out)
    }

    /// Cached version of `read_shredded_attributes` backed by the 128 MiB sharded LRU column pool!
    /// Warm multi-tenant RLS & custom-attribute queries return `Arc<DecodedAttrColumn>` in ~30ns
    /// without re-decompressing `shredded_attrs`!
    pub fn read_shredded_attributes_cached(
        &self,
        keys: &[String],
    ) -> Result<HashMap<String, Arc<DecodedAttrColumn>>> {
        self.check_legacy_crc()?;
        if keys.is_empty() || self.zonemap.unique_attr_keys == 0 {
            return Ok(HashMap::new());
        }
        if self.needs_attr_rows(keys) {
            let cols = self.read_attrs_from_rows(keys, None)?;
            return Ok(cols.into_iter().map(|(k, v)| (k, Arc::new(v))).collect());
        }
        let fp = self.cache_fingerprint();
        let pool = global_column_pool();
        let mut out = HashMap::with_capacity(keys.len());
        let mut missing = Vec::new();
        for k in keys {
            let ck = ColCacheKey::attr(fp, k);
            match pool.get(&ck) {
                Some(CachedCol::ShreddedAttr(arc)) => {
                    out.insert(k.clone(), arc);
                }
                Some(CachedCol::AttrAbsent) => {
                    // Cached negative lookup: key definitely not in this segment!
                }
                _ => missing.push(k),
            }
        }
        if !missing.is_empty() {
            const SA02_DIR_CACHE_BIT: u32 = 0x7FFF_0001;
            // Cold ObjectStore zero-amplification `SA02` byte-range sub-column reader:
            // reads ONLY the tiny `SA02` directory (cached once) + coalesced byte ranges of the
            // requested `missing` keys (`~2–16 KiB`) instead of downloading the entire multi-MB
            // `shredded_attrs` section! When `section_crcs` is active, require
            // per-subcolumn CRC32Cs carried inside the CRC-verified `sa02_dir` (`CR01` trailer);
            // otherwise fall back to full `read_section_cow("shredded_attrs")` CRC verification.
            let require_subcol_crc = !self.footer.section_crcs.is_empty();
            let has_verified_subcol_crcs = self
                .sa02_dir
                .as_ref()
                .is_some_and(|d| d.subcol_crcs.is_some());
            if self.mmap.is_none()
                && !self.path.exists()
                && self.key_ring.is_none()
                && (!require_subcol_crc || has_verified_subcol_crcs)
                && let Some(&(sec_off, sec_len)) = self.footer.section_offsets.get("shredded_attrs")
                && sec_len > if self.sa02_dir.is_some() { 64 * 1024 } else { 384 * 1024 }
                && let Some((rkey, rstore)) = {
                    if let (Some(k), Some(s)) = (&self.remote_key, &self.remote_store) {
                        Some((k.clone(), s.clone()))
                    } else {
                        self.remote_fallback.read().ok().and_then(|g| g.clone())
                    }
                }
            {
                use crate::storage::attr_store::{Sa02DirParseResult, Sa02RemoteDir};
                use crate::storage::object_store::ByteRange;
                let dir_ck = ColCacheKey::core(fp, SA02_DIR_CACHE_BIT);
                let mut initial_prefix: Option<Vec<u8>> = None;
                let dir_opt: Option<Arc<Sa02RemoteDir>> =
                    if let Some(ref pre) = self.sa02_dir {
                        Some(Arc::clone(pre))
                    } else if let Some(CachedCol::Sa02Dir(d)) = pool.get(&dir_ck) {
                        Some(d)
                    } else {
                        let first_len = (128 * 1024u64).min(sec_len as u64);
                        if let Ok(mut pfx) = rstore.get_range(&rkey, sec_off, sec_off + first_len - 1)
                        {
                            let parsed = match ShreddedAttrBlock::parse_sa02_remote_dir_from_prefix(
                                &pfx,
                                sec_len as u64,
                            ) {
                                Ok(Sa02DirParseResult::Parsed(d)) => Some(d),
                                Ok(Sa02DirParseResult::NeedMore(want))
                                    if (want as u64) <= (sec_len as u64) && want > pfx.len() =>
                                {
                                    if let Ok(extra) = rstore.get_range(
                                        &rkey,
                                        sec_off + (pfx.len() as u64),
                                        sec_off + (want as u64) - 1,
                                    ) {
                                        pfx.extend_from_slice(&extra);
                                        match ShreddedAttrBlock::parse_sa02_remote_dir_from_prefix(
                                            &pfx,
                                            sec_len as u64,
                                        ) {
                                            Ok(Sa02DirParseResult::Parsed(d)) => Some(d),
                                            _ => None,
                                        }
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            };
                            if let Some(d) = parsed {
                                let arc = Arc::new(d);
                                let est = arc.approx_heap_bytes();
                                pool.insert(dir_ck, CachedCol::Sa02Dir(arc.clone()), est);
                                initial_prefix = Some(pfx);
                                Some(arc)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };

                if let Some(dir) = dir_opt {
                    let mut ranges: Vec<ByteRange> = Vec::with_capacity(missing.len());
                    let mut range_keys: Vec<&String> = Vec::with_capacity(missing.len());
                    let mut tail_keys: Vec<&String> = Vec::new();
                    let mut pfx_ready: Vec<(&String, DecodedAttrColumn)> = Vec::new();
                    let mut pfx_ok = true;

                    for k in &missing {
                        if !dir.key_bloom.may_contain(k.as_bytes()) {
                            let ck = ColCacheKey::attr(fp, k);
                            pool.insert(ck, CachedCol::AttrAbsent, 32);
                            continue;
                        }
                        if let Some(&(rel_off, blen)) = dir.subcols.get(k.as_str()) {
                            if let Some(ref pfx) = initial_prefix
                                && (rel_off + blen) as usize <= pfx.len()
                            {
                                match ShreddedAttrBlock::decode_subcolumn_bytes(
                                    &pfx[rel_off as usize..(rel_off + blen) as usize],
                                ) {
                                    Ok(col) => pfx_ready.push((k, col)),
                                    Err(_) => {
                                        pfx_ok = false;
                                        break;
                                    }
                                }
                            } else {
                                ranges.push(ByteRange::new(sec_off + rel_off, blen));
                                range_keys.push(k);
                            }
                        } else if dir.tail_section_len > 0 {
                            tail_keys.push(k);
                        } else {
                            let ck = ColCacheKey::attr(fp, k);
                            pool.insert(ck, CachedCol::AttrAbsent, 32);
                        }
                    }

                    if pfx_ok {
                        let tail_range_idx = if !tail_keys.is_empty() {
                            let idx = ranges.len();
                            ranges.push(ByteRange::new(
                                sec_off + dir.tail_section_off,
                                dir.tail_section_len,
                            ));
                            Some(idx)
                        } else {
                            None
                        };

                        let fetched_opt = if ranges.is_empty() {
                            Some(Vec::new())
                        } else {
                            // 1 MiB coalesce gap / 8 MiB merged cap collapses scattered multi-attribute
                            // SA02 subcolumns (e.g. A2's 7 attributes) into 1–2 HTTP GETs instead of 5–7.
                            rstore
                                .get_ranges_coalesced(&rkey, &ranges, 1024 * 1024, 8 * 1024 * 1024)
                                .ok()
                                .filter(|v| v.len() == ranges.len())
                        };

                        if let Some(fetched) = fetched_opt {
                            // Verify per-subcolumn and tail hardware CRC32Cs BEFORE decoding so
                            // bit flips inside remote SA02 subcolumns fail closed.
                            if let Some(ref scrcs) = dir.subcol_crcs {
                                for (k, buf) in range_keys.iter().zip(fetched.iter()) {
                                    let Some(&expected) = scrcs.get(k.as_str()) else {
                                        return Err(DbError::Corruption(format!(
                                            "missing SA02 subcolumn CRC32C for '{k}' in {:?}",
                                            self.path
                                        )));
                                    };
                                    let got = crc32c(buf);
                                    if got != expected {
                                        return Err(DbError::Corruption(format!(
                                            "CRC32C mismatch in remote SA02 subcolumn '{k}' of {:?}: expected {expected:#010x}, got {got:#010x}",
                                            self.path
                                        )));
                                    }
                                }
                                if let Some(tidx) = tail_range_idx {
                                    let Some(expected_tail) = dir.tail_crc else {
                                        return Err(DbError::Corruption(format!(
                                            "missing SA02 tail CRC32C in {:?}",
                                            self.path
                                        )));
                                    };
                                    let got_tail = crc32c(&fetched[tidx]);
                                    if got_tail != expected_tail {
                                        return Err(DbError::Corruption(format!(
                                            "CRC32C mismatch in remote SA02 tail of {:?}: expected {expected_tail:#010x}, got {got_tail:#010x}",
                                            self.path
                                        )));
                                    }
                                }
                            }
                            let mut decode_all_ok = true;
                            let mut ready: Vec<(&String, DecodedAttrColumn)> = pfx_ready;
                            let fetched_subcol_bytes: usize = fetched
                                .iter()
                                .take(range_keys.len())
                                .map(|b| b.len())
                                .sum();
                            if range_keys.len() >= 2
                                && (self.zonemap.row_count >= 32_768
                                    || fetched_subcol_bytes >= 64 * 1024)
                            {
                                let workers = range_keys.len().min(4);
                                let chunk_size = range_keys.len().div_ceil(workers);
                                let mut slots: Vec<Option<Result<(&String, DecodedAttrColumn)>>> =
                                    (0..range_keys.len()).map(|_| None).collect();
                                std::thread::scope(|s| {
                                    let rk_ref = &range_keys;
                                    let f_ref = &fetched;
                                    for (ci, out_chunk) in slots.chunks_mut(chunk_size).enumerate()
                                    {
                                        let start = ci * chunk_size;
                                        s.spawn(move || {
                                            for (off, slot) in out_chunk.iter_mut().enumerate() {
                                                let idx = start + off;
                                                let k = rk_ref[idx];
                                                *slot = Some(
                                                    ShreddedAttrBlock::decode_subcolumn_bytes(
                                                        &f_ref[idx],
                                                    )
                                                    .map(|col| (k, col)),
                                                );
                                            }
                                        });
                                    }
                                });
                                for slot in slots {
                                    match slot.expect("remote SA02 worker populated slot") {
                                        Ok(pair) => ready.push(pair),
                                        Err(_) => {
                                            decode_all_ok = false;
                                            break;
                                        }
                                    }
                                }
                            } else {
                                for (k, buf) in range_keys.iter().zip(fetched.iter()) {
                                    match ShreddedAttrBlock::decode_subcolumn_bytes(buf) {
                                        Ok(col) => ready.push((k, col)),
                                        Err(_) => {
                                            decode_all_ok = false;
                                            break;
                                        }
                                    }
                                }
                            }
                            if decode_all_ok
                                && let Some(tidx) = tail_range_idx
                            {
                                let tbuf = &fetched[tidx];
                                for k in tail_keys {
                                    match ShreddedAttrBlock::decode_tail_from_prefixed_bytes(
                                        tbuf, k,
                                    ) {
                                        Ok(col) => ready.push((k, col)),
                                        Err(_) => {
                                            decode_all_ok = false;
                                            break;
                                        }
                                    }
                                }
                            }
                            if decode_all_ok {
                                for (k, col) in ready {
                                    let ck = ColCacheKey::attr(fp, k);
                                    if col.is_empty() {
                                        pool.insert(ck, CachedCol::AttrAbsent, 32);
                                    } else {
                                        let dec = Arc::new(col);
                                        let est = dec.approx_heap_bytes();
                                        pool.insert(
                                            ck,
                                            CachedCol::ShreddedAttr(dec.clone()),
                                            est,
                                        );
                                        out.insert(k.clone(), dec);
                                    }
                                }
                                return Ok(out);
                            }
                        }
                    }
                }
            }

            #[cfg(unix)]
            if self.key_ring.is_some()
                && missing.len() >= 2
                && self.zonemap.row_count >= 32_768
                && let Some(ref mmap) = self.mmap
                && let Some(&(sec_off, sec_len)) = self.footer.section_offsets.get("shredded_attrs")
                && sec_len > 0
            {
                mmap.advise_willneed(sec_off, sec_len as usize);
            }
            let sec = self.read_section_cow("shredded_attrs")?;
            // Batch asynchronous NVMe page-in (`MADV_WILLNEED`) for requested `SA02` subcolumns
            // on local mmap segments before parallel attribute decode workers fault them.
            #[cfg(unix)]
            if self.key_ring.is_none()
                && missing.len() >= 2
                && self.zonemap.row_count >= 32_768
                && let Some(ref mmap) = self.mmap
                && let Some(&(sec_off, sec_len)) = self.footer.section_offsets.get("shredded_attrs")
                && sec_len > 0
            {
                use crate::storage::attr_store::{Sa02DirParseResult, Sa02RemoteDir};
                let dir_ck = ColCacheKey::core(fp, SA02_DIR_CACHE_BIT);
                let dir_opt: Option<Arc<Sa02RemoteDir>> = if let Some(ref pre) = self.sa02_dir {
                    Some(Arc::clone(pre))
                } else if let Some(CachedCol::Sa02Dir(d)) = pool.get(&dir_ck) {
                    Some(d)
                } else if let Ok(Sa02DirParseResult::Parsed(d)) =
                    ShreddedAttrBlock::parse_sa02_remote_dir_from_prefix(&sec, sec.len() as u64)
                {
                    let arc = Arc::new(d);
                    let est = arc.approx_heap_bytes();
                    pool.insert(dir_ck, CachedCol::Sa02Dir(arc.clone()), est);
                    Some(arc)
                } else {
                    None
                };
                if let Some(dir) = dir_opt {
                    let mut advised_tail = false;
                    for k in &missing {
                        if !dir.key_bloom.may_contain(k.as_bytes()) {
                            continue;
                        }
                        if let Some(&(rel_off, blen)) = dir.subcols.get(k.as_str()) {
                            if let Ok(blen_usize) = usize::try_from(blen)
                                && blen_usize > 0
                            {
                                mmap.advise_willneed(sec_off.saturating_add(rel_off), blen_usize);
                            }
                        } else if !advised_tail
                            && let Ok(tlen_usize) = usize::try_from(dir.tail_section_len)
                            && tlen_usize > 0
                        {
                            mmap.advise_willneed(
                                sec_off.saturating_add(dir.tail_section_off),
                                tlen_usize,
                            );
                            advised_tail = true;
                        }
                    }
                } else {
                    mmap.advise_willneed(sec_off, sec_len as usize);
                }
            }
            let missing_refs: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
            let mut decoded = ShreddedAttrBlock::read_attributes_from_bytes_parallel(
                &sec,
                &missing_refs,
                self.zonemap.row_count >= 32_768,
            )?;
            for k in missing {
                let ck = ColCacheKey::attr(fp, k);
                if let Some(col) = decoded.remove(k) {
                    if col.is_empty() {
                        pool.insert(ck, CachedCol::AttrAbsent, 32);
                    } else {
                        let dec = Arc::new(col);
                        let est = dec.approx_heap_bytes();
                        pool.insert(ck, CachedCol::ShreddedAttr(dec.clone()), est);
                        out.insert(k.clone(), dec);
                    }
                } else {
                    pool.insert(ck, CachedCol::AttrAbsent, 32);
                }
            }
        }
        Ok(out)
    }

    /// Point-read shredded attributes ONLY for `sorted_target_rows` (reuses the L1 column cache
    /// when already hot; on cold miss, uses O(1) FSST `get_one` on high-cardinality string columns
    /// like UUID `__trajectdb_raw_*` without decoding all 51k rows!).
    pub fn read_shredded_attributes_at_rows(
        &self,
        keys: &[String],
        sorted_target_rows: &[u32],
    ) -> Result<HashMap<String, Arc<DecodedAttrColumn>>> {
        self.check_legacy_crc()?;
        if keys.is_empty() || sorted_target_rows.is_empty() || self.zonemap.unique_attr_keys == 0 {
            return Ok(HashMap::new());
        }
        if self.needs_attr_rows(keys) {
            let cols = self.read_attrs_from_rows(keys, Some(sorted_target_rows))?;
            return Ok(cols.into_iter().map(|(k, v)| (k, Arc::new(v))).collect());
        }
        let fp = self.cache_fingerprint();
        let pool = global_column_pool();
        let mut out = HashMap::with_capacity(keys.len());
        let mut missing = Vec::new();
        for k in keys {
            let ck = ColCacheKey::attr(fp, k);
            match pool.get(&ck) {
                Some(CachedCol::ShreddedAttr(arc)) => {
                    out.insert(k.clone(), arc);
                }
                Some(CachedCol::AttrAbsent) => {}
                _ => missing.push(k),
            }
        }
        if !missing.is_empty() {
            let sec = self.read_section_cow("shredded_attrs")?;
            let missing_refs: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
            let decoded = ShreddedAttrBlock::read_attributes_at_rows_from_bytes(
                &sec,
                &missing_refs,
                sorted_target_rows,
            )?;
            for (k, col) in decoded {
                if !col.is_empty() {
                    out.insert(k, Arc::new(col));
                }
            }
        }
        Ok(out)
    }

    /// Global "Search ALL Attributes" bitmask evaluation over this segment's shredded & tail attributes.
    pub fn eval_any_attr_contains_mask(&self, needle_low: &str, mask: &mut [u64]) -> Result<()> {
        if self.zonemap.unique_attr_keys == 0 {
            return Ok(());
        }
        if self.incomplete_attr_index() {
            return self.visit_attr_rows(|id, sp| {
                if crate::query::executor::span_matches_any_attr_contains_inline(
                    &sp, needle_low, needle_low.as_bytes(),
                ) {
                    mask[id as usize / 64] |= 1 << (id % 64);
                }
            });
        }
        let sec = self.read_section_cow("shredded_attrs")?;
        ShreddedAttrBlock::eval_any_attr_contains_from_bytes(
            &sec,
            needle_low,
            self.zonemap.row_count as usize,
            mask,
        )
    }

    /// Zero-decompression O(1) directory check for whether any attribute key in `keys` exists in
    /// this segment's `SA02` shredded directory (`Ok(None)` if an overflow tail must be consulted).
    pub fn has_any_shredded_attr_key(&self, keys: &[&str]) -> Result<Option<bool>> {
        if keys.is_empty() || self.zonemap.unique_attr_keys == 0 {
            return Ok(Some(false));
        }
        if self.incomplete_attr_index() {
            return Ok(None);
        }
        let sec = self.read_section_cow("shredded_attrs")?;
        ShreddedAttrBlock::has_any_key_in_bytes(&sec, keys)
    }

    /// Return the shredded attribute catalog (key -> type, non_null_count, min/max zonemap)
    /// without decoding row payloads or subcolumn bodies — powers instant `attribute_catalog`!
    pub fn read_attribute_catalog(
        &self,
    ) -> Result<std::collections::BTreeMap<String, crate::storage::attr_store::AttrZoneMap>> {
        self.check_legacy_crc()?;
        if self.zonemap.unique_attr_keys == 0 {
            return Ok(std::collections::BTreeMap::new());
        }
        // On cold remote ObjectStore without AEAD encryption, fetch ONLY the tiny `SA02` header +
        // directory prefix instead of pulling the entire multi-MiB attribute subcolumn payload over
        // GCS/S3. When `section_crcs` is active, verify the prefix against `sa02_dir`'s
        // CRC-protected `prefix_crc` (failing closed on mismatch), or fall back to full section CRC.
        if self.mmap.is_none()
            && !self.path.exists()
            && self.key_ring.is_none()
            && let Some(&(off, len)) = self.footer.section_offsets.get("shredded_attrs")
            && len > 65_536
        {
            let remote_src = if let (Some(k), Some(s)) = (&self.remote_key, &self.remote_store) {
                Some((k.clone(), s.clone()))
            } else {
                self.remote_fallback.read().ok().and_then(|g| g.clone())
            };
            if let Some((rkey, rstore)) = remote_src {
                if !self.footer.section_crcs.is_empty() {
                    if let Some(ref dir) = self.sa02_dir
                        && let Some(expected_crc) = dir.prefix_crc
                        && dir.prefix_len > 0
                        && dir.prefix_len <= len as u64
                        && dir.prefix_len <= 256 * 1024
                    {
                        let prefix = rstore.get_range(&rkey, off, off + dir.prefix_len - 1)?;
                        if prefix.len() as u64 != dir.prefix_len {
                            return Err(DbError::Corruption(format!(
                                "short remote SA02 catalog prefix read in {:?}",
                                self.path
                            )));
                        }
                        let got = crc32c(&prefix);
                        if got != expected_crc {
                            return Err(DbError::Corruption(format!(
                                "CRC32C mismatch in remote SA02 catalog prefix of {:?}: expected {expected_crc:#010x}, got {got:#010x}",
                                self.path
                            )));
                        }
                        return ShreddedAttrBlock::read_catalog_from_bytes(&prefix);
                    }
                } else {
                    let prefix_len = 65_536u64.min(len as u64);
                    if let Ok(prefix) = rstore.get_range(&rkey, off, off + prefix_len - 1)
                        && let Ok(cat) = ShreddedAttrBlock::read_catalog_from_bytes(&prefix)
                    {
                        return Ok(cat);
                    }
                }
            }
        }
        ShreddedAttrBlock::read_catalog_from_bytes(&self.read_section_cow("shredded_attrs")?)
    }

    /// Return the full attribute catalog for this segment, including mixed-type and overflow keys
    /// stored in the shared tail. Returns `(catalog, paths_truncated)` so callers can fall back to
    /// scanning live spans only when per-span path truncation occurred.
    pub fn read_attribute_catalog_full(
        &self,
    ) -> Result<(
        std::collections::BTreeMap<String, crate::storage::attr_store::AttrZoneMap>,
        bool,
    )> {
        self.check_legacy_crc()?;
        if self.zonemap.unique_attr_keys == 0 {
            return Ok((std::collections::BTreeMap::new(), false));
        }
        if self.incomplete_attr_index() {
            return Ok((std::collections::BTreeMap::new(), true));
        }
        let has_tail = self
            .sa02_dir
            .as_ref()
            .is_some_and(|dir| dir.tail_section_len > 0);
        if !has_tail {
            let cat = self.read_attribute_catalog()?;
            if cat.len() >= self.zonemap.unique_attr_keys as usize {
                return Ok((cat, false));
            }
        }
        ShreddedAttrBlock::read_catalog_with_tail_from_bytes(
            &self.read_section_cow("shredded_attrs")?,
        )
    }

    /// Cached O(1) view of this segment's `SA02` shredded attribute catalog.
    pub fn cached_attribute_catalog(
        &self,
    ) -> Option<&BTreeMap<String, crate::storage::attr_store::AttrZoneMap>> {
        if let Some(cat) = self.attr_catalog_cache.get() {
            return Some(cat);
        }
        let cat = self.read_attribute_catalog().ok()?;
        let _ = self.attr_catalog_cache.set(cat);
        self.attr_catalog_cache.get()
    }

    /// Returns `true` ONLY when `key` may contain non-scalar nested JSON objects/arrays or
    /// FastCDC-offloaded (`__tdb_cdc__`) blobs requiring full `Span` hydration.
    ///
    /// Pure high-cardinality scalar numeric/boolean subcolumns (`Int64`, `Float64`, `Bool`) that
    /// merely overflowed `attr_val_bloom`'s `MAX_UNIQUE_VALS_PER_KEY` (1,024) cap return `false`
    /// so SIMD aggregations (`AVG`/`MIN`/`MAX`/`P95`/`WHERE > N`) stay on the O(1)-RAM fast path!
    pub fn attr_requires_hydration(&self, key: &str) -> bool {
        if self.incomplete_attr_index() {
            return true;
        }
        self.attr_requires_fast_path_fallback(key)
    }

    /// Per-segment fast-path hydration check: unlike [`Self::attr_requires_hydration`], this does
    /// NOT force the entire query off the vectorized path solely because this segment has an
    /// incomplete attribute index (`>4,096` leaves or legacy Bloom-less segment), because
    /// [`Self::read_shredded_attributes`], [`Self::read_shredded_attributes_cached`], and
    /// [`Self::read_shredded_attributes_at_rows`] already fall back to row payloads per-segment.
    pub fn attr_requires_fast_path_fallback(&self, key: &str) -> bool {
        if self.zonemap.unindexed_attr_val_keys.is_empty() {
            return false;
        }
        let k_low = key.to_ascii_lowercase();
        if !self.zonemap.unindexed_attr_val_keys.contains(&k_low) {
            return self.zonemap.may_have_offloaded_parent(&k_low);
        }
        if let Some(cat) = self.cached_attribute_catalog() {
            let zm_opt = cat.get(key).or_else(|| {
                cat.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v)
            });
            if let Some(zm) = zm_opt {
                let is_primitive_num_or_bool = matches!(
                    zm.col_type,
                    crate::storage::attr_store::AttrColType::Int64
                        | crate::storage::attr_store::AttrColType::Float64
                        | crate::storage::attr_store::AttrColType::Bool
                );
                if is_primitive_num_or_bool
                    && (zm.non_null_count >= 512 || zm.non_null_count == self.zonemap.row_count)
                {
                    let child_prefix = format!("{k_low}.");
                    let has_nested_child = cat
                        .keys()
                        .any(|k| k.to_ascii_lowercase().starts_with(&child_prefix));
                    if !has_nested_child {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Returns `true` when any shorter prefix of `key`, cut at `.` or `[`, is stored whole in
    /// this segment — either as a dedicated attribute subcolumn (compared ASCII
    /// case-insensitively) or potentially inside a non-empty overflow tail (counted as stored
    /// whole whenever reading the tail would be required to know).
    pub(crate) fn has_whole_attr_prefix(&self, key: &str) -> bool {
        if self.zonemap.unique_attr_keys == 0 || key.starts_with(['.', '[']) {
            return false;
        }
        let prefixes: Vec<&str> = key
            .match_indices(['.', '['])
            .map(|(idx, _)| &key[..idx])
            .collect();
        if prefixes.is_empty() {
            return false;
        }
        if self.incomplete_attr_index() {
            return true;
        }
        let matches_any = |col: &str| prefixes.iter().any(|p| col.eq_ignore_ascii_case(p));
        if let Some(ref dir) = self.sa02_dir {
            if dir.subcols.keys().any(|col| matches_any(col)) {
                return true;
            }
            return dir.tail_section_len > 1
                || dir.subcols.len() < self.zonemap.unique_attr_keys as usize
                || self.zonemap.shredded_attr_keys < self.zonemap.unique_attr_keys;
        }
        let Some(cat) = self.cached_attribute_catalog() else {
            return true;
        };
        if cat.keys().any(|col| matches_any(col)) {
            return true;
        }
        cat.len() < self.zonemap.unique_attr_keys as usize
            || self.zonemap.shredded_attr_keys < self.zonemap.unique_attr_keys
    }

    pub fn has_row_groups(&self) -> bool {
        self.footer.section_offsets.contains_key("rg_dir")
    }

    /// Returns `true` when this segment is backed by a cold remote object store (no local mmap/file).
    #[inline]
    pub fn is_remote(&self) -> bool {
        self.mmap.is_none() && !self.path.exists()
    }

    /// Returns `true` when this `.tseg` segment carries the dedicated columnar
    /// `col_parent_span_ids` section (zero-hydration parent-child graph & self-JOIN scans).
    pub fn has_parent_span_id_col(&self) -> bool {
        self.footer
            .section_offsets
            .contains_key("col_parent_span_ids")
    }

    /// Returns `true` when this `.tseg` carries the pre-indexed `sa02_dir` section (0 prefix RTTs on S3/GCS).
    pub fn has_sa02_dir(&self) -> bool {
        self.sa02_dir.is_some() || self.footer.section_offsets.contains_key("sa02_dir")
    }

    /// Returns `true` when this `.tseg` carries `8,192`-row primary-key sparse `granule_marks`.
    pub fn has_granule_marks(&self) -> bool {
        self.footer.section_offsets.contains_key("granule_marks")
    }

    /// Read and decode the `8,192`-row primary-key sparse `granule_marks` section if present.
    /// Return the actual [`CompressionProfile`] persisted in this `.tseg` segment's footer
    /// metadata (defaults to `Balanced` for legacy segments written before profile markers existed).
    pub fn compression_profile(&self) -> CompressionProfile {
        if self
            .footer
            .section_offsets
            .contains_key(CODEC_PROFILE_FAST_SECTION)
        {
            CompressionProfile::Fast
        } else if self
            .footer
            .section_offsets
            .contains_key(CODEC_PROFILE_MAX_RATIO_SECTION)
        {
            CompressionProfile::MaxRatio
        } else {
            // Explicit CODEC_PROFILE_BALANCED_SECTION or legacy pre-marker segments default to Balanced.
            let _ = self
                .footer
                .section_offsets
                .contains_key(CODEC_PROFILE_BALANCED_SECTION);
            CompressionProfile::Balanced
        }
    }

    pub fn read_granule_marks(&self) -> Result<Option<Vec<GranuleMark>>> {
        if !self.has_granule_marks() {
            return Ok(None);
        }
        let raw =
            decompress_section_bounded(&self.read_section_cow("granule_marks")?, 2 * 1024 * 1024)?;
        Ok(Some(GranuleMark::decode_list(&raw)?))
    }

    /// Cached accessor for `8,192`-row primary-key sparse `granule_marks` (0 extra HTTP RTTs on remote open!).
    pub fn read_granule_marks_cached(&self) -> Option<Arc<Vec<GranuleMark>>> {
        self.check_legacy_crc().ok()?;
        self.granule_marks_cache
            .get_or_init(|| self.read_granule_marks().ok().flatten().map(Arc::new))
            .clone()
    }

    /// Read the compact row-group directory (`rg_dir`) enabling range-GET pruning by time & trace_id!
    pub fn read_row_group_dir(&self) -> Result<Vec<RowGroupMeta>> {
        if !self.has_row_groups() {
            return Ok(Vec::new());
        }
        let raw = decompress_section(&self.read_section_cow("rg_dir")?)?;
        RowGroupMeta::decode_list(&raw)
    }

    fn decode_span_block_filtered(
        raw: &[u8],
        base_row: usize,
        dv: Option<&DeletionVector>,
    ) -> Result<Vec<Span>> {
        let mut pos = 0usize;
        let count = varint::decode_u64(raw, &mut pos)? as usize;
        let mut out = Vec::with_capacity(count.min(raw.len() / 8 + 1));
        Self::visit_span_rows(raw, pos, count, base_row, dv, |_, row| {
            out.push(Span::decode_bin(row)?);
            Ok(())
        })?;
        record_decoded_span_rows(out.len());
        Ok(out)
    }

    #[inline]
    fn visit_span_rows(
        raw: &[u8],
        pos: usize,
        count: usize,
        base_row: usize,
        dv: Option<&DeletionVector>,
        mut visit: impl FnMut(usize, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let _ = Self::visit_span_rows_until(raw, pos, count, base_row, dv, |row_idx, row| {
            visit(row_idx, row)?;
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        Ok(())
    }

    #[inline]
    fn visit_span_rows_until(
        raw: &[u8],
        mut pos: usize,
        count: usize,
        base_row: usize,
        dv: Option<&DeletionVector>,
        mut visit: impl FnMut(usize, &[u8]) -> Result<std::ops::ControlFlow<()>>,
    ) -> Result<std::ops::ControlFlow<()>> {
        for row_offset in 0..count {
            let slen = varint::decode_u64(raw, &mut pos)? as usize;
            let row_end = pos
                .checked_add(slen)
                .ok_or_else(|| DbError::Corruption("span row length overflow in .tseg".into()))?;
            if row_end > raw.len() {
                return Err(DbError::Corruption("truncated span row in .tseg".into()));
            }
            let global_row = base_row.saturating_add(row_offset);
            let deleted = match (dv, u32::try_from(global_row)) {
                (Some(d), Ok(r)) => d.contains(r),
                _ => false,
            };
            if !deleted && visit(global_row, &raw[pos..row_end])?.is_break() {
                return Ok(std::ops::ControlFlow::Break(()));
            }
            pos = row_end;
        }
        Ok(std::ops::ControlFlow::Continue(()))
    }

    /// DELETE needs both physical row numbers for the local deletion vector
    /// and the original, unhydrated WAL-format bytes for portable row identities.
    pub(crate) fn visit_live_span_bytes(
        &self,
        mut visit: impl FnMut(usize, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let _ = self.visit_live_span_bytes_until(|row_idx, row| {
            visit(row_idx, row)?;
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        Ok(())
    }

    /// Like [`Self::visit_live_span_bytes`], stopping cleanly without reading further row groups
    /// when `visit` returns `ControlFlow::Break(())`.
    pub(crate) fn visit_live_span_bytes_until(
        &self,
        mut visit: impl FnMut(usize, &[u8]) -> Result<std::ops::ControlFlow<()>>,
    ) -> Result<std::ops::ControlFlow<()>> {
        let mut block = |section: &str, base| -> Result<std::ops::ControlFlow<()>> {
            let raw = decompress_section(&self.read_section_cow(section)?)?;
            let mut pos = 0;
            let count = varint::decode_u64(&raw, &mut pos)? as usize;
            Self::visit_span_rows_until(
                &raw,
                pos,
                count,
                base,
                self.deletion_vec.as_deref(),
                &mut visit,
            )
        };
        if !self.has_row_groups() {
            return block("rows", 0);
        }
        for rg in self.read_row_group_dir()? {
            if block(&format!("rg_{}", rg.rg_idx), rg.start_row as usize)?.is_break() {
                return Ok(std::ops::ControlFlow::Break(()));
            }
        }
        Ok(std::ops::ControlFlow::Continue(()))
    }

    /// Stateless query scan. Account the compressed section and declared raw
    /// frame size before decompression. Decode individual rows, including in
    /// legacy single-section segments, so a visitor can stop inside a group.
    pub(crate) fn visit_query_rows(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
        time: (Option<u64>, Option<u64>),
        range: Option<std::ops::Range<usize>>,
        visit: impl FnMut(usize, Span) -> Result<bool>,
    ) -> Result<bool> {
        self.visit_query_rows_matching(qctx, time, range, |_| true, visit)
    }

    /// Apply an optional row-group predicate before fetching compressed bytes.
    /// The predicate runs once per directory entry, in directory order. The
    /// same bounded decoder handles local and remote candidate scans.
    pub(crate) fn visit_query_rows_matching(
        &self,
        qctx: &crate::query::executor::QueryExecutionContext,
        time: (Option<u64>, Option<u64>),
        range: Option<std::ops::Range<usize>>,
        mut include_group: impl FnMut(&RowGroupMeta) -> bool,
        mut visit: impl FnMut(usize, Span) -> Result<bool>,
    ) -> Result<bool> {
        use crate::query::executor::QueryScratch;
        qctx.check()?;
        let mut scan = |section: &str, base_row: usize| -> Result<bool> {
            qctx.check()?;
            let mut frame = QueryScratch::new(qctx);
            if let Some((_, size)) = self.footer.section_offsets.get(section) {
                frame.reserve(*size as usize)?;
            }
            let compressed = self.read_section_cow(section)?;
            let header = compressed
                .get(1..5)
                .ok_or_else(|| DbError::Corruption("short span row group frame".into()))?;
            let size = le_u32(header)? as usize;
            frame.reserve(size)?;
            let raw = decompress_section_bounded(&compressed, size)?;
            let mut pos = 0;
            let count = varint::decode_u64(&raw, &mut pos)? as usize;
            for offset in 0..count {
                qctx.check()?;
                let row = base_row.saturating_add(offset);
                if range.as_ref().is_some_and(|r| row >= r.end) {
                    break;
                }
                let len = varint::decode_u64(&raw, &mut pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .filter(|&end| end <= raw.len())
                    .ok_or_else(|| DbError::Corruption("truncated stateless span row".into()))?;
                if range.as_ref().is_none_or(|r| r.contains(&row)) && !self.is_row_deleted(row) {
                    let mut decoded = QueryScratch::new(qctx);
                    decoded.reserve(len.saturating_add(std::mem::size_of::<Span>()))?;
                    let span = Span::decode_bin(&raw[pos..end])?;
                    record_decoded_span_rows(1);
                    let actual = crate::storage::stateless_ingest::span_memory_bytes(&span);
                    decoded.reserve(actual.saturating_sub(len + std::mem::size_of::<Span>()))?;
                    if !visit(row, span)? {
                        return Ok(false);
                    }
                }
                pos = end;
            }
            Ok(true)
        };
        if !self.has_row_groups() {
            return scan("rows", 0);
        }
        for group in self.read_row_group_dir()? {
            qctx.check()?;
            let start = group.start_row as usize;
            let end = start.saturating_add(group.row_count as usize);
            if !include_group(&group)
                || !group.overlaps_time_range(time.0, time.1)
                || range
                    .as_ref()
                    .is_some_and(|r| r.end <= start || r.start >= end)
            {
                continue;
            }
            if !scan(&format!("rg_{}", group.rg_idx), start)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Read ONE independent compressed row group (`rg_{rg_idx}`) via a single range GET / seek,
    /// automatically skipping any rows soft-deleted in `<seg_path>.tdv`!
    pub fn read_row_group(&self, rg_idx: u32) -> Result<Vec<Span>> {
        let base_row = self
            .read_row_group_dir()
            .ok()
            .and_then(|dir| dir.into_iter().find(|m| m.rg_idx == rg_idx))
            .map(|m| m.start_row as usize)
            .unwrap_or_else(|| (rg_idx as usize).saturating_mul(ROW_GROUP_ROWS));
        let sec = format!("rg_{rg_idx}");
        let raw = decompress_section(&self.read_section_cow(&sec)?)?;
        Self::decode_span_block_filtered(&raw, base_row, self.deletion_vec.as_deref())
    }

    /// Convenience alias for `read_row_group` (respects `.tdv` deletion vector).
    #[inline]
    pub fn scan_row_group(&self, rg_idx: u32) -> Result<Vec<Span>> {
        self.read_row_group(rg_idx)
    }

    /// Read a single physical row `row_idx` from this segment, returning `Ok(None)` immediately
    /// if `row_idx` is out of bounds or marked deleted in `<seg_path>.tdv`.
    pub fn read_span_at(&self, row_idx: usize) -> Result<Option<Span>> {
        if row_idx >= self.zonemap.row_count as usize || self.is_row_deleted(row_idx) {
            return Ok(None);
        }
        let mut spans = self.read_span_range(row_idx, row_idx + 1)?;
        Ok(spans.pop())
    }

    /// Read ONLY the specified sorted physical `row_idx: u32` rows (e.g. candidate row IDs returned
    /// by `fst_search_rows`), decompressing each touched row group AT MOST ONCE and skipping all
    /// non-matching and `.tdv`-deleted rows without `Span::decode_bin` allocations!
    pub fn read_spans_at_rows(&self, sorted_rows: &[u32]) -> Result<Vec<Span>> {
        if sorted_rows.is_empty() {
            return Ok(Vec::new());
        }
        let total = (self.zonemap.row_count as usize).min(crate::codec::columnar::MAX_COL_ROWS);
        let mut live_rows: Vec<usize> = Vec::with_capacity(sorted_rows.len());
        let mut prev: Option<usize> = None;
        for &r in sorted_rows {
            let ru = r as usize;
            if ru >= total || self.is_row_deleted(ru) {
                continue;
            }
            if prev == Some(ru) {
                continue;
            }
            prev = Some(ru);
            live_rows.push(ru);
        }
        if live_rows.is_empty() {
            return Ok(Vec::new());
        }
        if !live_rows.is_sorted() {
            live_rows.sort_unstable();
            live_rows.dedup();
        }

        let mut out = Vec::with_capacity(live_rows.len());
        self.visit_live_span_rows(&live_rows, |_, sp| out.push(sp))?;
        Ok(out)
    }

    /// Visit sorted, distinct, live physical rows without retaining the decoded spans.
    /// Read the directory once and each touched group once, even for large candidate lists.
    pub(crate) fn visit_live_span_rows(
        &self,
        live_rows: &[usize],
        mut visit: impl FnMut(usize, Span),
    ) -> Result<()> {
        let Some(&last) = live_rows.last() else { return Ok(()) };
        if self.has_row_groups() {
            let dir = self.read_row_group_dir()?;
            let mut i = 0usize;
            while i < live_rows.len() {
                let row = live_rows[i];
                let meta_idx = dir.partition_point(|m| {
                    (m.start_row as usize).saturating_add(m.row_count as usize) <= row
                });
                let Some(meta) = dir.get(meta_idx) else {
                    i += 1;
                    continue;
                };
                let rg_idx = meta.rg_idx as usize;
                let rg_base = meta.start_row as usize;
                let rg_end = rg_base.saturating_add(meta.row_count as usize);
                if row < rg_base || row >= rg_end {
                    i += 1;
                    continue;
                }
                let mut j = i + 1;
                while j < live_rows.len() && live_rows[j] < rg_end {
                    j += 1;
                }
                let raw = decompress_section(&self.read_section_cow(&format!("rg_{rg_idx}"))?)?;
                let mut rpos = 0usize;
                let rg_total = varint::decode_u64(&raw, &mut rpos)? as usize;
                if rg_total > crate::codec::columnar::MAX_COL_ROWS {
                    return Err(DbError::Corruption("row group count exceeds cap".into()));
                }
                let last_local = (live_rows[j - 1] - rg_base).min(rg_total.saturating_sub(1));
                let mut target_idx = i;
                let mut decoded_in_rg = 0usize;
                for local_row in 0..=last_local {
                    if local_row >= rg_total || target_idx >= j {
                        break;
                    }
                    let slen = varint::decode_u64(&raw, &mut rpos)? as usize;
                    let row_end = rpos
                        .checked_add(slen)
                        .ok_or_else(|| DbError::Corruption("span row length overflow in .tseg rg".into()))?;
                    if row_end > raw.len() {
                        return Err(DbError::Corruption("truncated span row in .tseg rg".into()));
                    }
                    if live_rows[target_idx] - rg_base == local_row {
                        visit(live_rows[target_idx], Span::decode_bin(&raw[rpos..row_end])?);
                        decoded_in_rg += 1;
                        target_idx += 1;
                    }
                    rpos = row_end;
                }
                record_decoded_span_rows(decoded_in_rg);
                i = j;
            }
            return Ok(());
        }

        // Legacy single-blob `rows` fallback
        let raw = decompress_section(&self.read_section("rows")?)?;
        let mut rpos = 0usize;
        let n = varint::decode_u64(&raw, &mut rpos)? as usize;
        if n > crate::codec::columnar::MAX_COL_ROWS {
            return Err(DbError::Corruption("legacy rows count exceeds cap".into()));
        }
        let last_row = last.min(n.saturating_sub(1));
        let mut target_idx = 0usize;
        let mut decoded_legacy = 0usize;
        for row_idx in 0..=last_row {
            if row_idx >= n || target_idx >= live_rows.len() {
                break;
            }
            let slen = varint::decode_u64(&raw, &mut rpos)? as usize;
            let row_end = rpos
                .checked_add(slen)
                .ok_or_else(|| DbError::Corruption("span row length overflow in .tseg".into()))?;
            if row_end > raw.len() {
                return Err(DbError::Corruption("truncated span row in .tseg".into()));
            }
            if live_rows[target_idx] == row_idx {
                visit(row_idx, Span::decode_bin(&raw[rpos..row_end])?);
                decoded_legacy += 1;
                target_idx += 1;
            }
            rpos = row_end;
        }
        record_decoded_span_rows(decoded_legacy);
        Ok(())
    }

    /// Stream row groups filtered by an arbitrary `rg_predicate(RowGroupMeta) -> bool` one group
    /// at a time into `f`. Stops immediately on `Ok(false)` (early-stop LIMIT) or `Err(e)`!
    pub fn for_each_row_group_filtered<P, F>(&self, mut rg_predicate: P, mut f: F) -> Result<bool>
    where
        P: FnMut(&RowGroupMeta) -> bool,
        F: FnMut(Vec<Span>) -> Result<bool>,
    {
        if self.has_row_groups() {
            let dir = self.read_row_group_dir()?;
            for rg in dir {
                if !rg_predicate(&rg) {
                    continue;
                }
                let spans = self.read_row_group(rg.rg_idx)?;
                if spans.is_empty() {
                    continue;
                }
                if !f(spans)? {
                    return Ok(false);
                }
            }
            Ok(true)
        } else {
            let raw = decompress_section(&self.read_section("rows")?)?;
            let spans =
                Self::decode_span_block_filtered(&raw, 0, self.deletion_vec.as_deref())?;
            if spans.is_empty() {
                return Ok(true);
            }
            f(spans)
        }
    }

    /// Stream row groups matching `[min_start_ns, max_start_ns]` one group at a time into `f`.
    /// Stops immediately when `f` returns `Ok(false)` (early-stop LIMIT) or `Err(e)` (cancellation/timeout/memory cap)!
    pub fn for_each_row_group<F>(
        &self,
        min_start_ns: Option<u64>,
        max_start_ns: Option<u64>,
        f: F,
    ) -> Result<bool>
    where
        F: FnMut(Vec<Span>) -> Result<bool>,
    {
        self.for_each_row_group_filtered(|rg| rg.overlaps_time_range(min_start_ns, max_start_ns), f)
    }

    /// Read all live (non-deleted) spans in this segment (row-group aware, backwards-compatible with legacy `rows`).
    pub fn read_all_spans(&self) -> Result<Vec<Span>> {
        if self.has_row_groups() {
            let dir = self.read_row_group_dir()?;
            let dir_rows: usize = dir
                .iter()
                .fold(0usize, |acc, rg| acc.saturating_add(rg.row_count as usize));
            let mut out =
                Vec::with_capacity((self.live_row_count() as usize).min(dir_rows).min(65_536));
            for rg in dir {
                out.extend(self.read_row_group(rg.rg_idx)?);
            }
            return Ok(out);
        }
        let raw = decompress_section(&self.read_section("rows")?)?;
        Self::decode_span_block_filtered(&raw, 0, self.deletion_vec.as_deref())
    }

    /// Read an exact contiguous row slice `[start_row..end_row)` from this segment using
    /// row-group byte skipping (`O(end_row - start_row)` — used by zero-downtime online rebalance!),
    /// automatically excluding any rows soft-deleted in `<seg_path>.tdv`.
    pub fn read_span_range(&self, start_row: usize, end_row: usize) -> Result<Vec<Span>> {
        let total = (self.zonemap.row_count as usize).min(crate::codec::columnar::MAX_COL_ROWS);
        let end = end_row.min(total);
        if start_row >= end {
            return Ok(Vec::new());
        }
        if self.has_row_groups() {
            let dir = self.read_row_group_dir()?;
            let mut out = Vec::with_capacity((end - start_row).min(65_536));
            for rg in dir {
                let rg_base = rg.start_row as usize;
                let rg_end = rg_base.saturating_add(rg.row_count as usize);
                if rg_end <= start_row || rg_base >= end {
                    continue;
                }
                let local_start = start_row.saturating_sub(rg_base);
                let local_end = end.saturating_sub(rg_base).min(rg.row_count as usize);
                out.extend(self.read_row_group_slice(rg.rg_idx, rg_base, local_start, local_end)?);
            }
            return Ok(out);
        }
        // Legacy v2 single-blob `rows` fallback
        let raw = decompress_section(&self.read_section("rows")?)?;
        let mut rpos = 0usize;
        let n = varint::decode_u64(&raw, &mut rpos)? as usize;
        if n > crate::codec::columnar::MAX_COL_ROWS {
            return Err(DbError::Corruption("legacy rows count exceeds cap".into()));
        }
        let stop = end.min(n);
        let mut out = Vec::with_capacity(stop.saturating_sub(start_row).min(65_536));
        for row_idx in 0..stop {
            let slen = varint::decode_u64(&raw, &mut rpos)? as usize;
            let row_end = rpos
                .checked_add(slen)
                .ok_or_else(|| DbError::Corruption("span row length overflow in .tseg".into()))?;
            if row_end > raw.len() {
                return Err(DbError::Corruption("truncated span row in .tseg".into()));
            }
            if row_idx >= start_row && !self.is_row_deleted(row_idx) {
                out.push(Span::decode_bin(&raw[rpos..row_end])?);
            }
            rpos = row_end;
        }
        record_decoded_span_rows(out.len());
        Ok(out)
    }

    /// Decode only `[local_start..local_end)` live span rows inside one row group, skipping non-matching
    /// and soft-deleted rows by jumping `varint(len)` bytes with ZERO `Span::decode_bin` allocations!
    fn read_row_group_slice(
        &self,
        rg_idx: u32,
        rg_base: usize,
        local_start: usize,
        local_end: usize,
    ) -> Result<Vec<Span>> {
        let raw = decompress_section(&self.read_section_cow(&format!("rg_{rg_idx}"))?)?;
        let mut rpos = 0usize;
        let total = varint::decode_u64(&raw, &mut rpos)? as usize;
        if total > crate::codec::columnar::MAX_COL_ROWS {
            return Err(DbError::Corruption("row group count exceeds cap".into()));
        }
        let end = local_end.min(total);
        if local_start >= end {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity((end - local_start).min(65_536));
        for row_idx in 0..end {
            let slen = varint::decode_u64(&raw, &mut rpos)? as usize;
            let row_end = rpos
                .checked_add(slen)
                .ok_or_else(|| DbError::Corruption("span row length overflow in .tseg rg".into()))?;
            if row_end > raw.len() {
                return Err(DbError::Corruption("truncated span row in .tseg rg".into()));
            }
            if row_idx >= local_start && !self.is_row_deleted(rg_base.saturating_add(row_idx)) {
                out.push(Span::decode_bin(&raw[rpos..row_end])?);
            }
            rpos = row_end;
        }
        record_decoded_span_rows(out.len());
        Ok(out)
    }

    /// Returns `true` if this segment contains a sorted deduplicated `trace_index` section.
    pub fn has_trace_index(&self) -> bool {
        self.footer.section_offsets.contains_key("trace_index")
    }

    /// Issue an asynchronous `MADV_WILLNEED` readahead hint for a named section on mmap-backed
    /// local segments so the kernel pipelines NVMe DMA concurrently with sibling column reads.
    #[inline]
    pub fn advise_section_willneed(&self, sec_name: &str) {
        #[cfg(unix)]
        if let Some(ref mmap) = self.mmap
            && let Some(&(off, len)) = self.footer.section_offsets.get(sec_name)
            && len > 0
        {
            mmap.advise_willneed(off, len as usize);
        }
        #[cfg(not(unix))]
        let _ = sec_name;
    }

    /// Read pre-computed `trace_id_hll` (`HllSketch` of all unique `TraceId` hex strings in this
    /// segment) backed by the 256 MiB LRU column pool! Returns `Ok(None)` on legacy segments.
    pub fn read_trace_id_hll_cached(&self) -> Result<Option<Arc<crate::cluster::hll::HllSketch>>> {
        self.check_legacy_crc()?;
        if !self.footer.section_offsets.contains_key("trace_id_hll") {
            return Ok(None);
        }
        let key = ColCacheKey::core(self.cache_fingerprint(), 1 << 31);
        let pool = global_column_pool();
        if let Some(CachedCol::TraceHll(arc)) = pool.get(&key) {
            return Ok(Some(arc));
        }
        let sec = self.read_section_cow("trace_id_hll")?;
        let hll = Arc::new(crate::cluster::hll::HllSketch::from_bytes(&sec)?);
        pool.insert(key, CachedCol::TraceHll(hll.clone()), 16 * 1024 + 64);
        Ok(Some(hll))
    }

    /// Read sorted `trace_index` (`(trace_id_bytes, start_row, count)`) backed by the 128 MiB LRU pool!
    pub fn read_trace_index_cached(&self) -> Result<Arc<TraceIndexTable>> {
        self.check_legacy_crc()?;
        let key = ColCacheKey::core(self.cache_fingerprint(), 1 << 30);
        let pool = global_column_pool();
        if let Some(CachedCol::TraceIndex(arc)) = pool.get(&key) {
            return Ok(arc);
        }
        let idx_raw = decompress_section(&self.read_section_cow("trace_index")?)?;
        let mut pos = 0usize;
        let entries = varint::decode_u64(&idx_raw, &mut pos)? as usize;
        if entries > crate::codec::columnar::MAX_COL_ROWS {
            return Err(DbError::Corruption("trace_index entries exceeds cap".into()));
        }
        let mut out = Vec::with_capacity(entries.min(65_536));
        let mut prev_tid: Option<[u8; 16]> = None;
        for _ in 0..entries {
            let entry_end = pos
                .checked_add(24)
                .ok_or_else(|| DbError::Corruption("trace_index offset overflow".into()))?;
            if entry_end > idx_raw.len() {
                return Err(DbError::Corruption("truncated trace_index entry".into()));
            }
            let mut tid = [0u8; 16];
            tid.copy_from_slice(&idx_raw[pos..pos + 16]);
            if let Some(prev) = prev_tid
                && tid <= prev
            {
                return Err(DbError::Corruption(
                    "unsorted or duplicate trace_id in trace_index".into(),
                ));
            }
            prev_tid = Some(tid);
            let start_row = le_u32(&idx_raw[pos + 16..pos + 20])?;
            let count = le_u32(&idx_raw[pos + 20..pos + 24])?;
            pos = entry_end;
            out.push((tid, start_row, count));
        }
        let bytes = out.len() * 24 + 24;
        let arc = Arc::new(out);
        pool.insert(key, CachedCol::TraceIndex(arc.clone()), bytes);
        Ok(arc)
    }

    /// Read spans matching a specific `trace_id` while enforcing per-query deadline and memory
    /// budgets from `qctx`.
    pub fn read_trace_spans_with_ctx(
        &self,
        trace_id: &TraceId,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> Result<Vec<Span>> {
        qctx.check()?;
        self.verify_legacy_crc_before_prune()?;
        if !self.zonemap.may_match_trace(trace_id) {
            return Ok(Vec::new());
        }
        if self.footer.section_offsets.contains_key("trace_index") {
            let idx = self.read_trace_index_cached()?;
            let Ok(pos) = idx.binary_search_by(|(tid, _, _)| tid.cmp(&trace_id.0)) else {
                return Ok(Vec::new());
            };
            let (_, start_u32, count_u32) = idx[pos];
            let start_row = start_u32 as usize;
            let count = count_u32 as usize;
            if count == 0 {
                return Ok(Vec::new());
            }
            let seg_total = self.zonemap.row_count as usize;
            let end_row = start_row
                .checked_add(count)
                .ok_or_else(|| DbError::Corruption("trace_index row range overflow".into()))?;
            if seg_total > crate::codec::columnar::MAX_COL_ROWS || end_row > seg_total {
                return Err(DbError::Corruption(
                    "trace_index row range exceeds segment row_count".into(),
                ));
            }
            if self.has_row_groups() {
                let dir = self.read_row_group_dir()?;
                let mut out = Vec::with_capacity(count.min(4_096));
                let mut seen = 0usize;
                for rg in dir {
                    qctx.check()?;
                    let rg_base = rg.start_row as usize;
                    let rg_end = rg_base.saturating_add(rg.row_count as usize);
                    if rg_end <= start_row || rg_base >= end_row {
                        continue;
                    }
                    let local_start = start_row.saturating_sub(rg_base);
                    let local_end = end_row.saturating_sub(rg_base).min(rg.row_count as usize);
                    for sp in self.read_row_group_slice(rg.rg_idx, rg_base, local_start, local_end)? {
                        seen += 1;
                        if seen.is_multiple_of(256) {
                            qctx.check()?;
                        }
                        if sp.trace_id == *trace_id {
                            qctx.reserve_memory(crate::storage::stateless_ingest::span_memory_bytes(&sp))?;
                            out.push(sp);
                        }
                    }
                }
                return Ok(out);
            }
            let raw = lz4::decompress(&self.read_section("rows")?)?;
            let mut rpos = 0;
            let total = varint::decode_u64(&raw, &mut rpos)? as usize;
            if total > crate::codec::columnar::MAX_COL_ROWS || end_row > total {
                return Err(DbError::Corruption(
                    "trace_index row range exceeds legacy rows count".into(),
                ));
            }
            let mut out = Vec::with_capacity(count.min(4_096));
            for row_idx in 0..total {
                if row_idx.is_multiple_of(256) {
                    qctx.check()?;
                }
                let slen = varint::decode_u64(&raw, &mut rpos)? as usize;
                let row_end = rpos
                    .checked_add(slen)
                    .ok_or_else(|| DbError::Corruption("span row length overflow in .tseg".into()))?;
                if row_end > raw.len() {
                    return Err(DbError::Corruption("truncated span row in .tseg".into()));
                }
                if row_idx >= start_row && row_idx < end_row && !self.is_row_deleted(row_idx) {
                    let sp = Span::decode_bin(&raw[rpos..row_end])?;
                    qctx.reserve_memory(crate::storage::stateless_ingest::span_memory_bytes(&sp))?;
                    out.push(sp);
                }
                rpos = row_end;
                if row_idx + 1 >= end_row {
                    break;
                }
            }
            return Ok(out);
        }
        if self.has_row_groups() {
            let dir = self.read_row_group_dir()?;
            let mut out = Vec::new();
            let mut seen = 0usize;
            for rg in dir {
                qctx.check()?;
                if *trace_id < rg.min_trace_id || *trace_id > rg.max_trace_id {
                    continue;
                }
                for sp in self.read_row_group(rg.rg_idx)? {
                    seen += 1;
                    if seen.is_multiple_of(256) {
                        qctx.check()?;
                    }
                    if sp.trace_id == *trace_id {
                        qctx.reserve_memory(crate::storage::stateless_ingest::span_memory_bytes(&sp))?;
                        out.push(sp);
                    }
                }
            }
            return Ok(out);
        }
        Ok(Vec::new())
    }

    /// Read spans matching a specific `trace_id` using Split-Block Bloom pruning + O(log T) binary
    /// search on the cached `trace_index` + exact single-row-group byte-skipping!
    pub fn read_trace_spans(&self, trace_id: &TraceId) -> Result<Vec<Span>> {
        // a legacy trace Bloom is covered only by the deferred whole-file CRC32C, so
        // verify it before a Bloom miss can return no rows.
        self.verify_legacy_crc_before_prune()?;
        if !self.zonemap.may_match_trace(trace_id) {
            return Ok(Vec::new());
        }
        // 1. O(log T) binary search on cached `trace_index` -> exact `(start_row, count)`!
        //    Eliminates Bloom false positives AND avoids scanning unrelated row groups!
        if self.footer.section_offsets.contains_key("trace_index") {
            let idx = self.read_trace_index_cached()?;
            let Ok(pos) = idx.binary_search_by(|(tid, _, _)| tid.cmp(&trace_id.0)) else {
                return Ok(Vec::new());
            };
            let (_, start_u32, count_u32) = idx[pos];
            let start_row = start_u32 as usize;
            let count = count_u32 as usize;
            if count == 0 {
                return Ok(Vec::new());
            }
            let seg_total = self.zonemap.row_count as usize;
            let end_row = start_row
                .checked_add(count)
                .ok_or_else(|| DbError::Corruption("trace_index row range overflow".into()))?;
            if seg_total > crate::codec::columnar::MAX_COL_ROWS || end_row > seg_total {
                return Err(DbError::Corruption(
                    "trace_index row range exceeds segment row_count".into(),
                ));
            }
            if self.has_row_groups() {
                let dir = self.read_row_group_dir()?;
                let mut out = Vec::with_capacity(count.min(65_536));
                for rg in dir {
                    let rg_base = rg.start_row as usize;
                    let rg_end = rg_base.saturating_add(rg.row_count as usize);
                    if rg_end <= start_row || rg_base >= end_row {
                        continue;
                    }
                    let local_start = start_row.saturating_sub(rg_base);
                    let local_end = end_row.saturating_sub(rg_base).min(rg.row_count as usize);
                    for sp in self.read_row_group_slice(rg.rg_idx, rg_base, local_start, local_end)? {
                        if sp.trace_id == *trace_id {
                            out.push(sp);
                        }
                    }
                }
                return Ok(out);
            }
            // Legacy single-blob `rows` fallback
            let raw = decompress_section(&self.read_section("rows")?)?;
            let mut rpos = 0;
            let total = varint::decode_u64(&raw, &mut rpos)? as usize;
            if total > crate::codec::columnar::MAX_COL_ROWS || end_row > total {
                return Err(DbError::Corruption(
                    "trace_index row range exceeds legacy rows count".into(),
                ));
            }
            let mut out = Vec::with_capacity(count.min(65_536));
            for row_idx in 0..total {
                let slen = varint::decode_u64(&raw, &mut rpos)? as usize;
                let row_end = rpos
                    .checked_add(slen)
                    .ok_or_else(|| DbError::Corruption("span row length overflow in .tseg".into()))?;
                if row_end > raw.len() {
                    return Err(DbError::Corruption("truncated span row in .tseg".into()));
                }
                if row_idx >= start_row && row_idx < end_row && !self.is_row_deleted(row_idx) {
                    out.push(Span::decode_bin(&raw[rpos..row_end])?);
                }
                rpos = row_end;
                if row_idx + 1 >= end_row {
                    break;
                }
            }
            record_decoded_span_rows(out.len());
            return Ok(out);
        }
        // Fallback for segments without `trace_index`
        if self.has_row_groups() {
            let dir = self.read_row_group_dir()?;
            let mut out = Vec::new();
            for rg in dir {
                if *trace_id < rg.min_trace_id || *trace_id > rg.max_trace_id {
                    continue;
                }
                for sp in self.read_row_group(rg.rg_idx)? {
                    if sp.trace_id == *trace_id {
                        out.push(sp);
                    }
                }
            }
            return Ok(out);
        }
        Ok(Vec::new())
    }

    /// Proof-path variant of [`Self::read_trace_spans`] that also scans legacy single-blob
    /// `rows` segments lacking both `trace_index` and `row_group_dir`, keeping
    /// [`Self::read_trace_spans`] unchanged for replication and snapshot reconcile callers.
    pub(crate) fn read_trace_spans_for_proof(&self, trace_id: &TraceId) -> Result<Vec<Span>> {
        self.verify_legacy_crc_before_prune()?;
        if !self.zonemap.may_match_trace(trace_id) {
            return Ok(Vec::new());
        }
        if self.has_indexed_trace_lookup() {
            return self.read_trace_spans(trace_id);
        }
        if self.footer.section_offsets.contains_key("rows") {
            let mut out = Vec::new();
            for sp in self.read_all_spans()? {
                if sp.trace_id == *trace_id {
                    out.push(sp);
                }
            }
            return Ok(out);
        }
        Ok(Vec::new())
    }
}

/// Prepared local segment upload item staged in Phase 1 (brief DB lock) for off-lock S3 upload in Phase 2.
struct StagedLocalUpload {
    orig_path: PathBuf,
    orig_deleted_count: u64,
    replacement: Option<ColumnarSegment>,
    upload_path: PathBuf,
    tidx_local_path: Option<PathBuf>,
    entry: crate::storage::compactor::ManifestSegmentEntry,
    catalog_input: crate::storage::catalog_v3::SegmentCatalogInput,
    tidx_remote_key: Option<String>,
}

/// Extract a [`SegmentCatalogInput`] descriptor from an open local/remote [`ColumnarSegment`]
/// so `OffLockColumnarPublishPlan::upload_and_commit_cas` can publish an incremental `CatalogV3`
/// epoch with exact time range, projects/tenants, models, and trace IDs!
fn segment_to_catalog_input(
    seg: &ColumnarSegment,
    object_key: &str,
) -> crate::storage::catalog_v3::SegmentCatalogInput {
    let projects: Vec<String> = seg
        .zonemap
        .exact_projects
        .as_ref()
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();
    let mut tenants_set: BTreeSet<String> = projects.iter().cloned().collect();
    if seg.zonemap.unique_attr_keys > 0
        && let Ok(attrs) = seg.read_shredded_attributes(&["tenant_id".to_string()])
        && let Some(col) = attrs.get("tenant_id")
    {
        for row_idx in 0..seg.zonemap.row_count {
            if let Some(crate::codec::json::JsonValue::String(s)) = col.get_row(row_idx)
                && !s.is_empty()
            {
                tenants_set.insert(s);
            }
        }
    }
    let trace_ids: Vec<String> = seg
        .read_trace_index_cached()
        .map(|idx| idx.iter().map(|(raw, _, _)| TraceId(*raw).to_hex()).collect())
        .unwrap_or_default();
    crate::storage::catalog_v3::SegmentCatalogInput {
        segment_id: seg.zonemap.segment_id,
        object_key: object_key.to_string(),
        min_start_ns: seg.zonemap.min_start_ns,
        max_start_ns: seg.zonemap.max_start_ns,
        row_count: seg.zonemap.row_count as u64,
        byte_size: seg.file_size_bytes,
        tenants: tenants_set.into_iter().collect(),
        projects,
        models: seg.zonemap.models.iter().cloned().collect(),
        trace_ids,
    }
}

/// Phase 1 output from `ColumnarStore::prepare_offlock_publish` — holds zero DB locks while
/// Phase 2 uploads `.tseg` + `.tidx` files to `ObjectStore` in parallel and commits CAS manifest!
pub struct OffLockColumnarPublishPlan {
    pub(crate) raft_publish: Option<(crate::storage::compactor::RaftCheckpoint, bool)>,
    pub(crate) span_dedup_needed: Option<bool>,
    store: Arc<dyn ObjectStore>,
    prefix: String,
    flushed_lsn: u64,
    next_id: u64,
    key_ring: Option<KeyRing>,
    staged: Vec<StagedLocalUpload>,
    fully_deleted_paths: Vec<PathBuf>,
    materialized_paths: Vec<PathBuf>,
}

impl OffLockColumnarPublishPlan {
    pub fn is_empty(&self) -> bool {
        self.staged.is_empty() && self.fully_deleted_paths.is_empty()
    }

    /// Clean up any locally materialized live-only `.tseg` files if upload or CAS fails.
    pub fn cleanup_materialized(&self) {
        for p in &self.materialized_paths {
            let _ = fs::remove_file(p);
            let _ = fs::remove_file(tidx_path_for_segment(p));
        }
    }

    /// Phase 2 (zero DB LOCK HELD!): upload all staged `.tseg` + `.tidx` files to `ObjectStore`
    /// in parallel (up to 8 worker threads) and commit the S3 CAS manifest atomically!
    pub fn upload_and_commit_cas(
        self,
        writer_id: &str,
        new_eval_ssts: &[crate::storage::compactor::ManifestEvalSstEntry],
    ) -> Result<UploadedColumnarPublish> {
        use crate::storage::compactor::{ManifestCatalog, ManifestSegmentEntry};

        let mut catalog = ManifestCatalog::new(self.store.clone(), &self.prefix);
        catalog.raft_publish = self.raft_publish;
        catalog.span_dedup_needed = self.span_dedup_needed;
        if !self.staged.is_empty() {
            let upload_res: Result<()> = if self.staged.len() == 1 {
                let item = &self.staged[0];
                let raw = fs::read(&item.upload_path)?;
                self.store.put(&item.entry.object_key, &raw)?;
                if let (Some(lp), Some(rk)) = (&item.tidx_local_path, &item.tidx_remote_key) {
                    let tidx_raw = fs::read(lp)?;
                    self.store.put(rk, &tidx_raw)?;
                }
                Ok(())
            } else {
                let workers = self.staged.len().min(8);
                let chunk_size = self.staged.len().div_ceil(workers);
                let store_ref = &self.store;
                let worker_results: Vec<Result<()>> = std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(workers);
                    for chunk in self.staged.chunks(chunk_size) {
                        handles.push(s.spawn(move || -> Result<()> {
                            for item in chunk {
                                let raw = fs::read(&item.upload_path)?;
                                store_ref.put(&item.entry.object_key, &raw)?;
                                if let (Some(lp), Some(rk)) =
                                    (&item.tidx_local_path, &item.tidx_remote_key)
                                {
                                    let tidx_raw = fs::read(lp)?;
                                    store_ref.put(rk, &tidx_raw)?;
                                }
                            }
                            Ok(())
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().map_err(|_| {
                                DbError::Io(std::io::Error::other(
                                    "parallel S3 segment upload worker panicked",
                                ))
                            })?
                        })
                        .collect()
                });
                worker_results.into_iter().collect()
            };

            if let Err(e) = upload_res {
                self.cleanup_materialized();
                return Err(e);
            }
        }

        let no_uploads = self.staged.is_empty() && new_eval_ssts.is_empty();
        if no_uploads && !matches!(self.raft_publish, Some((_, false))) {
            return Ok(UploadedColumnarPublish {
                has_custom_tables: false,
                committed_manifest: None,
                store: self.store,
                next_id: self.next_id,
                epoch: 0,
                uploaded: Vec::new(),
                fully_deleted_paths: self.fully_deleted_paths,
            });
        }

        let entries: Vec<ManifestSegmentEntry> =
            self.staged.iter().map(|u| u.entry.clone()).collect();
        let catalog_inputs: Vec<crate::storage::catalog_v3::SegmentCatalogInput> =
            self.staged.iter().map(|u| u.catalog_input.clone()).collect();
        let catalog = catalog.with_key_ring(self.key_ring.clone());
        let committed = match catalog.append_entries_cas_with_catalog_v3(
            writer_id,
            &entries,
            &catalog_inputs,
            new_eval_ssts,
            self.flushed_lsn,
            self.key_ring.clone(),
            16,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.cleanup_materialized();
                return Err(e);
            }
        };

        let has_custom_tables = committed.custom_tables_manifest_key.is_some();
        let epoch = if no_uploads { 0 } else { committed.epoch };
        let committed_manifest = if no_uploads { None } else { Some(committed) };
        Ok(UploadedColumnarPublish {
            has_custom_tables,
            committed_manifest,
            store: self.store,
            next_id: self.next_id,
            // A checkpoint-only CAS needs no local MANIFEST rewrite or fsync.
            epoch,
            uploaded: self.staged,
            fully_deleted_paths: self.fully_deleted_paths,
        })
    }
}

/// Phase 2 receipt handed back to `ColumnarStore::commit_offlock_publish` under a brief write lock.
pub struct UploadedColumnarPublish {
    pub(crate) has_custom_tables: bool,
    pub(crate) committed_manifest: Option<crate::storage::compactor::ObjectStoreManifest>,
    store: Arc<dyn ObjectStore>,
    next_id: u64,
    pub epoch: u64,
    uploaded: Vec<StagedLocalUpload>,
    fully_deleted_paths: Vec<PathBuf>,
}

impl UploadedColumnarPublish {
    /// Object keys and original local paths of all local segments uploaded in this publish batch.
    pub(crate) fn uploaded_key_paths(&self) -> Vec<(String, PathBuf)> {
        self.uploaded
            .iter()
            .map(|u| (u.entry.object_key.clone(), u.orig_path.clone()))
            .collect()
    }
}

/// Desired remote segment slot for [`ColumnarStore::swap_remote_segments`].
///
/// Reused remote keys are resolved from the live `self.segments` slice under the exclusive write
/// lock rather than snapshotting `Arc<ColumnarSegment>` handles off-lock, so concurrent in-place
/// soft-deletes (`.tdv` / `deletion_vec` updates) are never overwritten by stale `Arc` clones.
pub(crate) enum RemoteSegmentSwapEntry {
    /// Reuse the live mounted remote segment with this `object_key`.
    KeepExisting(String),
    /// Mount a newly opened remote segment, preferring an already-mounted live handle if the
    /// same `remote_key` is already present in `self.segments`.
    New(Arc<ColumnarSegment>),
}

/// Outcome of [`ColumnarStore::swap_remote_segments`].
pub(crate) enum SwapRemoteSegmentsOutcome {
    /// Remote segments were atomically swapped. `mounted_new` is `true` iff at least one remote
    /// segment not previously mounted was installed.
    Swapped { mounted_new: bool },
    /// The set of mounted remote keys changed structurally while remote handles were prepared
    /// off-lock (for example, a concurrent cold purge retired or replaced a remote segment).
    /// `self.segments` was left untouched so the caller can retry or defer to the next refresh.
    ConcurrentRemoteMutation,
}

const LWW_TOMBSTONE_LOOKUP_BATCH: usize = 8_192;
const LWW_TOMBSTONE_LOG_SAMPLE_LIMIT: usize = 32;

/// How segment compaction handles live rows that match an active LWW delete mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LwwTombstoneMergePolicy {
    /// Full merge on a standalone node without a WAN region: drop live rows at or below an active
    /// mark (excluding zero `span_id`), record their superseded payload references for
    /// reclamation, and apply marks below a higher live partial version as backfill barriers.
    DropMatched,
    /// Full merge on a WAN-replicated region store: keep matching live rows (`best_ver <= tv`) on
    /// disk, leave read-time LWW dedup enabled, and apply marks below a higher live partial
    /// version as backfill barriers.
    KeepMatchedAndLeaveUnreconciled,
    /// Full merge on a Multi-Raft shard at apply level >= `LEVEL_LWW_TOMBSTONE_FULL_MERGE_DEDUP`:
    /// keep matched live rows (`best_ver <= tv`) on disk so replicated `DELETE` statements
    /// evaluate identical stored rows across replicas, leave read-time LWW dedup enabled, log
    /// affected `(trace_id, span_id)` pairs, and apply marks below a higher live partial version
    /// as backfill barriers.
    KeepAndPreserveDedup,
    /// Partial merge (leaves files out) on a standalone node or a Multi-Raft shard at or above
    /// `LEVEL_LWW_TOMBSTONE_FULL_MERGE_DEDUP` while `lww_read_dedup_needed` is on: never drop
    /// rows and never clear dedup; only look up marks for open partial winners that have older
    /// rows below them, pushing the mark as a backfill barrier when `tv < best_ver`.
    PartialBackfillBarrierOnly,
}

pub(crate) struct TenantPartitionedCompactionOutput {
    pub report: HotCompactionReport,
    pub superseded_refs: Vec<crate::model::ids::Hash256>,
    pub kept_lww_tombstone_rows: bool,
    pub lww_tombstone_lookup_failed: bool,
}

pub(crate) fn log_kept_lww_tombstone_rows(
    caller: &str,
    total_kept: usize,
    sample_ids: &[String],
) {
    if total_kept == 0 {
        return;
    }
    let extra = total_kept.saturating_sub(sample_ids.len());
    if extra > 0 {
        eprintln!(
            "[trajectdb] compaction ({caller}): retained {total_kept} late span(s) at or below active LWW delete marks and kept read-time LWW dedup enabled (sample: [{}], +{extra} more); run DELETE FROM spans WHERE trace_id = '...' AND span_id = '...' through the Coordinator, then OPTIMIZE TABLE spans FINAL on each server",
            sample_ids.join(", ")
        );
    } else {
        eprintln!(
            "[trajectdb] compaction ({caller}): retained {total_kept} late span(s) at or below active LWW delete marks and kept read-time LWW dedup enabled ({}); run DELETE FROM spans WHERE trace_id = '...' AND span_id = '...' through the Coordinator, then OPTIMIZE TABLE spans FINAL on each server",
            sample_ids.join(", ")
        );
    }
}

#[derive(Debug, Default)]
pub(crate) struct LwwTombstonePassState {
    pub(crate) lookup_failed: bool,
    pub(crate) kept_marked_rows: bool,
    pub(crate) dropped_by_mark: usize,
    pub(crate) kept_late_count: usize,
    pub(crate) kept_late_sample: Vec<String>,
}

/// Reconcile live non-zero `span_id` rows against active LWW delete marks in sorted batches of
/// `LWW_TOMBSTONE_LOOKUP_BATCH` (8,192) unique keys.
///
/// Keys are sorted by `(tenant_scope, trace_id, span_id, raw_span_id)` before chunking so each
/// lookup batch reads contiguous blocks of any on-disk `.rrun` mark files.
///
/// On the first lookup error in the pass, logs a warning once, sets `state.lookup_failed`, and
/// stops so the caller publishes nothing and leaves span files unchanged and read-time dedup on.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_lww_tombstone_marks<T>(
    rows: &mut [(SpanLwwKey, T)],
    pass_name: &str,
    merger_ref: impl Fn(&T) -> &SpanLwwMerger,
    mut merger_mut: impl FnMut(&mut T) -> &mut SpanLwwMerger,
    tombs: &crate::engine::LwwTombstoneSnapshot,
    tomb_kr: Option<&KeyRing>,
    policy: LwwTombstoneMergePolicy,
    superseded_refs: &mut Vec<crate::model::ids::Hash256>,
    state: &mut LwwTombstonePassState,
    mut check_shutdown: impl FnMut() -> Result<()>,
) -> Result<()> {
    if state.lookup_failed || tombs.is_empty() {
        return Ok(());
    }
    let partial_barrier_only = matches!(
        policy,
        LwwTombstoneMergePolicy::PartialBackfillBarrierOnly
    );
    let mut live_indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, (k, item))| {
            if k.span_id.is_zero() {
                return false;
            }
            let merger = merger_ref(item);
            if partial_barrier_only {
                merger.needs_older_backfill() && merger.has_older()
            } else {
                !merger.best_deleted()
            }
        })
        .map(|(idx, _)| idx)
        .collect();
    if live_indices.is_empty() {
        return Ok(());
    }
    live_indices.sort_unstable_by(|&a, &b| rows[a].0.cmp(&rows[b].0));
    for idx_chunk in live_indices.chunks(LWW_TOMBSTONE_LOOKUP_BATCH) {
        check_shutdown()?;
        let resolved = match tombs.lookup_many(idx_chunk.iter().map(|&i| &rows[i].0), tomb_kr) {
            Ok(resolved) => resolved,
            Err(e) => {
                eprintln!(
                    "[WARN] compaction ({pass_name}): LWW delete mark lookup failed; publishing nothing and leaving read-time LWW dedup enabled: {e}"
                );
                state.lookup_failed = true;
                return Ok(());
            }
        };
        if resolved.is_empty() {
            continue;
        }
        for &i in idx_chunk {
            let (ref k, ref mut item) = rows[i];
            if let Some(&tv) = resolved.get(k) {
                let merger = merger_mut(item);
                match policy {
                    LwwTombstoneMergePolicy::DropMatched => {
                        if merger.push_tracking_refs(
                            tv,
                            true,
                            u128::MAX,
                            Span::default(),
                            superseded_refs,
                        ) {
                            state.dropped_by_mark += 1;
                        }
                    }
                    LwwTombstoneMergePolicy::KeepMatchedAndLeaveUnreconciled => {
                        if merger.best_ver() <= tv {
                            state.kept_marked_rows = true;
                        } else if merger.needs_older_backfill() && merger.has_older() {
                            merger.push_tracking_refs(
                                tv,
                                true,
                                u128::MAX,
                                Span::default(),
                                superseded_refs,
                            );
                        }
                    }
                    LwwTombstoneMergePolicy::KeepAndPreserveDedup => {
                        if merger.best_ver() <= tv {
                            state.kept_marked_rows = true;
                            state.kept_late_count = state.kept_late_count.saturating_add(1);
                            if state.kept_late_sample.len() < LWW_TOMBSTONE_LOG_SAMPLE_LIMIT {
                                let best = merger.best_span();
                                state.kept_late_sample.push(format!(
                                    "trace_id={}, span_id={}",
                                    best.display_trace_id(),
                                    best.display_span_id(),
                                ));
                            }
                        } else if merger.needs_older_backfill() && merger.has_older() {
                            merger.push_tracking_refs(
                                tv,
                                true,
                                u128::MAX,
                                Span::default(),
                                superseded_refs,
                            );
                        }
                    }
                    LwwTombstoneMergePolicy::PartialBackfillBarrierOnly => {
                        if merger.best_ver() > tv
                            && merger.needs_older_backfill()
                            && merger.has_older()
                        {
                            merger.push_tracking_refs(
                                tv,
                                true,
                                u128::MAX,
                                Span::default(),
                                superseded_refs,
                            );
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

mod hot_merge;

/// Outcome of [`ColumnarStore::compact_all_with_report`] and
/// [`ColumnarStore::compact_tenant_partitioned_with_report`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HotCompactionReport {
    /// Number of input segments merged by this pass.
    pub compacted: usize,
    /// `true` only when the pass reconciled every segment of the store: every segment took part
    /// in one LWW merge scope, no cold segment was pending or skipped, and no tombstone copy was
    /// retained. Only then are no superseded LWW versions or tombstone rows left in segments.
    pub fully_reconciled: bool,
}

/// Enrich `DbError::NotFound` when opening a remote segment listed in an object-store manifest
/// with the missing object key, manifest prefix, and recovery documentation anchor while
/// preserving `DbError::NotFound`.
pub(crate) fn enrich_missing_manifest_segment_err(
    err: DbError,
    object_key: &str,
    prefix: &str,
) -> DbError {
    match err {
        DbError::NotFound(msg) => {
            let clean_prefix = prefix.trim_matches('/');
            let clean_prefix = if clean_prefix.is_empty() {
                "trajectdb"
            } else {
                clean_prefix
            };
            DbError::NotFound(format!(
                "missing remote segment '{object_key}' listed in manifest for prefix '{clean_prefix}' ({msg}); see docs/operations/troubleshooting.md#missing-manifest-segment"
            ))
        }
        other => other,
    }
}

/// `(remote_key, remote_store)` handle for a segment backed by an object store.
pub type RemoteSegmentHandle = (String, Arc<dyn ObjectStore>);

/// Replaced or removed segment identity returned by [`ColumnarStore::purge_mounted_segments_for_retention`].
pub(crate) struct PurgedSegmentPair {
    pub(crate) old_segment_id: u64,
    pub(crate) old_path: PathBuf,
    pub(crate) new_segment: Option<Arc<ColumnarSegment>>,
}

/// Output of [`ColumnarStore::purge_mounted_segments_for_retention`]: rewrite counts, retired/new
/// segment pairs, and retired remote object handles to delete outside locks.
pub(crate) struct MountedPurgeOutcome {
    pub(crate) rewritten: usize,
    pub(crate) removed_rows: usize,
    pub(crate) pairs: Vec<PurgedSegmentPair>,
    pub(crate) old_remotes: Vec<RemoteSegmentHandle>,
    pub(crate) committed_manifest: Option<Box<crate::storage::compactor::ObjectStoreManifest>>,
}

/// Typed outcome of [`ColumnarStore::purge_mounted_segments_for_retention`].
pub(crate) enum RetentionPurgeOutcome {
    /// Segment replacements and any shared-manifest update committed cleanly.
    Committed(MountedPurgeOutcome),
    /// A target remote segment was no longer listed on the latest shared manifest; local staging
    /// files and any replacement objects uploaded by this attempt were cleaned up and nothing was
    /// committed.
    ListChanged,
}

/// Output of [`ColumnarStore::replace_segment`]: the newly committed segment and any
/// `(remote_key, remote_store)` handle read from the replaced segment prior to the swap.
pub struct ReplacedSegment {
    pub segment: Arc<ColumnarSegment>,
    pub old_remote: Option<RemoteSegmentHandle>,
}

/// Manages active local & cold ObjectStore `.tseg` files via an atomic `MANIFEST`,
/// bounded `max_mmap_segments` cap, disk-backed `LazySegmentCatalog` (`catalog.zidx`),
/// and performs size-tiered compaction.
pub struct ColumnarStore {
    dir: PathBuf,
    pub segments: Vec<Arc<ColumnarSegment>>,
    next_segment_id: u64,
    pub flushed_lsn: u64,
    /// Highest LSN observed across any mounted remote `ObjectStoreManifest` (both
    /// `manifest.flushed_lsn` and all remote segments' `max_lsn`), regardless of `writer_id`,
    /// so writable shards always fast-forward local WAL LSNs past remote watermarks.
    pub remote_manifest_max_lsn: u64,
    cold_store: Option<Arc<dyn ObjectStore>>,
    /// Active remote `ObjectStoreManifest` prefix when mounted/published via `ManifestCatalog`.
    remote_manifest_prefix: Option<String>,
    /// Writer ID associated with `remote_manifest_prefix` for CAS updates (e.g. GDPR purges).
    remote_manifest_writer_id: Option<String>,
    /// Cold segments recorded in MANIFEST before a cold `ObjectStore` is attached.
    pending_cold: Vec<(String, String, u64)>,
    /// Cold segment entries under the primary prefix held back during
    /// `reconcile_primary_references` while a waiting erasure runs; still emitted by
    /// `write_manifest_refs` until `apply_waiting_erasures` finishes so an interrupted startup
    /// keeps a cold reference and preserves the deferred erasure ledger.
    waiting_erasure_refs: Vec<(String, String, u64)>,
    /// Durably persisted GDPR purge targets `(target, purge_lsn)` captured during crash recovery
    /// while cold segments were detached; automatically executed against newly mounted cold
    /// segments inside `attach_cold_store` without wiping newer post-purge hot segments!
    pending_cold_purge_users: Vec<(String, u64)>,
    pending_cold_purge_traces: Vec<(TraceId, u64)>,
    // Tapes can be mounted repeatedly, even after WAL pruning and cold reattachment.
    tape_purges: Option<TapePurges>,
    key_ring: Option<KeyRing>,
    /// Once encryption has been enabled on this store (master key attached or encrypted ledger
    /// present), refuse to downgrade/write plaintext ledgers or strip the master key.
    require_encryption: bool,
    /// Hard cap on concurrently memory-mapped `.tseg` segments (default `4_096`); excess segments
    /// stay unmapped and serve reads via zero-mmap `pread`!
    max_mmap_segments: usize,
    /// Optional disk-backed `LazySegmentCatalog` (`catalog.zidx`) caching 48-byte hot headers +
    /// bounded-RAM LRU full zonemaps (auto-enabled when unencrypted!).
    lazy_catalog: Option<Arc<LazySegmentCatalog>>,
    /// Lock-free Merkle read handle wired by `TrajectDb::open` so background compaction, TTL
    /// purges, and cold-publish partial-delete rewrites preserve 0-overflow `.tidx` FST indexes!
    merkle_handle: Option<crate::storage::merkle_dag::MerkleReadHandle>,
    /// Active columnar compression profile (`Fast`, `Balanced`, or `MaxRatio`).
    compression_profile: CompressionProfile,
    /// Shared lowest Multi-Raft apply level (`u32::MAX` when no Raft shard owns this store).
    /// Controls [`Self::stores_in_write_order`] and [`Self::write_order`] so standalone stores and
    /// shards at or above [`crate::cluster::apply_level::LEVEL_SPAN_WRITE_ORDER`] order
    /// equal-version spans by `(max_lsn, replaces_segment_id.unwrap_or(segment_id), segment_id)`
    /// while shards below that level preserve `v1.13.2` segment-ID order.
    raft_apply_level: Arc<std::sync::atomic::AtomicU32>,
    /// Set whenever a mounted or refreshed remote manifest carries a `raft_checkpoint`, marking
    /// the store as belonging to a Multi-Raft shard (even before its Raft group opens on an empty
    /// disk or on read-only servers) without writing into `raft_apply_level`.
    manifest_has_raft_checkpoint: bool,
    /// Last Multi-Raft apply level observed on a mounted or refreshed remote manifest's
    /// `raft_checkpoint` on read-only servers (`None` when unknown or on writable servers).
    /// A subsequent manifest commit that omits `raft_apply_level` preserves the last seen level.
    manifest_raft_apply_level: Option<u32>,
    /// Set when the store is opened as a Multi-Raft cluster shard member so first-start logs and
    /// early reads before the Raft group attaches use legacy segment-ID order without writing into
    /// `raft_apply_level`.
    multi_raft_member: bool,
    /// Plaintext cold-segment objects replaced by a TDE re-encrypt. They are deleted
    /// only once the caller's whole upgrade has succeeded, so a backup taken before the upgrade
    /// can still read them if a later step fails.
    tde_retired_cold_objects: Vec<(Arc<dyn ObjectStore>, String)>,
    /// Keys of plaintext remote `.tseg` objects that a TDE re-encrypt replaced with sealed copies
    /// under new keys. `MANIFEST` records them as `held_remote_tseg=` lines, which earlier
    /// releases ignore, from the commit that names the sealed copies until the objects are
    /// deleted. A key loaded at open means an upgrade stopped after that commit, or failed and
    /// kept the objects. Such objects are reported at every writable open and never deleted
    /// automatically, because a backup taken before the upgrade may still name them.
    held_remote_deletes: Vec<String>,
    /// Replaced plaintext remote `.tseg` object keys whose deletion started after a successful
    /// upgrade but is not confirmed. `MANIFEST` records them as `retired_remote_tseg=` lines, so
    /// [`Self::delete_pending_remote_segment_objects`] can finish the deletes after a crash.
    pending_remote_deletes: Vec<String>,
}

impl ColumnarStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_keyring(dir, None)
    }

    pub fn open_with_encryption(
        dir: impl AsRef<Path>,
        encryption_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_with_keyring(dir, KeyRing::from_optional_key(encryption_key))
    }

    pub fn open_with_keyring(
        dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        Self::open_with_lazy_catalog(
            dir,
            key_ring,
            DEFAULT_MAX_MMAP_SEGMENTS,
            DEFAULT_MAX_CACHED_ZONEMAPS,
        )
    }

    /// Open a `ColumnarStore` with explicit `max_mmap_segments` cap AND wired `LazySegmentCatalog`
    /// (`catalog.zidx`, caching at most `max_cached_zonemaps` full zonemaps in RAM).
    pub fn open_with_lazy_catalog(
        dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        max_mmap_segments: usize,
        max_cached_zonemaps: usize,
    ) -> Result<Self> {
        Self::open_with_lazy_catalog_mode(
            dir,
            key_ring,
            max_mmap_segments,
            max_cached_zonemaps,
            false,
            false,
        )
    }

    pub(crate) fn open_with_lazy_catalog_mode(
        dir: impl AsRef<Path>,
        key_ring: Option<KeyRing>,
        max_mmap_segments: usize,
        max_cached_zonemaps: usize,
        read_only: bool,
        skip_deferred_gdpr_recovery: bool,
    ) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let manifest_path = dir.join("MANIFEST");

        let mut segments = Vec::new();
        let mut next_segment_id = 1u64;
        let mut flushed_lsn = 0u64;
        let mut pending_cold = Vec::new();
        let mut pending_cold_purge_users: Vec<(String, u64)> = Vec::new();
        let mut pending_cold_purge_traces: Vec<(TraceId, u64)> = Vec::new();
        let mut legacy_manifest_deferred = false;
        let mut local_seg_fnames: Vec<String> = Vec::new();
        let mut held_remote_deletes: Vec<String> = Vec::new();
        let mut pending_remote_deletes: Vec<String> = Vec::new();
        let mut manifest_has_checksum = false;

        if manifest_path.exists() {
            let content = fs::read_to_string(&manifest_path).map_err(|e| {
                DbError::Corruption(format!(
                    "corrupt segments MANIFEST at '{}': {e}; restore from backup or inspect segment files before restarting",
                    manifest_path.display()
                ))
            })?;
            let parsed = parse_segments_manifest_strict(&content)?;
            flushed_lsn = parsed.flushed_lsn;
            next_segment_id = parsed.next_segment_id;
            local_seg_fnames = parsed.local_seg_fnames;
            pending_cold = parsed.pending_cold;
            pending_remote_deletes = parsed.pending_remote_deletes;
            held_remote_deletes = parsed.held_remote_deletes;
            pending_cold_purge_users = parsed.pending_cold_purge_users;
            pending_cold_purge_traces = parsed.pending_cold_purge_traces;
            legacy_manifest_deferred = parsed.legacy_manifest_deferred;
            manifest_has_checksum = parsed.has_valid_checksum;
            // For pre-checksum legacy manifests (where crash-leftover sweeping is inactive),
            // scan existing segment files on disk so we never reuse an existing segment ID and
            // detect truncated legacy manifests that lost all segment entries.
            if !manifest_has_checksum {
                let max_disk_seg_id = max_seg_id_on_disk(&dir);
                if local_seg_fnames.is_empty() && pending_cold.is_empty() && max_disk_seg_id > 0 {
                    return Err(DbError::Corruption(format!(
                        "corrupt truncated segments MANIFEST at '{}': lists no segments while seg_*.tseg files exist on disk (max id {max_disk_seg_id}); restore from backup or inspect segment files before restarting",
                        manifest_path.display()
                    )));
                }
                next_segment_id = next_segment_id.max(max_disk_seg_id.saturating_add(1));
            }
        } else {
            let max_disk_seg_id = max_seg_id_on_disk(&dir);
            if max_disk_seg_id > 0 {
                next_segment_id = next_segment_id.max(max_disk_seg_id.saturating_add(1));
            }
        }
        // A key whose delete has started is no longer held.
        held_remote_deletes.retain(|k| !pending_remote_deletes.contains(k));
        let ((ledger_users, ledger_traces), ledger_was_encrypted) =
            load_deferred_gdpr_ledger(&dir, key_ring.as_ref())?;
        let tape_purges = TapePurges::load(&dir, key_ring.as_ref(), !read_only)?;
        for (uid, purge_lsn) in ledger_users {
            if !uid.is_empty() {
                upsert_deferred_user(&mut pending_cold_purge_users, &uid, purge_lsn);
            }
        }
        for (tid, purge_lsn) in ledger_traces {
            upsert_deferred_trace(&mut pending_cold_purge_traces, tid, purge_lsn);
        }
        let require_encryption =
            key_ring.as_ref().is_some_and(KeyRing::has_master_key) || ledger_was_encrypted;

        let lazy_catalog = if key_ring.is_none() {
            Some(Arc::new(LazySegmentCatalog::open(
                &dir,
                max_cached_zonemaps.max(1),
            )?))
        } else {
            if !read_only {
                let _ = fs::remove_file(dir.join("catalog.zidx"));
            }
            None
        };

        if !read_only {
            let mut manifest_seg_fnames: std::collections::HashSet<&str> = local_seg_fnames
                .iter()
                .map(String::as_str)
                .collect();
            for (local_placeholder, _, _) in &pending_cold {
                manifest_seg_fnames.insert(local_placeholder.as_str());
            }
            let mut dir_mutated = false;
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if let Some(seg_fname) = name.strip_suffix(".tdv.staged") {
                    if manifest_seg_fnames.contains(seg_fname) {
                        let seg_path = dir.join(seg_fname);
                        let final_tdv = dir.join(format!("{seg_fname}.tdv"));
                        if promote_or_union_staged_tdv(&seg_path, &path, &final_tdv)? {
                            dir_mutated = true;
                        }
                    } else {
                        remove_file_ignoring_not_found(&path)?;
                        dir_mutated = true;
                    }
                } else if let Some(seg_fname) = name.strip_suffix(".tdv") {
                    if !manifest_seg_fnames.contains(seg_fname) {
                        remove_file_ignoring_not_found(&path)?;
                        dir_mutated = true;
                    }
                } else if name.contains(".tdv.tmp.") || name.contains(".tdv.staged.tmp.") {
                    remove_file_ignoring_not_found(&path)?;
                    dir_mutated = true;
                }
            }
            if dir_mutated {
                let _ = crate::storage::kernel_io::sync_dir(&dir);
            }
        }

        // Enforce `max_mmap_segments` during startup: map ONLY the newest `max_mmap_segments`
        // segments; older segments open with ZERO `mmap` mappings and serve reads via `pread`!
        let total_local = local_seg_fnames.len();
        let mut tracked_fnames: std::collections::HashSet<String> =
            local_seg_fnames.iter().cloned().collect();
        for (fname, _, _) in &pending_cold {
            tracked_fnames.insert(fname.clone());
        }
        let mut catalog_dirty = false;
        for (idx, fname) in local_seg_fnames.into_iter().enumerate() {
            let p = dir.join(&fname);
            if !p.exists() {
                return Err(DbError::Corruption(format!(
                    "missing .tseg referenced in MANIFEST: {:?}",
                    p
                )));
            }
            let allow_mmap =
                max_mmap_segments > 0 && idx.saturating_add(max_mmap_segments) >= total_local;
            let seg =
                ColumnarSegment::open_footer_only_with_options(&p, key_ring.clone(), allow_mmap)?;
            if !read_only {
                seg.drop_guard.clear_retired();
            }
            next_segment_id = next_segment_id.max(seg.zonemap.segment_id + 1);
            flushed_lsn = flushed_lsn.max(seg.zonemap.max_lsn);
            if let Some(ref cat) = lazy_catalog
                && cat.get_header(seg.zonemap.segment_id).is_none()
            {
                let _ = cat.insert(&seg.zonemap);
                catalog_dirty = true;
            }
            segments.push(Arc::new(seg));
        }
        if let Some(ref cat) = lazy_catalog {
            if !read_only {
                let compact_res = if pending_cold.is_empty() {
                    let live_ids: HashSet<u64> =
                        segments.iter().map(|s| s.zonemap.segment_id).collect();
                    cat.retain_segments(&live_ids)
                } else {
                    cat.compact_if_dead()
                };
                let compacted = match compact_res {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("[WARN] catalog.zidx compaction skipped on open: {e}");
                        false
                    }
                };
                if catalog_dirty && !compacted {
                    let _ = cat.sync();
                }
            } else if catalog_dirty {
                let _ = cat.sync();
            }
        }
        // Reclaim crash-leftover retired/staged `.tseg` (+ companion `.tdv`/`.tidx`) and `.tmp`
        // files once a checksum-verified MANIFEST and every referenced segment opened cleanly, so
        // crashes between MANIFEST commit and `SegmentDropGuard::drop` never cause permanent
        // false-positive orphan reports on subsequent scrubs.
        if !read_only && manifest_has_checksum {
            sweep_segment_crash_leftovers(&dir, &tracked_fnames);
        }

        let mut store = Self {
            dir,
            segments,
            next_segment_id,
            flushed_lsn,
            remote_manifest_max_lsn: 0,
            cold_store: None,
            remote_manifest_prefix: None,
            remote_manifest_writer_id: None,
            pending_cold,
            waiting_erasure_refs: Vec::new(),
            pending_cold_purge_users,
            pending_cold_purge_traces,
            tape_purges,
            key_ring,
            require_encryption,
            max_mmap_segments,
            lazy_catalog,
            merkle_handle: None,
            compression_profile: CompressionProfile::Balanced,
            raft_apply_level: Arc::new(std::sync::atomic::AtomicU32::new(u32::MAX)),
            manifest_has_raft_checkpoint: false,
            manifest_raft_apply_level: None,
            multi_raft_member: false,
            tde_retired_cold_objects: Vec::new(),
            held_remote_deletes,
            pending_remote_deletes,
        };
        if legacy_manifest_deferred {
            // Migrate any legacy plaintext `deferred_purge_*` entries out of `MANIFEST` into the
            // dedicated (TDE-encrypted when active) durable deferred GDPR purge ledger.
            store.persist_deferred_gdpr_ledger()?;
            store.commit_manifest()?;
        }
        // Crash recovery: if a previous attach committed `MANIFEST` clearing `pending_cold` and
        // crashed before removing the deferred GDPR purge ledger, ensure eligible mounted segments
        // (`is_cold_remote() || min_lsn <= purge_lsn`) are clean and finalize clearing the ledger.
        if !skip_deferred_gdpr_recovery
            && store.pending_cold.is_empty()
            && store.has_deferred_gdpr_purges()
        {
            let users = store.pending_cold_purge_users.clone();
            let traces = store.pending_cold_purge_traces.clone();
            let user_map = deferred_user_map(&users);
            let trace_map: HashMap<TraceId, u64> = traces.iter().copied().collect();
            store.purge_mounted_segments_matching(
                |seg| {
                    if seg.legacy_crc_pending() {
                        return true;
                    }
                    let is_cold = seg.is_cold_remote();
                    let seg_min_lsn = seg.zonemap.min_lsn;
                    users.iter().any(|(u, lsn)| {
                        (is_cold || seg_min_lsn <= *lsn) && SpanUserMatch::purge(u).may_match(seg)
                    }) || traces.iter().any(|(t, lsn)| {
                        (is_cold || seg_min_lsn <= *lsn) && seg.zonemap.may_match_trace(t)
                    })
                },
                |seg, s| {
                    let is_cold = seg.is_cold_remote();
                    let seg_min_lsn = seg.zonemap.min_lsn;
                    user_map
                        .get(&purge_identity(s))
                        .is_some_and(|&lsn| is_cold || seg_min_lsn <= lsn)
                        || trace_map
                            .get(&s.trace_id)
                            .is_some_and(|&lsn| is_cold || seg_min_lsn <= lsn)
                },
            )?;
            store.pending_cold_purge_users.clear();
            store.pending_cold_purge_traces.clear();
            store.persist_deferred_gdpr_ledger()?;
        }
        Ok(store)
    }

    /// Attach a lock-free `MerkleReadHandle` so segment compactions, TTL purges, and cold-publish
    /// rewrites index offloaded Merkle payloads into `.tidx` instead of falling back to overflow.
    /// When the handle is backed by a remote `ObjectStore`, also triggers an idempotent non-blocking
    /// background pre-warm of the remote Merkle `pack_*.tidx` directory.
    pub fn set_merkle_handle(&mut self, handle: crate::storage::merkle_dag::MerkleReadHandle) {
        if handle.has_remote_store() {
            handle.spawn_remote_pack_dir_prewarm();
        }
        self.merkle_handle = Some(handle);
    }

    /// Configure the columnar compression profile (`Fast`, `Balanced`, or `MaxRatio`) honored
    /// when flushing and rewriting segments (enabling `ZDF3` on high-card strings under
    /// `Balanced`/`MaxRatio`).
    pub fn set_compression_profile(&mut self, profile: CompressionProfile) {
        self.compression_profile = profile;
    }

    pub(crate) fn set_raft_apply_level(
        &mut self,
        raft_apply_level: Arc<std::sync::atomic::AtomicU32>,
    ) {
        self.raft_apply_level = raft_apply_level;
    }

    pub(crate) fn set_manifest_has_raft_checkpoint(&mut self, has_checkpoint: bool) {
        self.manifest_has_raft_checkpoint = has_checkpoint;
    }

    pub(crate) fn set_manifest_raft_apply_level(&mut self, level: Option<u32>) {
        self.manifest_raft_apply_level = level;
    }

    pub(crate) fn set_multi_raft_member(&mut self, is_member: bool) {
        self.multi_raft_member = is_member;
    }

    /// First known apply level for this store: the manifest's `raft_apply_level` on read-only
    /// servers, then the store's own `raft_apply_level`.
    #[inline]
    fn known_store_apply_level(&self) -> Option<u32> {
        if let Some(level) = self.manifest_raft_apply_level {
            return Some(level);
        }
        let lvl = self
            .raft_apply_level
            .load(std::sync::atomic::Ordering::Acquire);
        (lvl != u32::MAX).then_some(lvl)
    }

    /// True when this store belongs to a Multi-Raft shard (explicit shard member, mounted or
    /// refreshed manifest with a `raft_checkpoint`, known shard apply level, or an active
    /// forwarded replicated apply level on the current thread), regardless of the apply level.
    #[inline]
    pub(crate) fn in_shard(&self) -> bool {
        self.multi_raft_member
            || self.manifest_has_raft_checkpoint
            || self.manifest_raft_apply_level.is_some()
            || self
                .raft_apply_level
                .load(std::sync::atomic::Ordering::Acquire)
                != u32::MAX
            || crate::cluster::apply_level::forwarded_apply_level().is_some()
    }

    /// True when this store writes, buckets, merges, and rewrites spans in write order. Unlike
    /// [`Self::write_order`], this depends only on the store's own level/cluster state and never
    /// on a thread-local forwarded apply level.
    #[inline]
    pub(crate) fn stores_in_write_order(&self) -> bool {
        if let Some(level) = self.known_store_apply_level() {
            level >= crate::cluster::apply_level::LEVEL_SPAN_WRITE_ORDER
        } else {
            !self.multi_raft_member && !self.manifest_has_raft_checkpoint
        }
    }

    /// True when readers order equal-version spans by write order
    /// `(max_lsn, replaces_segment_id or segment_id, segment_id)`. Inside a replicated apply entry
    /// (and on its scoped pool workers), follows the entry's forwarded apply level; otherwise
    /// follows [`Self::stores_in_write_order`].
    #[inline]
    pub(crate) fn write_order(&self) -> bool {
        if let Some(level) = crate::cluster::apply_level::forwarded_apply_level() {
            level >= crate::cluster::apply_level::LEVEL_SPAN_WRITE_ORDER
        } else {
            self.stores_in_write_order()
        }
    }

    /// Describe the active span ordering mode and why it was chosen (for startup logging).
    pub(crate) fn write_order_startup_description(&self) -> (&'static str, String) {
        let mode_for = |lvl: u32| {
            if lvl >= crate::cluster::apply_level::LEVEL_SPAN_WRITE_ORDER {
                "write_order"
            } else {
                "segment_id"
            }
        };
        if let Some(fwd) = crate::cluster::apply_level::forwarded_apply_level() {
            return (mode_for(fwd), format!("forwarded_apply_level={fwd}"));
        }
        if let Some(lvl) = self.manifest_raft_apply_level {
            return (mode_for(lvl), format!("manifest raft_apply_level={lvl}"));
        }
        let lvl = self
            .raft_apply_level
            .load(std::sync::atomic::Ordering::Acquire);
        if lvl != u32::MAX {
            return (mode_for(lvl), format!("raft_apply_level={lvl}"));
        }
        if self.manifest_has_raft_checkpoint {
            return ("segment_id", "manifest has raft_checkpoint".to_string());
        }
        if self.multi_raft_member {
            return ("segment_id", "multi-raft shard".to_string());
        }
        ("write_order", "standalone store".to_string())
    }

    /// Snapshot of active segments in write order `(max_lsn, origin_segment_id, segment_id)` when
    /// [`Self::write_order`] is enabled, or in existing catalog order otherwise.
    pub(crate) fn in_write_order(&self) -> Vec<Arc<ColumnarSegment>> {
        let mut segs = self.segments.clone();
        if self.write_order() {
            segs.sort_by_key(|s| segment_write_order_key(s));
        }
        segs
    }

    /// Snapshot of active segments in write order `(max_lsn, origin_segment_id, segment_id)` when
    /// [`Self::write_order`] is enabled, or by `segment_id` otherwise (matching legacy rank-by-segment-ID readers).
    pub(crate) fn in_write_order_or_id(&self) -> Vec<Arc<ColumnarSegment>> {
        let mut segs = self.segments.clone();
        if self.write_order() {
            segs.sort_by_key(|s| segment_write_order_key(s));
        } else {
            segs.sort_by_key(|s| s.zonemap.segment_id);
        }
        segs
    }

    /// Return the active columnar compression profile for this store.
    pub fn compression_profile(&self) -> CompressionProfile {
        self.compression_profile
    }

    #[cfg(test)]
    pub(crate) fn set_next_segment_id(&mut self, id: u64) {
        self.next_segment_id = id;
    }

    /// Builder method configuring `max_mmap_segments` (immediately unmaps oldest excess segments).
    pub fn with_max_mmap_segments(mut self, cap: usize) -> Self {
        self.set_max_mmap_segments(cap);
        self
    }

    /// Dynamically adjust `max_mmap_segments`, unmapping oldest unreferenced segments above `cap`.
    pub fn set_max_mmap_segments(&mut self, cap: usize) {
        self.max_mmap_segments = cap;
        let mut active = self.active_mmap_count();
        if active <= cap {
            return;
        }
        for seg in &mut self.segments {
            if active <= cap {
                break;
            }
            if seg.is_mmapped() && Arc::strong_count(seg) == 1 {
                Arc::make_mut(seg).drop_mmap();
                active = active.saturating_sub(1);
            }
        }
    }

    pub fn max_mmap_segments(&self) -> usize {
        self.max_mmap_segments
    }

    /// Count of segments in this store currently holding an active OS `mmap` mapping.
    pub fn active_mmap_count(&self) -> usize {
        self.segments.iter().filter(|s| s.is_mmapped()).count()
    }

    /// Borrow the wired `LazySegmentCatalog` (`catalog.zidx`), if enabled (unencrypted mode).
    pub fn lazy_catalog(&self) -> Option<&Arc<LazySegmentCatalog>> {
        self.lazy_catalog.as_ref()
    }

    /// Reconcile and compact `catalog.zidx` if any retired/overwritten segment records remain.
    /// On TDE-encrypted stores where `lazy_catalog` is disabled, removes any legacy plaintext
    /// `catalog.zidx` left behind by an earlier release.
    pub fn compact_lazy_catalog_if_dead(&self) -> Result<bool> {
        let Some(ref cat) = self.lazy_catalog else {
            if self.key_ring.is_some() {
                let _ = fs::remove_file(self.dir.join("catalog.zidx"));
            }
            return Ok(false);
        };
        if self.pending_cold.is_empty() {
            let live_ids: HashSet<u64> = self
                .segments
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect();
            cat.retain_segments(&live_ids)
        } else {
            cat.compact_if_dead()
        }
    }

    /// Retrieve a segment's full `SegmentZoneMap` via the bounded-RAM `LazySegmentCatalog`
    /// (falling back to in-memory segment handles when encrypted).
    pub fn zonemap_for_segment(&self, seg_id: u64) -> Result<Option<Arc<SegmentZoneMap>>> {
        if let Some(ref cat) = self.lazy_catalog
            && let Some(zm) = cat.get_zonemap(seg_id)?
        {
            return Ok(Some(zm));
        }
        Ok(self
            .segments
            .iter()
            .find(|s| s.zonemap.segment_id == seg_id)
            .map(|s| Arc::new(s.zonemap.clone())))
    }

    /// Zero-I/O time-range pruning via `LazySegmentCatalog`'s 48-byte hot headers (or segment zonemaps).
    pub fn segment_ids_overlapping_time(
        &self,
        min_ns: Option<u64>,
        max_ns: Option<u64>,
    ) -> Vec<u64> {
        if let Some(ref cat) = self.lazy_catalog {
            return cat.segments_overlapping_time(min_ns, max_ns);
        }
        self.segments
            .iter()
            .filter(|s| s.zonemap.may_match_time_range(min_ns, max_ns))
            .map(|s| s.zonemap.segment_id)
            .collect()
    }

    /// Reserve an `mmap` slot respecting `self.max_mmap_segments`, unmapping the oldest unreferenced
    /// segment first if at cap so active mappings NEVER exceed `max_mmap_segments`!
    fn prepare_mmap_slot(&mut self) -> bool {
        self.prepare_mmap_slot_with_pending(0)
    }

    fn prepare_mmap_slot_with_pending(&mut self, pending_new_mmaps: usize) -> bool {
        if self.max_mmap_segments == 0 {
            return false;
        }
        let active = self.active_mmap_count().saturating_add(pending_new_mmaps);
        if active < self.max_mmap_segments {
            return true;
        }
        for seg in &mut self.segments {
            if seg.is_mmapped() && Arc::strong_count(seg) == 1 {
                Arc::make_mut(seg).drop_mmap();
                return true;
            }
        }
        false
    }

    fn record_catalog_insert(&self, zm: &SegmentZoneMap) {
        if let Some(ref cat) = self.lazy_catalog {
            let _ = cat.insert(zm);
        }
    }

    fn record_catalog_remove(&self, seg_id: u64) {
        if let Some(ref cat) = self.lazy_catalog {
            let _ = cat.remove(seg_id);
        }
    }

    /// Live-rotate the active encryption `KeyRing` for future `.tseg` writes and existing segment handles.
    /// Fails closed if attempting to strip/lock master encryption once TDE is active,
    /// Re-encrypts plaintext local and cold-remote segments before switching the active key ring
    /// and resealing both purge ledgers, so a segment rewrite failure (e.g. ENOSPC) never leaves
    /// encrypted ledgers paired with a rolled-back plaintext key ring. The tape purge ledger is
    /// sealed under a master `key_ring` and synced before anything else changes.
    pub fn set_key_ring(&mut self, key_ring: Option<KeyRing>) -> Result<()> {
        let staged = match &key_ring {
            Some(ring) if ring.has_master_key() => self.stage_tape_rotation(ring)?,
            _ => None,
        };
        self.install_key_ring(key_ring, staged)
    }

    /// `set_key_ring` with the tape purge ledger already sealed under `key_ring` by
    /// `stage_tape_rotation` (`None` when there is no key-dependent ledger content), so a
    /// caller can stage that write before it activates the key. Restoring this store's
    /// handles on error does not undo a shared key rotation or a ledger rename that has
    /// already succeeded; a failed publication leaves the ledger latched until a reopen.
    pub(crate) fn install_key_ring(
        &mut self,
        key_ring: Option<KeyRing>,
        staged: Option<tape_purges::StagedTapePurges>,
    ) -> Result<()> {
        let has_master = key_ring.as_ref().is_some_and(KeyRing::has_master_key);
        if self.require_encryption && !has_master {
            return Err(DbError::PermissionDenied(
                "refusing to strip or lock TDE KeyRing on encrypted ColumnarStore (downgrade protection)"
                    .into(),
            ));
        }
        let prev_key_ring = self.key_ring.clone();
        let prev_require_encryption = self.require_encryption;
        let prev_has_master = prev_key_ring.as_ref().is_some_and(KeyRing::has_master_key);
        let reencrypted_segments = if !prev_has_master
            && has_master
            && let Some(ref ring) = key_ring
        {
            self.reencrypt_plaintext_segments(ring)?
        } else {
            false
        };
        if has_master {
            self.require_encryption = true;
        }
        self.key_ring = key_ring.clone();
        // Reseal both purge ledgers AFTER any plaintext segment re-encryption has succeeded.
        // The tape ledger was staged under `key_ring` up front; only its rename remains.
        let mut resealed = if self.has_deferred_gdpr_purges() {
            self.persist_deferred_gdpr_ledger()
        } else {
            Ok(())
        };
        if resealed.is_ok()
            && let Some(snapshot) = staged
        {
            resealed = self.publish_tape_purges(snapshot);
        }
        if let Err(e) = resealed {
            if !reencrypted_segments {
                self.key_ring = prev_key_ring;
                self.require_encryption = prev_require_encryption;
            }
            return Err(e);
        }
        if key_ring.is_some() {
            self.lazy_catalog = None;
            let _ = fs::remove_file(self.dir.join("catalog.zidx"));
        }
        for seg in &mut self.segments {
            Arc::make_mut(seg).key_ring = key_ring.clone();
        }
        Ok(())
    }

    /// Re-encrypt all plaintext `.tseg` segments (both local and cold-remote) when upgrading a
    /// database from plaintext to whole-DB TDE so every segment remains readable under downgrade
    /// protection. Returns `true` if any segment was rewritten.
    ///
    /// A cold-remote segment is rewritten under a new segment id, uploaded under a new object key
    /// next to its old one and reopened through the new id's placeholder name, so the id its
    /// sections are sealed with is the id readers derive from that name. Its plaintext
    /// object is never overwritten: after `MANIFEST` names the new key it is only queued for
    /// `delete_tde_retired_cold_objects`, and on any failure before that commit the new objects
    /// are deleted and the plaintext one is left as it was. A local segment that also has a
    /// remote copy is handled the same way: its sealed copy is written under a new segment id,
    /// uploaded under a new object key with a create-only put, and its plaintext object is never
    /// overwritten in place but retired like a cold segment's. The `MANIFEST` commit that names
    /// the new keys also records every replaced plaintext key as held (see
    /// [`Self::held_remote_deletes`]), so a crash before those objects are deleted leaves them
    /// recorded and reported, never silently in the object store.
    ///
    /// Refused before anything is written while this store follows a remote `ObjectStoreManifest`
    /// and a plaintext segment with a remote copy (cold, or local with a remote copy) is mounted:
    /// that shared manifest still lists the old object, and this path does not update it.
    fn reencrypt_plaintext_segments(&mut self, ring: &KeyRing) -> Result<bool> {
        type RemoteReencryptUpload = (usize, String, Arc<dyn ObjectStore>, PathBuf);
        if self.follows_remote_manifest() && self.has_plaintext_remote_backed_segments() {
            return Err(DbError::InvalidArgument(
                "cannot re-encrypt plaintext segments with a remote copy listed in a shared object-store manifest"
                    .into(),
            ));
        }
        let mut replacements: HashMap<usize, Arc<ColumnarSegment>> = HashMap::new();
        let mut remote_uploads: Vec<RemoteReencryptUpload> = Vec::new();
        let mut created_paths: Vec<PathBuf> = Vec::new();
        // New remote segment objects this call uploaded, for cold segments and for local segments
        // with a remote copy (deleted again if it fails before the MANIFEST commit), and the
        // plaintext objects they replace (deleted after the commit).
        let mut uploaded_keys: Vec<(Arc<dyn ObjectStore>, String)> = Vec::new();
        let mut retired_keys: Vec<(Arc<dyn ObjectStore>, String)> = Vec::new();
        let mut next_id = self.next_segment_id;

        let stage_res: Result<()> = (|| {
            for (idx, seg) in self.segments.iter().enumerate() {
                if seg.key_ring.as_ref().is_some_and(KeyRing::has_master_key) {
                    continue;
                }
                if seg.is_cold_remote() {
                    let (rkey, rstore) = match (&seg.remote_key, &seg.remote_store) {
                        (Some(k), Some(s)) => (k.clone(), Arc::clone(s)),
                        (Some(k), None) => {
                            return Err(DbError::Storage(format!(
                                "cannot upgrade plaintext cold-remote segment '{k}' to TDE while remote object store is detached"
                            )));
                        }
                        _ => {
                            return Err(DbError::Storage(format!(
                                "cannot upgrade plaintext cold-remote segment '{}' to TDE without remote object key",
                                seg.path.display()
                            )));
                        }
                    };
                    let spans = seg.read_all_spans()?;
                    let stage_id = next_id;
                    next_id += 1;
                    let ns = self.write_single_segment_replacement(
                        seg,
                        stage_id,
                        &spans,
                        Some(ring.clone()),
                        self.merkle_handle.as_ref(),
                        false,
                    )?;
                    let stage_path = ns.path.clone();
                    created_paths.push(stage_path.clone());
                    remote_uploads.push((idx, rkey, rstore, stage_path));
                    continue;
                }
                let spans = seg.read_all_spans()?;
                let new_id = next_id;
                next_id += 1;
                let allow_mmap = self.max_mmap_segments > 0 && seg.is_mmapped();
                let mut ns = self.write_single_segment_replacement(
                    seg,
                    new_id,
                    &spans,
                    Some(ring.clone()),
                    self.merkle_handle.as_ref(),
                    allow_mmap,
                )?;
                created_paths.push(ns.path.clone());
                // A local segment that also has a remote copy in an attached store. Never
                // overwrite that copy in place: upload the sealed copy under a new key next to it
                // with a create-only put, name the new key in `MANIFEST`, and retire the plaintext
                // object like a cold segment's. Without an attached store the sealed local copy
                // is kept and the stale remote pointer is dropped, as before.
                if let (Some(rkey), Some(rstore)) = (&seg.remote_key, &seg.remote_store) {
                    let new_name = ns.path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                        DbError::Storage(format!(
                            "invalid re-encrypted segment path '{}'",
                            ns.path.display()
                        ))
                    })?;
                    let new_rkey = reencrypted_remote_segment_key(rkey, new_name);
                    let tidx_path = tidx_path_for_segment(&ns.path);
                    let mut uploads = vec![(new_rkey.clone(), fs::read(&ns.path)?)];
                    if tidx_path.exists() {
                        uploads.push((tidx_key_for_segment_key(&new_rkey), fs::read(&tidx_path)?));
                    }
                    for (key, bytes) in uploads {
                        match rstore.put_if_none_match(&key, &bytes) {
                            Ok(true) => uploaded_keys.push((Arc::clone(rstore), key)),
                            Ok(false) => {
                                return Err(DbError::Storage(format!(
                                    "cannot upload re-encrypted segment '{rkey}': object '{key}' already exists"
                                )));
                            }
                            Err(e) => {
                                // The put may have created the object before it failed, but the
                                // error does not show whether the object existed before this
                                // call. Queue it for cleanup only when it holds exactly the bytes
                                // just uploaded: an orphaned sealed object is safer than deleting
                                // one this call did not create.
                                if matches!(rstore.get(&key), Ok(existing) if existing == bytes) {
                                    uploaded_keys.push((Arc::clone(rstore), key));
                                }
                                return Err(e);
                            }
                        }
                    }
                    ns.remote_key = Some(new_rkey);
                    ns.remote_store = Some(Arc::clone(rstore));
                    retired_keys.push((Arc::clone(rstore), rkey.clone()));
                }
                replacements.insert(idx, Arc::new(ns));
            }
            for (idx, rkey, rstore, stage_path) in &remote_uploads {
                let stage_name = stage_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| {
                        DbError::Storage(format!(
                            "invalid staged segment path '{}'",
                            stage_path.display()
                        ))
                    })?;
                let new_rkey = reencrypted_remote_segment_key(rkey, stage_name);
                if rstore.exists(&new_rkey)? {
                    return Err(DbError::Storage(format!(
                        "cannot upload re-encrypted cold segment '{rkey}': object '{new_rkey}' already exists"
                    )));
                }
                let enc_bytes = fs::read(stage_path)?;
                uploaded_keys.push((Arc::clone(rstore), new_rkey.clone()));
                rstore.put(&new_rkey, &enc_bytes)?;
                let tidx_path = tidx_path_for_segment(stage_path);
                if tidx_path.exists() {
                    let tidx_key = tidx_key_for_segment_key(&new_rkey);
                    let tidx_bytes = fs::read(&tidx_path)?;
                    uploaded_keys.push((Arc::clone(rstore), tidx_key.clone()));
                    rstore.put(&tidx_key, &tidx_bytes)?;
                }
                let reopened = ColumnarSegment::open_remote_with_keyring(
                    stage_path.clone(),
                    new_rkey,
                    enc_bytes.len() as u64,
                    Arc::clone(rstore),
                    Some(ring.clone()),
                )?;
                replacements.insert(*idx, Arc::new(reopened));
                retired_keys.push((Arc::clone(rstore), rkey.clone()));
            }
            Ok(())
        })();

        if let Err(e) = stage_res {
            for (store, key) in &uploaded_keys {
                let _ = store.delete(key);
            }
            for p in created_paths {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(tidx_path_for_segment(&p));
            }
            return Err(e);
        }
        // Clean up temporary local staging files used for cold-remote re-encryption.
        for (_, _, _, stage_path) in &remote_uploads {
            let _ = fs::remove_file(stage_path);
            let _ = fs::remove_file(tidx_path_for_segment(stage_path));
        }
        if replacements.is_empty() {
            return Ok(false);
        }

        // Record the replaced plaintext objects as held in the same commit that names their
        // sealed copies, so they stay recorded if the process stops before the caller's upgrade
        // deletes them.
        let prev_held = self.held_remote_deletes.clone();
        for (_, key) in &retired_keys {
            if !self.held_remote_deletes.contains(key) {
                self.held_remote_deletes.push(key.clone());
            }
        }
        let mut staged_refs: Vec<&ColumnarSegment> = Vec::with_capacity(self.segments.len());
        for (idx, seg) in self.segments.iter().enumerate() {
            if let Some(new_seg) = replacements.get(&idx) {
                staged_refs.push(new_seg.as_ref());
            } else {
                staged_refs.push(seg.as_ref());
            }
        }
        if let Err(e) = self.commit_manifest_refs(&staged_refs, next_id) {
            drop(staged_refs);
            self.held_remote_deletes = prev_held;
            for (store, key) in &uploaded_keys {
                let _ = store.delete(key);
            }
            for p in created_paths {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(tidx_path_for_segment(&p));
            }
            return Err(e);
        }
        drop(staged_refs);

        let old_segs = std::mem::take(&mut self.segments);
        let mut final_segs = Vec::with_capacity(old_segs.len());
        for (idx, seg) in old_segs.into_iter().enumerate() {
            if let Some(new_seg) = replacements.remove(&idx) {
                self.record_catalog_remove(seg.zonemap.segment_id);
                self.record_catalog_insert(&new_seg.zonemap);
                if !seg.is_cold_remote() {
                    seg.mark_unlink_on_drop();
                }
                final_segs.push(new_seg);
            } else {
                final_segs.push(seg);
            }
        }
        self.segments = final_segs;
        self.next_segment_id = next_id;
        // MANIFEST now names the new remote segment keys and holds the plaintext objects they
        // replace. Those are deleted by `delete_tde_retired_cold_objects` once the caller's whole
        // upgrade succeeded.
        self.tde_retired_cold_objects.extend(retired_keys);
        Ok(true)
    }

    /// Delete the plaintext remote segment objects (and their `.tidx` sidecars) that TDE
    /// re-encrypts replaced. Call only after the whole upgrade has succeeded. One `MANIFEST`
    /// commit first turns their held keys into pending deletes, so if the process stops before
    /// every delete is confirmed, [`Self::delete_pending_remote_segment_objects`] finishes them
    /// at a later open. If that commit fails, nothing is deleted and the keys stay held. A key
    /// whose delete fails stays recorded as pending.
    pub fn delete_tde_retired_cold_objects(&mut self) {
        let retired = std::mem::take(&mut self.tde_retired_cold_objects);
        if retired.is_empty() {
            return;
        }
        let prev_held = self.held_remote_deletes.clone();
        let prev_pending = self.pending_remote_deletes.clone();
        for (_, key) in &retired {
            self.held_remote_deletes.retain(|k| k != key);
            if !self.pending_remote_deletes.contains(key) {
                self.pending_remote_deletes.push(key.clone());
            }
        }
        if self.commit_manifest().is_err() {
            // A delete that failed now would be recorded nowhere. Keep the objects held.
            self.held_remote_deletes = prev_held;
            self.pending_remote_deletes = prev_pending;
            self.tde_retired_cold_objects = retired;
            return;
        }
        for (store, key) in &retired {
            if delete_remote_segment_object(&**store, key) {
                self.pending_remote_deletes.retain(|k| k != key);
            }
        }
        let _ = self.commit_manifest();
    }

    /// Keep the plaintext remote segment objects that TDE re-encrypts replaced, after a later
    /// step of the caller's upgrade failed, so a backup taken before the upgrade still finds
    /// them. They are never deleted by this store. Their keys stay recorded as held in
    /// `MANIFEST` on purpose: plaintext objects must not stay in the object store unrecorded,
    /// so every later writable open reports them until they are removed (see
    /// [`Self::forget_missing_held_remote_segments`]).
    pub fn keep_tde_retired_cold_objects(&mut self) {
        self.tde_retired_cold_objects.clear();
    }

    /// Replaced plaintext remote `.tseg` object keys that `MANIFEST` records as held: a TDE
    /// upgrade committed their sealed copies and then stopped or failed before deleting them (or
    /// is still running). Such objects are kept, because a backup taken before the upgrade may
    /// still name them, and this store never deletes them on its own.
    pub fn held_remote_deletes(&self) -> &[String] {
        &self.held_remote_deletes
    }

    /// Replaced plaintext remote `.tseg` object keys that `MANIFEST` records as pending deletion
    /// after a successful upgrade.
    pub fn pending_remote_deletes(&self) -> &[String] {
        &self.pending_remote_deletes
    }

    /// Remote object keys that a segment of this store reads, mounted or still pending attach.
    fn live_remote_segment_keys(&self) -> std::collections::HashSet<String> {
        self.segments
            .iter()
            .filter_map(|s| s.remote_key.clone())
            .chain(self.pending_cold.iter().map(|(_, key, _)| key.clone()))
            .collect()
    }

    /// Forget held keys (see [`Self::held_remote_deletes`]) whose objects and `.tidx` sidecars
    /// no longer exist in `store`, for example after an operator deleted them, and commit
    /// `MANIFEST` if any was forgotten. A key that a segment of this store still reads, or whose
    /// existence check fails, is kept. Returns how many keys stay held.
    pub fn forget_missing_held_remote_segments(
        &mut self,
        store: &Arc<dyn ObjectStore>,
    ) -> Result<usize> {
        if self.held_remote_deletes.is_empty() {
            return Ok(0);
        }
        let live = self.live_remote_segment_keys();
        let before = self.held_remote_deletes.len();
        self.held_remote_deletes.retain(|key| {
            live.contains(key)
                || !matches!(store.exists(key), Ok(false))
                || !matches!(store.exists(&tidx_key_for_segment_key(key)), Ok(false))
        });
        if self.held_remote_deletes.len() != before {
            self.commit_manifest()?;
        }
        Ok(self.held_remote_deletes.len())
    }

    /// Finish the deletes of replaced plaintext remote `.tseg` objects (and their `.tidx`
    /// sidecars) that `MANIFEST` still records as pending, for example after a crash inside
    /// `delete_tde_retired_cold_objects`. A key that a segment of this store still reads is never
    /// deleted, and its record is dropped. Returns how many keys remain pending because a delete
    /// failed.
    pub fn delete_pending_remote_segment_objects(
        &mut self,
        store: &Arc<dyn ObjectStore>,
    ) -> Result<usize> {
        if self.pending_remote_deletes.is_empty() {
            return Ok(0);
        }
        let live = self.live_remote_segment_keys();
        let mut remaining = Vec::new();
        for key in std::mem::take(&mut self.pending_remote_deletes) {
            if live.contains(&key) {
                continue;
            }
            if !delete_remote_segment_object(&**store, &key) {
                remaining.push(key);
            }
        }
        let left = remaining.len();
        self.pending_remote_deletes = remaining;
        self.commit_manifest()?;
        Ok(left)
    }

    pub fn requires_encryption(&self) -> bool {
        self.require_encryption
    }

    pub fn has_deferred_gdpr_purges(&self) -> bool {
        !self.pending_cold_purge_users.is_empty() || !self.pending_cold_purge_traces.is_empty()
    }

    pub fn deferred_gdpr_ledger_path(&self) -> PathBuf {
        self.dir.join(DEFERRED_GDPR_LEDGER_FILE)
    }

    fn persist_deferred_gdpr_ledger(&self) -> Result<()> {
        let final_path = self.deferred_gdpr_ledger_path();
        if !self.has_deferred_gdpr_purges() {
            match fs::remove_file(&final_path) {
                Ok(()) => {
                    let _ = crate::storage::kernel_io::sync_dir(&self.dir);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            return Ok(());
        }
        let mut plain = encode_deferred_gdpr_ledger(
            &self.pending_cold_purge_users,
            &self.pending_cold_purge_traces,
        );
        let active_kr = self.key_ring.as_ref().filter(|kr| kr.has_master_key());
        let to_write = if let Some(kr) = active_kr {
            let enc_res = kr.encrypt(DEFERRED_GDPR_LEDGER_AAD, &plain);
            crate::crypto::aead::zeroize_bytes(&mut plain);
            enc_res?
        } else if self.require_encryption {
            crate::crypto::aead::zeroize_bytes(&mut plain);
            return Err(DbError::PermissionDenied(
                "cannot persist deferred GDPR purge ledger while TDE KeyRing is locked or missing"
                    .into(),
            ));
        } else {
            plain
        };
        let tmp_path = self.dir.join(format!("{DEFERRED_GDPR_LEDGER_FILE}.tmp"));
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&to_write)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, &final_path)?;
        let _ = crate::storage::kernel_io::sync_dir(&self.dir);
        Ok(())
    }

    /// Snapshot cheap `Arc` handles to all active segments so readers can scan lock-free!
    pub fn snapshot_segments(&self) -> Vec<Arc<ColumnarSegment>> {
        self.segments.clone()
    }

    /// Clear all pending deferred GDPR purges and remove `deferred_gdpr_purges.ledger`.
    pub(crate) fn clear_deferred_gdpr_purges(&mut self) -> Result<()> {
        self.pending_cold_purge_users.clear();
        self.pending_cold_purge_traces.clear();
        self.persist_deferred_gdpr_ledger()
    }

    /// Record a WAL-replayed user erasure in the in-memory waiting-erasure list so post-replay
    /// `apply_waiting_erasures` cleans remote segments under `require_listed = true` and the
    /// segment LSN position rule instead of running `purge_user_during_replay_with` on remote files.
    pub(crate) fn note_waiting_user_erasure(&mut self, user_id: &str, purge_lsn: u64) {
        if !user_id.is_empty() {
            upsert_deferred_user(&mut self.pending_cold_purge_users, user_id, purge_lsn);
        }
    }

    /// Record a WAL-replayed trace erasure in the in-memory waiting-erasure list so post-replay
    /// `apply_waiting_erasures` cleans remote segments under `require_listed = true` and the
    /// segment LSN position rule.
    pub(crate) fn note_waiting_trace_erasure(&mut self, trace_id: TraceId, purge_lsn: u64) {
        upsert_deferred_trace(&mut self.pending_cold_purge_traces, trace_id, purge_lsn);
    }

    /// Purge only local hot segments (`remote_key.is_none()`) matching `target` at or before
    /// `purge_lsn` during WAL replay while remote segments are deferred to `apply_waiting_erasures`.
    pub(crate) fn purge_local_hot_user_for_waiting_replay(
        &mut self,
        target: SpanUserMatch<'_>,
        purge_lsn: u64,
        mut on_match: impl FnMut(&Span),
    ) -> Result<(usize, usize)> {
        self.purge_mounted_segments_matching(
            |seg| seg.remote_key.is_none() && seg.zonemap.max_lsn <= purge_lsn && target.may_match(seg),
            |_, s| {
                let matched = target.matches(s);
                if matched {
                    on_match(s);
                }
                matched
            },
        )
    }

    /// Purge only local hot segments (`remote_key.is_none()`) matching `trace_id` at or before
    /// `purge_lsn` during WAL replay while remote segments are deferred to `apply_waiting_erasures`.
    pub(crate) fn purge_local_hot_trace_for_waiting_replay(
        &mut self,
        trace_id: TraceId,
        purge_lsn: u64,
    ) -> Result<(usize, usize)> {
        self.purge_mounted_segments_matching(
            |seg| {
                seg.remote_key.is_none()
                    && seg.zonemap.max_lsn <= purge_lsn
                    && seg.zonemap.may_match_trace(&trace_id)
            },
            |_, s| s.trace_id == trace_id,
        )
    }

    /// Remove stale cache references under the primary prefix when a same-owner
    /// manifest supersedes them. Keep independent cold tiers intact.
    ///
    /// When a deferred erasure ledger is present, verifies first that no pending key outside
    /// `prefix` belongs to another prefix with its own manifest list, refuses another owner,
    /// and for the owning node moves all pending entries under `prefix` from `pending_cold` into
    /// `waiting_erasure_refs` (returning `true` so post-mount `apply_waiting_erasures` cleans the
    /// current list, removes retired objects, and clears `waiting_erasure_refs` in a final local
    /// `MANIFEST` write before clearing the note).
    pub(crate) fn reconcile_primary_references(
        &mut self,
        store: Arc<dyn ObjectStore>,
        prefix: &str,
        node_id: &str,
        has_local_wal: bool,
    ) -> Result<bool> {
        let has_note = self.has_deferred_gdpr_purges();
        let catalog = crate::storage::compactor::ManifestCatalog::new(store.clone(), prefix)
            .with_key_ring(self.key_ring.clone());
        let namespace = format!("{}/segments/", catalog.prefix());

        if has_note {
            // First, before dropping anything: reject a pending key outside the configured prefix
            // whose own prefix (the part before `/segments/`) has a manifest list of its own.
            // Keys of a plain cold tier have no list there and stay as they are.
            let mut checked_other_prefixes: HashSet<String> = HashSet::new();
            for (_, key, _) in &self.pending_cold {
                if key.starts_with(&namespace) {
                    continue;
                }
                let Some(other_prefix) = key
                    .rsplit_once("/segments/")
                    .map(|(p, _)| p.trim_matches('/'))
                    .filter(|p| !p.is_empty())
                else {
                    continue;
                };
                if !checked_other_prefixes.insert(other_prefix.to_string()) {
                    continue;
                }
                let other_catalog =
                    crate::storage::compactor::ManifestCatalog::new(store.clone(), other_prefix)
                        .with_key_ring(self.key_ring.clone());
                if other_catalog.load_latest()?.is_some() {
                    return Err(wrong_primary_prefix_for_waiting_erasure_err(
                        key,
                        other_prefix,
                    ));
                }
            }
        }

        let Some(head) = catalog.load_latest()? else {
            return Ok(false);
        };
        head.allow_watermark(prefix, Some(node_id), has_local_wal)?;
        if head.storage_owner() != node_id {
            if has_note {
                return Err(DbError::InvalidArgument(format!(
                    "cannot apply waiting erasures on object-store prefix '{}' owned by '{}' while starting as node '{}'; start the server once with --node-id '{}' (see docs/operations/troubleshooting.md#waiting-erasure-on-mount)",
                    catalog.prefix(),
                    head.storage_owner(),
                    node_id,
                    head.storage_owner()
                )));
            }
            return Ok(false);
        }

        if has_note {
            let pending = std::mem::take(&mut self.pending_cold);
            self.waiting_erasure_refs.clear();
            for entry in pending {
                if entry.1.starts_with(&namespace) {
                    self.waiting_erasure_refs.push(entry);
                } else {
                    self.pending_cold.push(entry);
                }
            }
            return Ok(true);
        }

        let live: std::collections::HashSet<_> = head
            .all_segments(store.as_ref())?
            .into_iter()
            .map(|seg| seg.object_key)
            .collect();
        self.pending_cold
            .retain(|(_, key, _)| !key.starts_with(&namespace) || live.contains(key));
        Ok(false)
    }

    /// Attach a remote `ObjectStore` (S3 / MinIO / LocalFS) so offloaded cold segments remain
    /// 100% queryable transparently via byte-range column GETs across restarts!
    /// - Retains any unmounted entries in `pending_cold` if a transient S3 error occurs.
    /// - Enforces strict **deferred GDPR purge before mount**: every newly opened
    ///   cold segment is purged/filtered against ALL pending deferred GDPR purges BEFORE it enters
    ///   `self.segments` and becomes visible to readers — even when a later segment fails to open
    ///   or purge! Purged rows can NEVER become readable, not even transiently.
    /// - Keeps the durable deferred GDPR purge ledger intact until `self.pending_cold` is empty
    ///   and all pending segments have been cleanly processed.
    pub fn attach_cold_store(&mut self, store: Arc<dyn ObjectStore>) -> Result<usize> {
        self.attach_cold_store_with_prefix(store, None, false)
    }

    /// Attach a remote `ObjectStore`, enriching missing-segment `NotFound` errors with manifest
    /// recovery context for pending keys under `manifest_prefix` (or the already-attached
    /// `remote_manifest_prefix`). When `note_waits` is `true`, still cleans any newly opened cold
    /// segments (plain cold-tier files outside the primary prefix), skips purging already-mounted
    /// segments, and keeps the deferred erasure ledger intact so post-mount
    /// `apply_waiting_erasures` processes the mounted manifest list first.
    pub(crate) fn attach_cold_store_with_prefix(
        &mut self,
        store: Arc<dyn ObjectStore>,
        manifest_prefix: Option<&str>,
        note_waits: bool,
    ) -> Result<usize> {
        self.cold_store = Some(store.clone());
        if let Some(ref mh) = self.merkle_handle
            && mh.has_remote_store()
        {
            mh.spawn_remote_pack_dir_prewarm();
        }
        // Ensure any already-mounted remote cold segments have the live store handle first.
        for seg in &mut self.segments {
            if let Some(rk) = seg.remote_key.clone() {
                seg.set_remote_fallback(rk.clone(), store.clone());
                let seg_mut = Arc::make_mut(seg);
                seg_mut.remote_store = Some(store.clone());
                if let Some(ref fi) = seg_mut.fst_index {
                    let tidx_key = tidx_key_for_segment_key(&rk);
                    seg_mut.fst_index =
                        Some(Arc::new(fi.with_remote_backing(tidx_key, store.clone())));
                }
            }
        }

        let effective_prefix: Option<String> = manifest_prefix
            .or(self.remote_manifest_prefix.as_deref())
            .map(|p| {
                let clean = p.trim_matches('/');
                if clean.is_empty() {
                    "trajectdb".to_string()
                } else {
                    clean.to_string()
                }
            });
        let prefix_namespace: Option<String> =
            effective_prefix.as_deref().map(|p| format!("{p}/segments/"));

        let pending = std::mem::take(&mut self.pending_cold);
        let original_pending_snapshot = pending.clone();
        let mut opened_entries: Vec<((String, String, u64), ColumnarSegment)> = Vec::new();
        let mut remaining_pending: Vec<(String, String, u64)> = Vec::new();
        let mut first_err: Option<DbError> = None;

        if pending.len() == 1 {
            if let Some(entry) = pending.into_iter().next() {
                match ColumnarSegment::open_remote_with_keyring(
                    self.dir.join(&entry.0),
                    entry.1.clone(),
                    entry.2,
                    store.clone(),
                    self.key_ring.clone(),
                ) {
                    Ok(seg) => opened_entries.push((entry, seg)),
                    Err(e) => {
                        let e = match (effective_prefix.as_deref(), prefix_namespace.as_deref()) {
                            (Some(prefix), Some(ns)) if entry.1.starts_with(ns) => {
                                enrich_missing_manifest_segment_err(e, &entry.1, prefix)
                            }
                            _ => e,
                        };
                        remaining_pending.push(entry);
                        first_err = Some(e);
                    }
                }
            }
        } else if pending.len() >= 2 {
            let workers = pending.len().min(REMOTE_SEGMENT_OPEN_CONCURRENCY);
            let next_idx = AtomicUsize::new(0);
            let cancel = AtomicBool::new(false);
            let slots: Vec<Mutex<Option<ColumnarSegment>>> =
                (0..pending.len()).map(|_| Mutex::new(None)).collect();
            let err_slot: Mutex<Option<DbError>> = Mutex::new(None);
            let dir_ref = &self.dir;
            let store_ref = &store;
            let kr_ref = &self.key_ring;
            let pending_ref = &pending;
            let prefix_ref = effective_prefix.as_deref();
            let ns_ref = prefix_namespace.as_deref();

            std::thread::scope(|s| {
                for _ in 0..workers {
                    let next_ref = &next_idx;
                    let cancel_ref = &cancel;
                    let slots_ref = &slots;
                    let err_ref = &err_slot;
                    s.spawn(move || {
                        loop {
                            if cancel_ref.load(Ordering::Acquire) {
                                break;
                            }
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= pending_ref.len() {
                                break;
                            }
                            let (ref fname, ref rkey, sz) = pending_ref[idx];
                            match ColumnarSegment::open_remote_with_keyring(
                                dir_ref.join(fname),
                                rkey.clone(),
                                sz,
                                store_ref.clone(),
                                kr_ref.clone(),
                            ) {
                                Ok(seg) => {
                                    if let Ok(mut slot) = slots_ref[idx].lock() {
                                        *slot = Some(seg);
                                    }
                                }
                                Err(e) => {
                                    let e = match (prefix_ref, ns_ref) {
                                        (Some(prefix), Some(ns)) if rkey.starts_with(ns) => {
                                            enrich_missing_manifest_segment_err(e, rkey, prefix)
                                        }
                                        _ => e,
                                    };
                                    cancel_ref.store(true, Ordering::Release);
                                    if let Ok(mut eg) = err_ref.lock()
                                        && eg.is_none()
                                    {
                                        *eg = Some(e);
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }
            });

            for (entry, slot) in pending.into_iter().zip(slots) {
                if let Some(seg) = slot.into_inner().ok().flatten() {
                    opened_entries.push((entry, seg));
                } else {
                    // Retain any unopened/failed entry so MANIFEST never drops it!
                    remaining_pending.push(entry);
                }
            }
            first_err = err_slot.into_inner().ok().flatten();
        }

        let has_deferred = self.has_deferred_gdpr_purges();
        let mut ready_to_mount: Vec<Arc<ColumnarSegment>> = Vec::with_capacity(opened_entries.len());
        let mut created_local_paths: Vec<PathBuf> = Vec::new();
        let mut local_temp_to_unlink: Vec<PathBuf> = Vec::new();
        let mut old_remote_to_delete: Vec<(String, Arc<dyn ObjectStore>)> = Vec::new();
        let mut manifest_dirty = false;
        let mut next_id = self.next_segment_id;
        for (_, seg) in &opened_entries {
            next_id = next_id.max(seg.zonemap.segment_id + 1);
        }

        if has_deferred {
            let users = self.pending_cold_purge_users.clone();
            let traces = self.pending_cold_purge_traces.clone();
            let user_map = deferred_user_map(&users);
            let trace_map: HashMap<TraceId, u64> = traces.iter().copied().collect();
            let trace_set: std::collections::HashSet<TraceId> =
                traces.iter().map(|(t, _)| *t).collect();

            // Defense-in-depth: purge already-mounted segments eligible under `purge_lsn`
            // (`is_cold_remote() || seg.zonemap.min_lsn <= purge_lsn`) BEFORE mounting new cold
            // segments so newly ingested post-purge local hot segments are NEVER wiped.
            // On failure, restore ALL pending entries untouched and return Err (zero exposure!).
            if !note_waits && !self.segments.is_empty() {
                if let Err(e) = self.purge_mounted_segments_matching(
                    |seg| {
                        if seg.legacy_crc_pending() {
                            return true;
                        }
                        let is_cold = seg.is_cold_remote();
                        let seg_min_lsn = seg.zonemap.min_lsn;
                        users.iter().any(|(u, lsn)| {
                            (is_cold || seg_min_lsn <= *lsn) && SpanUserMatch::purge(u).may_match(seg)
                        }) || traces.iter().any(|(t, lsn)| {
                            (is_cold || seg_min_lsn <= *lsn) && seg.zonemap.may_match_trace(t)
                        })
                    },
                    |seg, s| {
                        let is_cold = seg.is_cold_remote();
                        let seg_min_lsn = seg.zonemap.min_lsn;
                        user_map
                            .get(&purge_identity(s))
                            .is_some_and(|&lsn| is_cold || seg_min_lsn <= lsn)
                            || trace_map
                                .get(&s.trace_id)
                                .is_some_and(|&lsn| is_cold || seg_min_lsn <= lsn)
                    },
                ) {
                    self.pending_cold = original_pending_snapshot;
                    return Err(e);
                }
                next_id = next_id.max(self.next_segment_id);
            }

            // Stage & purge every newly opened cold segment strictly BEFORE pushing to `self.segments`!
            for (orig_entry, seg) in opened_entries {
                next_id = next_id.max(seg.zonemap.segment_id + 1);
                let may_match = seg.legacy_crc_pending()
                    || users.iter().any(|(u, _)| SpanUserMatch::purge(u).may_match(&seg))
                    || traces.iter().any(|(t, _)| seg.zonemap.may_match_trace(t));
                if !may_match {
                    ready_to_mount.push(Arc::new(seg));
                    continue;
                }

                let spans = match seg.read_all_spans() {
                    Ok(s) => s,
                    Err(e) => {
                        // NEVER mount an unverified segment when deferred GDPR purges exist!
                        remaining_pending.push(orig_entry);
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                        continue;
                    }
                };
                let orig_len = spans.len();
                let kept: Vec<Span> = spans
                    .into_iter()
                    .filter(|s| {
                        !user_map.contains_key(&purge_identity(s)) && !trace_set.contains(&s.trace_id)
                    })
                    .collect();
                let dropped = orig_len - kept.len();
                if dropped == 0 {
                    // Bloom false positive: segment is clean and safe to mount as-is.
                    ready_to_mount.push(Arc::new(seg));
                    continue;
                }

                struct StagedPurgeRewrite {
                    replacement: Option<Arc<ColumnarSegment>>,
                    created_local: Option<PathBuf>,
                    temp_unlink: Option<PathBuf>,
                }
                let rkey = orig_entry.1.clone();
                let rewrite_res: Result<StagedPurgeRewrite> = (|| {
                    let mut created_local: Option<PathBuf> = None;
                    let mut temp_unlink: Option<PathBuf> = None;
                    let mut replacement: Option<Arc<ColumnarSegment>> = if kept.is_empty() {
                        None
                    } else {
                        let new_id = next_id;
                        next_id += 1;
                        let allow_mmap = self.max_mmap_segments > 0;
                        let ns = self.write_single_segment_replacement(
                            &seg,
                            new_id,
                            &kept,
                            self.key_ring.clone(),
                            self.merkle_handle.as_ref(),
                            allow_mmap,
                        )?;
                        created_local = Some(ns.path.clone());
                        Some(Arc::new(ns))
                    };

                    // If this cold segment is governed by an active `ObjectStoreManifest`,
                    // upload any replacement and CAS-retire `rkey` BEFORE mutating local MANIFEST!
                    let prefix_opt = self
                        .remote_manifest_prefix
                        .as_deref()
                        .filter(|p| {
                            let clean = p.trim_matches('/');
                            !clean.is_empty()
                                && (rkey.starts_with(&format!("{clean}/"))
                                    || rkey.contains("/segments/"))
                        })
                        .map(|p| p.trim_matches('/').to_string())
                        .or_else(|| {
                            rkey.rsplit_once("/segments/")
                                .map(|(p, _)| p.trim_matches('/').to_string())
                                .filter(|p| !p.is_empty())
                        });

                    if let Some(prefix) = prefix_opt {
                        use crate::storage::compactor::{
                            ManifestCatalog, ManifestSegmentEntry, ReplaceSegmentsCasOutcome,
                        };
                        let catalog = ManifestCatalog::new(store.clone(), &prefix)
                            .with_key_ring(self.key_ring.clone());
                        let latest_opt = catalog.load_latest()?;
                        if let Some(latest) = latest_opt {
                            let active_keys: std::collections::HashSet<String> = latest
                                .all_segments(store.as_ref())?
                                .into_iter()
                                .map(|s| s.object_key)
                                .collect();
                            if active_keys.contains(&rkey) || self.remote_manifest_prefix.is_some()
                            {
                                let mut added_entries: Vec<ManifestSegmentEntry> = Vec::new();
                                let mut added_cat_inputs: Vec<
                                    crate::storage::catalog_v3::SegmentCatalogInput,
                                > = Vec::new();
                                let mut uploaded_keys: Vec<String> = Vec::new();
                                let mut uploaded_meta: Option<(String, Option<String>)> = None;
                                if let Some(ref new_seg) = replacement {
                                    let new_rkey = catalog.segment_key(new_seg.zonemap.segment_id);
                                    let raw = fs::read(&new_seg.path)?;
                                    if let Err(e) = store.put(&new_rkey, &raw) {
                                        if let Some(ref p) = created_local {
                                            let _ = fs::remove_file(p);
                                            let _ = fs::remove_file(tidx_path_for_segment(p));
                                        }
                                        return Err(e);
                                    }
                                    uploaded_keys.push(new_rkey.clone());
                                    let tidx_local = new_seg.tidx_path();
                                    let tidx_rkey = if tidx_local.exists() {
                                        let tk = tidx_key_for_segment_key(&new_rkey);
                                        let tb = fs::read(&tidx_local)?;
                                        if let Err(e) = store.put(&tk, &tb) {
                                            for k in &uploaded_keys {
                                                let _ = store.delete(k);
                                            }
                                            if let Some(ref p) = created_local {
                                                let _ = fs::remove_file(p);
                                                let _ = fs::remove_file(tidx_path_for_segment(p));
                                            }
                                            return Err(e);
                                        }
                                        uploaded_keys.push(tk.clone());
                                        Some(tk)
                                    } else {
                                        None
                                    };
                                    let filename = new_seg
                                        .path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .map(|s| s.to_string())
                                        .unwrap_or_else(|| {
                                            format!("seg_{:08}.tseg", new_seg.zonemap.segment_id)
                                        });
                                    added_entries.push(ManifestSegmentEntry {
                                        segment_id: new_seg.zonemap.segment_id,
                                        filename,
                                        object_key: new_rkey.clone(),
                                        file_size_bytes: new_seg.file_size_bytes,
                                        row_count: new_seg.zonemap.row_count as u64,
                                        min_start_ns: new_seg.zonemap.min_start_ns,
                                        max_start_ns: new_seg.zonemap.max_start_ns,
                                        min_lsn: new_seg.zonemap.min_lsn,
                                        max_lsn: new_seg.zonemap.max_lsn,
                                    });
                                    added_cat_inputs.push(segment_to_catalog_input(new_seg, &new_rkey));
                                    uploaded_meta = Some((new_rkey, tidx_rkey));
                                }
                                match catalog.replace_segments_cas_with_catalog_v3(
                                    self.remote_manifest_writer_id.as_deref(),
                                    std::slice::from_ref(&rkey),
                                    &added_entries,
                                    &added_cat_inputs,
                                    self.flushed_lsn.max(seg.zonemap.max_lsn),
                                    16,
                                    true,
                                ) {
                                    Ok(ReplaceSegmentsCasOutcome::Committed(_)) => {}
                                    Ok(ReplaceSegmentsCasOutcome::ListChanged {
                                        listed_add_keys,
                                        write_sent: _,
                                    }) => {
                                        let keep_tidx: HashSet<String> = listed_add_keys
                                            .iter()
                                            .map(|k| tidx_key_for_segment_key(k))
                                            .collect();
                                        for k in &uploaded_keys {
                                            if listed_add_keys.contains(k) || keep_tidx.contains(k) {
                                                continue;
                                            }
                                            let _ = store.delete(k);
                                        }
                                        if let Some(ref p) = created_local {
                                            let _ = fs::remove_file(p);
                                            let _ = fs::remove_file(tidx_path_for_segment(p));
                                        }
                                        return Err(DbError::Storage(format!(
                                            "object-store manifest changed while replacing segment '{rkey}' under prefix '{prefix}'; restart with --object-store-primary to load the latest manifest"
                                        )));
                                    }
                                    Err(e) => {
                                        if let Some(ref p) = created_local {
                                            let _ = fs::remove_file(p);
                                            let _ = fs::remove_file(tidx_path_for_segment(p));
                                        }
                                        return Err(e);
                                    }
                                }
                                if let (Some(seg_arc), Some((new_rkey, tidx_rkey))) =
                                    (replacement.as_mut(), uploaded_meta)
                                {
                                    let local_p = seg_arc.path.clone();
                                    seg_arc.set_remote_fallback(new_rkey.clone(), store.clone());
                                    let seg_mut = Arc::make_mut(seg_arc);
                                    seg_mut.remote_key = Some(new_rkey);
                                    seg_mut.remote_store = Some(store.clone());
                                    seg_mut.mmap = None;
                                    if let (Some(tk), Some(fi)) =
                                        (tidx_rkey, seg_mut.fst_index.as_ref())
                                    {
                                        fi.set_remote_fallback(tk.clone(), store.clone());
                                        seg_mut.fst_index = Some(Arc::new(
                                            fi.with_remote_backing(tk, store.clone()),
                                        ));
                                    } else {
                                        seg_mut.fst_index = None;
                                    }
                                    temp_unlink = Some(local_p);
                                }
                            } else {
                                if let Some(ref p) = created_local {
                                    let _ = fs::remove_file(p);
                                    let _ = fs::remove_file(tidx_path_for_segment(p));
                                }
                                return Err(wrong_primary_prefix_for_waiting_erasure_err(
                                    &rkey, &prefix,
                                ));
                            }
                        } else if self.remote_manifest_prefix.is_some() {
                            if let Some(ref p) = created_local {
                                let _ = fs::remove_file(p);
                                let _ = fs::remove_file(tidx_path_for_segment(p));
                            }
                            return Err(DbError::Storage(format!(
                                "active ObjectStoreManifest missing under prefix '{prefix}'; refusing to delete live remote segment"
                            )));
                        }
                    } else if self.remote_manifest_prefix.is_some() {
                        if let Some(ref p) = created_local {
                            let _ = fs::remove_file(p);
                            let _ = fs::remove_file(tidx_path_for_segment(p));
                        }
                        return Err(DbError::Storage(
                            "cannot resolve ObjectStoreManifest prefix for cold GDPR purge; refusing to delete live remote segment".into(),
                        ));
                    }

                    Ok(StagedPurgeRewrite {
                        replacement,
                        created_local,
                        temp_unlink,
                    })
                })();

                match rewrite_res {
                    Ok(StagedPurgeRewrite {
                        replacement,
                        created_local,
                        temp_unlink,
                    }) => {
                        manifest_dirty = true;
                        if let Some(p) = created_local {
                            created_local_paths.push(p);
                        }
                        if let Some(p) = temp_unlink {
                            local_temp_to_unlink.push(p);
                        }
                        old_remote_to_delete.push((rkey, store.clone()));
                        if let Some(clean_seg) = replacement {
                            ready_to_mount.push(clean_seg);
                        }
                    }
                    Err(e) => {
                        // NEVER mount the unpurged segment! Keep it pending for retry.
                        remaining_pending.push(orig_entry);
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
        } else {
            for (_, seg) in opened_entries {
                next_id = next_id.max(seg.zonemap.segment_id + 1);
                ready_to_mount.push(Arc::new(seg));
            }
        }

        // Compute staged flushed_lsn and commit MANIFEST FIRST whenever any purged segment was
        // rewritten or dropped so crash recovery can NEVER revert to an unpurged remote object.
        let prev_flushed_lsn = self.flushed_lsn;
        let mut staged_flushed_lsn = prev_flushed_lsn;
        for seg in &ready_to_mount {
            staged_flushed_lsn = staged_flushed_lsn.max(seg.zonemap.max_lsn);
            next_id = next_id.max(seg.zonemap.segment_id + 1);
        }
        self.pending_cold = remaining_pending;
        self.flushed_lsn = staged_flushed_lsn;

        if manifest_dirty {
            let mut staged_refs: Vec<&ColumnarSegment> =
                Vec::with_capacity(self.segments.len() + ready_to_mount.len());
            for seg in &self.segments {
                staged_refs.push(seg.as_ref());
            }
            for seg in &ready_to_mount {
                staged_refs.push(seg.as_ref());
            }
            if let Err(e) = self.commit_manifest_refs(&staged_refs, next_id) {
                self.pending_cold = original_pending_snapshot;
                self.flushed_lsn = prev_flushed_lsn;
                for p in created_local_paths {
                    let _ = fs::remove_file(&p);
                    let _ = fs::remove_file(tidx_path_for_segment(&p));
                }
                return Err(e);
            }
            crate::fault_hooks::crash_point("attach_cold_after_manifest");
        }

        // Now atomically publish clean segments into `self.segments`!
        let mut mounted = 0usize;
        for seg in ready_to_mount {
            self.next_segment_id = self.next_segment_id.max(seg.zonemap.segment_id + 1);
            self.flushed_lsn = self.flushed_lsn.max(seg.zonemap.max_lsn);
            self.record_catalog_insert(&seg.zonemap);
            self.segments.push(seg);
            mounted += 1;
        }
        self.next_segment_id = self.next_segment_id.max(next_id);
        if mounted > 0 {
            self.set_max_mmap_segments(self.max_mmap_segments);
        }

        // Post-MANIFEST cleanup of temp local staging files & old unpurged remote objects.
        for local_p in local_temp_to_unlink {
            let _ = fs::remove_file(&local_p);
            let _ = fs::remove_file(tidx_path_for_segment(&local_p));
        }
        for (rkey, s) in old_remote_to_delete {
            let _ = s.delete(&rkey);
            let _ = s.delete(&tidx_key_for_segment_key(&rkey));
        }

        // Clear the durable deferred GDPR purge ledger ONLY once ZERO pending cold segments remain
        // AND no error prevented processing any pending segment!
        if has_deferred && !note_waits && self.pending_cold.is_empty() && first_err.is_none() {
            self.pending_cold_purge_users.clear();
            self.pending_cold_purge_traces.clear();
            self.persist_deferred_gdpr_ledger()?;
        }

        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(mounted)
    }

    /// Return `true` iff exactly one currently mounted segment carries `segment_id`.
    pub fn segment_id_mounted_once(&self, segment_id: u64) -> bool {
        self.segments
            .iter()
            .filter(|s| s.zonemap.segment_id == segment_id)
            .take(2)
            .count()
            == 1
    }

    /// Transition a local hot segment to a queryable remote cold segment:
    /// installs remote fallback for any in-flight lock-free readers, commits manifest FIRST
    /// (`cold_seg=...`), and ONLY THEN unlinks local hot copy (via deferred drop guard if busy)!
    pub fn mark_segment_cold(
        &mut self,
        segment_id: u64,
        remote_key: String,
        store: Arc<dyn ObjectStore>,
    ) -> Result<bool> {
        let Some(pos) = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == segment_id)
        else {
            return Ok(false);
        };
        let local_path = self.segments[pos].path.clone();
        // Populate exact trace/user/conversation cardinality cache from local mmap/disk BEFORE
        // unlinking the local file so cold segments keep O(1)-I/O cardinality for `/metrics` & `stats`.
        let _ = self.segments[pos].cardinality_summary();
        let tidx_remote_key = tidx_key_for_segment_key(&remote_key);
        let remote_tidx_exists = store.exists(&tidx_remote_key).unwrap_or(false);
        self.segments[pos].set_remote_fallback(remote_key.clone(), store.clone());
        if remote_tidx_exists && let Some(ref fi) = self.segments[pos].fst_index {
            fi.set_remote_fallback(tidx_remote_key.clone(), store.clone());
        }
        let seg_mut = Arc::make_mut(&mut self.segments[pos]);
        seg_mut.remote_key = Some(remote_key);
        seg_mut.remote_store = Some(store.clone());
        if remote_tidx_exists {
            if let Some(ref fi) = seg_mut.fst_index {
                seg_mut.fst_index = Some(Arc::new(fi.with_remote_backing(tidx_remote_key, store)));
            }
        } else {
            seg_mut.fst_index = None;
        }
        self.commit_manifest()?;
        if local_path.exists() {
            fs::remove_file(&local_path)?;
        }
        let local_tidx = tidx_path_for_segment(&local_path);
        if local_tidx.exists() {
            let _ = fs::remove_file(&local_tidx);
        }
        Ok(true)
    }

    /// Mount (or live-refresh) all remote segments from the latest versioned `ObjectStoreManifest`
    /// under `prefix` — enables 100% stateless compute pods to boot from ZERO local disk!
    pub fn mount_object_store_manifest(
        &mut self,
        store: Arc<dyn ObjectStore>,
        prefix: &str,
    ) -> Result<u64> {
        self.mount_object_store_manifest_for_node(store, prefix, None, false)
    }

    /// Mount all immutable segments referenced by the latest `ObjectStoreManifest` directly from
    /// `ObjectStore` using footer-only range-GETs (zero full-segment downloads, zero local disk needed!).
    ///
    /// When local records need replay, only the shard owning the manifest's LSN
    /// space can advance the local watermark. A maintenance writer inherits the
    /// owner explicitly. A legacy manifest falls back to its exact writer ID.
    pub fn mount_object_store_manifest_for_node(
        &mut self,
        store: Arc<dyn ObjectStore>,
        prefix: &str,
        local_node_id: Option<&str>,
        has_local_wal: bool,
    ) -> Result<u64> {
        self.mount_latest_manifest(store, prefix, local_node_id, has_local_wal)
            .map(|manifest| manifest.map_or(0, |m| m.epoch))
    }

    /// Return the actual manifest whose segments were mounted, not a second (possibly newer) poll.
    pub(crate) fn mount_latest_manifest(
        &mut self,
        store: Arc<dyn ObjectStore>,
        prefix: &str,
        local_node_id: Option<&str>,
        has_local_wal: bool,
    ) -> Result<Option<crate::storage::compactor::ObjectStoreManifest>> {
        self.cold_store = Some(store.clone());
        let clean_prefix = prefix.trim_matches('/').to_string();
        if let Some(ref mh) = self.merkle_handle
            && mh.has_remote_store()
        {
            mh.spawn_remote_pack_dir_prewarm();
        }
        let catalog = crate::storage::compactor::ManifestCatalog::new(store.clone(), prefix);
        let Some(manifest) = catalog.load_latest()? else {
            self.remote_manifest_prefix = Some(clean_prefix);
            if let Some(nid) = local_node_id
                && !nid.is_empty()
            {
                self.remote_manifest_writer_id = Some(nid.to_string());
            }
            return Ok(None);
        };
        let owner = manifest.storage_owner();
        let allow_advance_flushed_lsn = manifest.allow_watermark(prefix, local_node_id, has_local_wal)?;
        // Fetch the full manifest segment list BEFORE mutating any local store state so a
        // transient object-store failure preserves all previously mounted segments and watermarks!
        let all_manifest_segs = manifest.all_segments(store.as_ref())?;
        // Clone existing segment Arcs without draining `self.segments` until all remote reads succeed.
        let mut existing_remote: HashMap<String, Arc<ColumnarSegment>> = HashMap::new();
        let mut local_hot = Vec::new();
        for seg in &self.segments {
            if let Some(rk) = seg.remote_key.clone() {
                existing_remote.insert(rk, Arc::clone(seg));
            } else {
                local_hot.push(Arc::clone(seg));
            }
        }
        let mut mounted: Vec<Option<Arc<ColumnarSegment>>> = vec![None; all_manifest_segs.len()];
        let mut reused_indices: Vec<(usize, String)> = Vec::new();
        let mut to_fetch: Vec<(usize, &crate::storage::compactor::ManifestSegmentEntry)> =
            Vec::new();
        let mut next_seg_id = self.next_segment_id;
        let mut new_flushed_lsn = self.flushed_lsn;
        let mut remote_max_lsn = self.remote_manifest_max_lsn.max(manifest.flushed_lsn);
        for (i, entry) in all_manifest_segs.iter().enumerate() {
            if let Some(reuse) = existing_remote.remove(&entry.object_key) {
                mounted[i] = Some(reuse);
                reused_indices.push((i, entry.object_key.clone()));
            } else {
                to_fetch.push((i, entry));
            }
            next_seg_id = next_seg_id.max(entry.segment_id + 1);
            remote_max_lsn = remote_max_lsn.max(entry.max_lsn);
            if allow_advance_flushed_lsn {
                new_flushed_lsn = new_flushed_lsn.max(entry.max_lsn);
            }
        }
        // Parallel S3/GCS footer + `.tidx` range-GETs via dynamic work-stealing across up to 16
        // worker threads so stateless cold-tier boot saturates concurrency without straggler tail!
        if !to_fetch.is_empty() {
            let workers = to_fetch.len().min(REMOTE_SEGMENT_OPEN_CONCURRENCY);
            let dir_ref = &self.dir;
            let store_ref = &store;
            let kr_ref = &self.key_ring;
            let prefix_ref = catalog.prefix();
            let to_fetch_ref = &to_fetch;
            let next_idx = AtomicUsize::new(0);
            let cancel = AtomicBool::new(false);
            type MountedSlot = Mutex<Option<(usize, Arc<ColumnarSegment>)>>;
            let slots: Vec<MountedSlot> =
                (0..to_fetch.len()).map(|_| Mutex::new(None)).collect();
            let first_err: Mutex<Option<DbError>> = Mutex::new(None);

            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let next_ref = &next_idx;
                    let cancel_ref = &cancel;
                    let slots_ref = &slots;
                    let err_ref = &first_err;
                    handles.push(s.spawn(move || {
                        loop {
                            if cancel_ref.load(Ordering::Acquire) {
                                break;
                            }
                            let work_idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if work_idx >= to_fetch_ref.len() {
                                break;
                            }
                            let (idx, entry) = to_fetch_ref[work_idx];
                            match ColumnarSegment::open_remote_with_keyring(
                                ColumnarStore::remote_placeholder_path(
                                    dir_ref,
                                    &entry.filename,
                                    &entry.object_key,
                                ),
                                entry.object_key.clone(),
                                entry.file_size_bytes,
                                store_ref.clone(),
                                kr_ref.clone(),
                            ) {
                                Ok(seg) => {
                                    if let Ok(mut slot) = slots_ref[work_idx].lock() {
                                        *slot = Some((idx, Arc::new(seg)));
                                    }
                                }
                                Err(e) => {
                                    let e = enrich_missing_manifest_segment_err(
                                        e,
                                        &entry.object_key,
                                        prefix_ref,
                                    );
                                    cancel_ref.store(true, Ordering::Release);
                                    if let Ok(mut eg) = err_ref.lock()
                                        && eg.is_none()
                                    {
                                        *eg = Some(e);
                                    }
                                    break;
                                }
                            }
                        }
                    }));
                }
                for h in handles {
                    if h.join().is_err() {
                        cancel.store(true, Ordering::Release);
                        if let Ok(mut eg) = first_err.lock()
                            && eg.is_none()
                        {
                            *eg = Some(DbError::Io(std::io::Error::other(
                                "parallel mount worker panicked",
                            )));
                        }
                    }
                }
            });
            if let Some(e) = first_err.into_inner().ok().flatten() {
                return Err(e);
            }
            for slot in slots {
                if let Some((idx, seg)) = slot.into_inner().ok().flatten() {
                    mounted[idx] = Some(seg);
                }
            }
        }
        // All remote reads succeeded: evict retired remote segments from `lazy_catalog` BEFORE
        // releasing old references so catalog never leaks stale remote zonemaps!
        for seg in existing_remote.values() {
            self.record_catalog_remove(seg.zonemap.segment_id);
        }
        drop(existing_remote);
        self.segments.clear();
        for (idx, object_key) in reused_indices {
            if let Some(reuse) = mounted[idx].as_mut() {
                reuse.set_remote_fallback(object_key.clone(), store.clone());
                let reuse_mut = Arc::make_mut(reuse);
                reuse_mut.remote_store = Some(store.clone());
                if let Some(ref fi) = reuse_mut.fst_index {
                    let tidx_key = tidx_key_for_segment_key(&object_key);
                    reuse_mut.fst_index =
                        Some(Arc::new(fi.with_remote_backing(tidx_key, store.clone())));
                }
            }
        }
        let mut final_mounted: Vec<Arc<ColumnarSegment>> =
            mounted.into_iter().flatten().collect();
        final_mounted.extend(local_hot);
        for seg in &final_mounted {
            self.record_catalog_insert(&seg.zonemap);
        }
        if let Some(ref cat) = self.lazy_catalog
            && !cat.compact_if_dead().unwrap_or(false)
        {
            let _ = cat.sync();
        }
        self.segments = final_mounted;
        self.next_segment_id = next_seg_id.max(manifest.next_segment_id);
        self.remote_manifest_prefix = Some(clean_prefix);
        if let Some(nid) = local_node_id
            && !nid.is_empty()
        {
            self.remote_manifest_writer_id = Some(nid.to_string());
        } else if !owner.is_empty() {
            self.remote_manifest_writer_id = Some(owner.to_owned());
        }
        self.remote_manifest_max_lsn = self.remote_manifest_max_lsn.max(remote_max_lsn);
        if allow_advance_flushed_lsn {
            self.flushed_lsn = new_flushed_lsn.max(manifest.flushed_lsn);
        }
        Ok(Some(manifest))
    }

    /// Upload all locally flushed `.tseg` files to `ObjectStore`, atomically commit the new manifest
    /// epoch (optionally along with newly uploaded Eval LSM SSTs!) via conditional `If-None-Match: *` CAS,
    /// and evict local `.tseg` files so compute pods stay stateless!
    pub fn publish_local_segments_to_object_store(
        &mut self,
        store: Arc<dyn ObjectStore>,
        prefix: &str,
        writer_id: &str,
    ) -> Result<u64> {
        self.publish_local_segments_and_eval_ssts(store, prefix, writer_id, &[])
    }

    /// Phase 1 (brief lock): collect all unpublished local `.tseg` segments (reclaiming `.tdv`
    /// soft-deletes into live-only local `.tseg` files and recording 0-live segments for removal)
    /// WITHOUT performing any S3 HTTP PUTs so the caller can release the DB write lock BEFORE upload!
    pub fn prepare_offlock_publish(
        &mut self,
        store: Arc<dyn ObjectStore>,
        prefix: &str,
    ) -> Result<OffLockColumnarPublishPlan> {
        use crate::storage::compactor::{ManifestCatalog, ManifestSegmentEntry};

        let catalog = ManifestCatalog::new(store.clone(), prefix);
        let mut staged: Vec<StagedLocalUpload> = Vec::new();
        let mut fully_deleted_paths: Vec<PathBuf> = Vec::new();
        let mut materialized_paths: Vec<PathBuf> = Vec::new();
        let mut next_id = self.next_segment_id;

        let stage_res: Result<()> = (|| {
            for seg in &self.segments {
                if seg.remote_key.is_some() {
                    continue;
                }
                let orig_deleted = seg.deleted_row_count();
                if orig_deleted > 0 {
                    // Gap #6a + Audit #8a [P0]: NEVER upload a `.tseg` containing `.tdv`-deleted
                    // rows to ObjectStore (prevents GDPR / soft-delete resurrection on remote reads
                    // or StatelessCompactor!). Skip 0-live segments and materialize a live-only
                    // compacted `.tseg` for partially-deleted segments before uploading.
                    if seg.live_row_count() == 0 {
                        fully_deleted_paths.push(seg.path.clone());
                        continue;
                    }
                    let live_spans = seg.read_all_spans()?;
                    if live_spans.is_empty() {
                        fully_deleted_paths.push(seg.path.clone());
                        continue;
                    }
                    let new_seg_id = next_id;
                    next_id = next_id.saturating_add(1);
                    let live_seg = self.write_single_segment_replacement(
                        seg,
                        new_seg_id,
                        &live_spans,
                        self.key_ring.clone(),
                        self.merkle_handle.as_ref(),
                        false,
                    )?;
                    materialized_paths.push(live_seg.path.clone());
                    let object_key = catalog.segment_key(live_seg.zonemap.segment_id);
                    let live_tidx = live_seg.tidx_path();
                    let (tidx_local_path, tidx_remote_key) = if live_tidx.exists() {
                        (Some(live_tidx), Some(tidx_key_for_segment_key(&object_key)))
                    } else {
                        (None, None)
                    };
                    let filename = live_seg
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| format!("seg_{:08}.tseg", live_seg.zonemap.segment_id));
                    let catalog_input = segment_to_catalog_input(&live_seg, &object_key);
                    let entry = ManifestSegmentEntry {
                        segment_id: live_seg.zonemap.segment_id,
                        filename,
                        object_key,
                        file_size_bytes: live_seg.file_size_bytes,
                        row_count: live_seg.zonemap.row_count as u64,
                        min_start_ns: live_seg.zonemap.min_start_ns,
                        max_start_ns: live_seg.zonemap.max_start_ns,
                        min_lsn: live_seg.zonemap.min_lsn,
                        max_lsn: live_seg.zonemap.max_lsn,
                    };
                    let upload_path = live_seg.path.clone();
                    staged.push(StagedLocalUpload {
                        orig_path: seg.path.clone(),
                        orig_deleted_count: orig_deleted,
                        replacement: Some(live_seg),
                        upload_path,
                        tidx_local_path,
                        entry,
                        catalog_input,
                        tidx_remote_key,
                    });
                    continue;
                }

                let object_key = catalog.segment_key(seg.zonemap.segment_id);
                let local_tidx = seg.tidx_path();
                let (tidx_local_path, tidx_remote_key) = if local_tidx.exists() {
                    (Some(local_tidx), Some(tidx_key_for_segment_key(&object_key)))
                } else {
                    (None, None)
                };
                let filename = seg
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("seg_{:08}.tseg", seg.zonemap.segment_id));
                let catalog_input = segment_to_catalog_input(seg, &object_key);
                let entry = ManifestSegmentEntry {
                    segment_id: seg.zonemap.segment_id,
                    filename,
                    object_key,
                    file_size_bytes: seg.file_size_bytes,
                    row_count: seg.zonemap.row_count as u64,
                    min_start_ns: seg.zonemap.min_start_ns,
                    max_start_ns: seg.zonemap.max_start_ns,
                    min_lsn: seg.zonemap.min_lsn,
                    max_lsn: seg.zonemap.max_lsn,
                };
                staged.push(StagedLocalUpload {
                    orig_path: seg.path.clone(),
                    orig_deleted_count: 0,
                    replacement: None,
                    upload_path: seg.path.clone(),
                    tidx_local_path,
                    entry,
                    catalog_input,
                    tidx_remote_key,
                });
            }
            Ok(())
        })();

        if let Err(e) = stage_res {
            for p in materialized_paths {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(tidx_path_for_segment(&p));
            }
            return Err(e);
        }

        // Reserve any newly allocated live-segment IDs immediately so concurrent flushes never reuse them!
        self.next_segment_id = self.next_segment_id.max(next_id);
        self.remote_manifest_prefix = Some(prefix.trim_matches('/').to_string());

        Ok(OffLockColumnarPublishPlan {
            raft_publish: None,
            span_dedup_needed: None,
            store,
            prefix: prefix.to_string(),
            flushed_lsn: self.flushed_lsn,
            next_id,
            key_ring: self.key_ring.clone(),
            staged,
            fully_deleted_paths,
            materialized_paths,
        })
    }

    /// Phase 3 (brief lock, ZERO S3 I/O!): transition published local segments to remote-backed,
    /// commit local `MANIFEST` FIRST, and unlink retired local `.tseg`/`.tdv`/`.tidx` files!
    pub fn commit_offlock_publish(&mut self, pub_res: UploadedColumnarPublish) -> Result<u64> {
        let store = pub_res.store;
        let uploaded = pub_res.uploaded;
        let fully_deleted_paths = pub_res.fully_deleted_paths;

        if uploaded.is_empty() && pub_res.epoch == 0 {
            if !fully_deleted_paths.is_empty() {
                let fully_del_set: std::collections::HashSet<&PathBuf> =
                    fully_deleted_paths.iter().collect();
                let staged_refs: Vec<&ColumnarSegment> = self
                    .segments
                    .iter()
                    .filter(|s| !(s.remote_key.is_none() && fully_del_set.contains(&s.path)))
                    .map(|s| s.as_ref())
                    .collect();
                self.commit_manifest_refs(&staged_refs, self.next_segment_id)?;
                drop(staged_refs);
                let old_segs = std::mem::take(&mut self.segments);
                let mut kept = Vec::with_capacity(old_segs.len());
                for seg in old_segs {
                    if seg.remote_key.is_none() && fully_del_set.contains(&seg.path) {
                        self.record_catalog_remove(seg.zonemap.segment_id);
                        seg.mark_unlink_on_drop();
                    } else {
                        kept.push(seg);
                    }
                }
                self.segments = kept;
                let _ = self.compact_lazy_catalog_if_dead();
            }
            return Ok(0);
        }

        // Match strictly by exact local path & remote_key.is_none() (NEVER by segment_id, which can
        // collide across concurrent writers!), install remote fallback + commit local MANIFEST FIRST,
        // and ONLY THEN unlink local files & retired `.tdv` / `.tidx` sidecars!
        let mut to_unlink: Vec<PathBuf> = Vec::new();
        let mut retired_segs: Vec<Arc<ColumnarSegment>> = Vec::new();
        for item in uploaded {
            if let Some(pos) = self
                .segments
                .iter()
                .position(|s| s.remote_key.is_none() && s.path == item.orig_path)
            {
                let cur_deleted = self.segments[pos].deleted_row_count();
                if let Some(mut live_seg) = item.replacement {
                    if cur_deleted == item.orig_deleted_count {
                        live_seg.set_remote_fallback(item.entry.object_key.clone(), store.clone());
                        live_seg.remote_key = Some(item.entry.object_key);
                        live_seg.remote_store = Some(store.clone());
                        live_seg.mmap = None;
                        if let (Some(tkey), Some(fi)) =
                            (item.tidx_remote_key, live_seg.fst_index.as_ref())
                        {
                            fi.set_remote_fallback(tkey.clone(), store.clone());
                            live_seg.fst_index =
                                Some(Arc::new(fi.with_remote_backing(tkey, store.clone())));
                        } else {
                            live_seg.fst_index = None;
                        }
                        self.record_catalog_insert(&live_seg.zonemap);
                        to_unlink.push(live_seg.path.clone());
                        let old_seg =
                            std::mem::replace(&mut self.segments[pos], Arc::new(live_seg));
                        self.record_catalog_remove(old_seg.zonemap.segment_id);
                        retired_segs.push(old_seg);
                    } else {
                        // Concurrent soft-delete happened during Phase 2 upload!
                        // Keep the local segment with its newer `.tdv` intact so GDPR deletes are
                        // NEVER silently overwritten/resurrected, and unlink the stale temp file.
                        to_unlink.push(live_seg.path);
                    }
                } else if cur_deleted == item.orig_deleted_count {
                    self.segments[pos]
                        .set_remote_fallback(item.entry.object_key.clone(), store.clone());
                    if let (Some(tkey), Some(fi)) =
                        (&item.tidx_remote_key, &self.segments[pos].fst_index)
                    {
                        fi.set_remote_fallback(tkey.clone(), store.clone());
                    }
                    let seg_mut = Arc::make_mut(&mut self.segments[pos]);
                    seg_mut.remote_key = Some(item.entry.object_key);
                    seg_mut.remote_store = Some(store.clone());
                    seg_mut.mmap = None;
                    if let (Some(tkey), Some(fi)) = (item.tidx_remote_key, seg_mut.fst_index.as_ref()) {
                        seg_mut.fst_index =
                            Some(Arc::new(fi.with_remote_backing(tkey, store.clone())));
                    } else {
                        seg_mut.fst_index = None;
                    }
                    to_unlink.push(item.orig_path);
                }
            } else if let Some(live_seg) = item.replacement {
                // Segment was already compacted/removed while Phase 2 ran -> clean up temp live_seg file!
                to_unlink.push(live_seg.path);
            }
        }
        if !fully_deleted_paths.is_empty() {
            let fully_del_set: std::collections::HashSet<&PathBuf> =
                fully_deleted_paths.iter().collect();
            let old_segs = std::mem::take(&mut self.segments);
            let mut kept = Vec::with_capacity(old_segs.len());
            for seg in old_segs {
                if seg.remote_key.is_none() && fully_del_set.contains(&seg.path) {
                    self.record_catalog_remove(seg.zonemap.segment_id);
                    retired_segs.push(seg);
                } else {
                    kept.push(seg);
                }
            }
            self.segments = kept;
        }
        self.next_segment_id = self.next_segment_id.max(pub_res.next_id);
        self.cold_store = Some(store);
        self.commit_manifest()?;
        let _ = self.compact_lazy_catalog_if_dead();
        for old_seg in retired_segs {
            old_seg.mark_unlink_on_drop();
        }
        for local_path in to_unlink {
            if local_path.exists() {
                let _ = fs::remove_file(&local_path);
            }
            let tdv = tdv_path_for_segment(&local_path);
            if tdv.exists() {
                let _ = fs::remove_file(&tdv);
            }
            let staged_tdv = staged_tdv_path_for_segment(&local_path);
            if staged_tdv.exists() {
                let _ = fs::remove_file(&staged_tdv);
            }
            let tidx = tidx_path_for_segment(&local_path);
            if tidx.exists() {
                let _ = fs::remove_file(&tidx);
            }
        }
        Ok(pub_res.epoch)
    }

    pub fn publish_local_segments_and_eval_ssts(
        &mut self,
        store: Arc<dyn ObjectStore>,
        prefix: &str,
        writer_id: &str,
        new_eval_ssts: &[crate::storage::compactor::ManifestEvalSstEntry],
    ) -> Result<u64> {
        if !writer_id.is_empty() {
            self.remote_manifest_writer_id = Some(writer_id.to_string());
        }
        let plan = self.prepare_offlock_publish(store, prefix)?;
        let uploaded = plan.upload_and_commit_cas(writer_id, new_eval_ssts)?;
        self.commit_offlock_publish(uploaded)
    }

    /// Atomically add `new_segs` and remove all segments in `remove_ids` in a SINGLE `MANIFEST`
    /// commit (used by `AutoTenantCompactor` so a mid-repack crash can never duplicate spans 2x!).
    pub fn swap_segments(
        &mut self,
        new_segs: Vec<ColumnarSegment>,
        remove_ids: &[u64],
        max_lsn: u64,
    ) -> Result<()> {
        let remove_set: std::collections::HashSet<u64> = remove_ids.iter().copied().collect();
        self.swap_segments_matching(
            new_segs,
            |seg| remove_set.contains(&seg.zonemap.segment_id),
            max_lsn,
        )
    }

    fn swap_segments_matching<F>(
        &mut self,
        new_segs: Vec<ColumnarSegment>,
        should_remove: F,
        max_lsn: u64,
    ) -> Result<()>
    where
        F: Fn(&Arc<ColumnarSegment>) -> bool,
    {
        let mut next_id = self.next_segment_id;
        for seg in &new_segs {
            next_id = next_id.max(seg.zonemap.segment_id + 1);
        }
        let new_arcs: Vec<Arc<ColumnarSegment>> = new_segs.into_iter().map(Arc::new).collect();
        let orig_flushed_lsn = self.flushed_lsn;
        self.flushed_lsn = self.flushed_lsn.max(max_lsn);

        let mut staged_refs: Vec<&ColumnarSegment> =
            Vec::with_capacity(self.segments.len() + new_arcs.len());
        for seg in &self.segments {
            if !should_remove(seg) {
                staged_refs.push(seg.as_ref());
            }
        }
        for seg in &new_arcs {
            staged_refs.push(seg.as_ref());
        }
        crate::fault_hooks::crash_point("hot_merge_after_tdv_before_manifest");
        if let Err(e) = self.commit_manifest_refs(&staged_refs, next_id) {
            self.flushed_lsn = orig_flushed_lsn;
            return Err(e);
        }
        crate::fault_hooks::crash_point("hot_merge_after_manifest_before_tdv_activate");
        let mut activated_tdv = false;
        for seg in &new_arcs {
            let staged_tdv = staged_tdv_path_for_segment(&seg.path);
            if staged_tdv.exists() {
                let final_tdv = tdv_path_for_segment(&seg.path);
                let activate_res = crate::fault_hooks::fail_point("hot_merge_tdv_activate_rename")
                    .and_then(|()| promote_or_union_staged_tdv(&seg.path, &staged_tdv, &final_tdv));
                match activate_res {
                    Ok(mutated) => {
                        if mutated {
                            activated_tdv = true;
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "[trajectdb] warning: failed to activate staged .tdv {:?} -> {:?}: {e}",
                            staged_tdv, final_tdv
                        );
                    }
                }
            }
        }
        if activated_tdv {
            let _ = crate::storage::kernel_io::sync_dir(&self.dir);
        }

        let final_cap = staged_refs.len();
        drop(staged_refs);
        let old_segs = std::mem::take(&mut self.segments);
        let mut final_segs = Vec::with_capacity(final_cap);
        let mut removed_ids = Vec::new();
        for seg in old_segs {
            if should_remove(&seg) {
                removed_ids.push(seg.zonemap.segment_id);
                if !seg.is_cold_remote() {
                    seg.mark_unlink_on_drop();
                }
            } else {
                final_segs.push(seg);
            }
        }
        for removed_id in removed_ids {
            if !final_segs
                .iter()
                .any(|kept| kept.zonemap.segment_id == removed_id)
            {
                self.record_catalog_remove(removed_id);
            }
        }
        for seg in &new_arcs {
            self.record_catalog_insert(&seg.zonemap);
        }
        final_segs.extend(new_arcs);
        self.segments = final_segs;
        self.next_segment_id = next_id;
        self.set_max_mmap_segments(self.max_mmap_segments);
        if let Some(ref cat) = self.lazy_catalog
            && !cat.compact_if_dead().unwrap_or(false)
        {
            let _ = cat.sync();
        }
        Ok(())
    }

    /// Write a replacement `.tseg` for a single existing segment, preserving its `[min_lsn, max_lsn]`
    /// range and — when [`Self::write_order`] is enabled — carrying forward its original segment ID
    /// in [`SegmentZoneMap::replaces_segment_id`].
    ///
    /// Never call this for normal flushes or multi-segment merges/compactions.
    pub(crate) fn write_single_segment_replacement(
        &self,
        old: &ColumnarSegment,
        new_segment_id: u64,
        spans: &[Span],
        key_ring: Option<KeyRing>,
        merkle_handle: Option<&crate::storage::merkle_dag::MerkleReadHandle>,
        allow_mmap: bool,
    ) -> Result<ColumnarSegment> {
        let replaces_segment_id = self
            .stores_in_write_order()
            .then(|| old.zonemap.replaces_segment_id.unwrap_or(old.zonemap.segment_id));
        ColumnarSegment::write_with_segment_options_order(
            &self.dir,
            new_segment_id,
            spans,
            SegmentWriteOptions {
                min_lsn: old.zonemap.min_lsn,
                max_lsn: old.zonemap.max_lsn,
                key_ring,
                merkle_handle,
                allow_mmap,
                build_fst: true,
                profile: self.compression_profile,
                replaces_segment_id,
            },
            false,
        )
    }

    /// Atomically replace the first mounted segment with `old_segment_id` with a newly written
    /// segment containing `spans` in a single `MANIFEST` commit, preserving any other mounted
    /// segment that shares the same numeric `segment_id`.
    ///
    /// Writes the replacement `.tseg` unlisted, swaps only the matched segment -> new segment via
    /// [`Self::swap_segments_matching`], removes the unlisted replacement files via its drop guard
    /// if the `MANIFEST` swap fails, and on success marks the replaced segment (including
    /// cold-remote segments) for local unlink on drop while returning the new segment together
    /// with any `(remote_key, remote_store)` handle read from the replaced segment before the swap.
    pub fn replace_segment(
        &mut self,
        old_segment_id: u64,
        spans: &[Span],
        max_lsn: u64,
        merkle: Option<&crate::storage::merkle_dag::MerkleDagStore>,
    ) -> Result<ReplacedSegment> {
        let old_pos = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == old_segment_id)
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "segment {old_segment_id} not found for replacement"
                ))
            })?;
        self.replace_segment_at_pos(old_pos, spans, max_lsn, merkle)
    }

    /// Atomically replace the exact mounted segment matching `(old_segment_id, old_path)` in a
    /// single `MANIFEST` commit, preserving any sibling segment sharing `old_segment_id`.
    ///
    /// Returns `Ok(None)` without error if the target `(old_segment_id, old_path)` is no longer
    /// mounted (for example, already replaced or removed earlier in the same cycle).
    pub fn replace_segment_by_path(
        &mut self,
        old_segment_id: u64,
        old_path: &Path,
        spans: &[Span],
        max_lsn: u64,
        merkle: Option<&crate::storage::merkle_dag::MerkleDagStore>,
    ) -> Result<Option<ReplacedSegment>> {
        let Some(old_pos) = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == old_segment_id && s.path == old_path)
        else {
            return Ok(None);
        };
        self.replace_segment_at_pos(old_pos, spans, max_lsn, merkle)
            .map(Some)
    }

    fn replace_segment_at_pos(
        &mut self,
        old_pos: usize,
        spans: &[Span],
        max_lsn: u64,
        merkle: Option<&crate::storage::merkle_dag::MerkleDagStore>,
    ) -> Result<ReplacedSegment> {
        let old_seg = Arc::clone(&self.segments[old_pos]);
        let old_remote = old_seg.remote_handle();

        let seg_id = self.next_segment_id;
        let allow_mmap = self.prepare_mmap_slot();
        let rh = merkle.map(|m| m.read_handle());
        let seg = self.write_single_segment_replacement(
            &old_seg,
            seg_id,
            spans,
            self.key_ring.clone(),
            rh.as_ref().or(self.merkle_handle.as_ref()),
            allow_mmap,
        )?;
        let new_path = seg.path.clone();
        let commit_max_lsn = old_seg.zonemap.max_lsn.max(max_lsn);
        let new_drop_guard = Arc::clone(&seg.drop_guard);
        if let Err(e) =
            self.swap_segments_matching(vec![seg], |s| Arc::ptr_eq(s, &old_seg), commit_max_lsn)
        {
            new_drop_guard.mark_retired();
            drop(new_drop_guard);
            return Err(e);
        }
        drop(new_drop_guard);
        // `swap_segments_matching` skips `mark_unlink_on_drop()` for cold-remote segments; retire
        // any local sidecars (such as `.tdv`) on the replaced segment unconditionally once
        // committed.
        old_seg.mark_unlink_on_drop();
        drop(old_seg);
        let segment = self
            .segments
            .iter()
            .rev()
            .find(|s| s.zonemap.segment_id == seg_id && s.path == new_path)
            .cloned()
            .expect("swap_segments_matching inserted the replacement segment");
        Ok(ReplacedSegment {
            segment,
            old_remote,
        })
    }

    pub fn key_ring_clone(&self) -> Option<KeyRing> {
        self.key_ring.clone()
    }

    /// Reserve a unique `segment_id` and mmap slot for an off-lock background flush.
    pub fn reserve_offlock_flush_slot(&mut self) -> (u64, bool) {
        let seg_id = self.next_segment_id;
        self.next_segment_id += 1;
        let allow_mmap = self.prepare_mmap_slot();
        (seg_id, allow_mmap)
    }

    /// Publish the proposed membership and watermark before exposing either to readers.
    /// Restore callers own their source files, so cleanup belongs to the flush wrapper.
    fn append_manifest_segments(
        &mut self,
        added: &[Arc<ColumnarSegment>],
        max_lsn: u64,
    ) -> Result<()> {
        if added.is_empty() {
            return Ok(());
        }
        let mut next_id = self.next_segment_id;
        for segment in added {
            next_id = next_id.max(segment.zonemap.segment_id.saturating_add(1));
        }
        let flushed_lsn = self.flushed_lsn.max(max_lsn);
        let proposed: Vec<_> = self.segments.iter().chain(added).map(Arc::as_ref).collect();
        self.write_manifest_refs(&proposed, next_id, flushed_lsn)?;

        self.next_segment_id = next_id;
        self.flushed_lsn = flushed_lsn;
        self.segments.extend_from_slice(added);
        for segment in added {
            self.record_catalog_insert(&segment.zonemap);
        }
        if let Some(catalog) = &self.lazy_catalog {
            let _ = catalog.sync();
        }
        Ok(())
    }

    fn commit_flush_segments(
        &mut self,
        written: &[Arc<ColumnarSegment>],
        max_lsn: u64,
    ) -> Result<()> {
        self.append_manifest_segments(written, max_lsn).inspect_err(|_| {
            for segment in written {
                segment.mark_unlink_on_drop();
            }
        })
    }

    /// Atomically commit a pre-built `ColumnarSegment` (written off-lock by the background
    /// immutable memtable flusher) into `segments`, `catalog`, `flushed_lsn`, and `MANIFEST`.
    pub fn commit_prebuilt_segment(
        &mut self,
        seg: ColumnarSegment,
        max_lsn: u64,
    ) -> Result<Arc<ColumnarSegment>> {
        let arc = Arc::new(seg);
        self.commit_flush_segments(std::slice::from_ref(&arc), max_lsn)?;
        Ok(arc)
    }

    pub fn flush_spans(&mut self, spans: &[Span], min_lsn: u64, max_lsn: u64) -> Result<&ColumnarSegment> {
        self.flush_spans_with_merkle(spans, min_lsn, max_lsn, None)
    }

    pub fn flush_spans_with_merkle(
        &mut self,
        spans: &[Span],
        min_lsn: u64,
        max_lsn: u64,
        merkle: Option<&crate::storage::merkle_dag::MerkleDagStore>,
    ) -> Result<&ColumnarSegment> {
        let seg_id = self.next_segment_id;
        let allow_mmap = self.prepare_mmap_slot();
        let rh = merkle.map(|m| m.read_handle());
        let seg = ColumnarSegment::write_with_segment_options_order(
            &self.dir,
            seg_id,
            spans,
            SegmentWriteOptions {
                min_lsn,
                max_lsn,
                key_ring: self.key_ring.clone(),
                merkle_handle: rh.as_ref(),
                allow_mmap,
                build_fst: true,
                profile: self.compression_profile,
                replaces_segment_id: None,
            },
            !self.stores_in_write_order(),
        )?;
        self.commit_flush_segments(&[Arc::new(seg)], max_lsn)?;
        self.segments.last().map(Arc::as_ref).ok_or_else(|| DbError::Storage("flushed segment missing after commit".into()))
    }

    /// Atomic multi-bucket flush (used by Multi-Tenant Affinity Partitioning):
    /// writes ALL bucket `.tseg` files FIRST without advancing `flushed_lsn` or `MANIFEST`.
    /// On ANY I/O error mid-way, unlinks partial bucket files and rolls back `next_segment_id`
    /// so crash recovery replays 100% of spans from WAL with ZERO data loss!
    pub fn flush_span_buckets(
        &mut self,
        buckets: &[Vec<Span>],
        min_lsn: u64,
        max_lsn: u64,
    ) -> Result<Vec<Arc<ColumnarSegment>>> {
        self.flush_span_buckets_with_merkle(buckets, min_lsn, max_lsn, None)
    }

    pub fn flush_span_buckets_with_merkle(
        &mut self,
        buckets: &[Vec<Span>],
        min_lsn: u64,
        max_lsn: u64,
        merkle: Option<&crate::storage::merkle_dag::MerkleDagStore>,
    ) -> Result<Vec<Arc<ColumnarSegment>>> {
        let start_order_only = !self.stores_in_write_order();
        let mut written: Vec<Arc<ColumnarSegment>> = Vec::with_capacity(buckets.len());
        let mut next_id = self.next_segment_id;
        let mut pending_mmaps = 0usize;
        for bucket in buckets {
            if bucket.is_empty() {
                continue;
            }
            let allow_mmap = self.prepare_mmap_slot_with_pending(pending_mmaps);
            let rh = merkle.map(|m| m.read_handle());
            match ColumnarSegment::write_with_segment_options_order(
                &self.dir,
                next_id,
                bucket,
                SegmentWriteOptions {
                    min_lsn,
                    max_lsn,
                    key_ring: self.key_ring.clone(),
                    merkle_handle: rh.as_ref(),
                    allow_mmap,
                    build_fst: true,
                    profile: self.compression_profile,
                    replaces_segment_id: None,
                },
                start_order_only,
            ) {
                Ok(seg) => {
                    if seg.is_mmapped() {
                        pending_mmaps += 1;
                    }
                    next_id += 1;
                    written.push(Arc::new(seg));
                }
                Err(e) => {
                    for partial in written {
                        partial.mark_unlink_on_drop();
                    }
                    return Err(e);
                }
            }
        }
        self.commit_flush_segments(&written, max_lsn)?;
        Ok(written)
    }

    /// Bounded-memory incremental compaction of local hot segments into deduplicated, sorted `.tseg` files
    /// (`<= 128_000` spans per compaction batch so memory AND output segment size stay strictly bounded!).
    /// Never mutates `self.segments` until every read, write, and `MANIFEST` commit succeeds!
    ///
    /// Returns the number of input segments compacted. Use [`Self::compact_all_with_report`] to
    /// also learn whether the pass reconciled every segment of the store.
    pub fn compact_all(&mut self) -> Result<usize> {
        Ok(self.compact_all_with_report()?.compacted)
    }

    /// Same as [`Self::compact_all`], but also reports whether the pass fully reconciled the store.
    ///
    /// `fully_reconciled` is `true` only when exactly one merge batch ran and it covered every
    /// entry of `self.segments` (no oversized, cold-remote or other-batch segment was left out),
    /// and no detached cold segment is pending. Such a batch runs with tombstone retention off, so
    /// its output holds exactly one live winner per LWW key and no tombstone rows.
    pub fn compact_all_with_report(&mut self) -> Result<HotCompactionReport> {
        let plan = self.plan_hot_merge(false, true, |_| false)?;
        let report = plan.report;
        let mut output = plan.build()?;
        output.commit(self)?;
        Ok(report)
    }

    /// Bounded-RAM streaming **Tenant-Partitioned Compaction**:
    /// reorganizes all local hot `.tseg` segments so every large `project_id` lives in its OWN
    /// dedicated tenant-pure `.tseg` segment(s) (sorted by `(project_id, org_id, workspace_id,
    /// customer_id, trace_id, start_ns, span_id)`, split cleanly at `trace_id` boundaries, with
    /// `sa02_dir`, `granule_marks`, `exact_projects`, and `.tidx` FST).
    ///
    /// Eliminates cross-tenant read amplification (`259` mixed segments -> `1-2` tenant-pure
    /// segments per shard) while keeping memory bounded to `<= target_rows` spans at a time!
    pub fn compact_tenant_partitioned(&mut self, target_rows: usize) -> Result<usize> {
        Ok(self
            .compact_tenant_partitioned_with_report(target_rows)?
            .compacted)
    }

    /// Same as [`Self::compact_tenant_partitioned`], but also reports whether the pass fully
    /// reconciled the store.
    ///
    /// The LWW merge runs per project group, keyed by the raw `project_id` value, while the LWW
    /// key uses `Span::tenant_scope()` (trimmed, with `tenant_id` / `org_id` / `workspace_id`
    /// fallbacks). Two versions of one key can therefore land in different groups. So
    /// `fully_reconciled` is `true` only when every segment is a local hot segment (tombstone
    /// retention off), no detached cold segment is pending, and no tenant scope was seen in more
    /// than one group (a key's versions all share one scope, so each key was merged in one group).
    pub fn compact_tenant_partitioned_with_report(
        &mut self,
        target_rows: usize,
    ) -> Result<HotCompactionReport> {
        self.compact_tenant_partitioned_with_report_and_barriers(target_rows, &[])
    }

    pub fn compact_tenant_partitioned_with_report_and_barriers(
        &mut self,
        target_rows: usize,
        watermark_barriers: &[u64],
    ) -> Result<HotCompactionReport> {
        let allow_empty_reconcile = self.write_order();
        Ok(self
            .compact_tenant_partitioned_with_reclaim_and_barriers_cancellable(
                target_rows,
                watermark_barriers,
                true,
                allow_empty_reconcile,
                None,
                None,
            )?
            .report)
    }

    pub(crate) fn compact_tenant_partitioned_with_reclaim_and_barriers(
        &mut self,
        target_rows: usize,
        watermark_barriers: &[u64],
        lww_read_dedup_needed: bool,
        allow_empty_reconcile: bool,
        lww_tombstones: Option<(
            &crate::engine::LwwTombstoneSnapshot,
            Option<&KeyRing>,
            LwwTombstoneMergePolicy,
        )>,
    ) -> Result<TenantPartitionedCompactionOutput> {
        self.compact_tenant_partitioned_with_reclaim_and_barriers_cancellable(
            target_rows,
            watermark_barriers,
            lww_read_dedup_needed,
            allow_empty_reconcile,
            None,
            lww_tombstones,
        )
    }

    pub(crate) fn retire_fully_deleted_local_segments(
        &mut self,
        is_pinned: impl Fn(u64) -> bool,
        shutdown_cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<(usize, Vec<crate::model::ids::Hash256>)> {
        let fully_deleted_ids: Vec<u64> = self
            .segments
            .iter()
            .filter(|s| {
                !s.is_cold_remote()
                    && !is_pinned(s.zonemap.segment_id)
                    && s.deleted_row_count() != 0
                    && s.live_row_count() == 0
            })
            .map(|s| s.zonemap.segment_id)
            .collect();
        let mut total_compacted = 0usize;
        let mut all_superseded = Vec::new();
        for seg_id in fully_deleted_ids {
            if shutdown_cancel.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            if let Some(idx) = self
                .segments
                .iter()
                .position(|s| s.zonemap.segment_id == seg_id)
            {
                let out = self.compact_tenant_partitioned_hot_indices(
                    16_384,
                    vec![idx],
                    true,
                    false,
                    shutdown_cancel,
                    None,
                )?;
                total_compacted += out.report.compacted;
                all_superseded.extend(out.superseded_refs);
            }
        }
        Ok((total_compacted, all_superseded))
    }

    pub(crate) fn compact_tenant_partitioned_with_reclaim_and_barriers_cancellable(
        &mut self,
        target_rows: usize,
        watermark_barriers: &[u64],
        lww_read_dedup_needed: bool,
        allow_empty_reconcile: bool,
        shutdown_cancel: Option<&std::sync::atomic::AtomicBool>,
        lww_tombstones: Option<(
            &crate::engine::LwwTombstoneSnapshot,
            Option<&KeyRing>,
            LwwTombstoneMergePolicy,
        )>,
    ) -> Result<TenantPartitionedCompactionOutput> {
        if self.stores_in_write_order() && lww_read_dedup_needed && !self.pending_cold.is_empty() {
            eprintln!(
                "[trajectdb] compaction (compact_tenant_partitioned): merging waits until the cold store is attached ({} pending cold segment(s))",
                self.pending_cold.len()
            );
            let (compacted, superseded) =
                self.retire_fully_deleted_local_segments(|_| false, shutdown_cancel)?;
            return Ok(TenantPartitionedCompactionOutput {
                report: HotCompactionReport {
                    compacted,
                    fully_reconciled: false,
                },
                superseded_refs: superseded,
                kept_lww_tombstone_rows: false,
                lww_tombstone_lookup_failed: false,
            });
        }
        let partial_lww_tombstones = lww_tombstones.map(|(tombs, kr, _)| {
            (
                tombs,
                kr,
                LwwTombstoneMergePolicy::PartialBackfillBarrierOnly,
            )
        });
        let covers_all = watermark_barriers.is_empty()
            && self.pending_cold.is_empty()
            && self.segments.iter().all(|s| !s.is_cold_remote());
        if !self.stores_in_write_order() || covers_all {
            if !watermark_barriers.is_empty() {
                return self.compact_tenant_partitioned_by_watermark_buckets(
                    target_rows,
                    watermark_barriers,
                    shutdown_cancel,
                    partial_lww_tombstones,
                );
            }
            let hot_indices: Vec<usize> = self
                .segments
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.is_cold_remote())
                .map(|(idx, _)| idx)
                .collect();
            return self.compact_tenant_partitioned_hot_indices(
                target_rows,
                hot_indices,
                false,
                allow_empty_reconcile,
                shutdown_cancel,
                lww_tombstones,
            );
        }

        let (all_sorted, raw_runs, run_issues) = write_order_runs(
            &self.segments,
            |s| (s.zonemap.min_lsn, segment_write_order_key(s)),
            |s| {
                if !s.is_cold_remote() {
                    segment_watermark_bucket(s.zonemap.min_lsn, s.zonemap.max_lsn, watermark_barriers)
                } else {
                    None
                }
            },
        );
        run_issues.log_if_overlap_stopped_merge("compact_tenant_partitioned");
        let planned = plan_bounded_write_order_batches(
            &self.segments,
            &all_sorted,
            &raw_runs,
            1,
            usize::MAX,
            u64::MAX,
            u64::MAX,
            |_| 0,
        );
        let runs: Vec<Vec<u64>> = planned
            .into_iter()
            .map(|batch| {
                batch
                    .into_iter()
                    .map(|idx| self.segments[idx].zonemap.segment_id)
                    .collect()
            })
            .collect();

        let force_retain = true;
        let mut total_compacted = 0usize;
        let mut all_superseded = Vec::new();
        let mut lookup_failed = false;
        for seg_ids in runs {
            if shutdown_cancel.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            let id_set: std::collections::HashSet<u64> = seg_ids.into_iter().collect();
            let subset: Vec<usize> = self
                .segments
                .iter()
                .enumerate()
                .filter(|(_, s)| id_set.contains(&s.zonemap.segment_id))
                .map(|(idx, _)| idx)
                .collect();
            if subset.is_empty() {
                continue;
            }
            let out = self.compact_tenant_partitioned_hot_indices(
                target_rows,
                subset,
                force_retain,
                false,
                shutdown_cancel,
                partial_lww_tombstones,
            )?;
            if out.lww_tombstone_lookup_failed {
                lookup_failed = true;
                break;
            }
            total_compacted = total_compacted.saturating_add(out.report.compacted);
            all_superseded.extend(out.superseded_refs);
        }
        Ok(TenantPartitionedCompactionOutput {
            report: HotCompactionReport {
                compacted: total_compacted,
                fully_reconciled: false,
            },
            superseded_refs: all_superseded,
            kept_lww_tombstone_rows: false,
            lww_tombstone_lookup_failed: lookup_failed,
        })
    }

    fn compact_tenant_partitioned_by_watermark_buckets(
        &mut self,
        target_rows: usize,
        watermark_barriers: &[u64],
        shutdown_cancel: Option<&std::sync::atomic::AtomicBool>,
        lww_tombstones: Option<(
            &crate::engine::LwwTombstoneSnapshot,
            Option<&KeyRing>,
            LwwTombstoneMergePolicy,
        )>,
    ) -> Result<TenantPartitionedCompactionOutput> {
        let mut by_bucket: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
        for s in &self.segments {
            if s.is_cold_remote() {
                continue;
            }
            if let Some(bucket) =
                segment_watermark_bucket(s.zonemap.min_lsn, s.zonemap.max_lsn, watermark_barriers)
            {
                by_bucket
                    .entry(bucket)
                    .or_default()
                    .push(s.zonemap.segment_id);
            }
        }
        let multi_bucket = by_bucket.len() > 1;
        let mut total_compacted = 0usize;
        let mut all_superseded = Vec::new();
        let mut lookup_failed = false;
        for (_, seg_ids) in by_bucket {
            if shutdown_cancel.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            let id_set: std::collections::HashSet<u64> = seg_ids.into_iter().collect();
            let subset: Vec<usize> = self
                .segments
                .iter()
                .enumerate()
                .filter(|(_, s)| id_set.contains(&s.zonemap.segment_id))
                .map(|(idx, _)| idx)
                .collect();
            if subset.is_empty() {
                continue;
            }
            let out = self.compact_tenant_partitioned_hot_indices(
                target_rows,
                subset,
                multi_bucket || watermark_barriers.iter().any(|&w| w > 0),
                false,
                shutdown_cancel,
                lww_tombstones,
            )?;
            if out.lww_tombstone_lookup_failed {
                lookup_failed = true;
                break;
            }
            total_compacted = total_compacted.saturating_add(out.report.compacted);
            all_superseded.extend(out.superseded_refs);
        }
        Ok(TenantPartitionedCompactionOutput {
            report: HotCompactionReport {
                compacted: total_compacted,
                fully_reconciled: false,
            },
            superseded_refs: all_superseded,
            kept_lww_tombstone_rows: false,
            lww_tombstone_lookup_failed: lookup_failed,
        })
    }

    fn compact_tenant_partitioned_hot_indices(
        &mut self,
        target_rows: usize,
        mut hot_indices: Vec<usize>,
        force_retain_tombstones: bool,
        allow_empty_reconcile: bool,
        shutdown_cancel: Option<&std::sync::atomic::AtomicBool>,
        lww_tombstones: Option<(
            &crate::engine::LwwTombstoneSnapshot,
            Option<&KeyRing>,
            LwwTombstoneMergePolicy,
        )>,
    ) -> Result<TenantPartitionedCompactionOutput> {
        let check_shutdown = || -> Result<()> {
            if shutdown_cancel.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            Ok(())
        };
        check_shutdown()?;
        let target_rows = target_rows.clamp(16_384, 524_288);
        let dedicated_thresh = (target_rows / 8).clamp(8_192, 32_768);
        if hot_indices.is_empty() {
            let fully_reconciled = allow_empty_reconcile
                && !force_retain_tombstones
                && self.segments.is_empty()
                && self.pending_cold.is_empty();
            return Ok(TenantPartitionedCompactionOutput {
                report: HotCompactionReport {
                    compacted: 0,
                    fully_reconciled,
                },
                superseded_refs: Vec::new(),
                kept_lww_tombstone_rows: false,
                lww_tombstone_lookup_failed: false,
            });
        }
        let use_write_order = self.stores_in_write_order();
        if use_write_order {
            hot_indices.sort_by_key(|&idx| segment_write_order_key(&self.segments[idx]));
        } else {
            hot_indices.sort_by_key(|&idx| self.segments[idx].zonemap.segment_id);
        }
        // Keep winning tombstones when a cold remote segment is left out of this pass, or a
        // detached cold segment (contents unknown) is pending: either may hold older versions.
        let has_pending_cold = !self.pending_cold.is_empty();
        let retain_tombstones =
            force_retain_tombstones || hot_indices.len() < self.segments.len() || has_pending_cold;

        // Pass 1: Discover exact canonical `Span::lww_tenant_scope()`
        // (`__trajectdb_rls_scope` > `project_id` > `tenant_id` > `org_id` > `workspace_id`)
        // across all local hot segments WITHOUT hydrating full Span structs or Merkle payloads,
        // ensuring identical `SpanLwwKey`s NEVER split across compaction groups!
        let mut proj_rows_by_seg: BTreeMap<String, Vec<(usize, Vec<u32>)>> = BTreeMap::new();
        let mut proj_total_rows: BTreeMap<String, usize> = BTreeMap::new();
        let scope_key_vec = vec![
            crate::model::span::ATTR_RLS_TENANT_SCOPE.to_string(),
            "project_id".to_string(),
            "tenant_id".to_string(),
            "org_id".to_string(),
            "workspace_id".to_string(),
        ];

        for &seg_idx in &hot_indices {
            check_shutdown()?;
            let seg = &self.segments[seg_idx];
            let n = seg.zonemap.row_count as usize;
            if n == 0 || seg.live_row_count() == 0 {
                continue;
            }
            let attrs = seg.read_shredded_attributes(&scope_key_vec)?;
            let mut row_scope: Vec<Option<String>> = vec![None; n];
            for k in &scope_key_vec {
                if let Some(col) = attrs.get(k) {
                    use crate::storage::attr_store::DecodedAttrColRepr;
                    match &col.repr {
                        DecodedAttrColRepr::DictStr {
                            row_ids,
                            dict,
                            val_ids,
                        } => {
                            for (&r, &vid) in row_ids.iter().zip(val_ids.iter()) {
                                let ri = r as usize;
                                if ri < n && row_scope[ri].is_none() && !seg.is_row_deleted(ri) {
                                    let trimmed =
                                        dict.get(vid as usize).map_or("", |s| s.as_str()).trim();
                                    if !trimmed.is_empty() {
                                        row_scope[ri] = Some(trimmed.to_string());
                                    }
                                }
                            }
                        }
                        DecodedAttrColRepr::DictStrRle {
                            row_ids,
                            dict,
                            run_ids,
                            run_ends,
                        } => {
                            let mut ps = 0usize;
                            for (&vid, &pe_u32) in run_ids.iter().zip(run_ends.iter()) {
                                let pe = (pe_u32 as usize).min(row_ids.len());
                                let trimmed =
                                    dict.get(vid as usize).map_or("", |s| s.as_str()).trim();
                                if !trimmed.is_empty() {
                                    for &r in &row_ids[ps..pe] {
                                        let ri = r as usize;
                                        if ri < n
                                            && row_scope[ri].is_none()
                                            && !seg.is_row_deleted(ri)
                                        {
                                            row_scope[ri] = Some(trimmed.to_string());
                                        }
                                    }
                                }
                                ps = pe;
                            }
                        }
                        DecodedAttrColRepr::DirectStr { row_ids, vals } => {
                            for (&r, val) in row_ids.iter().zip(vals.iter()) {
                                let ri = r as usize;
                                if ri < n && row_scope[ri].is_none() && !seg.is_row_deleted(ri) {
                                    let trimmed = val.trim();
                                    if !trimmed.is_empty() {
                                        row_scope[ri] = Some(trimmed.to_string());
                                    }
                                }
                            }
                        }
                        DecodedAttrColRepr::FsstStr { row_ids, col: fcol } => {
                            for (pos, &r) in row_ids.iter().enumerate() {
                                let ri = r as usize;
                                if ri < n && row_scope[ri].is_none() && !seg.is_row_deleted(ri) {
                                    let s =
                                        fcol.decompress_slice_to_string(fcol.compressed_slice(pos));
                                    let trimmed = s.trim();
                                    if !trimmed.is_empty() {
                                        row_scope[ri] = Some(trimmed.to_string());
                                    }
                                }
                            }
                        }
                        DecodedAttrColRepr::Ints { row_ids, vals } => {
                            for (&r, &val) in row_ids.iter().zip(vals.iter()) {
                                let ri = r as usize;
                                if ri < n && row_scope[ri].is_none() && !seg.is_row_deleted(ri) {
                                    row_scope[ri] = Some(val.to_string());
                                }
                            }
                        }
                        _ => {
                            for (ri, slot) in row_scope.iter_mut().enumerate().take(n) {
                                if slot.is_some() || seg.is_row_deleted(ri) {
                                    continue;
                                }
                                match col.get_row(ri as u32) {
                                    Some(crate::codec::json::JsonValue::String(s)) => {
                                        let trimmed = s.trim();
                                        if !trimmed.is_empty() {
                                            *slot = Some(trimmed.to_string());
                                        }
                                    }
                                    Some(crate::codec::json::JsonValue::Int(i)) => {
                                        *slot = Some(i.to_string());
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            let mut local_by_proj: HashMap<String, Vec<u32>> = HashMap::new();
            for (ri, scope_opt) in row_scope.into_iter().enumerate() {
                if seg.is_row_deleted(ri) {
                    continue;
                }
                local_by_proj
                    .entry(scope_opt.unwrap_or_default())
                    .or_default()
                    .push(ri as u32);
            }

            for (pid, rids) in local_by_proj {
                if rids.is_empty() {
                    continue;
                }
                *proj_total_rows.entry(pid.clone()).or_insert(0) += rids.len();
                proj_rows_by_seg
                    .entry(pid)
                    .or_default()
                    .push((seg_idx, rids));
            }
        }

        // Partition projects into tenant-pure compaction groups:
        // - Every large project (`>= target_rows / 4`) gets its OWN dedicated segment(s)!
        // - Small projects pack together in sorted `project_id` order up to `target_rows`.
        let mut groups: Vec<Vec<String>> = Vec::new();
        let mut small_group: Vec<String> = Vec::new();
        let mut small_rows = 0usize;
        for (pid, cnt) in &proj_total_rows {
            if *cnt >= dedicated_thresh {
                groups.push(vec![pid.clone()]);
            } else {
                if !small_group.is_empty() && small_rows + *cnt > target_rows {
                    groups.push(std::mem::take(&mut small_group));
                    small_rows = 0;
                }
                small_group.push(pid.clone());
                small_rows += *cnt;
            }
        }
        if !small_group.is_empty() {
            groups.push(small_group);
        }

        let compacted_idx_set: std::collections::HashSet<usize> =
            hot_indices.iter().copied().collect();
        let min_lsn = hot_indices
            .iter()
            .map(|&idx| self.segments[idx].zonemap.min_lsn)
            .min()
            .unwrap_or(0);
        let max_lsn = hot_indices
            .iter()
            .map(|&idx| self.segments[idx].zonemap.max_lsn)
            .max()
            .unwrap_or(0);

        let mut new_segs: Vec<Arc<ColumnarSegment>> = Vec::new();
        let mut created_paths: Vec<PathBuf> = Vec::new();
        let mut next_id = self.next_segment_id;
        let compacted_count = hot_indices.len();
        let single_file_replaces_id = if use_write_order && hot_indices.len() == 1 {
            let old_zm = &self.segments[hot_indices[0]].zonemap;
            Some(old_zm.replaces_segment_id.unwrap_or(old_zm.segment_id))
        } else {
            None
        };
        // Tenant scope -> first group that merged a key with that scope. A scope seen in a second
        // group means a key may have been merged in two groups, so the pass is not a full reconcile.
        let mut scope_group: HashMap<String, usize> = HashMap::new();
        let mut scope_split_across_groups = false;
        let mut lww_tomb_state = LwwTombstonePassState::default();

        let mut superseded_refs: Vec<crate::model::ids::Hash256> = Vec::new();
        let build_res: Result<()> = (|| {
            for (group_idx, group_pids) in groups.iter().enumerate() {
                check_shutdown()?;
                // Coalesce `(seg_idx -> sorted row_ids)` across all projects in this group!
                let mut per_seg_rids: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
                for pid in group_pids {
                    if let Some(entries) = proj_rows_by_seg.get(pid) {
                        for (seg_idx, rids) in entries {
                            per_seg_rids
                                .entry(*seg_idx)
                                .or_default()
                                .extend_from_slice(rids);
                        }
                    }
                }
                if per_seg_rids.is_empty() {
                    continue;
                }

                // Order segments by `(max_lsn, origin_segment_id, segment_id) ASC` when write-order
                // is enabled, or by `segment_id ASC` otherwise for exact LWW monotonic rank resolution.
                let mut ordered_seg_rids: Vec<(SegmentWriteOrderKey, usize, Vec<u32>)> = per_seg_rids
                    .into_iter()
                    .map(|(idx, mut rids)| {
                        rids.sort_unstable();
                        rids.dedup();
                        let order_key = if use_write_order {
                            segment_write_order_key(&self.segments[idx])
                        } else {
                            (0, 0, self.segments[idx].zonemap.segment_id)
                        };
                        (order_key, idx, rids)
                    })
                    .collect();
                ordered_seg_rids.sort_by_key(|&(order_key, _, _)| order_key);

                let mut merged: HashMap<SpanLwwKey, SpanLwwMerger> = HashMap::new();
                let mut rank = 0usize;
                for &(_, seg_idx, ref rids) in &ordered_seg_rids {
                    check_shutdown()?;
                    let seg = &self.segments[seg_idx];
                    for chunk_rids in rids.chunks(8_192) {
                        check_shutdown()?;
                        let spans = seg.read_spans_at_rows(chunk_rids)?;
                        for sp in spans {
                            rank += 1;
                            let k = sp.lww_key();
                            let v = sp.lww_version();
                            let del = sp.is_lww_deleted();
                            match merged.get_mut(&k) {
                                Some(merger) => {
                                    merger.push_tracking_refs(
                                        v,
                                        del,
                                        rank as u128,
                                        sp,
                                        &mut superseded_refs,
                                    );
                                }
                                None => {
                                    merged.insert(k, SpanLwwMerger::new(v, del, rank as u128, sp));
                                }
                            }
                        }
                    }
                }
                if !scope_split_across_groups {
                    for k in merged.keys() {
                        match scope_group.get(&k.tenant_scope) {
                            Some(&g) if g != group_idx => {
                                scope_split_across_groups = true;
                                break;
                            }
                            Some(_) => {}
                            None => {
                                scope_group.insert(k.tenant_scope.clone(), group_idx);
                            }
                        }
                    }
                }
                let mut spans: Vec<Span> = Vec::with_capacity(merged.len());
                if let Some((tombs, tomb_kr, policy)) = lww_tombstones
                    && !tombs.is_empty()
                {
                    let effective_policy = if retain_tombstones {
                        LwwTombstoneMergePolicy::PartialBackfillBarrierOnly
                    } else {
                        policy
                    };
                    let mut rows: Vec<(SpanLwwKey, SpanLwwMerger)> = merged.into_iter().collect();
                    reconcile_lww_tombstone_marks(
                        &mut rows,
                        "compact_tenant_partitioned",
                        |m| m,
                        |m| m,
                        tombs,
                        tomb_kr,
                        effective_policy,
                        &mut superseded_refs,
                        &mut lww_tomb_state,
                        check_shutdown,
                    )?;
                    if lww_tomb_state.lookup_failed {
                        break;
                    }
                    for (_, merger) in rows {
                        let (_, del, _, sp) =
                            merger.finalize_with_superseded_refs(&mut superseded_refs);
                        if del {
                            if retain_tombstones {
                                spans.push(sp.compact_tombstone_copy());
                            }
                        } else {
                            spans.push(sp);
                        }
                    }
                } else {
                    for merger in merged.into_values() {
                        let (_, del, _, sp) =
                            merger.finalize_with_superseded_refs(&mut superseded_refs);
                        if del {
                            if retain_tombstones {
                                spans.push(sp.compact_tombstone_copy());
                            }
                        } else {
                            spans.push(sp);
                        }
                    }
                }
                if spans.is_empty() {
                    continue;
                }

                // Sort by 4-level tenant hierarchy `(project_id, org_id, workspace_id, customer_id,
                // trace_id, start_ns, span_id)` keeping every trace 100% contiguous!
                fn compact_tenant_tuple(s: &Span) -> (&str, &str, &str, &str) {
                    let get = |k: &str| {
                        s.attributes
                            .get(k)
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .unwrap_or("")
                    };
                    let proj = get("project_id");
                    let tenant = get("tenant_id");
                    let org = get("org_id");
                    let ws = get("workspace_id");
                    let cust = get("customer_id");
                    let primary = if !proj.is_empty() {
                        proj
                    } else if !tenant.is_empty() {
                        tenant
                    } else if !org.is_empty() {
                        org
                    } else {
                        ws
                    };
                    (primary, org, ws, cust)
                }
                let mut trace_t: HashMap<TraceId, (String, String, String, String)> =
                    HashMap::with_capacity(spans.len() / 4 + 1);
                for s in &spans {
                    let tt = compact_tenant_tuple(s);
                    trace_t
                        .entry(s.trace_id)
                        .and_modify(|cur| {
                            if cur.0.is_empty() && !tt.0.is_empty() {
                                cur.0 = tt.0.to_string();
                            }
                            if cur.1.is_empty() && !tt.1.is_empty() {
                                cur.1 = tt.1.to_string();
                            }
                            if cur.2.is_empty() && !tt.2.is_empty() {
                                cur.2 = tt.2.to_string();
                            }
                            if cur.3.is_empty() && !tt.3.is_empty() {
                                cur.3 = tt.3.to_string();
                            }
                        })
                        .or_insert_with(|| {
                            (
                                tt.0.to_string(),
                                tt.1.to_string(),
                                tt.2.to_string(),
                                tt.3.to_string(),
                            )
                        });
                }
                spans.sort_by(|a, b| {
                    let ta = trace_t.get(&a.trace_id);
                    let tb = trace_t.get(&b.trace_id);
                    ta.cmp(&tb)
                        .then_with(|| a.trace_id.cmp(&b.trace_id))
                        .then_with(|| a.start_ns.cmp(&b.start_ns))
                        .then_with(|| a.span_id.cmp(&b.span_id))
                });
                drop(trace_t);

                // Split cleanly at `trace_id` boundaries around `target_rows` so traces (even 250k
                // monster traces!) stay whole inside ONE segment whenever possible, draining each
                // written chunk immediately so RAM stays strictly bounded!
                let max_hard = target_rows.saturating_mul(2);
                while !spans.is_empty() {
                    check_shutdown()?;
                    let mut end = target_rows.min(spans.len());
                    if end < spans.len() {
                        let boundary_tid = spans[end - 1].trace_id;
                        // Extend to finish the current trace if within `max_hard`, else back up if
                        // a clean trace boundary exists after `target_rows / 2`.
                        let mut ext = end;
                        while ext < spans.len()
                            && ext < max_hard
                            && spans[ext].trace_id == boundary_tid
                        {
                            ext += 1;
                        }
                        if ext == spans.len() || spans[ext].trace_id != boundary_tid {
                            end = ext;
                        } else {
                            let mut back = end;
                            while back > target_rows / 2 && spans[back - 1].trace_id == boundary_tid
                            {
                                back -= 1;
                            }
                            if back > target_rows / 2 {
                                end = back;
                            }
                        }
                    }
                    let chunk_spans: Vec<Span> = spans.drain(..end).collect();
                    let mut emitted = new_segs.len();
                    let segs = ColumnarSegment::write_bounded_segments(
                        &self.dir,
                        &chunk_spans,
                        BoundedSegmentWriteOptions {
                            min_lsn,
                            max_lsn,
                            key_ring: self.key_ring.clone(),
                            merkle_handle: self.merkle_handle.as_ref(),
                            profile: self.compression_profile,
                            replaces_segment_id: single_file_replaces_id,
                        },
                        || {
                            let seg_id = next_id;
                            next_id += 1;
                            let allow_mmap =
                                self.max_mmap_segments > 0 && emitted < self.max_mmap_segments;
                            emitted += 1;
                            Ok(Some((seg_id, allow_mmap)))
                        },
                    )?;
                    drop(chunk_spans);
                    for new_seg in segs {
                        created_paths.push(new_seg.path.clone());
                        new_segs.push(Arc::new(new_seg));
                    }
                }
            }
            Ok(())
        })();

        if let Err(e) = build_res {
            drop(new_segs);
            for p in created_paths {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(tidx_path_for_segment(&p));
            }
            return Err(e);
        }
        if lww_tomb_state.lookup_failed {
            drop(new_segs);
            for p in created_paths {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(tidx_path_for_segment(&p));
            }
            return Ok(TenantPartitionedCompactionOutput {
                report: HotCompactionReport {
                    compacted: 0,
                    fully_reconciled: false,
                },
                superseded_refs: Vec::new(),
                kept_lww_tombstone_rows: false,
                lww_tombstone_lookup_failed: true,
            });
        }

        let mut staged_refs: Vec<&ColumnarSegment> = Vec::with_capacity(
            self.segments.len().saturating_sub(compacted_idx_set.len()) + new_segs.len(),
        );
        for (idx, seg) in self.segments.iter().enumerate() {
            if !compacted_idx_set.contains(&idx) {
                staged_refs.push(seg.as_ref());
            }
        }
        for seg in &new_segs {
            staged_refs.push(seg.as_ref());
        }
        if let Err(e) = self.commit_manifest_refs(&staged_refs, next_id) {
            for p in created_paths {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(tidx_path_for_segment(&p));
            }
            return Err(e);
        }

        let final_cap = staged_refs.len();
        drop(staged_refs);
        let old_segs = std::mem::take(&mut self.segments);
        let mut final_segs = Vec::with_capacity(final_cap);
        for (idx, seg) in old_segs.into_iter().enumerate() {
            if !compacted_idx_set.contains(&idx) {
                final_segs.push(seg);
            } else {
                self.record_catalog_remove(seg.zonemap.segment_id);
                seg.mark_unlink_on_drop();
            }
        }
        for seg in &new_segs {
            self.record_catalog_insert(&seg.zonemap);
        }
        final_segs.extend(new_segs);
        self.segments = final_segs;
        self.next_segment_id = next_id;
        self.set_max_mmap_segments(self.max_mmap_segments);
        if let Some(ref cat) = self.lazy_catalog {
            match cat.compact_if_dead() {
                Ok(true) => {}
                Ok(false) => {
                    let _ = cat.sync();
                }
                Err(e) => {
                    eprintln!("[WARN] catalog.zidx compaction failed after hot compaction: {e}");
                    let _ = cat.sync();
                }
            }
        }
        if lww_tomb_state.kept_late_count > 0 {
            log_kept_lww_tombstone_rows(
                "compact_tenant_partitioned",
                lww_tomb_state.kept_late_count,
                &lww_tomb_state.kept_late_sample,
            );
        }
        if lww_tomb_state.dropped_by_mark > 0 {
            eprintln!(
                "[trajectdb] compaction (compact_tenant_partitioned): dropped {} span row(s) superseded by active LWW delete marks",
                lww_tomb_state.dropped_by_mark
            );
        }
        let kept_lww_tombstone_rows = lww_tomb_state.kept_marked_rows;
        let fully_reconciled = !retain_tombstones
            && self.pending_cold.is_empty()
            && !scope_split_across_groups
            && !lww_tomb_state.lookup_failed
            && !kept_lww_tombstone_rows;
        Ok(TenantPartitionedCompactionOutput {
            report: HotCompactionReport {
                compacted: compacted_count,
                fully_reconciled,
            },
            superseded_refs,
            kept_lww_tombstone_rows,
            lww_tombstone_lookup_failed: false,
        })
    }

    pub fn total_disk_bytes(&self) -> u64 {
        self.segments.iter().map(|s| s.file_size_bytes).sum()
    }

    pub fn total_rows(&self) -> usize {
        self.segments.iter().map(|s| s.live_row_count() as usize).sum()
    }

    /// Find the segment by ID and apply the specified row indices to its `.tdv` sidecar.
    /// The caller has already found the rows to delete.
    pub fn soft_delete_rows_in_segment(&mut self, segment_id: u64, rows: &[u32]) -> Result<u64> {
        let Some(pos) = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == segment_id)
        else {
            return Ok(0);
        };
        Arc::make_mut(&mut self.segments[pos]).mark_deleted_rows(rows)
    }

    /// Find the exact mounted segment matching `(segment_id, path)` and apply the specified row
    /// indices to its `.tdv` sidecar.
    pub fn soft_delete_rows_in_segment_by_path(
        &mut self,
        segment_id: u64,
        path: &Path,
        rows: &[u32],
    ) -> Result<u64> {
        let Some(pos) = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == segment_id && s.path == path)
        else {
            return Ok(0);
        };
        Arc::make_mut(&mut self.segments[pos]).mark_deleted_rows(rows)
    }

    /// Apply LWW-superseded row masks to the exact mounted segment matching `(segment_id, path)`
    /// without bumping its non-LWW delete revision, so concurrent off-lock compactions can carry
    /// forward those delta masks onto newly built output segments instead of aborting.
    pub(crate) fn soft_delete_lww_superseded_rows_in_segment_by_path(
        &mut self,
        segment_id: u64,
        path: &Path,
        rows: &[u32],
    ) -> Result<u64> {
        let Some(pos) = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == segment_id && s.path == path)
        else {
            return Ok(0);
        };
        Arc::make_mut(&mut self.segments[pos]).mark_lww_superseded_rows(rows)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[cfg(test)]
    pub(crate) fn next_segment_id(&self) -> u64 {
        self.next_segment_id
    }

    pub fn has_pending_cold(&self) -> bool {
        !self.pending_cold.is_empty()
    }

    /// Returns `true` when any mounted cold-remote segment or detached `pending_cold` entry
    /// carries `segment_id`.
    pub(crate) fn has_bucket_segment_id(&self, segment_id: u64) -> bool {
        self.segments
            .iter()
            .any(|s| s.zonemap.segment_id == segment_id && s.is_cold_remote())
            || self.pending_cold.iter().any(|(fname, rkey, _)| {
                infer_seg_id_from_path(Path::new(fname))
                    .or_else(|| {
                        Path::new(rkey)
                            .file_name()
                            .and_then(|n| infer_seg_id_from_path(Path::new(n)))
                    })
                    == Some(segment_id)
            })
    }

    /// Checks whether `candidate` (opened from a tape archive) differs from any mounted
    /// cold-remote segment or detached `pending_cold` entry carrying `segment_id`.
    ///
    /// Returns `Some(object_key)` naming the existing object-store file when a difference is found.
    pub(crate) fn find_mismatched_bucket_object(
        &self,
        segment_id: u64,
        candidate: &ColumnarSegment,
        tier_record: Option<&crate::storage::tiering::SegmentTierRecord>,
    ) -> Option<String> {
        for seg in &self.segments {
            if seg.zonemap.segment_id == segment_id
                && seg.is_cold_remote()
                && !seg.matches_remote_metadata(candidate)
            {
                let obj = seg
                    .remote_key
                    .clone()
                    .unwrap_or_else(|| seg.path.to_string_lossy().into_owned());
                return Some(obj);
            }
        }
        for (fname, rkey, pending_size) in &self.pending_cold {
            let pending_sid = infer_seg_id_from_path(Path::new(fname)).or_else(|| {
                Path::new(rkey)
                    .file_name()
                    .and_then(|n| infer_seg_id_from_path(Path::new(n)))
            });
            if pending_sid != Some(segment_id) {
                continue;
            }
            if candidate.zonemap.segment_id != segment_id
                || candidate.file_size_bytes != *pending_size
            {
                return Some(rkey.clone());
            }
            if let Some(rec) = tier_record
                && (rec.cold_key.as_deref() == Some(rkey.as_str())
                    || rec.file_name == *fname
                    || (rec.cold_key.is_none() && rec.file_name.is_empty()))
                && (candidate.zonemap.row_count != rec.row_count
                    || candidate.zonemap.min_start_ns != rec.min_start_ns
                    || candidate.zonemap.max_start_ns != rec.max_start_ns)
            {
                return Some(rkey.clone());
            }
        }
        None
    }

    /// open-time WAL replay of a delete must not skip a legacy segment on an unverified
    /// zonemap or Bloom. Verifies every mounted segment whose deferred whole-file CRC32C is still
    /// pending; the error names the file or object key. A verified segment clears its pending CRC
    /// (check_legacy_crc), so later calls are cheap. No-op under a replicated apply.
    pub(crate) fn verify_pending_legacy_segments_before_replay(&self) -> Result<()> {
        for seg in &self.segments {
            if seg.legacy_crc_pending() {
                seg.verify_legacy_crc_before_prune()?;
            }
        }
        Ok(())
    }

    /// Whether a mounted cold-remote segment is still plaintext (written without a master key).
    pub fn has_plaintext_cold_remote_segments(&self) -> bool {
        self.segments.iter().any(|s| {
            s.is_cold_remote() && !s.key_ring.as_ref().is_some_and(KeyRing::has_master_key)
        })
    }

    /// Whether a mounted segment with a remote object copy is still plaintext: a cold-remote
    /// segment, or a local segment that also has a remote copy (for example one whose local file
    /// was left in place after it was tiered or published).
    pub fn has_plaintext_remote_backed_segments(&self) -> bool {
        self.segments.iter().any(|s| {
            s.remote_key.is_some() && !s.key_ring.as_ref().is_some_and(KeyRing::has_master_key)
        })
    }

    /// Bytes that a plaintext-to-TDE upgrade writes into this store's directory before it
    /// removes the plaintext copies, and how many of those segments are cold-remote. Every
    /// segment not sealed under a master key is rewritten as a new local file with its `.tidx`
    /// sidecar, and a cold-remote segment's sealed copy stays on local disk until every upload
    /// has finished. A cold-remote segment's sidecar is counted at the size of its remote
    /// `.tidx` object, read with one size request per segment; a sidecar whose size the object
    /// store cannot report is not counted.
    pub(crate) fn tde_upgrade_staging_bytes(&self) -> (u64, usize) {
        let mut bytes = 0u64;
        let mut cold_remote = 0usize;
        for seg in &self.segments {
            if seg.key_ring.as_ref().is_some_and(KeyRing::has_master_key) {
                continue;
            }
            bytes = bytes.saturating_add(seg.file_size_bytes);
            if seg.is_cold_remote() {
                cold_remote += 1;
                if let (Some(key), Some(store)) = (&seg.remote_key, &seg.remote_store)
                    && let Ok(Some(len)) = store.head_size(&tidx_key_for_segment_key(key))
                {
                    bytes = bytes.saturating_add(len);
                }
            } else if let Ok(meta) = fs::metadata(tidx_path_for_segment(&seg.path)) {
                bytes = bytes.saturating_add(meta.len());
            }
        }
        (bytes, cold_remote)
    }

    /// Whether this store follows a remote `ObjectStoreManifest`, mounted or published under a
    /// prefix, so its remote segment objects may also be listed by that shared manifest.
    pub fn follows_remote_manifest(&self) -> bool {
        self.remote_manifest_prefix.is_some()
    }

    /// Physically rewrite `.tseg` segments removing spans matching `should_delete` (GDPR / VACUUM).
    /// - Refuses to perform an incomplete GDPR purge while detached `pending_cold` segments exist!
    /// - Never mutates `self.segments` until ALL reads, replacement writes, AND durable `MANIFEST` commit succeed!
    /// - Deletes old local/remote S3 objects ONLY AFTER `MANIFEST` is committed on disk.
    ///
    /// Returns `(segments_rewritten, rows_removed)`.
    pub fn purge_matching<F>(&mut self, should_delete: F) -> Result<(usize, usize)>
    where
        F: Fn(&Span) -> bool,
    {
        self.purge_matching_pruned(|_| true, should_delete)
    }

    /// Bloom/ZoneMap-pruned GDPR / rebalance purge: skips 99.9% of segments via `seg_may_match`
    /// BEFORE reading `.tseg` payloads from disk or cold S3!
    pub fn purge_matching_pruned<P, F>(
        &mut self,
        seg_may_match: P,
        should_delete: F,
    ) -> Result<(usize, usize)>
    where
        P: Fn(&SegmentZoneMap) -> bool,
        F: Fn(&Span) -> bool,
    {
        self.purge_matching_pruned_fallible(seg_may_match, |sp| Ok(should_delete(sp)))
    }

    /// Fallible variant of [`Self::purge_matching_pruned`]: propagates predicate evaluation errors
    /// before committing any segment replacement or remote object deletion.
    pub fn purge_matching_pruned_fallible<P, F>(
        &mut self,
        seg_may_match: P,
        should_delete: F,
    ) -> Result<(usize, usize)>
    where
        P: Fn(&SegmentZoneMap) -> bool,
        F: Fn(&Span) -> Result<bool>,
    {
        if !self.pending_cold.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "cannot complete GDPR purge while {} cold segment(s) are detached; attach cold object store first",
                self.pending_cold.len()
            )));
        }
        self.purge_mounted_segments_matching_fallible(
            |seg| seg_may_match(&seg.zonemap),
            |_, sp| should_delete(sp),
        )
    }

    /// Startup WAL replay / follower-apply helper for `GdprPurgeUser`:
    /// if cold segments are attached, purges all hot + cold segments immediately;
    /// if cold segments are detached (`has_pending_cold()`), durably records the user in the
    /// crash-safe (TDE-encrypted when active) deferred GDPR purge ledger FIRST, then purges all
    /// currently mounted segments so `attach_cold_store` purges detached cold segments BEFORE
    /// mounting them!
    pub fn purge_user_during_replay(&mut self, user_id: &str) -> Result<(usize, usize)> {
        self.purge_user_during_replay_at_lsn(user_id, u64::MAX)
    }

    /// Startup WAL replay / follower-apply helper for `GdprPurgeUser` scoped to causal `purge_lsn`:
    /// records `(user_id, purge_lsn)` in the deferred GDPR purge ledger when cold segments are
    /// detached so later `attach_cold_store` sweeps cold segments and older mounted segments
    /// (`min_lsn <= purge_lsn`) WITHOUT wiping post-purge re-ingested hot segments.
    pub fn purge_user_during_replay_at_lsn(
        &mut self,
        user_id: &str,
        purge_lsn: u64,
    ) -> Result<(usize, usize)> {
        self.purge_user_during_replay_with(SpanUserMatch::purge(user_id), purge_lsn, |_| {})
    }

    /// Report deleted spans during the physical sweep so WAL recovery can exclude their
    /// vectors without first decoding the segments to build a throwaway live-delete plan.
    pub(crate) fn purge_user_during_replay_with(
        &mut self,
        target: SpanUserMatch<'_>,
        purge_lsn: u64,
        mut on_match: impl FnMut(&Span),
    ) -> Result<(usize, usize)> {
        let user_id = target.id;
        let detached = !self.pending_cold.is_empty();
        if detached && !user_id.is_empty() {
            let prev = self.pending_cold_purge_users.clone();
            if upsert_deferred_user(&mut self.pending_cold_purge_users, user_id, purge_lsn)
                && let Err(e) = self.persist_deferred_gdpr_ledger()
            {
                self.pending_cold_purge_users = prev;
                return Err(e);
            }
        }
        self.purge_mounted_segments_matching(
            |seg| {
                (!detached || seg.is_cold_remote() || seg.zonemap.min_lsn <= purge_lsn)
                    && target.may_match(seg)
            },
            |_, s| {
                let matched = target.matches(s);
                if matched {
                    on_match(s);
                }
                matched
            },
        )
    }

    /// Startup WAL replay / follower-apply helper for `GdprPurgeTrace` (mirror of `purge_user_during_replay`).
    pub fn purge_trace_during_replay(&mut self, trace_id: TraceId) -> Result<(usize, usize)> {
        self.purge_trace_during_replay_at_lsn(trace_id, u64::MAX)
    }

    /// Startup WAL replay / follower-apply helper for `GdprPurgeTrace` scoped to causal `purge_lsn`.
    pub fn purge_trace_during_replay_at_lsn(
        &mut self,
        trace_id: TraceId,
        purge_lsn: u64,
    ) -> Result<(usize, usize)> {
        if self.pending_cold.is_empty() {
            return self.purge_mounted_matching_pruned(
                |zm| zm.may_match_trace(&trace_id),
                |s| s.trace_id == trace_id,
            );
        }
        let prev = self.pending_cold_purge_traces.clone();
        if upsert_deferred_trace(&mut self.pending_cold_purge_traces, trace_id, purge_lsn)
            && let Err(e) = self.persist_deferred_gdpr_ledger()
        {
            self.pending_cold_purge_traces = prev;
            return Err(e);
        }
        self.purge_mounted_segments_matching(
            |seg| {
                (seg.is_cold_remote() || seg.zonemap.min_lsn <= purge_lsn)
                    && seg.zonemap.may_match_trace(&trace_id)
            },
            |_, s| s.trace_id == trace_id,
        )
    }

    /// Single-pass startup WAL replay / follower-apply helper for batched `RebalancePruneSpans` tombstones.
    /// Durably defers any detached `pending_cold` targets into the deferred purge ledger FIRST and
    /// purges all currently mounted segments in ONE pass so cold-tiered nodes NEVER brick on boot!
    pub fn purge_traces_during_replay(
        &mut self,
        traces: &std::collections::HashSet<TraceId>,
    ) -> Result<(usize, usize)> {
        self.purge_traces_during_replay_at_lsn(traces, u64::MAX)
    }

    /// Causal-LSN-scoped variant of [`Self::purge_traces_during_replay`].
    pub fn purge_traces_during_replay_at_lsn(
        &mut self,
        traces: &std::collections::HashSet<TraceId>,
        purge_lsn: u64,
    ) -> Result<(usize, usize)> {
        if traces.is_empty() {
            return Ok((0, 0));
        }
        if !self.pending_cold.is_empty() {
            let prev = self.pending_cold_purge_traces.clone();
            let mut changed = false;
            for &tid in traces {
                if upsert_deferred_trace(&mut self.pending_cold_purge_traces, tid, purge_lsn) {
                    changed = true;
                }
            }
            if changed && let Err(e) = self.persist_deferred_gdpr_ledger() {
                self.pending_cold_purge_traces = prev;
                return Err(e);
            }
        }
        self.purge_mounted_segments_matching(
            |seg| {
                (seg.is_cold_remote() || seg.zonemap.min_lsn <= purge_lsn)
                    && traces.iter().any(|t| seg.zonemap.may_match_trace(t))
            },
            |_, s| traces.contains(&s.trace_id),
        )
    }

    /// Causal-LSN-scoped startup WAL replay / follower-apply helper for `WalRecordType::SpanDelete`.
    pub fn purge_span_ids_during_replay_at_lsn(
        &mut self,
        span_keys: &std::collections::HashSet<[u8; 24]>,
        purge_lsn: u64,
    ) -> Result<(usize, usize)> {
        if span_keys.is_empty() {
            return Ok((0, 0));
        }
        self.purge_mounted_segments_matching(
            |seg| seg.is_cold_remote() || seg.zonemap.min_lsn <= purge_lsn,
            |_, s| {
                let mut k = [0u8; 24];
                k[..16].copy_from_slice(&s.trace_id.0);
                k[16..24].copy_from_slice(&s.span_id.0);
                span_keys.contains(&k)
            },
        )
    }

    fn purge_mounted_matching_pruned<P, F>(
        &mut self,
        seg_may_match: P,
        should_delete: F,
    ) -> Result<(usize, usize)>
    where
        P: Fn(&SegmentZoneMap) -> bool,
        F: Fn(&Span) -> bool,
    {
        self.purge_mounted_segments_matching(
            |seg| seg_may_match(&seg.zonemap),
            |_, sp| should_delete(sp),
        )
    }

    fn purge_mounted_segments_matching<P, F>(
        &mut self,
        seg_may_match: P,
        mut should_delete: F,
    ) -> Result<(usize, usize)>
    where
        P: Fn(&ColumnarSegment) -> bool,
        F: FnMut(&ColumnarSegment, &Span) -> bool,
    {
        self.purge_mounted_segments_matching_fallible(seg_may_match, |seg, sp| {
            Ok(should_delete(seg, sp))
        })
    }

    fn purge_mounted_segments_matching_fallible<P, F>(
        &mut self,
        seg_may_match: P,
        mut should_delete: F,
    ) -> Result<(usize, usize)>
    where
        P: Fn(&ColumnarSegment) -> bool,
        F: FnMut(&ColumnarSegment, &Span) -> Result<bool>,
    {
        self.purge_mounted_segments_with(
            &mut (),
            |_, seg| {
                if !seg_may_match(seg) {
                    return Ok((Vec::new(), 0));
                }
                let spans = seg.read_all_spans()?;
                let orig_len = spans.len();
                let mut kept = Vec::with_capacity(orig_len);
                for s in spans {
                    if !should_delete(seg, &s)? {
                        kept.push(s);
                    }
                }
                let dropped = orig_len - kept.len();
                Ok((kept, dropped))
            },
            |_| Ok(()),
        )
    }

    /// Stage each replacement from a single scan. The caller may collect redo
    /// information while filtering, then sync it before any manifest changes.
    /// Returning zero dropped rows leaves the segment untouched.
    pub(crate) fn purge_mounted_segments_with<S>(
        &mut self,
        state: &mut S,
        prepare: impl FnMut(&mut S, &ColumnarSegment) -> Result<(Vec<Span>, usize)>,
        before_commit: impl FnOnce(&mut S) -> Result<()>,
    ) -> Result<(usize, usize)> {
        let mut remote_committed = false;
        self.purge_mounted_segments_with_progress(
            state,
            prepare,
            before_commit,
            &mut remote_committed,
        )
    }

    /// Same as [`Self::purge_mounted_segments_with`], but sets `remote_committed` once an
    /// `ObjectStoreManifest` CAS has retired a purged remote segment. An error returned after
    /// that point leaves those remote rows already removed, so the caller must keep the redo
    /// and `.tivf` exclusion state written by `before_commit`.
    pub(crate) fn purge_mounted_segments_with_progress<S>(
        &mut self,
        state: &mut S,
        prepare: impl FnMut(&mut S, &ColumnarSegment) -> Result<(Vec<Span>, usize)>,
        before_commit: impl FnOnce(&mut S) -> Result<()>,
        remote_committed: &mut bool,
    ) -> Result<(usize, usize)> {
        match self.purge_mounted_segments_inner(
            state,
            prepare,
            before_commit,
            remote_committed,
            None,
            None,
            false,
        )? {
            RetentionPurgeOutcome::Committed(outcome) => {
                Ok((outcome.rewritten, outcome.removed_rows))
            }
            RetentionPurgeOutcome::ListChanged => Err(DbError::Storage(
                "unexpected manifest list change during non-retention purge".into(),
            )),
        }
    }

    /// Retention variant of [`Self::purge_mounted_segments_with_progress`]: also processes
    /// manifest-backed segments that have a local copy on disk or zero live rows, unconditionally
    /// schedules local unlink on drop for retired segments, returns replaced/removed file pairs
    /// plus retired remote object handles for deferred deletion outside the DB write lock, sets
    /// `remote_attempted` before calling the shared-manifest CAS commit, and appends any orphan
    /// uploaded remote keys to `orphan_uploaded` for deletion after the caller drops its locks.
    pub(crate) fn purge_mounted_segments_for_retention<S>(
        &mut self,
        state: &mut S,
        prepare: impl FnMut(&mut S, &ColumnarSegment) -> Result<(Vec<Span>, usize)>,
        before_commit: impl FnOnce(&mut S) -> Result<()>,
        remote_committed: &mut bool,
        remote_attempted: &mut bool,
        orphan_uploaded: &mut Vec<RemoteSegmentHandle>,
    ) -> Result<RetentionPurgeOutcome> {
        self.purge_mounted_segments_inner(
            state,
            prepare,
            before_commit,
            remote_committed,
            Some(remote_attempted),
            Some(orphan_uploaded),
            true,
        )
    }

    /// Apply all noted deferred GDPR erasures against mounted remote-backed segments on
    /// `--object-store-primary` startup (after WAL replay).
    ///
    /// - Verifies pending legacy segment CRCs first and after each manifest remount.
    /// - Selects segments strictly by `remote_key.is_some()` (never `is_cold_remote()`), leaving
    ///   local hot segments untouched because local segments were cleaned when the note was saved.
    /// - Applies the segment LSN position rule: `max_lsn <= erase_lsn` drops matching rows,
    ///   `min_lsn > erase_lsn` keeps the segment untouched, and `min_lsn <= erase_lsn < max_lsn`
    ///   with any matching row fails closed without modifying any segment.
    /// - Under `prefix`: commits via `purge_mounted_segments_for_retention` in batches of at most
    ///   64 changed files (remembering clean keys across rounds), switching to 1 file per call on
    ///   `ListChanged` until a commit succeeds, and failing if the manifest owner or in-memory
    ///   `flushed_lsn` changes or after 16 rounds without progress.
    /// - Tracks the mounted manifest (adopting a `Committed` manifest only when its `parent_epoch`
    ///   equals the tracked mounted epoch until the next `mount_latest_manifest`) so files
    ///   published by another writer during startup stay visible to background refresh, while
    ///   using the newest manifest for retired-object cleanup.
    /// - Deletes returned old remote objects (`.tseg` + `.tidx`) after each `Committed` call,
    ///   deletes any `waiting_erasure_refs` keys listed in `retired_segments` of the newest
    ///   manifest, and clears `waiting_erasure_refs` with a final local `MANIFEST` write before
    ///   returning.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_waiting_erasures(
        &mut self,
        store: Arc<dyn ObjectStore>,
        prefix: &str,
        node_id: &str,
        has_local_wal: bool,
        initial_manifest: Option<crate::storage::compactor::ObjectStoreManifest>,
        mut on_before_commit: impl FnMut(&[([u8; 24], u64)]) -> Result<()>,
    ) -> Result<Option<crate::storage::compactor::ObjectStoreManifest>> {
        self.verify_pending_legacy_segments_before_replay()?;
        let users = self.pending_cold_purge_users.clone();
        let traces = self.pending_cold_purge_traces.clone();
        if users.is_empty() && traces.is_empty() {
            return Ok(initial_manifest);
        }
        let user_map = deferred_user_map(&users);
        let trace_map: HashMap<TraceId, u64> = traces.iter().copied().collect();
        let clean_prefix =
            crate::storage::compactor::ManifestCatalog::new(store.clone(), prefix)
                .prefix()
                .to_string();
        let prefix_ns = format!("{clean_prefix}/segments/");
        let expected_flushed_lsn = self.flushed_lsn;

        let mut mounted_manifest = initial_manifest;
        let mut newest_manifest = mounted_manifest.clone();
        let mut mounted_diverged = false;
        let mut clean_keys: HashSet<String> = HashSet::new();
        let mut deleted_old_keys: HashSet<String> = HashSet::new();

        // Check any straddling remote segment first so a mixed file refuses before any batch
        // mutates the bucket, while recording clean straddling files so they are never read twice.
        check_straddling_segments_for_waiting_erasures(
            &self.segments,
            &users,
            &traces,
            &user_map,
            &trace_map,
            &mut clean_keys,
        )?;

        const MAX_WAITING_ERASURE_BATCH: usize = 64;
        const MAX_NO_PROGRESS_ROUNDS: usize = 16;
        let mut batch_limit = MAX_WAITING_ERASURE_BATCH;
        let mut rounds_without_progress = 0usize;

        loop {
            let has_unchecked_prefix = self.segments.iter().any(|seg| {
                seg.remote_key
                    .as_deref()
                    .is_some_and(|rk| rk.starts_with(&prefix_ns) && !clean_keys.contains(rk))
            });
            if !has_unchecked_prefix {
                break;
            }

            struct PrefixBatchState {
                changed: usize,
                dropped_ids: Vec<([u8; 24], u64)>,
                newly_clean: Vec<String>,
            }
            let mut batch_state = PrefixBatchState {
                changed: 0,
                dropped_ids: Vec::new(),
                newly_clean: Vec::new(),
            };
            let mut remote_committed = false;
            let mut remote_attempted = false;
            let mut orphan_uploaded: Vec<RemoteSegmentHandle> = Vec::new();
            let outcome_res = self.purge_mounted_segments_for_retention(
                &mut batch_state,
                |st, seg| {
                    let Some(rk) = seg.remote_key.as_deref() else {
                        return Ok((Vec::new(), 0));
                    };
                    if !rk.starts_with(&prefix_ns) || clean_keys.contains(rk) {
                        return Ok((Vec::new(), 0));
                    }
                    if st.changed >= batch_limit {
                        return Ok((Vec::new(), 0));
                    }
                    let WaitingErasureFilterResult {
                        kept,
                        dropped,
                        dropped_ids: seg_ids,
                    } = filter_segment_for_waiting_erasures(
                        seg,
                        rk,
                        &users,
                        &traces,
                        &user_map,
                        &trace_map,
                    )?;
                    if dropped == 0 {
                        st.newly_clean.push(rk.to_string());
                        return Ok((Vec::new(), 0));
                    }
                    st.changed += 1;
                    st.dropped_ids.extend(seg_ids);
                    Ok((kept, dropped))
                },
                |st| {
                    if !st.dropped_ids.is_empty() {
                        on_before_commit(&st.dropped_ids)?;
                    }
                    Ok(())
                },
                &mut remote_committed,
                &mut remote_attempted,
                &mut orphan_uploaded,
            );
            for (rkey, s) in orphan_uploaded {
                let _ = s.delete(&rkey);
            }
            let _ = remote_attempted;
            let outcome = outcome_res?;

            for rk in batch_state.newly_clean {
                clean_keys.insert(rk);
            }

            match outcome {
                RetentionPurgeOutcome::Committed(res) => {
                    for (rkey, s) in res.old_remotes {
                        let _ = s.delete(&rkey);
                        let _ = s.delete(&tidx_key_for_segment_key(&rkey));
                        deleted_old_keys.insert(rkey);
                    }
                    for pair in &res.pairs {
                        if let Some(ref new_seg) = pair.new_segment
                            && let Some(ref new_rk) = new_seg.remote_key
                        {
                            clean_keys.insert(new_rk.clone());
                        }
                    }
                    if let Some(m) = res.committed_manifest {
                        let committed = *m;
                        if !mounted_diverged
                            && mounted_manifest
                                .as_ref()
                                .is_some_and(|cur| committed.parent_epoch == cur.epoch)
                        {
                            mounted_manifest = Some(committed.clone());
                        } else {
                            mounted_diverged = true;
                        }
                        newest_manifest = Some(committed);
                    }
                    if res.rewritten > 0 {
                        rounds_without_progress = 0;
                        batch_limit = MAX_WAITING_ERASURE_BATCH;
                    } else {
                        break;
                    }
                }
                RetentionPurgeOutcome::ListChanged => {
                    rounds_without_progress += 1;
                    if rounds_without_progress >= MAX_NO_PROGRESS_ROUNDS {
                        return Err(DbError::Storage(format!(
                            "waiting erasures exceeded {MAX_NO_PROGRESS_ROUNDS} manifest refresh rounds without progress under prefix '{clean_prefix}'"
                        )));
                    }
                    let Some(new_manifest) = self.mount_latest_manifest(
                        store.clone(),
                        prefix,
                        Some(node_id),
                        has_local_wal,
                    )? else {
                        return Err(DbError::Storage(format!(
                            "object-store manifest disappeared under prefix '{clean_prefix}' while applying waiting erasures"
                        )));
                    };
                    if new_manifest.storage_owner() != node_id {
                        return Err(DbError::InvalidArgument(format!(
                            "object-store manifest owner changed under prefix '{clean_prefix}' while applying waiting erasures"
                        )));
                    }
                    if self.flushed_lsn != expected_flushed_lsn {
                        return Err(DbError::Storage(format!(
                            "object-store manifest flushed_lsn changed from {expected_flushed_lsn} to {} under prefix '{clean_prefix}' while applying waiting erasures",
                            self.flushed_lsn
                        )));
                    }
                    mounted_manifest = Some(new_manifest.clone());
                    newest_manifest = Some(new_manifest);
                    mounted_diverged = false;
                    self.verify_pending_legacy_segments_before_replay()?;
                    check_straddling_segments_for_waiting_erasures(
                        &self.segments,
                        &users,
                        &traces,
                        &user_map,
                        &trace_map,
                        &mut clean_keys,
                    )?;
                    batch_limit = 1;
                }
            }
        }

        // Before the note is removed, delete the objects (with `.tidx`) of the keys that
        // `reconcile_primary_references` held back and that `retired_segments` of the newest
        // manifest names (without a compactor running, nothing else deletes them).
        if let Some(ref manifest) = newest_manifest
            && !self.waiting_erasure_refs.is_empty()
        {
            let retired_set: HashSet<&str> = manifest
                .retired_segments
                .iter()
                .map(|r| r.object_key.as_str())
                .collect();
            let live_set: HashSet<&str> = self
                .segments
                .iter()
                .filter_map(|s| s.remote_key.as_deref())
                .collect();
            for (_, key, _) in &self.waiting_erasure_refs {
                if retired_set.contains(key.as_str())
                    && !live_set.contains(key.as_str())
                    && deleted_old_keys.insert(key.clone())
                {
                    let _ = store.delete(key);
                    let _ = store.delete(&tidx_key_for_segment_key(key));
                }
            }
        }

        if !self.waiting_erasure_refs.is_empty() {
            let saved_refs = std::mem::take(&mut self.waiting_erasure_refs);
            if let Err(e) = self.commit_manifest() {
                self.waiting_erasure_refs = saved_refs;
                return Err(e);
            }
        }

        Ok(mounted_manifest)
    }

    #[allow(clippy::too_many_arguments)]
    fn purge_mounted_segments_inner<S>(
        &mut self,
        state: &mut S,
        mut prepare: impl FnMut(&mut S, &ColumnarSegment) -> Result<(Vec<Span>, usize)>,
        before_commit: impl FnOnce(&mut S) -> Result<()>,
        remote_committed: &mut bool,
        mut remote_attempted: Option<&mut bool>,
        mut deferred_orphan_uploads: Option<&mut Vec<RemoteSegmentHandle>>,
        for_retention: bool,
    ) -> Result<RetentionPurgeOutcome> {
        let mut replacements: HashMap<usize, Option<Arc<ColumnarSegment>>> = HashMap::new();
        let mut created_paths: Vec<PathBuf> = Vec::new();
        let mut old_remote_records: Vec<(usize, String, Arc<dyn ObjectStore>)> = Vec::new();
        let mut rewritten = 0usize;
        let mut removed_rows = 0usize;
        let mut next_id = self.next_segment_id;

        let stage_res: Result<()> = (|| {
            for (idx, seg) in self.segments.iter().enumerate() {
                let (kept, dropped) = prepare(state, seg)?;
                if dropped == 0 {
                    continue;
                }
                rewritten += 1;
                removed_rows += dropped;
                if (for_retention || seg.is_cold_remote())
                    && let (Some(rkey), Some(store)) = (&seg.remote_key, &seg.remote_store)
                {
                    old_remote_records.push((idx, rkey.clone(), store.clone()));
                }
                if kept.is_empty() {
                    replacements.insert(idx, None);
                } else {
                    let new_id = next_id;
                    next_id += 1;
                    let allow_mmap = self.max_mmap_segments > 0 && seg.is_mmapped();
                    let ns = self.write_single_segment_replacement(
                        seg,
                        new_id,
                        &kept,
                        self.key_ring.clone(),
                        self.merkle_handle.as_ref(),
                        allow_mmap,
                    )?;
                    created_paths.push(ns.path.clone());
                    replacements.insert(idx, Some(Arc::new(ns)));
                }
            }
            before_commit(state)
        })();

        if let Err(e) = stage_res {
            for p in created_paths {
                let _ = fs::remove_file(&p);
                let _ = fs::remove_file(tidx_path_for_segment(&p));
            }
            return Err(e);
        }

        if rewritten > 0 {
            // Audit P0 (GDPR / DELETE remote manifest safety):
            // NEVER delete live remote S3/GCS objects while an active `ObjectStoreManifest` still
            // references them! Upload any replacement `.tseg` (+ `.tidx`) to the same prefix and
            // CAS-commit a new `ObjectStoreManifest` retiring `old_remote_records` FIRST!
            let mut local_temp_to_unlink: Vec<PathBuf> = Vec::new();
            let mut old_remote_to_delete: Vec<(String, Arc<dyn ObjectStore>)> = Vec::new();
            let mut committed_manifest_out: Option<
                Box<crate::storage::compactor::ObjectStoreManifest>,
            > = None;

            if !old_remote_records.is_empty() {
                use crate::storage::compactor::{ManifestCatalog, ManifestSegmentEntry};

                // Group remote records by inferred manifest prefix (empty key = legacy non-manifest cold key).
                type RemotePurgeRecord = (usize, String, Arc<dyn ObjectStore>);
                let mut by_prefix: BTreeMap<String, Vec<RemotePurgeRecord>> = BTreeMap::new();
                for (idx, rkey, store) in old_remote_records {
                    let prefix_opt = self
                        .remote_manifest_prefix
                        .as_deref()
                        .filter(|p| {
                            let clean = p.trim_matches('/');
                            !clean.is_empty()
                                && (rkey.starts_with(&format!("{clean}/"))
                                    || rkey.contains("/segments/"))
                        })
                        .map(|p| p.trim_matches('/').to_string())
                        .or_else(|| {
                            rkey.rsplit_once("/segments/")
                                .map(|(p, _)| p.trim_matches('/').to_string())
                                .filter(|p| !p.is_empty())
                        });
                    by_prefix
                        .entry(prefix_opt.unwrap_or_default())
                        .or_default()
                        .push((idx, rkey, store));
                }

                enum RemoteSyncOutcome {
                    Proceed(Option<Box<crate::storage::compactor::ObjectStoreManifest>>),
                    ListChanged,
                }
                let require_listed = for_retention && self.remote_manifest_prefix.is_some();
                let remote_sync_res: Result<RemoteSyncOutcome> = (|| {
                    let mut last_committed_manifest: Option<
                        Box<crate::storage::compactor::ObjectStoreManifest>,
                    > = None;
                    for (prefix, records) in by_prefix {
                        if prefix.is_empty() {
                            if self.remote_manifest_prefix.is_some() {
                                return Err(DbError::Storage(
                                    "cannot resolve ObjectStoreManifest prefix for cold GDPR purge; refusing to delete live remote segment".into(),
                                ));
                            }
                            for (_, rkey, store) in records {
                                old_remote_to_delete.push((rkey, store));
                            }
                            continue;
                        }
                        let store = records[0].2.clone();
                        let catalog = ManifestCatalog::new(store.clone(), &prefix)
                            .with_key_ring(self.key_ring.clone());
                        let latest_opt = catalog.load_latest()?;
                        let Some(latest) = latest_opt else {
                            if self.remote_manifest_prefix.is_some() {
                                return Err(DbError::Storage(format!(
                                    "active ObjectStoreManifest missing under prefix '{prefix}'; refusing to delete live remote segment"
                                )));
                            }
                            // Legacy single-node `mark_segment_cold` without `ObjectStoreManifest`
                            for (_, rkey, s) in records {
                                old_remote_to_delete.push((rkey, s));
                            }
                            continue;
                        };

                        let active_remote_keys: std::collections::HashSet<String> = latest
                            .all_segments(store.as_ref())?
                            .into_iter()
                            .map(|s| s.object_key)
                            .collect();
                        if require_listed {
                            if !records
                                .iter()
                                .all(|(_, rkey, _)| active_remote_keys.contains(rkey))
                            {
                                return Ok(RemoteSyncOutcome::ListChanged);
                            }
                        } else {
                            let references_any = records
                                .iter()
                                .any(|(_, rkey, _)| active_remote_keys.contains(rkey));
                            if !references_any && self.remote_manifest_prefix.is_none() {
                                for (_, rkey, s) in records {
                                    old_remote_to_delete.push((rkey, s));
                                }
                                continue;
                            }
                        }

                        let mut remove_keys: Vec<String> = Vec::with_capacity(records.len());
                        let mut added_entries: Vec<ManifestSegmentEntry> = Vec::new();
                        let mut added_cat_inputs: Vec<
                            crate::storage::catalog_v3::SegmentCatalogInput,
                        > = Vec::new();
                        let mut uploaded_repls: Vec<(usize, String, Option<String>)> = Vec::new();
                        let mut uploaded_keys_for_cleanup: Vec<String> = Vec::new();

                        let upload_res: Result<()> = (|| {
                            for (idx, rkey, _) in &records {
                                remove_keys.push(rkey.clone());
                                if let Some(Some(new_seg)) = replacements.get(idx) {
                                    let new_rkey = catalog.segment_key(new_seg.zonemap.segment_id);
                                    let raw = fs::read(&new_seg.path)?;
                                    store.put(&new_rkey, &raw)?;
                                    uploaded_keys_for_cleanup.push(new_rkey.clone());
                                    let tidx_local = new_seg.tidx_path();
                                    let tidx_rkey = if tidx_local.exists() {
                                        let tk = tidx_key_for_segment_key(&new_rkey);
                                        let tb = fs::read(&tidx_local)?;
                                        store.put(&tk, &tb)?;
                                        uploaded_keys_for_cleanup.push(tk.clone());
                                        Some(tk)
                                    } else {
                                        None
                                    };
                                    let filename = new_seg
                                        .path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .map(|s| s.to_string())
                                        .unwrap_or_else(|| {
                                            format!("seg_{:08}.tseg", new_seg.zonemap.segment_id)
                                        });
                                    added_entries.push(ManifestSegmentEntry {
                                        segment_id: new_seg.zonemap.segment_id,
                                        filename,
                                        object_key: new_rkey.clone(),
                                        file_size_bytes: new_seg.file_size_bytes,
                                        row_count: new_seg.zonemap.row_count as u64,
                                        min_start_ns: new_seg.zonemap.min_start_ns,
                                        max_start_ns: new_seg.zonemap.max_start_ns,
                                        min_lsn: new_seg.zonemap.min_lsn,
                                        max_lsn: new_seg.zonemap.max_lsn,
                                    });
                                    added_cat_inputs.push(segment_to_catalog_input(new_seg, &new_rkey));
                                    uploaded_repls.push((*idx, new_rkey, tidx_rkey));
                                }
                            }
                            Ok(())
                        })();
                        if let Err(e) = upload_res {
                            for k in uploaded_keys_for_cleanup {
                                if let Some(ref mut out) = deferred_orphan_uploads {
                                    out.push((k, store.clone()));
                                } else {
                                    let _ = store.delete(&k);
                                }
                            }
                            return Err(e);
                        }

                        // Atomically CAS-commit the new `ObjectStoreManifest` BEFORE touching local
                        // MANIFEST or deleting the purged old remote segment!
                        crate::fault_hooks::crash_point(
                            "purge_mounted_before_remote_manifest_commit",
                        );
                        let prev_attempted = remote_attempted.as_deref().copied().unwrap_or(false);
                        if let Some(ref mut attempted) = remote_attempted {
                            **attempted = true;
                        }
                        let cas_outcome = catalog.replace_segments_cas_with_catalog_v3(
                            self.remote_manifest_writer_id.as_deref(),
                            &remove_keys,
                            &added_entries,
                            &added_cat_inputs,
                            self.flushed_lsn,
                            16,
                            require_listed,
                        )?;
                        match cas_outcome {
                            crate::storage::compactor::ReplaceSegmentsCasOutcome::Committed(m) => {
                                last_committed_manifest = Some(m);
                            }
                            crate::storage::compactor::ReplaceSegmentsCasOutcome::ListChanged {
                                listed_add_keys,
                                write_sent,
                            } => {
                                if !write_sent
                                    && let Some(ref mut attempted) = remote_attempted
                                {
                                    **attempted = prev_attempted;
                                }
                                let keep_tidx: HashSet<String> = listed_add_keys
                                    .iter()
                                    .map(|k| tidx_key_for_segment_key(k))
                                    .collect();
                                for k in uploaded_keys_for_cleanup {
                                    if listed_add_keys.contains(&k) || keep_tidx.contains(&k) {
                                        continue;
                                    }
                                    if let Some(ref mut out) = deferred_orphan_uploads {
                                        out.push((k, store.clone()));
                                    } else {
                                        let _ = store.delete(&k);
                                    }
                                }
                                return Ok(RemoteSyncOutcome::ListChanged);
                            }
                        }
                        // The purged remote rows are gone from the active manifest now, even if
                        // a later prefix or the local MANIFEST commit fails.
                        *remote_committed = true;
                        crate::fault_hooks::crash_point(
                            "purge_mounted_after_remote_manifest_commit",
                        );

                        // Transition each uploaded replacement segment to remote-backed so local
                        // MANIFEST records `cold_seg=...` and temp local `.tseg` is cleaned up!
                        for (idx, new_rkey, tidx_rkey) in uploaded_repls {
                            if let Some(Some(seg_arc)) = replacements.get_mut(&idx) {
                                let local_p = seg_arc.path.clone();
                                seg_arc.set_remote_fallback(new_rkey.clone(), store.clone());
                                let seg_mut = Arc::make_mut(seg_arc);
                                seg_mut.remote_key = Some(new_rkey);
                                seg_mut.remote_store = Some(store.clone());
                                seg_mut.mmap = None;
                                if let (Some(tk), Some(fi)) = (tidx_rkey, seg_mut.fst_index.as_ref())
                                {
                                    fi.set_remote_fallback(tk.clone(), store.clone());
                                    seg_mut.fst_index = Some(Arc::new(
                                        fi.with_remote_backing(tk, store.clone()),
                                    ));
                                } else {
                                    seg_mut.fst_index = None;
                                }
                                local_temp_to_unlink.push(local_p);
                            }
                        }
                        for (_, rkey, s) in records {
                            old_remote_to_delete.push((rkey, s));
                        }
                    }
                    Ok(RemoteSyncOutcome::Proceed(last_committed_manifest))
                })();

                match remote_sync_res {
                    Ok(RemoteSyncOutcome::Proceed(m)) => {
                        committed_manifest_out = m;
                    }
                    Ok(RemoteSyncOutcome::ListChanged) => {
                        for p in created_paths {
                            let _ = fs::remove_file(&p);
                            let _ = fs::remove_file(tidx_path_for_segment(&p));
                        }
                        return Ok(RetentionPurgeOutcome::ListChanged);
                    }
                    Err(e) => {
                        for p in created_paths {
                            let _ = fs::remove_file(&p);
                            let _ = fs::remove_file(tidx_path_for_segment(&p));
                        }
                        return Err(e);
                    }
                }
            }

            let mut staged_refs: Vec<&ColumnarSegment> = Vec::with_capacity(self.segments.len());
            for (idx, seg) in self.segments.iter().enumerate() {
                match replacements.get(&idx) {
                    None => staged_refs.push(seg.as_ref()),
                    Some(Some(new_seg)) => staged_refs.push(new_seg.as_ref()),
                    Some(None) => {}
                }
            }
            // Crash-safety ordering: commit MANIFEST FIRST while `self.segments` is still intact!
            if let Err(e) = self.commit_manifest_refs(&staged_refs, next_id) {
                for p in created_paths {
                    let _ = fs::remove_file(&p);
                    let _ = fs::remove_file(tidx_path_for_segment(&p));
                }
                return Err(e);
            }

            // Now swap in-memory catalog atomically!
            let final_cap = staged_refs.len();
            drop(staged_refs);
            let old_segs = std::mem::take(&mut self.segments);
            let mut final_segs = Vec::with_capacity(final_cap);
            let mut removed_old_sids: HashSet<u64> = HashSet::with_capacity(replacements.len());
            let mut newly_inserted_ids: HashSet<u64> = HashSet::new();
            let mut pairs: Vec<PurgedSegmentPair> = Vec::with_capacity(replacements.len());
            for (idx, seg) in old_segs.into_iter().enumerate() {
                match replacements.remove(&idx) {
                    None => final_segs.push(seg),
                    Some(Some(new_seg)) => {
                        let old_sid = seg.zonemap.segment_id;
                        let old_path = seg.path.clone();
                        removed_old_sids.insert(old_sid);
                        if for_retention || !seg.is_cold_remote() {
                            seg.mark_unlink_on_drop();
                        }
                        if for_retention {
                            pairs.push(PurgedSegmentPair {
                                old_segment_id: old_sid,
                                old_path,
                                new_segment: Some(Arc::clone(&new_seg)),
                            });
                        }
                        newly_inserted_ids.insert(new_seg.zonemap.segment_id);
                        final_segs.push(new_seg);
                    }
                    Some(None) => {
                        let old_sid = seg.zonemap.segment_id;
                        let old_path = seg.path.clone();
                        removed_old_sids.insert(old_sid);
                        if for_retention || !seg.is_cold_remote() {
                            seg.mark_unlink_on_drop();
                        }
                        if for_retention {
                            pairs.push(PurgedSegmentPair {
                                old_segment_id: old_sid,
                                old_path,
                                new_segment: None,
                            });
                        }
                    }
                }
            }
            let surviving_ids: HashSet<u64> = final_segs
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect();
            for &old_sid in &removed_old_sids {
                if !surviving_ids.contains(&old_sid) {
                    self.record_catalog_remove(old_sid);
                } else {
                    for s in &final_segs {
                        if s.zonemap.segment_id == old_sid {
                            self.record_catalog_insert(&s.zonemap);
                        }
                    }
                }
            }
            for seg in &final_segs {
                if newly_inserted_ids.contains(&seg.zonemap.segment_id)
                    && !removed_old_sids.contains(&seg.zonemap.segment_id)
                {
                    self.record_catalog_insert(&seg.zonemap);
                }
            }
            self.segments = final_segs;
            self.next_segment_id = next_id;
            self.set_max_mmap_segments(self.max_mmap_segments);
            for local_p in local_temp_to_unlink {
                let _ = fs::remove_file(&local_p);
                let _ = fs::remove_file(tidx_path_for_segment(&local_p));
            }
            let returned_old_remotes = if for_retention {
                old_remote_to_delete
            } else {
                for (rkey, store) in old_remote_to_delete {
                    let _ = store.delete(&rkey);
                    let _ = store.delete(&tidx_key_for_segment_key(&rkey));
                }
                Vec::new()
            };
            if let Some(ref cat) = self.lazy_catalog {
                let compact_res = if self.pending_cold.is_empty() {
                    cat.retain_segments(&surviving_ids)
                } else {
                    cat.compact_if_dead()
                };
                let compacted = match compact_res {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!(
                            "[WARN] catalog.zidx compaction failed after segment rewrite: {e}"
                        );
                        false
                    }
                };
                if !compacted {
                    let _ = cat.sync();
                }
            } else if self.key_ring.is_some() {
                let _ = fs::remove_file(self.dir.join("catalog.zidx"));
            }
            return Ok(RetentionPurgeOutcome::Committed(MountedPurgeOutcome {
                rewritten,
                removed_rows,
                pairs,
                old_remotes: returned_old_remotes,
                committed_manifest: committed_manifest_out,
            }));
        }
        Ok(RetentionPurgeOutcome::Committed(MountedPurgeOutcome {
            rewritten,
            removed_rows,
            pairs: Vec::new(),
            old_remotes: Vec::new(),
            committed_manifest: None,
        }))
    }

    /// Remove an offloaded/expired segment from the active manifest and delete its local hot copy
    /// (and, if `delete_remote` is true for TTL expiration, delete its remote S3 object AFTER manifest commit!).
    pub fn remove_segment_by_id(&mut self, segment_id: u64) -> Result<bool> {
        self.remove_segment_by_id_ex(segment_id, false)
    }

    pub fn remove_segment_by_id_ex(&mut self, segment_id: u64, delete_remote: bool) -> Result<bool> {
        if let Some(idx) = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == segment_id)
        {
            // Commit MANIFEST BEFORE mutating `self.segments` or deleting local/remote files!
            let staged_refs: Vec<&ColumnarSegment> = self
                .segments
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != idx)
                .map(|(_, s)| s.as_ref())
                .collect();
            self.commit_manifest_refs(&staged_refs, self.next_segment_id)?;
            let seg = self.segments.remove(idx);
            self.record_catalog_remove(seg.zonemap.segment_id);
            let remote_del = if delete_remote {
                seg.remote_key.clone().zip(seg.remote_store.clone())
            } else {
                None
            };
            seg.mark_unlink_on_drop();
            drop(seg);
            if let Some((rkey, store)) = remote_del {
                store.delete(&rkey)?;
                let _ = store.delete(&tidx_key_for_segment_key(&rkey));
            }
            if let Some(ref cat) = self.lazy_catalog {
                match cat.compact_if_dead() {
                    Ok(true) => {}
                    Ok(false) => {
                        let _ = cat.sync();
                    }
                    Err(e) => {
                        eprintln!(
                            "[WARN] catalog.zidx compaction failed after removing segment {segment_id}: {e}"
                        );
                        let _ = cat.sync();
                    }
                }
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Remove the first mounted segment matching `segment_id` from the active manifest and
    /// schedule local unlink on drop, returning its path and any remote `(key, store)` handle so
    /// callers can delete remote objects after releasing the DB write lock.
    pub fn remove_segment_by_id_returning_remote(
        &mut self,
        segment_id: u64,
    ) -> Result<(Option<PathBuf>, Option<RemoteSegmentHandle>)> {
        let Some(idx) = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == segment_id)
        else {
            return Ok((None, None));
        };
        let (removed_path, remote_del) = self.remove_segment_at_pos_returning_remote(idx)?;
        Ok((Some(removed_path), remote_del))
    }

    /// Remove the exact mounted segment matching `(segment_id, path)` from the active manifest and
    /// schedule local unlink on drop, returning any remote `(key, store)` handle so callers can
    /// delete remote objects after releasing the DB write lock.
    pub fn remove_segment_by_id_and_path_returning_remote(
        &mut self,
        segment_id: u64,
        path: &Path,
    ) -> Result<(bool, Option<RemoteSegmentHandle>)> {
        let Some(idx) = self
            .segments
            .iter()
            .position(|s| s.zonemap.segment_id == segment_id && s.path == path)
        else {
            return Ok((false, None));
        };
        let (_, remote_del) = self.remove_segment_at_pos_returning_remote(idx)?;
        Ok((true, remote_del))
    }

    fn remove_segment_at_pos_returning_remote(
        &mut self,
        idx: usize,
    ) -> Result<(PathBuf, Option<RemoteSegmentHandle>)> {
        let segment_id = self.segments[idx].zonemap.segment_id;
        let staged_refs: Vec<&ColumnarSegment> = self
            .segments
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != idx)
            .map(|(_, s)| s.as_ref())
            .collect();
        self.commit_manifest_refs(&staged_refs, self.next_segment_id)?;
        let seg = self.segments.remove(idx);
        let removed_path = seg.path.clone();
        if !self
            .segments
            .iter()
            .any(|kept| kept.zonemap.segment_id == seg.zonemap.segment_id)
        {
            self.record_catalog_remove(seg.zonemap.segment_id);
        }
        let remote_del = seg.remote_handle();
        seg.mark_unlink_on_drop();
        drop(seg);
        if let Some(ref cat) = self.lazy_catalog {
            match cat.compact_if_dead() {
                Ok(true) => {}
                Ok(false) => {
                    let _ = cat.sync();
                }
                Err(e) => {
                    eprintln!(
                        "[WARN] catalog.zidx compaction failed after removing segment {segment_id}: {e}"
                    );
                    let _ = cat.sync();
                }
            }
        }
        Ok((removed_path, remote_del))
    }

    /// Ensure future local segment flushes allocate IDs strictly greater than `sid`
    /// (used before flushing pending local memtable rows ahead of tape-segment registration).
    pub fn reserve_segment_id_past(&mut self, sid: u64) {
        self.next_segment_id = self.next_segment_id.max(sid.saturating_add(1));
    }

    /// Derive a collision-free local placeholder path for a remote object-store segment while
    /// preserving the `seg_<id>_` prefix required for AEAD segment-ID inference.
    /// Prefers the nonce-bearing basename of `object_key` so a remote segment created by an
    /// external compactor at the same numeric `segment_id` as a local unpublished `.tseg` never
    /// collides with that local file on `self.path.exists()`, `.tdv`, or drop-unlink checks.
    pub(crate) fn remote_placeholder_path(
        dir: &Path,
        filename: &str,
        object_key: &str,
    ) -> PathBuf {
        let key_base = object_key.rsplit('/').next().unwrap_or(filename);
        let expected_id = infer_seg_id_from_path(Path::new(filename));
        let key_base_usable = !key_base.is_empty()
            && key_base.ends_with(".tseg")
            && !key_base.contains(['/', '\\'])
            && key_base != "."
            && key_base != ".."
            && (expected_id.is_none()
                || infer_seg_id_from_path(Path::new(key_base)) == expected_id);
        let candidate = if key_base_usable {
            dir.join(key_base)
        } else {
            dir.join(filename)
        };
        if candidate.exists() {
            let digest = crate::crypto::blake3::hash(object_key.as_bytes());
            let hex = crate::codec::base64::hex_encode(&digest[..8]);
            let stem = filename.strip_suffix(".tseg").unwrap_or(filename);
            dir.join(format!("{stem}_remote_{hex}.tseg"))
        } else {
            candidate
        }
    }

    /// Check under the exclusive store lock whether every `KeepExisting` key in `plan` is still
    /// mounted and the live set of mounted remote keys matches `expected_remote_keys`.
    pub(crate) fn can_swap_remote_segments(
        &self,
        plan: &[RemoteSegmentSwapEntry],
        expected_remote_keys: &std::collections::HashSet<String>,
    ) -> bool {
        use std::collections::HashSet;

        let mut live_remote_keys: HashSet<&str> = HashSet::with_capacity(expected_remote_keys.len());
        for seg in &self.segments {
            if let Some(ref rk) = seg.remote_key {
                if !expected_remote_keys.contains(rk) {
                    return false;
                }
                live_remote_keys.insert(rk.as_str());
            }
        }
        if live_remote_keys.len() != expected_remote_keys.len() {
            return false;
        }
        plan.iter().all(|entry| match entry {
            RemoteSegmentSwapEntry::KeepExisting(key) => live_remote_keys.contains(key.as_str()),
            RemoteSegmentSwapEntry::New(_) => true,
        })
    }

    /// Replace mounted remote segments while preserving every locally flushed unpublished
    /// segment (`remote_key.is_none()`), resolving reused remote keys against the live
    /// `self.segments` handles under the write lock (so concurrent LWW deletion-vector updates are
    /// never overwritten by stale off-lock `Arc` snapshots), advancing `next_segment_id` and
    /// `remote_manifest_max_lsn`, and updating `lazy_catalog` so retired remote segments do not
    /// linger.
    pub(crate) fn swap_remote_segments(
        &mut self,
        plan: Vec<RemoteSegmentSwapEntry>,
        expected_remote_keys: &std::collections::HashSet<String>,
        manifest_next_segment_id: u64,
        manifest_flushed_lsn: u64,
    ) -> SwapRemoteSegmentsOutcome {
        use std::collections::HashSet;

        let mut live_remote_by_key: HashMap<String, Arc<ColumnarSegment>> =
            HashMap::with_capacity(expected_remote_keys.len());
        for seg in &self.segments {
            if let Some(ref rk) = seg.remote_key {
                if !expected_remote_keys.contains(rk) {
                    return SwapRemoteSegmentsOutcome::ConcurrentRemoteMutation;
                }
                live_remote_by_key.insert(rk.clone(), Arc::clone(seg));
            }
        }
        if live_remote_by_key.len() != expected_remote_keys.len() {
            return SwapRemoteSegmentsOutcome::ConcurrentRemoteMutation;
        }

        let mut new_remote: Vec<Arc<ColumnarSegment>> = Vec::with_capacity(plan.len());
        for entry in plan {
            match entry {
                RemoteSegmentSwapEntry::KeepExisting(key) => {
                    let Some(live_seg) = live_remote_by_key.get(&key) else {
                        return SwapRemoteSegmentsOutcome::ConcurrentRemoteMutation;
                    };
                    new_remote.push(Arc::clone(live_seg));
                }
                RemoteSegmentSwapEntry::New(seg) => {
                    if let Some(live_seg) = seg
                        .remote_key
                        .as_deref()
                        .and_then(|k| live_remote_by_key.get(k))
                    {
                        new_remote.push(Arc::clone(live_seg));
                    } else {
                        new_remote.push(seg);
                    }
                }
            }
        }

        let before_keys: HashSet<(u64, PathBuf, Option<String>)> = self
            .segments
            .iter()
            .map(|s| (s.zonemap.segment_id, s.path.clone(), s.remote_key.clone()))
            .collect();
        let old_remote_ids: HashSet<u64> = self
            .segments
            .iter()
            .filter(|s| s.remote_key.is_some())
            .map(|s| s.zonemap.segment_id)
            .collect();
        let local_hot: Vec<Arc<ColumnarSegment>> = self
            .segments
            .iter()
            .filter(|s| s.remote_key.is_none())
            .cloned()
            .collect();
        let local_hot_ids: HashSet<u64> = local_hot
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();

        let mut new_remote_ids: HashSet<u64> = HashSet::with_capacity(new_remote.len());
        let mut next_seg_id = self.next_segment_id.max(manifest_next_segment_id);
        let mut remote_max_lsn = self.remote_manifest_max_lsn.max(manifest_flushed_lsn);
        for seg in &new_remote {
            new_remote_ids.insert(seg.zonemap.segment_id);
            next_seg_id = next_seg_id.max(seg.zonemap.segment_id.saturating_add(1));
            remote_max_lsn = remote_max_lsn.max(seg.zonemap.max_lsn);
        }

        let mut catalog_dirty = false;
        for old_id in &old_remote_ids {
            if !new_remote_ids.contains(old_id) && !local_hot_ids.contains(old_id) {
                self.record_catalog_remove(*old_id);
                catalog_dirty = true;
            }
        }
        let mut mounted_new = false;
        for seg in &new_remote {
            if !before_keys.contains(&(seg.zonemap.segment_id, seg.path.clone(), seg.remote_key.clone()))
            {
                mounted_new = true;
                if !local_hot_ids.contains(&seg.zonemap.segment_id) {
                    self.record_catalog_insert(&seg.zonemap);
                    catalog_dirty = true;
                }
            }
        }
        if catalog_dirty && let Some(ref cat) = self.lazy_catalog {
            let _ = cat.sync();
        }

        let mut combined = new_remote;
        combined.extend(local_hot);
        self.segments = combined;
        self.next_segment_id = next_seg_id;
        self.remote_manifest_max_lsn = remote_max_lsn;
        SwapRemoteSegmentsOutcome::Swapped { mounted_new }
    }

    /// Remove stale `.tdv` and `.tdv.staged` sidecars beside `path` when `path` is not already
    /// mounted or pending-cold in this store.
    pub(crate) fn remove_stale_tdv_sidecars(&self, path: &Path) -> Result<()> {
        let is_known_file = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|fname| {
                self.segments
                    .iter()
                    .any(|s| s.path.file_name().and_then(|n| n.to_str()) == Some(fname))
                    || self.pending_cold.iter().any(|(f, _, _)| f == fname)
            });
        if !is_known_file {
            remove_file_ignoring_not_found(&tdv_path_for_segment(path))?;
            remove_file_ignoring_not_found(&staged_tdv_path_for_segment(path))?;
        }
        Ok(())
    }

    /// Re-attach a `.tseg` segment restored from cold storage or `.ttape` archive into active queryable storage!
    pub fn register_restored_segment(&mut self, path: &Path) -> Result<u64> {
        self.remove_stale_tdv_sidecars(path)?;
        let allow_mmap = self.prepare_mmap_slot();
        let mut seg = ColumnarSegment::open_footer_only_with_options(
            path,
            self.key_ring.clone(),
            allow_mmap,
        )?;
        let sid = seg.zonemap.segment_id;
        let existing = self.segments.iter().position(|s| s.zonemap.segment_id == sid);
        // Restoring to the original local path makes is_cold_remote() false
        // before registration. The manifest still names remote_key until commit.
        if existing.is_some_and(|pos| self.segments[pos].remote_key.is_none()) {
            return Ok(sid);
        }
        // Publish neither the segment nor its MANIFEST entry if projection or .tdv persistence fails.
        if let Some(purges) = &self.tape_purges {
            purges.apply(&mut seg)?;
        }
        let seg = Arc::new(seg);
        if let Some(pos) = existing {
            let mut proposed: Vec<_> = self.segments.iter().map(Arc::as_ref).collect();
            proposed[pos] = seg.as_ref();
            self.write_manifest_refs(&proposed, self.next_segment_id, self.flushed_lsn)?;
            seg.drop_guard.clear_retired();
            self.record_catalog_insert(&seg.zonemap);
            self.segments[pos] = seg;
            if let Some(catalog) = &self.lazy_catalog {
                let _ = catalog.sync();
            }
        } else {
            self.append_manifest_segments(std::slice::from_ref(&seg), seg.zonemap.max_lsn)?;
            seg.drop_guard.clear_retired();
        }
        Ok(sid)
    }

    fn commit_manifest(&self) -> Result<()> {
        let refs: Vec<&ColumnarSegment> = self.segments.iter().map(|s| s.as_ref()).collect();
        self.commit_manifest_refs(&refs, self.next_segment_id)
    }

    fn commit_manifest_refs(&self, segments: &[&ColumnarSegment], next_seg_id: u64) -> Result<()> {
        self.write_manifest_refs(segments, next_seg_id, self.flushed_lsn)?;
        if let Some(ref cat) = self.lazy_catalog {
            let _ = cat.sync();
        }
        Ok(())
    }

    fn write_manifest_refs(
        &self,
        segments: &[&ColumnarSegment],
        next_seg_id: u64,
        flushed_lsn: u64,
    ) -> Result<()> {
        #[cfg(test)]
        if take_manifest_write_fail_once() {
            return Err(DbError::Io(std::io::Error::other(
                "injected test failure on MANIFEST write",
            )));
        }
        let mut content = String::new();
        content.push_str(&format!("flushed_lsn={flushed_lsn}\n"));
        content.push_str(&format!("next_seg={next_seg_id}\n"));
        let mut written_cold_keys: HashSet<&str> = HashSet::new();
        for seg in segments {
            if let Some(name) = seg.path.file_name().and_then(|n| n.to_str()) {
                if let Some(ref rkey) = seg.remote_key {
                    written_cold_keys.insert(rkey.as_str());
                    content.push_str(&format!(
                        "cold_seg={name}|{rkey}|{}\n",
                        seg.file_size_bytes
                    ));
                } else {
                    content.push_str(&format!("seg={name}\n"));
                }
            }
        }
        for (fname, rkey, sz) in &self.pending_cold {
            written_cold_keys.insert(rkey.as_str());
            content.push_str(&format!("cold_seg={fname}|{rkey}|{sz}\n"));
        }
        for (fname, rkey, sz) in &self.waiting_erasure_refs {
            if written_cold_keys.insert(rkey.as_str()) {
                content.push_str(&format!("cold_seg={fname}|{rkey}|{sz}\n"));
            }
        }
        // Replaced plaintext remote objects a TDE upgrade has not deleted yet. Earlier releases
        // skip these lines when they read `MANIFEST`.
        for key in &self.pending_remote_deletes {
            content.push_str(&format!("retired_remote_tseg={key}\n"));
        }
        for key in &self.held_remote_deletes {
            content.push_str(&format!("held_remote_tseg={key}\n"));
        }
        let content = append_manifest_checksum(&content);
        let tmp = self.dir.join("MANIFEST.tmp");
        let final_path = self.dir.join("MANIFEST");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &final_path)?;
        // Once `MANIFEST` is atomically renamed on disk it is the authoritative published manifest;
        // best-effort parent directory sync must NEVER cause callers to unlink published segments!
        let _ = crate::storage::kernel_io::sync_dir(&self.dir);
        Ok(())
    }
}

#[cfg(test)]
struct FailManifestWriteOnce {
    fail_on_nth: usize,
    seen: usize,
    fired: bool,
}

#[cfg(test)]
std::thread_local! {
    static FAIL_MANIFEST_WRITE_ONCE: std::cell::RefCell<Option<FailManifestWriteOnce>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn take_manifest_write_fail_once() -> bool {
    FAIL_MANIFEST_WRITE_ONCE.with(|cell| {
        if let Some(ref mut state) = *cell.borrow_mut() {
            state.seen = state.seen.saturating_add(1);
            if !state.fired && state.seen == state.fail_on_nth {
                state.fired = true;
                return true;
            }
        }
        false
    })
}

/// Thread-local test switch that fails the `nth` (1-based) `ColumnarStore::write_manifest_refs`
/// call once, even inside replicated Multi-Raft entries (where `fault_hooks` never fire).
#[cfg(test)]
pub(crate) struct ScopedFailManifestWriteOnce {
    prev: Option<FailManifestWriteOnce>,
}

#[cfg(test)]
impl ScopedFailManifestWriteOnce {
    pub(crate) fn arm(nth: usize) -> Self {
        assert!(nth >= 1, "nth must be 1-based");
        let prev = FAIL_MANIFEST_WRITE_ONCE.with(|cell| {
            cell.borrow_mut().replace(FailManifestWriteOnce {
                fail_on_nth: nth,
                seen: 0,
                fired: false,
            })
        });
        Self { prev }
    }

    pub(crate) fn fired(&self) -> bool {
        FAIL_MANIFEST_WRITE_ONCE.with(|cell| cell.borrow().as_ref().is_some_and(|s| s.fired))
    }
}

#[cfg(test)]
impl Drop for ScopedFailManifestWriteOnce {
    fn drop(&mut self) {
        FAIL_MANIFEST_WRITE_ONCE.with(|cell| {
            *cell.borrow_mut() = self.prev.take();
        });
    }
}

fn sweep_segment_crash_leftovers(dir: &Path, tracked_fnames: &std::collections::HashSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut removed_any = false;
    for ent in entries.flatten() {
        let p = ent.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !p.is_file() {
            continue;
        }
        if fname.ends_with(".tmp") {
            let _ = fs::remove_file(&p);
            removed_any = true;
            continue;
        }
        let base_tseg: Option<String> = if fname.ends_with(".tseg") {
            Some(fname.to_string())
        } else if let Some(stem) = fname.strip_suffix(".tdv") {
            if stem.ends_with(".tseg") {
                Some(stem.to_string())
            } else {
                None
            }
        } else if let Some(stem) = fname.strip_suffix(".tidx") {
            if stem.ends_with(".tseg") {
                Some(stem.to_string())
            } else {
                Some(format!("{stem}.tseg"))
            }
        } else {
            None
        };
        if let Some(ref seg_name) = base_tseg
            && !tracked_fnames.contains(seg_name)
            && !is_active_segment_guard(dir, seg_name)
        {
            let _ = fs::remove_file(&p);
            removed_any = true;
        }
    }
    if removed_any {
        let _ = crate::storage::kernel_io::sync_dir(dir);
    }
}

fn upsert_deferred_user(list: &mut Vec<(String, u64)>, user_id: &str, purge_lsn: u64) -> bool {
    if let Some((_, existing_lsn)) = list.iter_mut().find(|(u, _)| u == user_id) {
        if purge_lsn > *existing_lsn {
            *existing_lsn = purge_lsn;
            return true;
        }
        return false;
    }
    list.push((user_id.to_string(), purge_lsn));
    true
}

fn upsert_deferred_trace(list: &mut Vec<(TraceId, u64)>, tid: TraceId, purge_lsn: u64) -> bool {
    if let Some((_, existing_lsn)) = list.iter_mut().find(|(t, _)| *t == tid) {
        if purge_lsn > *existing_lsn {
            *existing_lsn = purge_lsn;
            return true;
        }
        return false;
    }
    list.push((tid, purge_lsn));
    true
}

fn encode_deferred_gdpr_ledger(users: &[(String, u64)], traces: &[(TraceId, u64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        DEFERRED_GDPR_LEDGER_MAGIC_V2.len() + 8 + users.len() * 32 + traces.len() * 24 + 32,
    );
    out.extend_from_slice(DEFERRED_GDPR_LEDGER_MAGIC_V2);
    out.extend_from_slice(&(users.len() as u32).to_le_bytes());
    for (u, purge_lsn) in users {
        let b = u.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
        out.extend_from_slice(&purge_lsn.to_le_bytes());
    }
    out.extend_from_slice(&(traces.len() as u32).to_le_bytes());
    for (t, purge_lsn) in traces {
        out.extend_from_slice(&t.0);
        out.extend_from_slice(&purge_lsn.to_le_bytes());
    }
    let digest = crate::crypto::blake3::hash(&out);
    out.extend_from_slice(&digest);
    out
}

type DeferredGdprLedgerEntries = (Vec<(String, u64)>, Vec<(TraceId, u64)>);

fn decode_deferred_gdpr_ledger(plain: &[u8]) -> Result<DeferredGdprLedgerEntries> {
    let min_len = DEFERRED_GDPR_LEDGER_MAGIC_V1.len() + 8 + 32;
    if plain.len() < min_len {
        return Err(DbError::Corruption(
            "deferred GDPR purge ledger truncated".into(),
        ));
    }
    let body_len = plain.len() - 32;
    let body = &plain[..body_len];
    let expected_digest = &plain[body_len..];
    let actual_digest = crate::crypto::blake3::hash(body);
    if actual_digest.as_slice() != expected_digest {
        return Err(DbError::Corruption(
            "deferred GDPR purge ledger BLAKE3 checksum mismatch".into(),
        ));
    }
    let has_lsn = if &body[..8] == DEFERRED_GDPR_LEDGER_MAGIC_V2 {
        true
    } else if &body[..8] == DEFERRED_GDPR_LEDGER_MAGIC_V1 {
        false
    } else {
        return Err(DbError::Corruption(
            "deferred GDPR purge ledger bad magic header".into(),
        ));
    };
    let mut pos = 8usize;
    let user_count = read_u32_le(body, &mut pos)? as usize;
    let mut users: Vec<(String, u64)> = Vec::with_capacity(user_count.min(4096));
    for _ in 0..user_count {
        let ulen = read_u32_le(body, &mut pos)? as usize;
        let end = pos
            .checked_add(ulen)
            .ok_or_else(|| DbError::Corruption("deferred GDPR ledger user len overflow".into()))?;
        if end > body.len() {
            return Err(DbError::Corruption(
                "deferred GDPR ledger truncated user entry".into(),
            ));
        }
        let uid = std::str::from_utf8(&body[pos..end])
            .map_err(|e| DbError::Corruption(format!("deferred GDPR ledger invalid utf8: {e}")))?;
        pos = end;
        let purge_lsn = if has_lsn {
            read_u64_le(body, &mut pos)?
        } else {
            u64::MAX
        };
        if !uid.is_empty() {
            upsert_deferred_user(&mut users, uid, purge_lsn);
        }
    }
    let trace_count = read_u32_le(body, &mut pos)? as usize;
    let mut traces: Vec<(TraceId, u64)> = Vec::with_capacity(trace_count.min(4096));
    for _ in 0..trace_count {
        let end = pos
            .checked_add(16)
            .ok_or_else(|| DbError::Corruption("deferred GDPR ledger trace len overflow".into()))?;
        if end > body.len() {
            return Err(DbError::Corruption(
                "deferred GDPR ledger truncated trace entry".into(),
            ));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&body[pos..end]);
        pos = end;
        let purge_lsn = if has_lsn {
            read_u64_le(body, &mut pos)?
        } else {
            u64::MAX
        };
        upsert_deferred_trace(&mut traces, TraceId(arr), purge_lsn);
    }
    if pos != body.len() {
        return Err(DbError::Corruption(
            "deferred GDPR ledger trailing unexpected bytes".into(),
        ));
    }
    Ok((users, traces))
}

fn load_deferred_gdpr_ledger(
    dir: &Path,
    key_ring: Option<&KeyRing>,
) -> Result<(DeferredGdprLedgerEntries, bool)> {
    let path = dir.join(DEFERRED_GDPR_LEDGER_FILE);
    if !path.exists() {
        return Ok(((Vec::new(), Vec::new()), false));
    }
    let raw = fs::read(&path)?;
    let active_kr = key_ring.filter(|kr| kr.has_master_key());
    if crate::crypto::aead::is_aead_envelope(&raw) {
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(
                "deferred GDPR purge ledger is AEAD-encrypted but no encryption key_ring was configured"
                    .into(),
            )
        })?;
        let mut plain = kr.decrypt(DEFERRED_GDPR_LEDGER_AAD, &raw)?;
        let parsed = decode_deferred_gdpr_ledger(&plain);
        crate::crypto::aead::zeroize_bytes(&mut plain);
        let entries = parsed?;
        Ok((entries, true))
    } else if active_kr.is_some() {
        Err(DbError::Corruption(
            "plaintext deferred GDPR purge ledger rejected while at-rest encryption is configured (downgrade protection)"
                .into(),
        ))
    } else {
        let entries = decode_deferred_gdpr_ledger(&raw)?;
        Ok((entries, false))
    }
}

fn remove_file_ignoring_not_found(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Compute a fast incarnation fingerprint `(file_len, blake3)` for a local `.tseg` file
/// covering its exact length and full contents (or first + last 64 KiB for large files,
/// which always includes the segment header, zonemap, section table, and trailing CRC32C).
pub(crate) fn segment_incarnation_fingerprint(seg_path: &Path) -> Result<Option<(u64, [u8; 32])>> {
    const EDGE_BYTES: usize = 64 * 1024;
    let mut f = match File::open(seg_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let len = f.metadata()?.len();
    let mut hasher = crate::crypto::blake3::Blake3Hasher::new();
    hasher.update(&len.to_le_bytes());
    if len <= (EDGE_BYTES as u64) * 2 {
        let mut buf = Vec::with_capacity(len as usize);
        f.read_to_end(&mut buf)?;
        hasher.update(&buf);
    } else {
        let mut head = vec![0u8; EDGE_BYTES];
        f.read_exact(&mut head)?;
        hasher.update(&head);
        f.seek(SeekFrom::End(-(EDGE_BYTES as i64)))?;
        let mut tail = vec![0u8; EDGE_BYTES];
        f.read_exact(&mut tail)?;
        hasher.update(&tail);
    }
    Ok(Some((len, hasher.finalize())))
}

/// Promote or union an incarnation-bound `.tdv.staged` wrapper onto `<seg>.tdv` (pure `TDV1`).
/// If `.tdv.staged` belongs to a prior incarnation of `seg_path` (fingerprint mismatch),
/// unlink the stale staged file without applying it to `final_tdv`.
fn promote_or_union_staged_tdv(
    seg_path: &Path,
    staged_path: &Path,
    final_tdv: &Path,
) -> Result<bool> {
    let Some((staged, expected_len, expected_fp)) =
        DeletionVector::load_staged_optional(staged_path)?
    else {
        return Ok(false);
    };
    if segment_incarnation_fingerprint(seg_path)? != Some((expected_len, expected_fp)) {
        // Stale `.tdv.staged` from an earlier incarnation of this segment ID (e.g. rollback
        // across versions before ID reuse): discard without touching the live segment.
        remove_file_ignoring_not_found(staged_path)?;
        return Ok(true);
    }
    match DeletionVector::load_optional(final_tdv)? {
        None => {
            staged.save_atomic(final_tdv)?;
            remove_file_ignoring_not_found(staged_path)?;
        }
        Some(mut existing) => {
            if existing.seg_id != 0 && staged.seg_id != 0 && existing.seg_id != staged.seg_id {
                return Err(DbError::Corruption(format!(
                    "TDV1 seg_id mismatch merging {:?} into {:?}: staged {}, existing {}",
                    staged_path, final_tdv, staged.seg_id, existing.seg_id
                )));
            }
            if existing.seg_id == 0 {
                existing.seg_id = staged.seg_id;
            }
            existing.union_with(&staged);
            existing.revision = existing.revision.max(staged.revision).saturating_add(1);
            existing.bitmap.run_optimize();
            existing.save_atomic(final_tdv)?;
            remove_file_ignoring_not_found(staged_path)?;
        }
    }
    Ok(true)
}

fn load_segment_deletion_vec(
    seg_path: &Path,
    expected_seg_id: u64,
) -> Result<Option<Arc<DeletionVector>>> {
    let tdv_path = tdv_path_for_segment(seg_path);
    let staged_path = staged_tdv_path_for_segment(seg_path);
    // Read `.tdv.staged` FIRST, then `.tdv` SECOND so a concurrent promotion
    // (write `.tdv` -> unlink `.tdv.staged`) can never fall between the two reads.
    let staged_opt = match DeletionVector::load_staged_optional(&staged_path)? {
        Some((dv, expected_len, expected_fp)) => {
            if segment_incarnation_fingerprint(seg_path)? == Some((expected_len, expected_fp)) {
                Some(dv)
            } else {
                None
            }
        }
        None => None,
    };
    let main_opt = DeletionVector::load_optional(&tdv_path)?;
    let check_seg_id = |dv: &DeletionVector| -> Result<()> {
        if dv.seg_id != 0 && dv.seg_id != expected_seg_id {
            return Err(DbError::Corruption(format!(
                "TDV1 seg_id mismatch for {:?}: file has {}, expected {}",
                seg_path, dv.seg_id, expected_seg_id
            )));
        }
        Ok(())
    };
    if let Some(ref dv) = main_opt {
        check_seg_id(dv)?;
    }
    if let Some(ref dv) = staged_opt {
        check_seg_id(dv)?;
    }
    let loaded = match (main_opt, staged_opt) {
        (Some(mut main_dv), Some(staged_dv)) => {
            main_dv.union_with(&staged_dv);
            main_dv.revision = main_dv.revision.max(staged_dv.revision);
            Some(main_dv)
        }
        (Some(main_dv), None) => Some(main_dv),
        (None, Some(staged_dv)) => Some(staged_dv),
        (None, None) => None,
    };
    match loaded {
        Some(dv) if !dv.is_empty() => Ok(Some(Arc::new(dv))),
        _ => Ok(None),
    }
}

fn load_segment_fst_index(
    seg_path: &Path,
    expected_seg_id: u64,
    expected_row_count: u32,
    verify_full_crc: bool,
    key_ring: Option<&KeyRing>,
) -> Result<Option<Arc<SegmentFstIndex>>> {
    let tidx_path = tidx_path_for_segment(seg_path);
    match SegmentFstIndex::open_optional_with_keyring(&tidx_path, verify_full_crc, key_ring)? {
        Some(idx) => {
            if idx.seg_id() != expected_seg_id || idx.row_count() != expected_row_count {
                return Err(DbError::Corruption(format!(
                    "TIX1 metadata mismatch for {:?}: file has (seg_id={}, row_count={}), expected ({}, {})",
                    seg_path,
                    idx.seg_id(),
                    idx.row_count(),
                    expected_seg_id,
                    expected_row_count
                )));
            }
            Ok(Some(Arc::new(idx)))
        }
        None => Ok(None),
    }
}

fn load_remote_segment_fst_index(
    tidx_key: String,
    store: Arc<dyn ObjectStore>,
    expected_seg_id: u64,
    expected_row_count: u32,
    key_ring: Option<&KeyRing>,
) -> Result<Option<Arc<SegmentFstIndex>>> {
    match SegmentFstIndex::open_remote_optional_with_keyring(tidx_key.clone(), store, key_ring)? {
        Some(idx) => {
            if idx.seg_id() != expected_seg_id || idx.row_count() != expected_row_count {
                return Err(DbError::Corruption(format!(
                    "remote TIX1 metadata mismatch for '{tidx_key}': file has (seg_id={}, row_count={}), expected ({}, {})",
                    idx.seg_id(),
                    idx.row_count(),
                    expected_seg_id,
                    expected_row_count
                )));
            }
            Ok(Some(Arc::new(idx)))
        }
        None => Ok(None),
    }
}

/// Object key for a cold segment re-encrypted as `stage_name`: the old key's prefix followed by
/// the new segment file name, so the plaintext object is never overwritten.
fn reencrypted_remote_segment_key(old_key: &str, stage_name: &str) -> String {
    match old_key.rsplit_once('/') {
        Some((prefix, _)) => format!("{prefix}/{stage_name}"),
        None => stage_name.to_string(),
    }
}

/// Delete a replaced remote segment object and its `.tidx` sidecar. Returns `true` only when
/// both deletes succeeded; deleting an object that is already gone succeeds.
fn delete_remote_segment_object(store: &dyn ObjectStore, key: &str) -> bool {
    let seg_deleted = store.delete(key).is_ok();
    let tidx_deleted = store.delete(&tidx_key_for_segment_key(key)).is_ok();
    seg_deleted && tidx_deleted
}

pub(crate) fn infer_seg_id_from_path(path: &Path) -> Option<u64> {
    let fname = path.file_name()?.to_str()?;
    let inner = fname.strip_prefix("seg_")?.strip_suffix(".tseg")?;
    inner.split('_').next()?.parse::<u64>().ok()
}

fn max_seg_id_on_disk(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut max_id = 0u64;
    for entry in rd.flatten() {
        if let Some(id) = infer_seg_id_from_path(&entry.path()) {
            max_id = max_id.max(id);
        }
    }
    max_id
}

const SECTION_CRCS_MAGIC: &[u8; 4] = b"SCRC";

#[cfg(test)]
pub(crate) fn rewrite_segment_as_rows_only_for_test(path: &Path) -> Result<()> {
    let base_seg = ColumnarSegment::open(path)?;
    let spans = base_seg.read_all_spans()?;
    let mut rows_raw = Vec::new();
    varint::encode_u64(spans.len() as u64, &mut rows_raw);
    for sp in &spans {
        let sp_enc = sp.encode_bin();
        varint::encode_u64(sp_enc.len() as u64, &mut rows_raw);
        rows_raw.extend_from_slice(&sp_enc);
    }
    let sections: Vec<(String, Vec<u8>)> = vec![
        ("zonemap".into(), lz4::compress(&base_seg.zonemap.encode())),
        ("rows".into(), lz4::compress(&rows_raw)),
    ];
    let mut file_buf = Vec::new();
    file_buf.extend_from_slice(SEG_MAGIC);
    file_buf.extend_from_slice(&SEG_VERSION.to_le_bytes());
    let mut section_offsets = BTreeMap::new();
    let mut section_crcs = BTreeMap::new();
    for (name, bytes) in sections {
        let sec_crc = crc32c(&bytes);
        let offset = file_buf.len() as u64;
        let len = bytes.len() as u32;
        file_buf.extend_from_slice(&bytes);
        section_offsets.insert(name.clone(), (offset, len));
        section_crcs.insert(name, sec_crc);
    }
    let raw_scrc = encode_section_crcs(&section_crcs);
    let sc_off = file_buf.len() as u64;
    let sc_len = raw_scrc.len() as u32;
    file_buf.extend_from_slice(&raw_scrc);
    section_offsets.insert("section_crcs".into(), (sc_off, sc_len));

    let footer_offset = file_buf.len() as u64;
    varint::encode_u64(section_offsets.len() as u64, &mut file_buf);
    for (name, (off, len)) in &section_offsets {
        varint::encode_u64(name.len() as u64, &mut file_buf);
        file_buf.extend_from_slice(name.as_bytes());
        file_buf.extend_from_slice(&off.to_le_bytes());
        file_buf.extend_from_slice(&len.to_le_bytes());
    }
    let footer_len = (file_buf.len() as u64 - footer_offset) as u32;
    file_buf.extend_from_slice(&footer_offset.to_le_bytes());
    file_buf.extend_from_slice(&footer_len.to_le_bytes());
    let crc = crc32c(&file_buf);
    file_buf.extend_from_slice(&crc.to_le_bytes());
    file_buf.extend_from_slice(SEG_MAGIC);
    drop(base_seg);
    fs::write(path, &file_buf)?;
    Ok(())
}

fn encode_section_crcs(crcs: &BTreeMap<String, u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + crcs.len() * 24);
    out.extend_from_slice(SECTION_CRCS_MAGIC);
    out.extend_from_slice(&(crcs.len() as u32).to_le_bytes());
    for (name, &crc) in crcs {
        let nb = name.as_bytes();
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(&crc.to_le_bytes());
    }
    let self_crc = crc32c(&out);
    out.extend_from_slice(&self_crc.to_le_bytes());
    out
}

/// A directory can be absent in a legacy file, but a present directory
/// must match the footer exactly. Its own CRC is stored inside the directory.
fn decode_checked_section_crcs(
    raw: &[u8],
    offsets: &BTreeMap<String, (u64, u32)>,
) -> Result<BTreeMap<String, u32>> {
    let crcs = decode_section_crcs(raw)?;
    for name in offsets.keys() {
        if name != "section_crcs" && !crcs.contains_key(name) {
            return Err(DbError::Corruption(format!(
                "missing CRC32C for .tseg section '{name}'"
            )));
        }
    }
    if crcs.len() + 1 != offsets.len() {
        return Err(DbError::Corruption(
            "unexpected .tseg section checksum entry".into(),
        ));
    }
    Ok(crcs)
}

fn decode_section_crcs(raw: &[u8]) -> Result<BTreeMap<String, u32>> {
    if raw.len() < 12 || &raw[0..4] != SECTION_CRCS_MAGIC {
        return Err(DbError::Corruption(
            "invalid or truncated .tseg section_crcs header".into(),
        ));
    }
    let stored_self = le_u32(&raw[raw.len() - 4..])?;
    let computed_self = crc32c(&raw[..raw.len() - 4]);
    if stored_self != computed_self {
        return Err(DbError::Corruption(format!(
            "CRC32C mismatch in .tseg section_crcs table: expected {stored_self:#010x}, got {computed_self:#010x}"
        )));
    }
    let payload = &raw[..raw.len() - 4];
    let count = le_u32(&payload[4..8])? as usize;
    if count > 8192 {
        return Err(DbError::Corruption(
            "excessive section_crcs entry count in .tseg".into(),
        ));
    }
    let mut pos = 8usize;
    let mut out = BTreeMap::new();
    for _ in 0..count {
        if pos + 2 > payload.len() {
            return Err(DbError::Corruption("truncated section_crcs name length".into()));
        }
        let nlen = le_u16(&payload[pos..pos + 2])? as usize;
        pos += 2;
        if pos + nlen + 4 > payload.len() {
            return Err(DbError::Corruption("truncated section_crcs entry".into()));
        }
        let name = std::str::from_utf8(&payload[pos..pos + nlen])
            .map_err(|_| DbError::Corruption("non-UTF8 name in section_crcs".into()))?
            .to_string();
        pos += nlen;
        let crc = le_u32(&payload[pos..pos + 4])?;
        pos += 4;
        if out.insert(name, crc).is_some() {
            return Err(DbError::Corruption(
                "duplicate .tseg section checksum".into(),
            ));
        }
    }
    if pos != payload.len() {
        return Err(DbError::Corruption(
            "trailing bytes in .tseg section_crcs table".into(),
        ));
    }
    Ok(out)
}

#[inline]
fn verify_section_crc_in_map(
    section_crcs: &BTreeMap<String, u32>,
    path: &Path,
    name: &str,
    raw: &[u8],
) -> Result<()> {
    if section_crcs.is_empty() {
        return Ok(());
    }
    let Some(&expected) = section_crcs.get(name) else {
        return Err(DbError::Corruption(format!(
            "missing CRC32C entry for .tseg section '{name}' in {:?}",
            path
        )));
    };
    let got = crc32c(raw);
    if got != expected {
        return Err(DbError::Corruption(format!(
            "CRC32C mismatch in .tseg section '{name}' of {:?}: expected {expected:#010x}, got {got:#010x}",
            path
        )));
    }
    Ok(())
}

fn verify_whole_file_crc_streaming(
    f: &mut (impl Read + Seek),
    file_len: u64,
    stored_crc: u32,
    path: &Path,
) -> Result<()> {
    let mut remaining = file_len.saturating_sub(8);
    f.seek(SeekFrom::Start(0))?;
    let mut buf = [0u8; 65_536];
    let mut crc = 0u32;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        f.read_exact(&mut buf[..to_read])?;
        crc = crate::crypto::crc32c::crc32c_append(crc, &buf[..to_read]);
        remaining -= to_read as u64;
    }
    check_file_crc(crc, stored_crc, path)
}

fn verify_remote_file_crc(
    store: &dyn ObjectStore,
    key: &str,
    file_len: u64,
    expected: u32,
) -> Result<()> {
    const CHUNK: u64 = 1024 * 1024;
    let end = file_len - 8;
    let mut offset = 0;
    let mut crc = 0;
    while offset < end {
        let size = CHUNK.min(end - offset);
        let chunk = store.get_range(key, offset, offset + size - 1)?;
        if chunk.len() as u64 != size {
            return Err(DbError::Corruption(format!(
                "short legacy .tseg CRC read for '{key}'"
            )));
        }
        crc = crate::crypto::crc32c::crc32c_append(crc, &chunk);
        offset += size;
    }
    check_file_crc(crc, expected, Path::new(key))
}

fn check_file_crc(crc: u32, stored_crc: u32, path: &Path) -> Result<()> {
    if crc != stored_crc {
        return Err(DbError::Corruption(format!(
            "CRC32C mismatch in legacy .tseg {:?}: expected {stored_crc:#010x}, got {crc:#010x}",
            path
        )));
    }
    Ok(())
}

fn maybe_decrypt_section(
    path: &Path,
    known_seg_id: Option<u64>,
    name: &str,
    raw: &[u8],
    key_ring: Option<&KeyRing>,
) -> Result<Vec<u8>> {
    if crate::crypto::aead::is_aead_envelope(raw) {
        let kr = key_ring.ok_or_else(|| {
            DbError::Corruption(format!(
                ".tseg section '{name}' is AEAD-encrypted but no encryption key_ring was configured"
            ))
        })?;
        let seg_id = known_seg_id
            .or_else(|| infer_seg_id_from_path(path))
            .ok_or_else(|| DbError::Corruption("cannot determine segment_id for AEAD AAD".into()))?;
        let aad = format!("tseg:{seg_id}:{name}");
        kr.decrypt(aad.as_bytes(), raw)
    } else if key_ring.is_some() {
        Err(DbError::Corruption(format!(
            "plaintext .tseg section '{name}' rejected while at-rest encryption is configured (downgrade protection)"
        )))
    } else {
        Ok(raw.to_vec())
    }
}

fn read_8(data: &[u8], pos: &mut usize) -> Result<[u8; 8]> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| DbError::Corruption("offset overflow reading 8 bytes".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF reading 8 bytes".into()));
    }
    let arr: [u8; 8] = data[*pos..end].try_into().map_err(|_| DbError::Corruption("truncated u64 field in .tseg".into()))?;
    *pos = end;
    Ok(arr)
}

fn read_u64_le(data: &[u8], pos: &mut usize) -> Result<u64> {
    Ok(u64::from_le_bytes(read_8(data, pos)?))
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Result<u32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| DbError::Corruption("offset overflow reading u32".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("unexpected EOF reading u32".into()));
    }
    let v = le_u32(&data[*pos..end])?;
    *pos = end;
    Ok(v)
}

fn write_bytes(b: &[u8], out: &mut Vec<u8>) {
    varint::encode_u64(b.len() as u64, out);
    out.extend_from_slice(b);
}

fn read_bytes(data: &[u8], pos: &mut usize) -> Result<Vec<u8>> {
    let len_u64 = varint::decode_u64(data, pos)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| DbError::Corruption("byte length overflow in zonemap".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Corruption("byte offset overflow in zonemap".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("truncated bytes in zonemap".into()));
    }
    let v = data[*pos..end].to_vec();
    *pos = end;
    Ok(v)
}

fn write_string_set(set: &BTreeSet<String>, out: &mut Vec<u8>) {
    varint::encode_u64(set.len() as u64, out);
    for s in set {
        write_bytes(s.as_bytes(), out);
    }
}

fn read_string_set(data: &[u8], pos: &mut usize) -> Result<BTreeSet<String>> {
    let len_u64 = varint::decode_u64(data, pos)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| DbError::Corruption("string set length overflow".into()))?;
    if len > data.len().saturating_sub(*pos) {
        return Err(DbError::Corruption("truncated string set in zonemap".into()));
    }
    let mut set = BTreeSet::new();
    for _ in 0..len {
        let b = read_bytes(data, pos)?;
        set.insert(String::from_utf8(b).map_err(|e| DbError::Corruption(e.to_string()))?);
    }
    Ok(set)
}

fn write_u8_set(set: &BTreeSet<u8>, out: &mut Vec<u8>) {
    varint::encode_u64(set.len() as u64, out);
    for &b in set {
        out.push(b);
    }
}

fn read_u8_set(data: &[u8], pos: &mut usize) -> Result<BTreeSet<u8>> {
    let len_u64 = varint::decode_u64(data, pos)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| DbError::Corruption("u8 set length overflow".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| DbError::Corruption("u8 set offset overflow".into()))?;
    if end > data.len() {
        return Err(DbError::Corruption("truncated u8 set".into()));
    }
    let mut set = BTreeSet::new();
    for &b in &data[*pos..end] {
        set.insert(b);
    }
    *pos = end;
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::json::JsonValue;
    use crate::model::span::{Span, SpanKind, SpanStatus};
    use crate::storage::object_store::LocalFsObjectStore;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStore {
        inner: LocalFsObjectStore,
        range_gets: AtomicUsize,
    }

    impl CountingStore {
        fn new(dir: &Path) -> Self {
            Self {
                inner: LocalFsObjectStore::new(dir).unwrap(),
                range_gets: AtomicUsize::new(0),
            }
        }
        fn range_gets(&self) -> usize {
            self.range_gets.load(Ordering::Relaxed)
        }
        fn reset(&self) {
            self.range_gets.store(0, Ordering::Relaxed);
        }
    }

    impl ObjectStore for CountingStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.range_gets.fetch_add(1, Ordering::Relaxed);
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    fn mk_span(tid: TraceId, i: u64, proj: Option<JsonValue>) -> Span {
        let mut s = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            parent_span_id: Some(SpanId::new_random()),
            name: format!("op_{}", i % 4),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000 + i * 1_000,
            end_ns: 1_700_000_000_000_000_000 + i * 1_000 + 5_000_000,
            cost_usd: 0.01 * ((i % 10) as f64),
            input_tokens: 100 + i,
            output_tokens: 50 + i,
            user_id: format!("u_{}", i % 5),
            session_id: format!("sess_{}", i % 3),
            ..Span::default()
        };
        if let Some(pv) = proj {
            s.attributes.insert("project_id".into(), pv);
        }
        s
    }

    #[test]
    fn replay_recovers_integer_users_from_an_unmarked_segment() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("unmarked_users_{}", SpanId::new_random().to_hex()));
        let mut victim = mk_span(TraceId::new_random(), 1, None);
        victim.user_id.clear();
        victim.attributes.insert("user.id".into(), JsonValue::Int(42));
        let mut other = mk_span(TraceId::new_random(), 2, None);
        other.attributes.insert("user.id".into(), JsonValue::Int(42));
        let mut store = ColumnarStore::open(&dir)?;
        let seg = store.flush_spans(&[victim, other], 1, 2)?;
        // Repack the file with the original public zonemap encoding (no segment-only tags).
        let path = seg.path.clone();
        let old_zm = lz4::compress(&seg.zonemap.encode());
        let original = fs::read(&path)?;
        // Keep the independent checksum directory consistent with the
        // legacy payload. The footer CRC alone does not cover section reads.
        let (offset, length) = seg.footer.section_offsets["section_crcs"];
        let start = offset as usize;
        let mut crcs = decode_section_crcs(&original[start..start + length as usize])?;
        assert!(crcs.insert("zonemap".into(), crc32c(&old_zm)).is_some());
        let old_crcs = encode_section_crcs(&crcs);
        let mut file = original[..8].to_vec();
        let mut footer = Vec::new();
        varint::encode_u64(seg.footer.section_offsets.len() as u64, &mut footer);
        for (name, &(offset, len)) in &seg.footer.section_offsets {
            let start = offset as usize;
            let section = if name == "zonemap" {
                old_zm.as_slice()
            } else if name == "section_crcs" {
                old_crcs.as_slice()
            } else {
                &original[start..start + len as usize]
            };
            write_bytes(name.as_bytes(), &mut footer);
            footer.extend_from_slice(&(file.len() as u64).to_le_bytes());
            footer.extend_from_slice(&(section.len() as u32).to_le_bytes());
            file.extend_from_slice(section);
        }
        let footer_offset = file.len() as u64;
        file.extend_from_slice(&footer);
        file.extend_from_slice(&footer_offset.to_le_bytes());
        file.extend_from_slice(&(footer.len() as u32).to_le_bytes());
        let crc = crc32c(&file);
        file.extend_from_slice(&crc.to_le_bytes());
        file.extend_from_slice(SEG_MAGIC);
        drop(store);
        fs::write(path, file)?;
        let mut store = ColumnarStore::open(&dir)?;
        assert_eq!(store.purge_user_during_replay_at_lsn("42", 3)?.1, 1);
        assert_eq!(store.segments[0].read_all_spans()?[0].user_id, "u_2");
        drop(store);
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    /// open-time replay of a delete verifies every legacy segment whose whole-file
    /// CRC32C is still pending. A damaged zonemap that still decodes (empty user and trace
    /// Blooms) must fail the check with an error that names the file, instead of letting the
    /// replayed delete skip the segment. The intact legacy file is the control.
    #[test]
    fn pending_legacy_segments_are_verified_before_replay() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "tra80_pending_legacy_{}",
            SpanId::new_random().to_hex()
        ));
        let spans: Vec<Span> = (0..512u64)
            .map(|i| mk_span(TraceId::new_random(), i, None))
            .collect();
        let mut store = ColumnarStore::open(&dir)?;
        let seg = store.flush_spans(&spans, 1, spans.len() as u64)?;
        let path = seg.path.clone();
        let offsets = seg.footer.section_offsets.clone();
        drop(store);
        assert!(offsets.contains_key("section_crcs"));
        let original = fs::read(&path)?;

        // Rebuild the file without its `section_crcs` directory, as written before it existed.
        // `zonemap` replaces the zonemap section when given. The caller appends the CRC32C.
        let legacy_body = |zonemap: Option<&[u8]>| -> Vec<u8> {
            let mut file = original[..8].to_vec();
            let mut footer = Vec::new();
            let kept: Vec<(&String, &(u64, u32))> = offsets
                .iter()
                .filter(|(name, _)| name.as_str() != "section_crcs")
                .collect();
            varint::encode_u64(kept.len() as u64, &mut footer);
            for (name, &(offset, len)) in kept {
                let start = offset as usize;
                let section = match zonemap {
                    Some(zm) if name.as_str() == "zonemap" => zm,
                    _ => &original[start..start + len as usize],
                };
                write_bytes(name.as_bytes(), &mut footer);
                footer.extend_from_slice(&(file.len() as u64).to_le_bytes());
                footer.extend_from_slice(&(section.len() as u32).to_le_bytes());
                file.extend_from_slice(section);
            }
            let footer_offset = file.len() as u64;
            file.extend_from_slice(&footer);
            file.extend_from_slice(&footer_offset.to_le_bytes());
            file.extend_from_slice(&(footer.len() as u32).to_le_bytes());
            file
        };

        let (zm_offset, zm_len) = offsets["zonemap"];
        let zm_start = zm_offset as usize;
        let raw_zonemap = lz4::decompress(&original[zm_start..zm_start + zm_len as usize])?;
        let mut damaged_zonemap = SegmentZoneMap::decode(&raw_zonemap)?;
        damaged_zonemap.user_bloom = BloomFilter::with_capacity(512, 10);
        damaged_zonemap.trace_bloom = BloomFilter::with_capacity(512, 10);
        let damaged_section = lz4::compress(&damaged_zonemap.encode());

        let mut legacy = legacy_body(None);
        let crc = crc32c(&legacy);
        legacy.extend_from_slice(&crc.to_le_bytes());
        legacy.extend_from_slice(SEG_MAGIC);
        // The damaged copy keeps the intact file's CRC32C, so only that checksum shows the edit.
        let mut damaged = legacy_body(Some(damaged_section.as_slice()));
        damaged.extend_from_slice(&crc.to_le_bytes());
        damaged.extend_from_slice(SEG_MAGIC);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("segment file name")
            .to_string();

        fs::write(&path, &damaged)?;
        {
            let store = ColumnarStore::open(&dir)?;
            assert_eq!(store.segments.len(), 1);
            assert!(store.segments[0].legacy_crc_pending());
            let msg = store
                .verify_pending_legacy_segments_before_replay()
                .expect_err("a damaged legacy segment must fail the check")
                .to_string();
            assert!(msg.contains("CRC32C mismatch"), "{msg}");
            assert!(msg.contains(&file_name), "{msg}");
            // A failed check stays pending, so a retry fails again.
            assert!(store.segments[0].legacy_crc_pending());
            assert!(store.verify_pending_legacy_segments_before_replay().is_err());
        }

        // Control: the intact legacy file passes and its pending CRC is cleared.
        fs::write(&path, &legacy)?;
        {
            let store = ColumnarStore::open(&dir)?;
            assert_eq!(store.segments.len(), 1);
            assert!(store.segments[0].legacy_crc_pending());
            store.verify_pending_legacy_segments_before_replay()?;
            assert!(!store.segments[0].legacy_crc_pending());
        }
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn test_tra81_upper_flag_covers_offloaded_text_and_distrusts_legacy_tag9() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_col_upper_flag_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let tid = TraceId::new_random();

        // ASCII-only inline text attests upper-fold safety.
        let plain = ColumnarSegment::write(&dir, 8101, 1, 1, &[mk_span(tid, 1, None)]).unwrap();
        assert!(!plain.zonemap.has_upper_case_expansion);

        // Ingest clears `output_text` once it is interned in Merkle storage. Without a Merkle
        // handle the writer cannot check that text, so the flag must fail closed, with and
        // without a `.tidx` (a later `rebuild-fst` would index the offloaded text).
        let mut offloaded = mk_span(tid, 2, None);
        offloaded.output_text.clear();
        offloaded.output_blob_ref = Some(crate::model::ids::Hash256::of(b"Stra\xc3\x9fe"));
        let with_tidx =
            ColumnarSegment::write(&dir, 8102, 2, 2, std::slice::from_ref(&offloaded)).unwrap();
        assert!(with_tidx.has_fst_index());
        assert!(with_tidx.zonemap.has_upper_case_expansion);
        let without_tidx =
            ColumnarSegment::write_without_fst(&dir, 8103, 3, 3, std::slice::from_ref(&offloaded))
                .unwrap();
        assert!(!without_tidx.has_fst_index());
        assert!(without_tidx.zonemap.has_upper_case_expansion);

        // Inline expansion text still sets the flag.
        let mut inline = mk_span(tid, 3, None);
        inline.output_text = "Großhandel".into();
        let inline_seg = ColumnarSegment::write(&dir, 8104, 4, 4, &[inline]).unwrap();
        assert!(inline_seg.zonemap.has_upper_case_expansion);

        // Round trip keeps `false`; a 1-byte tag 9 (inline-only flag) decodes as `true`.
        let enc = plain.zonemap.encode();
        assert!(!SegmentZoneMap::decode(&enc).unwrap().has_upper_case_expansion);
        let tag9 = [9u8, 2, 0, UPPER_FLAG_COVERS_OFFLOADED];
        let at = enc
            .windows(tag9.len())
            .rposition(|w| w == &tag9[..])
            .expect("2-byte tag 9 payload");
        let mut legacy = enc[..at].to_vec();
        legacy.extend_from_slice(&[9u8, 1, 0]);
        legacy.extend_from_slice(&enc[at + tag9.len()..]);
        assert!(SegmentZoneMap::decode(&legacy).unwrap().has_upper_case_expansion);

        drop((plain, with_tidx, without_tidx, inline_seg));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_coalesced_remote_projected_columns_single_get_and_aead_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_col_coalesce_{}",
            SpanId::new_random().to_hex()
        ));
        let obj_dir = dir.join("obj");
        let seg_dir = dir.join("segs");
        fs::create_dir_all(&seg_dir).unwrap();

        let tid = TraceId::new_random();
        let spans: Vec<Span> = (0..64u64)
            .map(|i| mk_span(tid, i, Some(JsonValue::String("proj_alpha".into()))))
            .collect();

        // 1. Plaintext segment + remote coalesced read of 5 core columns in 1 single GET!
        let local_seg = ColumnarSegment::write(&seg_dir, 7001, 1, 64, &spans).unwrap();
        let raw_bytes = fs::read(&local_seg.path).unwrap();
        let store = Arc::new(CountingStore::new(&obj_dir));
        let store_dyn: Arc<dyn ObjectStore> = store.clone();
        store_dyn.put("segs/seg_7001.tseg", &raw_bytes).unwrap();

        let placeholder = dir.join("cold_placeholder_7001.tseg");
        let remote_seg = ColumnarSegment::open_remote_with_keyring(
            placeholder,
            "segs/seg_7001.tseg".into(),
            raw_bytes.len() as u64,
            store_dyn.clone(),
            None,
        )
        .unwrap();
        assert!(remote_seg.is_remote());

        store.reset();
        let mut mask = ColMask::default();
        mask.add(ColMask::TRACE_ID);
        mask.add(ColMask::SPAN_ID);
        mask.add(ColMask::PARENT_SPAN_ID);
        mask.add(ColMask::KIND);
        mask.add(ColMask::DURATION_NS);
        let proj = remote_seg.read_projected_columns(mask).unwrap();
        assert_eq!(proj.row_count, 64);
        assert_eq!(proj.trace_ids.as_ref().unwrap().len(), 64);
        assert_eq!(proj.span_ids.as_ref().unwrap().len(), 64);
        assert_eq!(proj.parent_span_ids.as_ref().unwrap().len(), 64);
        assert_eq!(proj.kinds.as_ref().unwrap().len(), 64);
        assert_eq!(proj.duration_ns.as_ref().unwrap().len(), 64);
        assert_eq!(
            store.range_gets(),
            1,
            "5 core columns must coalesce into 1 remote GET, got {}",
            store.range_gets()
        );

        // 2. Empty project_id must NEVER be false-pruned by `exact_projects`!
        let mut mixed_spans = spans.clone();
        mixed_spans.push(mk_span(tid, 999, Some(JsonValue::String(String::new()))));
        let mixed_seg = ColumnarSegment::write(&seg_dir, 7002, 1, 65, &mixed_spans).unwrap();
        assert!(mixed_seg.zonemap.exact_projects.is_some());
        assert!(mixed_seg.zonemap.may_match_project("proj_alpha"));
        assert!(!mixed_seg.zonemap.may_match_project("proj_nonexistent"));
        assert!(
            mixed_seg.zonemap.may_match_project(""),
            "may_match_project(\"\") must never false-prune empty project_id!"
        );

        // 3. KMS AEAD remote segment: coalesced read works with valid key AND fails closed on wrong key!
        let kr = KeyRing::new(1, [0x77u8; 32]);
        let kr_wrong = KeyRing::new(1, [0x11u8; 32]);
        let enc_seg =
            ColumnarSegment::write_with_keyring(&seg_dir, 7003, 1, 64, &spans, Some(kr.clone()))
                .unwrap();
        let enc_bytes = fs::read(&enc_seg.path).unwrap();
        store_dyn.put("segs/seg_7003.tseg", &enc_bytes).unwrap();

        let remote_enc = ColumnarSegment::open_remote_with_keyring(
            dir.join("cold").join("seg_00007003.tseg"),
            "segs/seg_7003.tseg".into(),
            enc_bytes.len() as u64,
            store_dyn.clone(),
            Some(kr.clone()),
        )
        .unwrap();
        assert!(remote_enc.read_granule_marks_cached().is_some());
        store.reset();
        let enc_proj = remote_enc.read_projected_columns(mask).unwrap();
        assert_eq!(enc_proj.row_count, 64);
        assert_eq!(store.range_gets(), 1);

        // Tamper with `granule_marks` ciphertext -> open_remote_with_keyring MUST fail closed!
        let mut tampered = enc_bytes.clone();
        if let Some(&(g_off, g_len)) = enc_seg.footer.section_offsets.get("granule_marks")
            && g_len > 8
        {
            tampered[(g_off as usize) + (g_len as usize) - 2] ^= 0xFF;
            store_dyn.put("segs/seg_7003_tampered.tseg", &tampered).unwrap();
            let tampered_res = ColumnarSegment::open_remote_with_keyring(
                dir.join("cold_t").join("seg_00007003.tseg"),
                "segs/seg_7003_tampered.tseg".into(),
                tampered.len() as u64,
                store_dyn.clone(),
                Some(kr),
            );
            assert!(
                tampered_res.is_err(),
                "tampered remote granule_marks under KMS AEAD MUST fail closed!"
            );
        }
        assert!(
            ColumnarSegment::open_remote_with_keyring(
                dir.join("cold_w").join("seg_00007003.tseg"),
                "segs/seg_7003.tseg".into(),
                enc_bytes.len() as u64,
                store_dyn,
                Some(kr_wrong),
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compact_tenant_partitioned_handles_int_project_id() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_compact_int_pid_{}",
            SpanId::new_random().to_hex()
        ));
        let mut store = ColumnarStore::open(&dir).unwrap();
        let tid_a = TraceId::new_random();
        let tid_b = TraceId::new_random();
        let mut batch = Vec::new();
        for i in 0..40u64 {
            batch.push(mk_span(tid_a, i, Some(JsonValue::Int(1001))));
            batch.push(mk_span(tid_b, i, Some(JsonValue::Int(2002))));
        }
        store.flush_spans(&batch, 1, 80).unwrap();
        let compacted = store.compact_tenant_partitioned(16_384).unwrap();
        assert!(compacted >= 1);
        let mut count_1001 = 0usize;
        let mut count_2002 = 0usize;
        for seg in &store.segments {
            for sp in seg.read_all_spans().unwrap() {
                match sp.attributes.get("project_id") {
                    Some(JsonValue::Int(1001)) => count_1001 += 1,
                    Some(JsonValue::Int(2002)) => count_2002 += 1,
                    other => panic!("unexpected project_id: {other:?}"),
                }
            }
        }
        assert_eq!(count_1001, 40);
        assert_eq!(count_2002, 40);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parallel_multi_column_and_sa02_decode_32k_parity() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_par_col_decode_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let seg_dir = dir.join("segs");
        fs::create_dir_all(&seg_dir).unwrap();

        let n = 33_000usize;
        let tids: Vec<TraceId> = (0..16).map(|_| TraceId::new_random()).collect();
        let mut spans = Vec::with_capacity(n);
        for i in 0..n {
            let mut sp = mk_span(tids[i % tids.len()], i as u64, Some(JsonValue::String(format!("proj_{}", i / 8192))));
            sp.cost_usd = (i % 100) as f64 * 0.0025;
            sp.input_tokens = (i as u64) * 3;
            sp.output_tokens = (i as u64) * 2;
            sp.model = format!("model_{}", i % 4);
            sp.attributes.insert("env".into(), JsonValue::String(format!("env_{}", i % 3)));
            sp.attributes.insert("score_f".into(), JsonValue::Float((i % 50) as f64 * 0.1));
            sp.attributes.insert("latency_i".into(), JsonValue::Int((i as i64) * 5));
            spans.push(sp);
        }
        let seg = ColumnarSegment::write(&seg_dir, 9001, 1, n as u64, &spans).unwrap();

        // Request 8 core columns simultaneously on >= 32,768 rows (cold pool -> parallel 4-thread decode!)
        let mask = ColMask(
            ColMask::MODEL
                | ColMask::NAME
                | ColMask::START_NS
                | ColMask::DURATION_NS
                | ColMask::INPUT_TOKENS
                | ColMask::STATUS
                | ColMask::TRACE_ID
                | ColMask::COST_USD,
        );
        let proj = seg.read_projected_columns(mask).unwrap();
        assert_eq!(proj.row_count, n);

        // Request 4 shredded attributes simultaneously on >= 32,768 rows (cold pool -> parallel SA02 decode!)
        let attr_keys = vec![
            "project_id".to_string(),
            "env".to_string(),
            "score_f".to_string(),
            "latency_i".to_string(),
        ];
        let attrs = seg.read_shredded_attributes_cached(&attr_keys).unwrap();
        assert_eq!(attrs.len(), 4);

        let stored = seg.read_all_spans().unwrap();
        assert_eq!(stored.len(), n);
        let models = proj.models.as_ref().unwrap();
        let in_tok = proj.input_tokens.as_ref().unwrap();
        let costs = proj.cost_usd.as_ref().unwrap();
        let trace_ids = proj.trace_ids.as_ref().unwrap();
        for idx in [0usize, 1, 8191, 8192, 16384, 32768, n - 1] {
            assert_eq!(models.get(idx).as_ref(), stored[idx].model.as_str());
            assert_eq!(in_tok.get(idx), stored[idx].input_tokens);
            assert_eq!(costs[idx].to_bits(), stored[idx].cost_usd.to_bits());
            assert_eq!(trace_ids[idx], stored[idx].trace_id);
        }
        for idx in [0usize, 8191, 8192, 32768, n - 1] {
            assert_eq!(
                attrs["project_id"].get_row(idx as u32),
                stored[idx].attributes.get("project_id").cloned()
            );
            assert_eq!(
                attrs["env"].get_row(idx as u32),
                stored[idx].attributes.get("env").cloned()
            );
            assert_eq!(
                attrs["latency_i"].get_row(idx as u32),
                stored[idx].attributes.get("latency_i").cloned()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_non_mmap_batched_projected_columns_parity() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_batched_non_mmap_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let seg_dir = dir.join("segs");
        fs::create_dir_all(&seg_dir).unwrap();

        let n = 512usize;
        let tids: Vec<TraceId> = (0..8).map(|_| TraceId::new_random()).collect();
        let mut spans = Vec::with_capacity(n);
        for i in 0..n {
            let mut sp = mk_span(
                tids[i % tids.len()],
                i as u64,
                Some(JsonValue::String(format!("proj_{}", i % 5))),
            );
            sp.cost_usd = (i as f64) * 0.00125;
            sp.input_tokens = (i as u64) * 11;
            sp.output_tokens = (i as u64) * 7;
            sp.model = format!("model_{}", i % 3);
            spans.push(sp);
        }

        // Force non-mmap local path before reading so global column pool misses trigger
        // `io_uring_io::read_ranges_batched` for all 6 projected columns in one batch.
        let mut seg_no_mmap = ColumnarSegment::write(&seg_dir, 9002, 1, n as u64, &spans).unwrap();
        seg_no_mmap.mmap = None;

        let mask = ColMask(
            ColMask::MODEL
                | ColMask::NAME
                | ColMask::START_NS
                | ColMask::INPUT_TOKENS
                | ColMask::STATUS
                | ColMask::COST_USD,
        );
        let proj = seg_no_mmap.read_projected_columns(mask).unwrap();
        assert_eq!(proj.row_count, n);

        let stored = seg_no_mmap.read_all_spans().unwrap();
        assert_eq!(stored.len(), n);
        let models = proj.models.as_ref().unwrap();
        let names = proj.names.as_ref().unwrap();
        let in_tok = proj.input_tokens.as_ref().unwrap();
        let costs = proj.cost_usd.as_ref().unwrap();
        let statuses = proj.statuses.as_ref().unwrap();
        for i in 0..n {
            assert_eq!(models.get(i).as_ref(), stored[i].model.as_str());
            assert_eq!(names.get(i).as_ref(), stored[i].name.as_str());
            assert_eq!(in_tok.get(i), stored[i].input_tokens);
            assert_eq!(costs[i].to_bits(), stored[i].cost_usd.to_bits());
            assert_eq!(statuses[i], stored[i].status as u8);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parallel_remote_manifest_mount_with_tidx_and_merkle_prewarm() {
        use crate::storage::merkle_dag::MerkleDagStore;
        use crate::storage::object_store::InMemoryObjectStore;

        let base = std::env::temp_dir().join(format!(
            "tdb_parallel_remote_mount_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&base);
        let writer_dir = base.join("writer_segs");
        let reader_dir = base.join("reader_segs");
        let merkle_w_dir = base.join("merkle_w");
        let merkle_r_dir = base.join("merkle_r");

        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let prefix = "parallel_boot/s0";

        // Publish 20 columnar segments (each with a `.tidx` sidecar) to ObjectStore.
        let mut writer_segs = ColumnarStore::open(&writer_dir).unwrap();
        for seg_idx in 0..20u64 {
            let tid = TraceId::new_random();
            let mut sp = mk_span(
                tid,
                seg_idx * 100 + 1,
                Some(JsonValue::String(format!("seg_marker_{seg_idx:02}"))),
            );
            sp.output_text = format!("remote_parallel_token_{seg_idx:02} verified");
            writer_segs
                .flush_spans(&[sp], seg_idx * 10 + 1, seg_idx * 10 + 1)
                .unwrap();
        }
        let epoch = writer_segs
            .publish_local_segments_to_object_store(obj_store.clone(), prefix, "writer-1")
            .unwrap();
        assert!(epoch >= 1);

        // Publish a remote Merkle pack too.
        let mut mw = MerkleDagStore::open(&merkle_w_dir).unwrap();
        mw.attach_remote_store(obj_store.clone(), prefix);
        let payload = b"remote_prewarm_via_segment_store_payload".to_vec();
        let blob_hash = mw.intern_blob(&payload).unwrap();
        assert_eq!(mw.publish_remote_packs().unwrap(), 1);
        drop(mw);

        // Stateless reader mounts all 20 remote segments + `.tidx` sidecars in parallel (16 workers)
        // and triggers non-blocking Merkle pre-warm when `set_merkle_handle` is attached.
        let mut mr = MerkleDagStore::open(&merkle_r_dir).unwrap();
        mr.attach_remote_store(obj_store.clone(), prefix);

        let mut reader_segs = ColumnarStore::open(&reader_dir).unwrap();
        reader_segs.set_merkle_handle(mr.read_handle());
        let mounted_epoch = reader_segs
            .mount_object_store_manifest(obj_store.clone(), prefix)
            .unwrap();
        assert_eq!(mounted_epoch, epoch);
        assert_eq!(reader_segs.segments.len(), 20);
        for seg in &reader_segs.segments {
            assert!(seg.is_remote());
            assert!(
                seg.has_fst_index(),
                "remote segment {} must mount its .tidx sidecar",
                seg.zonemap.segment_id
            );
        }
        // Spot-check remote `.tidx` search on mounted segment #17!
        let mut found_17 = false;
        for seg in &reader_segs.segments {
            if let Some(rows) = seg
                .fst_search_rows("remote_parallel_token_17", FstQueryScope::AllText)
                .unwrap()
                && !rows.is_empty()
            {
                found_17 = true;
            }
        }
        assert!(found_17, "remote .tidx search must locate token on mounted segment 17");
        assert_eq!(mr.read_blob(blob_hash).unwrap(), payload);

        drop(mr);
        let _ = fs::remove_dir_all(&base);
    }

    /// a store that follows a shared `ObjectStoreManifest` refuses to re-encrypt its
    /// mounted plaintext cold segments for a TDE upgrade before writing anything, so no object
    /// that manifest lists is replaced or deleted and the store keeps its plaintext key state.
    #[test]
    fn tra414_reencrypt_refuses_cold_segments_listed_in_shared_manifest() {
        use crate::storage::object_store::InMemoryObjectStore;

        let base = std::env::temp_dir().join(format!(
            "tdb_tra414_shared_manifest_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&base);
        let writer_dir = base.join("writer_segs");
        let reader_dir = base.join("reader_segs");
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let prefix = "tra414_shared/s0";

        let mut writer_segs = ColumnarStore::open(&writer_dir).unwrap();
        writer_segs
            .flush_spans(&[mk_span(TraceId::new_random(), 1, None)], 1, 1)
            .unwrap();
        writer_segs
            .publish_local_segments_to_object_store(obj_store.clone(), prefix, "writer-1")
            .unwrap();
        drop(writer_segs);

        let mut reader_segs = ColumnarStore::open(&reader_dir).unwrap();
        reader_segs
            .mount_object_store_manifest(obj_store.clone(), prefix)
            .unwrap();
        assert!(reader_segs.follows_remote_manifest());
        assert!(reader_segs.has_plaintext_cold_remote_segments());
        let snapshot = || -> Vec<(String, Vec<u8>)> {
            obj_store
                .list("")
                .unwrap()
                .into_iter()
                .map(|k| {
                    let bytes = obj_store.get(&k).unwrap();
                    (k, bytes)
                })
                .collect()
        };
        let objects_before = snapshot();

        let err = reader_segs
            .set_key_ring(Some(KeyRing::new(1, [0x41; 32])))
            .expect_err("re-encrypting segments a shared manifest lists must be refused");
        assert!(
            err.to_string().contains("shared object-store manifest"),
            "unexpected error: {err}"
        );
        assert!(reader_segs.key_ring.is_none(), "the refusal must keep the plaintext key ring");
        assert!(!reader_segs.requires_encryption());
        assert_eq!(
            snapshot(),
            objects_before,
            "no object the shared manifest lists may be replaced or deleted"
        );

        drop(reader_segs);
        let _ = fs::remove_dir_all(&base);
    }

    /// A plaintext store with one segment that has both a local file and a copy at `cold/...`
    /// in `obj_store`: the segment is tiered cold and its local file is then put back, as when an
    /// unlink after tiering did not happen. Returns the store, the segment id, the plaintext
    /// object key and the plaintext bytes.
    fn local_segment_with_remote_copy(
        dir: &Path,
        obj_store: &Arc<dyn ObjectStore>,
        spans: &[Span],
    ) -> Result<(ColumnarStore, u64, String, Vec<u8>)> {
        let mut store = ColumnarStore::open(dir)?;
        let (seg_id, local_path) = {
            let seg = store.flush_spans(spans, 1, spans.len() as u64)?;
            (seg.zonemap.segment_id, seg.path.clone())
        };
        let plain_bytes = fs::read(&local_path)?;
        let old_key = format!("cold/seg_{seg_id:08}.tseg");
        obj_store.put(&old_key, &plain_bytes)?;
        assert!(store.mark_segment_cold(seg_id, old_key.clone(), Arc::clone(obj_store))?);
        fs::write(&local_path, &plain_bytes)?;
        assert_eq!(store.segments.len(), 1);
        assert!(
            !store.segments[0].is_cold_remote(),
            "precondition: the segment has a local file again"
        );
        assert!(store.has_plaintext_remote_backed_segments());
        assert!(!store.has_plaintext_cold_remote_segments());
        Ok((store, seg_id, old_key, plain_bytes))
    }

    /// A TDE upgrade seals a local segment that also has a remote copy under a new segment id
    /// and uploads it under a new object key. The plaintext object keeps its key and bytes
    /// until the retired objects are deleted, `MANIFEST` names only the new key, and every span
    /// reads back, also after a reopen with the key ring.
    #[test]
    fn tde_upgrade_seals_local_segment_with_remote_copy_under_new_key() -> Result<()> {
        use crate::storage::object_store::InMemoryObjectStore;

        let dir = std::env::temp_dir().join(format!(
            "tdb_tde_local_remote_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let ring = KeyRing::new(1, [0x41; 32]);
        let spans: Vec<Span> = (1..=3)
            .map(|i| mk_span(TraceId::new_random(), i, None))
            .collect();
        let (mut store, seg_id, old_key, plain_bytes) =
            local_segment_with_remote_copy(&dir, &obj_store, &spans)?;

        store.set_key_ring(Some(ring.clone()))?;

        assert_eq!(store.segments.len(), 1);
        let new_key = store.segments[0]
            .remote_key
            .clone()
            .expect("the sealed segment keeps a remote copy");
        assert_ne!(
            new_key, old_key,
            "the sealed copy must not overwrite the plaintext object in place"
        );
        assert_ne!(store.segments[0].zonemap.segment_id, seg_id);
        assert_eq!(
            obj_store.get(&old_key)?,
            plain_bytes,
            "the plaintext object keeps its bytes until it is retired"
        );
        assert_eq!(obj_store.get(&new_key)?, fs::read(&store.segments[0].path)?);
        let manifest = fs::read_to_string(dir.join("MANIFEST"))?;
        assert!(manifest.contains(&format!("|{new_key}|")), "{manifest}");
        assert!(!manifest.contains(&format!("|{old_key}|")), "{manifest}");
        // The same commit records the plaintext object as held until it is deleted.
        assert!(
            manifest.contains(&format!("held_remote_tseg={old_key}\n")),
            "{manifest}"
        );

        store.delete_tde_retired_cold_objects();
        assert!(
            !obj_store.exists(&old_key)?,
            "the retired plaintext object is deleted after the upgrade"
        );
        assert!(store.held_remote_deletes().is_empty());
        assert!(store.pending_remote_deletes().is_empty());
        let manifest = fs::read_to_string(dir.join("MANIFEST"))?;
        assert!(!manifest.contains("held_remote_tseg="), "{manifest}");
        assert!(!manifest.contains("retired_remote_tseg="), "{manifest}");
        assert_eq!(store.segments[0].read_all_spans()?.len(), spans.len());
        drop(store);

        let mut reopened = ColumnarStore::open_with_keyring(&dir, Some(ring))?;
        reopened.attach_cold_store(Arc::clone(&obj_store))?;
        assert_eq!(reopened.segments.len(), 1);
        assert_eq!(reopened.segments[0].remote_key.as_deref(), Some(new_key.as_str()));
        assert_eq!(reopened.segments[0].read_all_spans()?.len(), spans.len());
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// The sealed copy of a local segment with a remote copy is uploaded with a create-only put.
    /// When an object already holds the new key, the upgrade fails before the `MANIFEST` commit:
    /// that object, the plaintext object and `MANIFEST` keep their bytes, the staged local file
    /// is removed, and the store keeps its plaintext key state.
    #[test]
    fn tde_upgrade_never_overwrites_an_existing_object_for_a_local_segment_with_remote_copy(
    ) -> Result<()> {
        use crate::storage::object_store::InMemoryObjectStore;

        let dir = std::env::temp_dir().join(format!(
            "tdb_tde_local_remote_taken_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let spans: Vec<Span> = (1..=3)
            .map(|i| mk_span(TraceId::new_random(), i, None))
            .collect();
        let (mut store, _seg_id, old_key, plain_bytes) =
            local_segment_with_remote_copy(&dir, &obj_store, &spans)?;
        let next_id = store.next_segment_id;
        let taken_key = format!("cold/seg_{next_id:08}.tseg");
        obj_store.put(&taken_key, b"another object")?;
        let manifest_before = fs::read(dir.join("MANIFEST"))?;

        let err = store
            .set_key_ring(Some(KeyRing::new(1, [0x41; 32])))
            .expect_err("an existing object at the new key must fail the upgrade");
        assert!(err.to_string().contains("already exists"), "unexpected error: {err}");

        assert_eq!(obj_store.get(&taken_key)?, b"another object".to_vec());
        assert_eq!(obj_store.get(&old_key)?, plain_bytes);
        assert_eq!(fs::read(dir.join("MANIFEST"))?, manifest_before, "MANIFEST changed");
        assert!(
            !dir.join(format!("seg_{next_id:08}.tseg")).exists(),
            "the staged sealed segment must be removed"
        );
        assert!(store.key_ring.is_none(), "the failed upgrade must keep the plaintext key ring");
        assert!(!store.requires_encryption());
        assert_eq!(store.segments[0].remote_key.as_deref(), Some(old_key.as_str()));
        assert_eq!(store.segments[0].read_all_spans()?.len(), spans.len());
        drop(store);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// In-memory object store for the TDE upgrade tests below. Create-only puts fail before
    /// writing, create-only puts fail after writing, or deletes fail, while the matching flag is
    /// set.
    #[derive(Default)]
    struct TsegTdeFaultStore {
        inner: crate::storage::object_store::InMemoryObjectStore,
        fail_conditional_puts: std::sync::atomic::AtomicBool,
        fail_after_conditional_put: std::sync::atomic::AtomicBool,
        fail_deletes: std::sync::atomic::AtomicBool,
    }

    impl ObjectStore for TsegTdeFaultStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            if self.fail_conditional_puts.load(Ordering::Acquire) {
                return Err(DbError::Storage(format!("injected put failure for '{key}'")));
            }
            if self.fail_after_conditional_put.load(Ordering::Acquire) {
                self.inner.put_if_none_match(key, data)?;
                return Err(DbError::Storage(format!(
                    "injected put failure after the write for '{key}'"
                )));
            }
            self.inner.put_if_none_match(key, data)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            if self.fail_deletes.load(Ordering::Acquire) {
                return Err(DbError::Storage(format!("injected delete failure for '{key}'")));
            }
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    /// When the upgrade stops after the `MANIFEST` commit that names the sealed copy and before
    /// the replaced plaintext object is deleted or kept (a crash), `MANIFEST` still records that
    /// object as held. A reopen loads the record, later commits keep it, and nothing deletes the
    /// object. Once the object is removed by hand, the record is dropped.
    #[test]
    fn tde_upgrade_interrupted_after_commit_keeps_replaced_segment_object_recorded() -> Result<()>
    {
        use crate::storage::object_store::InMemoryObjectStore;

        let dir = std::env::temp_dir().join(format!(
            "tdb_tde_local_remote_held_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let ring = KeyRing::new(1, [0x41; 32]);
        let spans: Vec<Span> = (1..=3)
            .map(|i| mk_span(TraceId::new_random(), i, None))
            .collect();
        let (mut store, _seg_id, old_key, plain_bytes) =
            local_segment_with_remote_copy(&dir, &obj_store, &spans)?;
        store.set_key_ring(Some(ring.clone()))?;
        assert_eq!(store.held_remote_deletes().to_vec(), vec![old_key.clone()]);
        // Neither `delete_tde_retired_cold_objects` nor `keep_tde_retired_cold_objects` runs.
        drop(store);

        let mut reopened = ColumnarStore::open_with_keyring(&dir, Some(ring.clone()))?;
        assert_eq!(reopened.held_remote_deletes().to_vec(), vec![old_key.clone()]);
        assert!(reopened.pending_remote_deletes().is_empty());
        reopened.attach_cold_store(Arc::clone(&obj_store))?;
        assert_eq!(reopened.segments[0].read_all_spans()?.len(), spans.len());
        assert_eq!(reopened.delete_pending_remote_segment_objects(&obj_store)?, 0);
        assert_eq!(reopened.forget_missing_held_remote_segments(&obj_store)?, 1);
        assert_eq!(
            obj_store.get(&old_key)?,
            plain_bytes,
            "a held object must not be deleted"
        );
        // A later commit keeps the record.
        reopened.flush_spans(&[mk_span(TraceId::new_random(), 10, None)], 10, 10)?;
        let manifest = fs::read_to_string(dir.join("MANIFEST"))?;
        assert!(
            manifest.contains(&format!("held_remote_tseg={old_key}\n")),
            "{manifest}"
        );
        drop(reopened);

        let mut reopened = ColumnarStore::open_with_keyring(&dir, Some(ring))?;
        assert_eq!(reopened.held_remote_deletes().to_vec(), vec![old_key.clone()]);
        // After the object is removed by hand, the record is dropped.
        obj_store.delete(&old_key)?;
        assert_eq!(reopened.forget_missing_held_remote_segments(&obj_store)?, 0);
        assert!(reopened.held_remote_deletes().is_empty());
        let manifest = fs::read_to_string(dir.join("MANIFEST"))?;
        assert!(!manifest.contains("held_remote_tseg="), "{manifest}");
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// After a later step of the caller's upgrade fails, `keep_tde_retired_cold_objects` keeps
    /// the replaced plaintext object and its held record, so it is never deleted and a reopen
    /// still reports it.
    #[test]
    fn tde_upgrade_kept_segment_object_stays_recorded_as_held() -> Result<()> {
        use crate::storage::object_store::InMemoryObjectStore;

        let dir = std::env::temp_dir().join(format!(
            "tdb_tde_local_remote_kept_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let ring = KeyRing::new(1, [0x41; 32]);
        let spans: Vec<Span> = (1..=3)
            .map(|i| mk_span(TraceId::new_random(), i, None))
            .collect();
        let (mut store, _seg_id, old_key, plain_bytes) =
            local_segment_with_remote_copy(&dir, &obj_store, &spans)?;
        store.set_key_ring(Some(ring.clone()))?;
        store.keep_tde_retired_cold_objects();
        store.delete_tde_retired_cold_objects();
        assert_eq!(
            obj_store.get(&old_key)?,
            plain_bytes,
            "a kept plaintext object must not be deleted"
        );
        assert_eq!(store.held_remote_deletes().to_vec(), vec![old_key.clone()]);
        let manifest = fs::read_to_string(dir.join("MANIFEST"))?;
        assert!(
            manifest.contains(&format!("held_remote_tseg={old_key}\n")),
            "{manifest}"
        );
        assert!(!manifest.contains("retired_remote_tseg="), "{manifest}");
        drop(store);

        let reopened = ColumnarStore::open_with_keyring(&dir, Some(ring))?;
        assert_eq!(reopened.held_remote_deletes().to_vec(), vec![old_key.clone()]);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// After a successful upgrade, `delete_tde_retired_cold_objects` records the replaced object
    /// as a pending delete before deleting it. When the delete fails, `MANIFEST` keeps that
    /// record, and a reopen with the object store attached finishes the delete while the sealed
    /// copy stays readable.
    #[test]
    fn tde_retired_segment_object_delete_survives_failure_and_reopen() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tde_local_remote_pending_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let faulty = Arc::new(TsegTdeFaultStore::default());
        let obj_store: Arc<dyn ObjectStore> = faulty.clone();
        let ring = KeyRing::new(1, [0x41; 32]);
        let spans: Vec<Span> = (1..=3)
            .map(|i| mk_span(TraceId::new_random(), i, None))
            .collect();
        let (mut store, _seg_id, old_key, _plain_bytes) =
            local_segment_with_remote_copy(&dir, &obj_store, &spans)?;
        store.set_key_ring(Some(ring.clone()))?;
        faulty.fail_deletes.store(true, Ordering::Release);
        store.delete_tde_retired_cold_objects();
        faulty.fail_deletes.store(false, Ordering::Release);
        assert!(obj_store.exists(&old_key)?);
        assert_eq!(store.pending_remote_deletes().to_vec(), vec![old_key.clone()]);
        assert!(store.held_remote_deletes().is_empty());
        let manifest = fs::read_to_string(dir.join("MANIFEST"))?;
        assert!(
            manifest.contains(&format!("retired_remote_tseg={old_key}\n")),
            "{manifest}"
        );
        assert!(!manifest.contains("held_remote_tseg="), "{manifest}");
        drop(store);

        let mut reopened = ColumnarStore::open_with_keyring(&dir, Some(ring))?;
        assert_eq!(reopened.pending_remote_deletes().to_vec(), vec![old_key.clone()]);
        assert!(reopened.held_remote_deletes().is_empty());
        reopened.attach_cold_store(Arc::clone(&obj_store))?;
        assert_eq!(reopened.delete_pending_remote_segment_objects(&obj_store)?, 0);
        assert!(!obj_store.exists(&old_key)?);
        assert!(reopened.pending_remote_deletes().is_empty());
        let new_key = reopened.segments[0]
            .remote_key
            .clone()
            .expect("the sealed segment keeps a remote copy");
        assert!(obj_store.exists(&new_key)?, "the sealed copy must stay");
        let manifest = fs::read_to_string(dir.join("MANIFEST"))?;
        assert!(!manifest.contains("retired_remote_tseg="), "{manifest}");
        assert_eq!(reopened.segments[0].read_all_spans()?.len(), spans.len());
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A create-only put that fails with an error does not show whether the object at that key
    /// existed before. The upgrade deletes the object again only when it holds exactly the bytes
    /// it uploaded: an object it did not create survives, and an object it did create is removed.
    #[test]
    fn tde_upgrade_failed_create_only_put_deletes_only_an_object_it_created() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "tdb_tde_local_remote_put_err_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let faulty = Arc::new(TsegTdeFaultStore::default());
        let obj_store: Arc<dyn ObjectStore> = faulty.clone();
        let spans: Vec<Span> = (1..=3)
            .map(|i| mk_span(TraceId::new_random(), i, None))
            .collect();
        let (mut store, _seg_id, old_key, plain_bytes) =
            local_segment_with_remote_copy(&dir, &obj_store, &spans)?;
        let next_id = store.next_segment_id;
        let taken_key = format!("cold/seg_{next_id:08}.tseg");
        obj_store.put(&taken_key, b"another object")?;
        let manifest_before = fs::read(dir.join("MANIFEST"))?;

        faulty.fail_conditional_puts.store(true, Ordering::Release);
        let upgraded = store.set_key_ring(Some(KeyRing::new(1, [0x41; 32])));
        faulty.fail_conditional_puts.store(false, Ordering::Release);
        let err = upgraded.expect_err("the failed upload must fail the upgrade");
        assert!(err.to_string().contains("injected put failure"), "{err}");
        assert_eq!(
            obj_store.get(&taken_key)?,
            b"another object".to_vec(),
            "an object this upgrade did not create must not be deleted"
        );
        assert_eq!(obj_store.get(&old_key)?, plain_bytes);
        assert_eq!(fs::read(dir.join("MANIFEST"))?, manifest_before, "MANIFEST changed");
        assert!(store.key_ring.is_none(), "the failed upgrade must keep the plaintext key ring");
        assert_eq!(store.segments[0].read_all_spans()?.len(), spans.len());
        drop(store);
        let _ = fs::remove_dir_all(&dir);

        // The put writes the sealed copy and then fails: that object is removed again.
        let dir = std::env::temp_dir().join(format!(
            "tdb_tde_local_remote_put_err_after_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let faulty = Arc::new(TsegTdeFaultStore::default());
        let obj_store: Arc<dyn ObjectStore> = faulty.clone();
        let (mut store, _seg_id, old_key, plain_bytes) =
            local_segment_with_remote_copy(&dir, &obj_store, &spans)?;
        let manifest_before = fs::read(dir.join("MANIFEST"))?;
        faulty.fail_after_conditional_put.store(true, Ordering::Release);
        let upgraded = store.set_key_ring(Some(KeyRing::new(1, [0x41; 32])));
        faulty.fail_after_conditional_put.store(false, Ordering::Release);
        let err = upgraded.expect_err("the failed upload must fail the upgrade");
        assert!(err.to_string().contains("after the write"), "{err}");
        assert_eq!(
            obj_store.list("cold/")?,
            vec![old_key.clone()],
            "the sealed object this upgrade wrote must be removed"
        );
        assert_eq!(obj_store.get(&old_key)?, plain_bytes);
        assert_eq!(fs::read(dir.join("MANIFEST"))?, manifest_before, "MANIFEST changed");
        assert!(store.held_remote_deletes().is_empty());
        assert_eq!(store.segments[0].read_all_spans()?.len(), spans.len());
        drop(store);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A store that follows a shared `ObjectStoreManifest` also refuses the TDE upgrade while a
    /// published segment still has its local file next to the remote copy, before writing
    /// anything: the shared manifest keeps listing the plaintext object.
    #[test]
    fn tde_upgrade_refuses_local_segment_with_remote_copy_listed_in_shared_manifest() {
        use crate::storage::object_store::InMemoryObjectStore;

        let base = std::env::temp_dir().join(format!(
            "tdb_tde_shared_local_remote_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&base);
        let writer_dir = base.join("writer_segs");
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let prefix = "tde_shared_local_remote/s0";

        let mut writer_segs = ColumnarStore::open(&writer_dir).unwrap();
        writer_segs
            .flush_spans(&[mk_span(TraceId::new_random(), 1, None)], 1, 1)
            .unwrap();
        writer_segs
            .publish_local_segments_to_object_store(obj_store.clone(), prefix, "writer-1")
            .unwrap();
        assert!(writer_segs.follows_remote_manifest());
        assert_eq!(writer_segs.segments.len(), 1);
        let remote_key = writer_segs.segments[0]
            .remote_key
            .clone()
            .expect("precondition: the published segment has a remote key");
        let local_path = writer_segs.segments[0].path.clone();
        fs::write(&local_path, obj_store.get(&remote_key).unwrap()).unwrap();
        assert!(
            !writer_segs.segments[0].is_cold_remote(),
            "precondition: the published segment has a local file again"
        );
        let snapshot = || -> Vec<(String, Vec<u8>)> {
            obj_store
                .list("")
                .unwrap()
                .into_iter()
                .map(|k| {
                    let bytes = obj_store.get(&k).unwrap();
                    (k, bytes)
                })
                .collect()
        };
        let objects_before = snapshot();

        let err = writer_segs
            .set_key_ring(Some(KeyRing::new(1, [0x41; 32])))
            .expect_err("re-encrypting a segment a shared manifest lists must be refused");
        assert!(
            err.to_string().contains("shared object-store manifest"),
            "unexpected error: {err}"
        );
        assert!(writer_segs.key_ring.is_none(), "the refusal must keep the plaintext key ring");
        assert_eq!(
            snapshot(),
            objects_before,
            "no object the shared manifest lists may be replaced or deleted"
        );

        drop(writer_segs);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_remote_manifest_refresh_transient_error_preserves_mounted_segments() {
        use crate::storage::object_store::InMemoryObjectStore;

        struct FaultInjectStore {
            inner: Arc<InMemoryObjectStore>,
            fail_key_substr: Mutex<Option<String>>,
        }
        impl ObjectStore for FaultInjectStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<()> {
                self.inner.put(key, data)
            }
            fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
                self.inner.put_if_none_match(key, data)
            }
            fn get(&self, key: &str) -> Result<Vec<u8>> {
                if let Some(ref needle) = *self.fail_key_substr.lock().unwrap()
                    && key.contains(needle.as_str())
                {
                    return Err(DbError::Storage(format!("injected transient GET error for {key}")));
                }
                self.inner.get(key)
            }
            fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
                if let Some(ref needle) = *self.fail_key_substr.lock().unwrap()
                    && key.contains(needle.as_str())
                {
                    return Err(DbError::Storage(format!(
                        "injected transient RANGE-GET error for {key}"
                    )));
                }
                self.inner.get_range(key, start, end_inclusive)
            }
            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }
            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }
            fn list(&self, prefix: &str) -> Result<Vec<String>> {
                self.inner.list(prefix)
            }
        }

        let base = std::env::temp_dir().join(format!(
            "tdb_p1_7_refresh_rollback_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&base);
        let writer_dir = base.join("writer_segs");
        let reader_dir = base.join("reader_segs");

        let mem_store = Arc::new(InMemoryObjectStore::new());
        let faulty = Arc::new(FaultInjectStore {
            inner: Arc::clone(&mem_store),
            fail_key_substr: Mutex::new(None),
        });
        let obj_store: Arc<dyn ObjectStore> = faulty.clone();
        let prefix = "p1_7_refresh/s0";

        // Epoch 1: publish 2 segments and mount them on `reader_segs`.
        let mut writer_segs = ColumnarStore::open(&writer_dir).unwrap();
        for seg_idx in 0..2u64 {
            let sp = mk_span(
                TraceId::new_random(),
                seg_idx * 10 + 1,
                Some(JsonValue::String(format!("ep1_{seg_idx}"))),
            );
            writer_segs
                .flush_spans(&[sp], seg_idx * 10 + 1, seg_idx * 10 + 1)
                .unwrap();
        }
        let epoch1 = writer_segs
            .publish_local_segments_to_object_store(obj_store.clone(), prefix, "writer-1")
            .unwrap();
        assert_eq!(epoch1, 1);

        let mut reader_segs = ColumnarStore::open(&reader_dir).unwrap();
        assert_eq!(
            reader_segs
                .mount_object_store_manifest(obj_store.clone(), prefix)
                .unwrap(),
            epoch1
        );
        assert_eq!(reader_segs.segments.len(), 2);
        let prev_next_seg_id = reader_segs.next_segment_id;
        let prev_flushed_lsn = reader_segs.flushed_lsn;
        let prev_seg_ids: Vec<u64> = reader_segs
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        let epoch1_keys: std::collections::HashSet<String> =
            mem_store.list(prefix).unwrap().into_iter().collect();

        // Epoch 2: publish 2 additional segments.
        for seg_idx in 2..4u64 {
            let sp = mk_span(
                TraceId::new_random(),
                seg_idx * 10 + 1,
                Some(JsonValue::String(format!("ep2_{seg_idx}"))),
            );
            writer_segs
                .flush_spans(&[sp], seg_idx * 10 + 1, seg_idx * 10 + 1)
                .unwrap();
        }
        let epoch2 = writer_segs
            .publish_local_segments_to_object_store(obj_store.clone(), prefix, "writer-1")
            .unwrap();
        assert_eq!(epoch2, 2);

        // Locate one newly published epoch-2 `.tseg` object key and inject a transient range-GET
        // failure on it so parallel remote open fails midway through refresh!
        let new_tseg_key = mem_store
            .list(prefix)
            .unwrap()
            .into_iter()
            .find(|k| !epoch1_keys.contains(k) && k.ends_with(".tseg"))
            .expect("epoch 2 must publish at least one new .tseg key");
        *faulty.fail_key_substr.lock().unwrap() = Some(new_tseg_key);
        let err_res = reader_segs.mount_object_store_manifest(obj_store.clone(), prefix);
        assert!(
            err_res.is_err(),
            "refresh must return Err on transient remote segment open failure"
        );

        // Previously mounted segments, next_segment_id, and flushed_lsn MUST be 100% preserved!
        assert_eq!(
            reader_segs.segments.len(),
            2,
            "previously mounted segments must NOT be wiped on transient manifest refresh error"
        );
        let after_err_ids: Vec<u64> = reader_segs
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        assert_eq!(after_err_ids, prev_seg_ids);
        assert_eq!(reader_segs.next_segment_id, prev_next_seg_id);
        assert_eq!(reader_segs.flushed_lsn, prev_flushed_lsn);
        for seg in &reader_segs.segments {
            assert_eq!(seg.read_all_spans().unwrap().len(), 1);
        }

        // Clear the transient error and verify subsequent refresh succeeds cleanly with all 4 segments!
        *faulty.fail_key_substr.lock().unwrap() = None;
        assert_eq!(
            reader_segs
                .mount_object_store_manifest(obj_store.clone(), prefix)
                .unwrap(),
            epoch2
        );
        assert_eq!(reader_segs.segments.len(), 4);
        assert!(reader_segs.flushed_lsn > prev_flushed_lsn);
        for seg in &reader_segs.segments {
            assert_eq!(seg.read_all_spans().unwrap().len(), 1);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn payload_trigram_bloom_indexes_parts_text_behind_an_empty_content() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_col_parts_bloom_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let source = crate::codec::json::parse(
            r#"{"role":"user","content":"","parts":[{"type":"text","content":"Explain photosynthesis"}]}"#,
        )
        .unwrap();
        let mut span = mk_span(TraceId::new_random(), 1, None);
        span.input_messages = vec![crate::model::span::ChatMessage::from_json(&source).unwrap()];
        assert_eq!(span.input_messages[0].content, "");
        let seg = ColumnarSegment::write(&dir, 8201, 1, 1, std::slice::from_ref(&span)).unwrap();
        // `input_text` reads the parts' text for this message, so a filter on that text must
        // not skip the segment on its payload Bloom.
        assert!(seg.zonemap.payload_trigram_bloom.is_some());
        assert!(seg.zonemap.may_match_payload_trigrams("photosynthesis"));
        assert!(!seg.zonemap.may_match_payload_trigrams("gravitation"));
        drop(seg);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Segments written before the payload Bloom indexed the parts' text carry no tag 11, and a
    /// text filter that can match input text is not pruned on their payload Bloom.
    #[test]
    fn input_text_needles_prune_only_on_payload_blooms_that_index_effective_text() {
        use crate::query::planner::{PushdownHints, segment_may_match};
        let dir = std::env::temp_dir().join(format!(
            "tdb_col_effective_text_tag_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut span = mk_span(TraceId::new_random(), 1, None);
        span.input_messages = vec![crate::model::span::ChatMessage::new(
            "user",
            "Explain photosynthesis",
        )];
        let seg = ColumnarSegment::write(&dir, 8202, 1, 1, std::slice::from_ref(&span)).unwrap();
        assert!(seg.zonemap.payload_bloom_effective_text);
        assert!(seg.zonemap.payload_trigram_bloom.is_some());

        // The flag survives a round trip; the same encoding without tag 11, as earlier builds
        // wrote it, decodes to `false`.
        let enc = seg.zonemap.encode();
        assert!(SegmentZoneMap::decode(&enc).unwrap().payload_bloom_effective_text);
        // Tag 11 sits right before tag 10, the last TLV.
        let tail = enc.len() - 6;
        assert_eq!(&enc[tail..], &[PAYLOAD_EFFECTIVE_TEXT_TAG, 1, 1, 10, 1, 1]);
        let mut without_tag = enc[..tail].to_vec();
        without_tag.extend_from_slice(&enc[tail + 3..]);
        let legacy = SegmentZoneMap::decode(&without_tag).unwrap();
        assert!(!legacy.payload_bloom_effective_text);
        assert!(legacy.unicode_folded_blooms);
        assert!(!legacy.may_match_payload_trigrams("gravitation"));
        assert!(legacy.may_match_input_text_payload_trigrams("gravitation"));

        // Empty core and attribute Blooms, so only the payload Bloom can rule a needle out.
        let only_payload = |mut zm: SegmentZoneMap| {
            zm.trigram_bloom = Some(BloomFilter::with_capacity(64, 12));
            zm.attr_trigram_bloom = Some(BloomFilter::with_capacity(64, 12));
            zm
        };
        let current = only_payload(seg.zonemap.clone());
        let legacy = only_payload(legacy);
        let mut miss = PushdownHints::default();
        miss.any_text_trigram_needles.push("gravitation".into());
        assert!(!segment_may_match(&current, &miss, true));
        assert!(segment_may_match(&legacy, &miss, true));
        let mut upper_miss = PushdownHints::default();
        upper_miss.upper_any_text_trigram_needles.push("gravitation".into());
        assert!(!segment_may_match(&current, &upper_miss, true));
        assert!(segment_may_match(&legacy, &upper_miss, true));
        let mut hit = PushdownHints::default();
        hit.any_text_trigram_needles.push("photosynthesis".into());
        assert!(segment_may_match(&current, &hit, true));
        assert!(segment_may_match(&legacy, &hit, true));
        drop(seg);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The upper-fold flag covers the text `input_text` reads, including the parts' text
    /// behind an explicit empty `content`.
    #[test]
    fn upper_case_expansion_flag_covers_parts_text_behind_an_empty_content() {
        let source = crate::codec::json::parse(
            r#"{"role":"user","content":"","parts":[{"type":"text","content":"Straße"}]}"#,
        )
        .unwrap();
        let mut span = mk_span(TraceId::new_random(), 1, None);
        span.input_messages = vec![crate::model::span::ChatMessage::from_json(&source).unwrap()];
        assert_eq!(span.input_messages[0].content, "");
        assert!(span_has_upper_case_expansion(&span));
        span.input_messages = vec![crate::model::span::ChatMessage::new("user", "Strasse")];
        assert!(!span_has_upper_case_expansion(&span));
    }

    #[test]
    fn legacy_rows_only_segment_isolated_to_proof_trace_lookup() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_col_legacy_rows_proof_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let tid = TraceId::new_random();
        let sp = mk_span(tid, 1, Some(JsonValue::String("legacy_proj".into())));
        let base_seg =
            ColumnarSegment::write(&dir, 8203, 1, 1, std::slice::from_ref(&sp)).unwrap();

        let mut rows_raw = Vec::new();
        varint::encode_u64(1, &mut rows_raw);
        let sp_enc = sp.encode_bin();
        varint::encode_u64(sp_enc.len() as u64, &mut rows_raw);
        rows_raw.extend_from_slice(&sp_enc);

        let sections: Vec<(String, Vec<u8>)> = vec![
            ("zonemap".into(), lz4::compress(&base_seg.zonemap.encode())),
            ("rows".into(), lz4::compress(&rows_raw)),
        ];
        let mut file_buf = Vec::new();
        file_buf.extend_from_slice(SEG_MAGIC);
        file_buf.extend_from_slice(&SEG_VERSION.to_le_bytes());
        let mut section_offsets = BTreeMap::new();
        let mut section_crcs = BTreeMap::new();
        for (name, bytes) in sections {
            let sec_crc = crc32c(&bytes);
            let offset = file_buf.len() as u64;
            let len = bytes.len() as u32;
            file_buf.extend_from_slice(&bytes);
            section_offsets.insert(name.clone(), (offset, len));
            section_crcs.insert(name, sec_crc);
        }
        let raw_scrc = encode_section_crcs(&section_crcs);
        let sc_off = file_buf.len() as u64;
        let sc_len = raw_scrc.len() as u32;
        file_buf.extend_from_slice(&raw_scrc);
        section_offsets.insert("section_crcs".into(), (sc_off, sc_len));

        let footer_offset = file_buf.len() as u64;
        varint::encode_u64(section_offsets.len() as u64, &mut file_buf);
        for (name, (off, len)) in &section_offsets {
            varint::encode_u64(name.len() as u64, &mut file_buf);
            file_buf.extend_from_slice(name.as_bytes());
            file_buf.extend_from_slice(&off.to_le_bytes());
            file_buf.extend_from_slice(&len.to_le_bytes());
        }
        let footer_len = (file_buf.len() as u64 - footer_offset) as u32;
        file_buf.extend_from_slice(&footer_offset.to_le_bytes());
        file_buf.extend_from_slice(&footer_len.to_le_bytes());
        let crc = crc32c(&file_buf);
        file_buf.extend_from_slice(&crc.to_le_bytes());
        file_buf.extend_from_slice(SEG_MAGIC);

        let legacy_path = dir.join("seg_00008204.tseg");
        fs::write(&legacy_path, &file_buf).unwrap();
        let legacy = ColumnarSegment::open(&legacy_path).unwrap();

        assert!(
            legacy.read_trace_spans(&tid).unwrap().is_empty(),
            "shared read_trace_spans must preserve existing behavior on legacy rows-only segments"
        );
        let proof_spans = legacy.read_trace_spans_for_proof(&tid).unwrap();
        assert_eq!(proof_spans.len(), 1);
        assert_eq!(proof_spans[0].trace_id, tid);
        assert_eq!(proof_spans[0].span_id, sp.span_id);
        assert!(
            legacy
                .read_trace_spans_for_proof(&TraceId::new_random())
                .unwrap()
                .is_empty()
        );
        drop(legacy);
        drop(base_seg);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_tseg_zonemap_without_optional_tlvs_fails_open_while_new_prunes() {
        use crate::codec::json::JsonValue;
        use crate::query::planner::{PushdownHints, segment_may_match};

        let dir = std::env::temp_dir().join(format!(
            "tdb_col_legacy_zm_fallback_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        let mut span = mk_span(TraceId::new_random(), 1, None);
        span.model = "gpt-4o".into();
        span.name = "alpha_step".into();
        span.output_text = "payload_signal_present".into();
        span.cost_usd = 0.25;
        span.attributes
            .insert("project_id".into(), JsonValue::String("proj_alpha".into()));
        span.attributes
            .insert("env".into(), JsonValue::String("prod_us".into()));

        let seg = ColumnarSegment::write(&dir, 8203, 1, 1, std::slice::from_ref(&span)).unwrap();
        let modern = seg.zonemap.clone();

        // Modern segment carries exact optional metadata and prunes non-matching predicates accurately.
        assert!(modern.exact_projects.is_some());
        assert!(modern.unicode_folded_blooms);
        assert!(modern.payload_bloom_effective_text);
        assert!(!modern.has_upper_case_expansion);
        assert!(modern.may_match_project("proj_alpha"));
        assert!(!modern.may_match_project("proj_other"));
        assert!(modern.may_match_attr_value("env", "prod_us"));
        assert!(!modern.may_match_attr_value("env", "staging_eu"));

        let miss_hints = PushdownHints {
            project_id: Some("proj_other".into()),
            ..Default::default()
        };
        assert!(!segment_may_match(&modern, &miss_hints, true));

        let mut miss_attr = PushdownHints::default();
        miss_attr
            .attr_eq_filters
            .push(("env".into(), "staging_eu".into()));
        assert!(!segment_may_match(&modern, &miss_attr, true));

        let mut miss_core_tri = PushdownHints::default();
        miss_core_tri
            .core_trigram_needles
            .push("unmatched_core_token".into());
        assert!(!segment_may_match(&modern, &miss_core_tri, true));

        let mut miss_upper_tri = PushdownHints::default();
        miss_upper_tri
            .upper_core_trigram_needles
            .push("unmatched_upper_token".into());
        assert!(!segment_may_match(&modern, &miss_upper_tri, true));

        // Strip all optional TLV tags (tags 1..=11) to simulate a legacy pre-TLV zonemap.
        let mut legacy_no_tlvs = modern.clone();
        legacy_no_tlvs.project_bloom = None;
        legacy_no_tlvs.exact_projects = None;
        legacy_no_tlvs.trigram_bloom = None;
        legacy_no_tlvs.attr_val_bloom = None;
        legacy_no_tlvs.attr_trigram_bloom = None;
        legacy_no_tlvs.unindexed_attr_val_keys.clear();
        legacy_no_tlvs.payload_trigram_bloom = None;
        let full_enc = legacy_no_tlvs.encode();
        // Keep only the fixed header up to the trailing tag 9 / tag 12 / tag 11 / tag 10 bytes.
        // Tag 9 is `[9, 2, flag, 1]` (4B), tag 12 (`MAY_HAVE_DUP_SPAN_IDS_TAG`) is 3B,
        // tag 11 (`PAYLOAD_EFFECTIVE_TEXT_TAG`) is 3B, tag 10 is `[10, 1, flag]` (3B).
        let fixed_end = full_enc.len() - 13;
        assert_eq!(full_enc[fixed_end], 9);
        assert_eq!(full_enc[fixed_end + 4], MAY_HAVE_DUP_SPAN_IDS_TAG);
        assert_eq!(full_enc[fixed_end + 7], PAYLOAD_EFFECTIVE_TEXT_TAG);
        assert_eq!(full_enc[fixed_end + 10], 10);
        let decoded_legacy = SegmentZoneMap::decode(&full_enc[..fixed_end]).unwrap();

        // Decoded legacy zonemap must fail open on every absent optional metadata field.
        assert!(decoded_legacy.project_bloom.is_none());
        assert!(decoded_legacy.exact_projects.is_none());
        assert!(decoded_legacy.trigram_bloom.is_none());
        assert!(decoded_legacy.attr_val_bloom.is_none());
        assert!(decoded_legacy.attr_trigram_bloom.is_none());
        assert!(decoded_legacy.payload_trigram_bloom.is_none());
        assert!(decoded_legacy.has_upper_case_expansion);
        assert!(!decoded_legacy.unicode_folded_blooms);
        assert!(!decoded_legacy.payload_bloom_effective_text);

        assert!(decoded_legacy.may_match_project("proj_other"));
        assert!(decoded_legacy.may_match_attr_value("env", "staging_eu"));
        assert!(decoded_legacy.may_match_core_trigrams("unmatched_core_token"));
        assert!(decoded_legacy.may_match_attr_trigrams("unmatched_attr_token"));
        assert!(decoded_legacy.may_match_payload_trigrams("unmatched_payload_token"));
        assert!(decoded_legacy.may_match_input_text_payload_trigrams("unmatched_payload_token"));
        assert!(segment_may_match(&decoded_legacy, &miss_hints, true));
        assert!(segment_may_match(&decoded_legacy, &miss_attr, true));
        assert!(segment_may_match(&decoded_legacy, &miss_core_tri, true));
        assert!(segment_may_match(&decoded_legacy, &miss_upper_tri, true));

        // Legacy segments with inverted/uninitialized numeric bounds also fail open rather than pruning.
        let mut inverted = decoded_legacy.clone();
        inverted.min_start_ns = 5_000;
        inverted.max_start_ns = 1_000;
        inverted.min_duration_ns = 5_000;
        inverted.max_duration_ns = 1_000;
        inverted.min_cost_usd = 10.0;
        inverted.max_cost_usd = 1.0;
        assert!(inverted.may_match_time_range(Some(2_000), Some(3_000)));
        let range_hints = PushdownHints {
            min_start_ns: Some(2_000),
            max_start_ns: Some(3_000),
            min_duration_ns: Some(2_000),
            max_duration_ns: Some(3_000),
            min_cost_usd: Some(2.0),
            max_cost_usd: Some(3.0),
            ..Default::default()
        };
        assert!(segment_may_match(&inverted, &range_hints, true));

        drop(seg);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_segment_cleans_up_unlisted_file_when_manifest_swap_fails() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_replace_seg_fail_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ColumnarStore::open(&dir).unwrap();
        let spans = vec![
            mk_span(TraceId::new_random(), 1, Some(JsonValue::String("p1".into()))),
            mk_span(TraceId::new_random(), 2, Some(JsonValue::String("p1".into()))),
            mk_span(TraceId::new_random(), 3, Some(JsonValue::String("p1".into()))),
        ];
        let old_id = store.flush_spans(&spans, 1, 3).unwrap().zonemap.segment_id;
        assert_eq!(old_id, 1);
        let old_path = store.segments[0].path.clone();
        assert!(old_path.exists());

        // Block `MANIFEST` commit by turning `MANIFEST.tmp` into a directory.
        let manifest_tmp = dir.join("MANIFEST.tmp");
        fs::create_dir(&manifest_tmp).unwrap();

        let kept = spans[1..].to_vec();
        let err = store
            .replace_segment(old_id, &kept, 3, None)
            .err()
            .expect("MANIFEST swap must fail when MANIFEST.tmp is a directory");
        let _ = err;

        // Unlisted replacement `.tseg` and companion sidecars must be cleaned up, and old segment intact.
        let failed_new_tseg = dir.join("seg_00000002.tseg");
        assert!(
            !failed_new_tseg.exists(),
            "failed replace_segment must delete unlisted replacement .tseg"
        );
        assert!(
            !tidx_path_for_segment(&failed_new_tseg).exists(),
            "failed replace_segment must delete unlisted replacement .tidx"
        );
        assert!(
            !is_active_segment_guard(&dir, "seg_00000002.tseg"),
            "failed replace_segment must release the replacement drop guard after unlinking"
        );
        assert!(old_path.exists(), "existing segment file must remain intact");
        assert_eq!(store.segments.len(), 1);
        assert_eq!(store.segments[0].zonemap.segment_id, old_id);
        assert_eq!(store.next_segment_id(), 2);
        assert_eq!(store.segments[0].read_all_spans().unwrap().len(), 3);

        // Once MANIFEST commits can succeed again, replace_segment atomically swaps old -> new.
        fs::remove_dir(&manifest_tmp).unwrap();
        let replaced = store.replace_segment(old_id, &kept, 3, None).unwrap();
        assert_eq!(replaced.segment.zonemap.segment_id, 2);
        assert!(replaced.old_remote.is_none());
        assert_eq!(store.segments.len(), 1);
        assert_eq!(store.segments[0].zonemap.segment_id, 2);
        assert!(
            !old_path.exists(),
            "committed replace_segment must unlink replaced local .tseg"
        );
        let tseg_files: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("tseg"))
            .collect();
        assert_eq!(tseg_files.len(), 1);
        drop(replaced);
        drop(store);

        let reopened = ColumnarStore::open(&dir).unwrap();
        assert_eq!(reopened.segments.len(), 1);
        assert_eq!(reopened.segments[0].zonemap.segment_id, 2);
        assert_eq!(reopened.segments[0].read_all_spans().unwrap().len(), 2);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_segment_retires_cold_segment_and_returns_remote_handle() {
        use crate::storage::object_store::InMemoryObjectStore;

        let dir = std::env::temp_dir().join(format!(
            "tdb_replace_seg_cold_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ColumnarStore::open(&dir).unwrap();
        let spans = vec![
            mk_span(TraceId::new_random(), 10, Some(JsonValue::String("p1".into()))),
            mk_span(TraceId::new_random(), 11, Some(JsonValue::String("p1".into()))),
            mk_span(TraceId::new_random(), 12, Some(JsonValue::String("p1".into()))),
            mk_span(TraceId::new_random(), 13, Some(JsonValue::String("p1".into()))),
        ];
        let old_id = store.flush_spans(&spans, 10, 13).unwrap().zonemap.segment_id;
        let old_local_path = store.segments[0].path.clone();
        let seg_bytes = fs::read(&old_local_path).unwrap();

        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let remote_key = "cold/seg_00000001.tseg".to_string();
        obj_store.put(&remote_key, &seg_bytes).unwrap();
        assert!(
            store
                .mark_segment_cold(old_id, remote_key.clone(), Arc::clone(&obj_store))
                .unwrap()
        );
        assert!(store.segments[0].is_cold_remote());

        // Create a local `.tdv` sidecar on the cold segment to verify cold retirement unlinks it.
        store.soft_delete_rows_in_segment(old_id, &[0]).unwrap();
        let old_tdv = tdv_path_for_segment(&old_local_path);
        assert!(old_tdv.exists(), "cold segment should have local .tdv sidecar");

        // Failure path: MANIFEST swap error must clean up unlisted file and leave cold segment intact.
        let manifest_tmp = dir.join("MANIFEST.tmp");
        fs::create_dir(&manifest_tmp).unwrap();
        let kept = spans[1..].to_vec();
        assert!(store.replace_segment(old_id, &kept, 13, None).is_err());
        assert!(!dir.join("seg_00000002.tseg").exists());
        assert!(old_tdv.exists(), "failed swap must preserve old cold .tdv");
        assert!(obj_store.exists(&remote_key).unwrap());
        assert_eq!(store.segments.len(), 1);
        assert_eq!(store.segments[0].zonemap.segment_id, old_id);

        // Success path: cold segment is swapped out, local `.tdv` is unlinked, and remote handle returned.
        fs::remove_dir(&manifest_tmp).unwrap();
        let replaced = store.replace_segment(old_id, &kept, 13, None).unwrap();
        assert_eq!(replaced.segment.zonemap.segment_id, 2);
        assert!(!replaced.segment.is_cold_remote());
        assert!(
            !old_tdv.exists(),
            "committed replace_segment must unlink local .tdv sidecar of retired cold segment"
        );
        let (returned_key, returned_store) = replaced
            .old_remote
            .expect("replace_segment must return old remote_key and remote_store for cold segment");
        assert_eq!(returned_key, remote_key);
        assert!(
            returned_store.exists(&returned_key).unwrap(),
            "caller owns deleting the remote cold object after swap"
        );
        assert_eq!(store.segments.len(), 1);
        assert_eq!(store.segments[0].zonemap.segment_id, 2);
        drop(store);

        let reopened = ColumnarStore::open(&dir).unwrap();
        assert_eq!(reopened.segments.len(), 1);
        assert_eq!(reopened.segments[0].zonemap.segment_id, 2);
        assert_eq!(reopened.segments[0].read_all_spans().unwrap().len(), 3);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_segment_missing_old_id_leaves_store_unchanged() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_replace_seg_missing_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ColumnarStore::open(&dir).unwrap();
        let spans = vec![mk_span(
            TraceId::new_random(),
            1,
            Some(JsonValue::String("p1".into())),
        )];
        store.flush_spans(&spans, 1, 1).unwrap();
        assert!(store.replace_segment(999, &spans, 1, None).is_err());
        assert_eq!(store.segments.len(), 1);
        assert_eq!(store.next_segment_id(), 2);
        assert!(!dir.join("seg_00000002.tseg").exists());
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_raft_member_empty_dir_uses_segment_id_order_and_description() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_multi_raft_member_empty_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let mut store = ColumnarStore::open(&dir).unwrap();
        assert!(!store.in_shard());
        assert!(
            store.write_order(),
            "empty folder defaults to write_order without multi_raft_member"
        );
        store.set_multi_raft_member(true);
        assert!(store.in_shard());
        assert!(
            !store.write_order(),
            "empty folder with multi_raft_member=true must use segment_id order"
        );
        assert_eq!(
            store.write_order_startup_description(),
            ("segment_id", "multi-raft shard".to_string()),
            "write_order_startup_description must report segment_id for multi-raft shard"
        );

        // Apply level 2: shard stays in segment_id order.
        let level_atomic = Arc::new(std::sync::atomic::AtomicU32::new(2));
        store.set_raft_apply_level(Arc::clone(&level_atomic));
        assert!(store.in_shard());
        assert!(!store.stores_in_write_order());
        assert!(!store.write_order());
        assert_eq!(
            store.write_order_startup_description(),
            ("segment_id", "raft_apply_level=2".to_string()),
            "apply level 2 must report segment_id"
        );

        // Apply level 3: shard switches to write_order while remaining in_shard().
        level_atomic.store(3, std::sync::atomic::Ordering::Release);
        assert!(store.in_shard());
        assert!(store.stores_in_write_order());
        assert!(store.write_order());
        assert_eq!(
            store.write_order_startup_description(),
            ("write_order", "raft_apply_level=3".to_string()),
            "apply level 3 must report write_order"
        );

        // Read-only manifest level takes precedence over raft_apply_level when set.
        store.set_manifest_has_raft_checkpoint(true);
        store.set_manifest_raft_apply_level(Some(2));
        assert!(store.in_shard());
        assert!(!store.stores_in_write_order());
        assert!(!store.write_order());
        assert_eq!(
            store.write_order_startup_description(),
            ("segment_id", "manifest raft_apply_level=2".to_string()),
        );
        store.set_manifest_raft_apply_level(Some(3));
        assert!(store.in_shard());
        assert!(store.stores_in_write_order());
        assert!(store.write_order());
        assert_eq!(
            store.write_order_startup_description(),
            ("write_order", "manifest raft_apply_level=3".to_string()),
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zonemap_replaces_segment_id_tlv_tag14_roundtrip_and_order() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_zm_replaces_tag14_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let seg = ColumnarSegment::write(
            &dir,
            7,
            1,
            14,
            &[mk_span(TraceId::new_random(), 1, None)],
        )
        .unwrap();

        // Normal flushes omit tag 14 completely and preserve the trailing TLV layout.
        assert_eq!(seg.zonemap.replaces_segment_id, None);
        let base_enc = seg.zonemap.encode();
        let base_tail = base_enc.len() - 13;
        assert_eq!(base_enc[base_tail], 9);
        assert_eq!(base_enc[base_tail + 4], MAY_HAVE_DUP_SPAN_IDS_TAG);
        assert_eq!(base_enc[base_tail + 7], PAYLOAD_EFFECTIVE_TEXT_TAG);
        assert_eq!(base_enc[base_tail + 10], 10);
        assert_eq!(
            SegmentZoneMap::decode(&base_enc).unwrap().replaces_segment_id,
            None
        );

        // When set, tag 14 is written immediately before tag 9 with an 8-byte LE u64 payload.
        let mut with_replaces = seg.zonemap.clone();
        with_replaces.replaces_segment_id = Some(42);
        let enc = with_replaces.encode();
        assert_eq!(
            enc.len(),
            base_enc.len() + 10,
            "tag 14 adds 1B tag + 1B varint length + 8B u64 payload"
        );
        let tag14_pos = base_tail;
        assert_eq!(enc[tag14_pos], REPLACES_SEGMENT_ID_TAG);
        assert_eq!(enc[tag14_pos + 1], 8u8);
        assert_eq!(
            &enc[tag14_pos + 2..tag14_pos + 10],
            &42u64.to_le_bytes()
        );
        assert_eq!(enc[tag14_pos + 10], 9, "tag 14 must precede tag 9");

        let decoded = SegmentZoneMap::decode(&enc).unwrap();
        assert_eq!(decoded.replaces_segment_id, Some(42));
        assert_eq!(
            decoded.has_upper_case_expansion,
            with_replaces.has_upper_case_expansion
        );
        assert_eq!(
            decoded.may_have_duplicate_span_ids,
            with_replaces.may_have_duplicate_span_ids
        );
        assert_eq!(
            decoded.payload_bloom_effective_text,
            with_replaces.payload_bloom_effective_text
        );
        assert_eq!(
            decoded.unicode_folded_blooms,
            with_replaces.unicode_folded_blooms
        );

        // Unknown length-prefixed TLV tags placed before tag 9 (the exact wire format older
        // readers see for tag 14) are skipped cleanly without losing any trailing flags.
        const UNKNOWN_FUTURE_TAG: u8 = 99;
        let mut with_unknown_only = base_enc[..base_tail].to_vec();
        with_unknown_only.push(UNKNOWN_FUTURE_TAG);
        write_bytes(&42u64.to_le_bytes(), &mut with_unknown_only);
        with_unknown_only.extend_from_slice(&base_enc[base_tail..]);
        let decoded_unknown = SegmentZoneMap::decode(&with_unknown_only).unwrap();
        assert_eq!(decoded_unknown.replaces_segment_id, None);
        assert_eq!(
            decoded_unknown.has_upper_case_expansion,
            with_replaces.has_upper_case_expansion
        );
        assert_eq!(
            decoded_unknown.may_have_duplicate_span_ids,
            with_replaces.may_have_duplicate_span_ids
        );
        assert_eq!(
            decoded_unknown.payload_bloom_effective_text,
            with_replaces.payload_bloom_effective_text
        );
        assert_eq!(
            decoded_unknown.unicode_folded_blooms,
            with_replaces.unicode_folded_blooms
        );

        let mut with_tag14_and_unknown = enc[..tag14_pos + 10].to_vec();
        with_tag14_and_unknown.push(UNKNOWN_FUTURE_TAG);
        write_bytes(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4], &mut with_tag14_and_unknown);
        with_tag14_and_unknown.extend_from_slice(&enc[tag14_pos + 10..]);
        let decoded_both = SegmentZoneMap::decode(&with_tag14_and_unknown).unwrap();
        assert_eq!(decoded_both.replaces_segment_id, Some(42));
        assert_eq!(
            decoded_both.unicode_folded_blooms,
            with_replaces.unicode_folded_blooms
        );

        // Reject malformed tag 14 payloads whose length is not 8 bytes.
        let mut bad = base_enc[..base_tail].to_vec();
        bad.push(REPLACES_SEGMENT_ID_TAG);
        write_bytes(&[1, 2, 3, 4], &mut bad);
        bad.extend_from_slice(&base_enc[base_tail..]);
        assert!(SegmentZoneMap::decode(&bad).is_err());

        drop(seg);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_segment_preserves_chain_root_and_shard_omits_tag() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_replace_chain_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let s1 = vec![mk_span(TraceId::new_random(), 1, None)];
        let s2 = vec![
            mk_span(TraceId::new_random(), 2, None),
            mk_span(TraceId::new_random(), 3, None),
            mk_span(TraceId::new_random(), 4, None),
        ];
        let s3 = vec![mk_span(TraceId::new_random(), 5, None)];

        {
            let mut store = ColumnarStore::open(&dir).unwrap();
            let id1 = store.flush_spans(&s1, 1, 7).unwrap().zonemap.segment_id;
            let id2 = store.flush_spans(&s2, 1, 14).unwrap().zonemap.segment_id;
            let id3 = store.flush_spans(&s3, 1, 14).unwrap().zonemap.segment_id;
            assert_eq!((id1, id2, id3), (1, 2, 3));
            assert!(store.segments.iter().all(|s| s.zonemap.replaces_segment_id.is_none()));

            // First single-file rewrite of seg 2 -> seg 4 remembers origin 2.
            let r1 = store.replace_segment(id2, &s2[..2], 14, None).unwrap();
            assert_eq!(r1.segment.zonemap.segment_id, 4);
            assert_eq!(r1.segment.zonemap.replaces_segment_id, Some(2));
            assert_eq!((r1.segment.zonemap.min_lsn, r1.segment.zonemap.max_lsn), (1, 14));
            let seg3 = store.segments.iter().find(|s| s.zonemap.segment_id == 3).unwrap();
            assert_eq!(segment_write_order_key(&r1.segment), (14, 2, 4));
            assert_eq!(segment_write_order_key(seg3), (14, 3, 3));
            assert!(segment_write_order_key(&r1.segment) < segment_write_order_key(seg3));

            // Second single-file rewrite of seg 4 -> seg 5 preserves chain root 2.
            let r2 = store.replace_segment(4, &s2[..1], 14, None).unwrap();
            assert_eq!(r2.segment.zonemap.segment_id, 5);
            assert_eq!(r2.segment.zonemap.replaces_segment_id, Some(2));
            let seg3 = store.segments.iter().find(|s| s.zonemap.segment_id == 3).unwrap();
            assert_eq!(segment_write_order_key(&r2.segment), (14, 2, 5));
            assert!(segment_write_order_key(&r2.segment) < segment_write_order_key(seg3));
        }

        // Manifest stays v1.13.2-compatible (no replaces_segment_id entry) while reopen reads tag 14.
        let manifest_text = fs::read_to_string(dir.join("MANIFEST")).unwrap();
        assert!(!manifest_text.contains("replaces_segment_id"));
        let reopened = ColumnarStore::open(&dir).unwrap();
        let seg5 = reopened.segments.iter().find(|s| s.zonemap.segment_id == 5).unwrap();
        assert_eq!(seg5.zonemap.replaces_segment_id, Some(2));
        let seg3 = reopened.segments.iter().find(|s| s.zonemap.segment_id == 3).unwrap();
        assert_eq!(seg3.zonemap.replaces_segment_id, None);
        assert!(segment_write_order_key(seg5) < segment_write_order_key(seg3));
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);

        // Multi-Raft shard store (`!write_order()`) never writes tag 14 on single-file rewrites.
        let shard_dir = std::env::temp_dir().join(format!(
            "trajectdb_replace_shard_notag_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&shard_dir).unwrap();
        let mut shard_store = ColumnarStore::open(&shard_dir).unwrap();
        shard_store.set_multi_raft_member(true);
        shard_store.flush_spans(&s1, 1, 7).unwrap();
        let sid2 = shard_store.flush_spans(&s2, 1, 14).unwrap().zonemap.segment_id;
        shard_store.flush_spans(&s3, 1, 14).unwrap();
        let sr = shard_store.replace_segment(sid2, &s2[..2], 14, None).unwrap();
        assert_eq!(sr.segment.zonemap.segment_id, 4);
        assert_eq!(sr.segment.zonemap.replaces_segment_id, None);
        drop(shard_store);
        let _ = fs::remove_dir_all(&shard_dir);
    }

    #[test]
    fn stores_in_write_order_and_start_order_only_control_copy_order() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_copy_order_unit_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        // `stores_in_write_order` ignores thread-local forwarded apply level while `write_order` honors it.
        let mut store = ColumnarStore::open(&dir).unwrap();
        assert!(store.stores_in_write_order());
        assert!(store.write_order());
        {
            let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(2);
            assert!(
                store.stores_in_write_order(),
                "stores_in_write_order must ignore thread-local forwarded apply level"
            );
            assert!(
                !store.write_order(),
                "write_order must still honor thread-local forwarded apply level"
            );
        }
        store.set_multi_raft_member(true);
        assert!(store.in_shard());
        assert!(!store.stores_in_write_order());
        assert!(!store.write_order());
        {
            let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(3);
            assert!(
                !store.stores_in_write_order(),
                "stores_in_write_order must follow store level, not forwarded level 3"
            );
            assert!(
                store.write_order(),
                "write_order must follow forwarded apply level 3 even on an unknown-level shard"
            );
            assert!(store.in_shard());
        }
        store.set_raft_apply_level(Arc::new(std::sync::atomic::AtomicU32::new(3)));
        assert!(store.stores_in_write_order());
        assert!(store.write_order());
        assert!(store.in_shard());
        {
            let _scope = crate::cluster::apply_level::ApplyLevelScope::enter(2);
            assert!(
                store.stores_in_write_order(),
                "stores_in_write_order must stay true on a level-3 shard during a level-2 entry"
            );
            assert!(
                !store.write_order(),
                "write_order must return false inside a level-2 entry on a level-3 shard"
            );
            assert!(store.in_shard());
        }

        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut p1 = mk_span(tid, 9_000_000, Some(JsonValue::String("p1".into())));
        p1.span_id = sid;
        p1.name = "chat".into();
        p1.status = crate::model::span::SpanStatus::Error;
        let mut p2 = mk_span(tid, 1_000_000, Some(JsonValue::String("p1".into())));
        p2.span_id = sid;
        p2.output_text = "4".into();
        p2.status = crate::model::span::SpanStatus::Ok;

        // Zero span IDs keep pure start_ns order even when start_order_only = false.
        let mut z1 = mk_span(tid, 8_000_000, Some(JsonValue::String("p1".into())));
        z1.span_id = SpanId::ZERO;
        z1.name = "z_later_start".into();
        let mut z2 = mk_span(tid, 2_000_000, Some(JsonValue::String("p1".into())));
        z2.span_id = SpanId::ZERO;
        z2.name = "z_earlier_start".into();

        let input = vec![p1.clone(), p2.clone(), z1.clone(), z2.clone()];

        let seg_keep = ColumnarSegment::write_with_segment_options_order(
            &dir,
            91,
            &input,
            SegmentWriteOptions {
                min_lsn: 1,
                max_lsn: 4,
                key_ring: None,
                merkle_handle: None,
                allow_mmap: false,
                build_fst: false,
                profile: CompressionProfile::Fast,
                replaces_segment_id: None,
            },
            false,
        )
        .unwrap();
        let rows_keep = seg_keep.read_all_spans().unwrap();
        assert_eq!(rows_keep.len(), 4, "all rows stay");
        let copies_keep: Vec<&Span> = rows_keep.iter().filter(|s| s.span_id == sid).collect();
        assert_eq!(copies_keep.len(), 2);
        assert_eq!(copies_keep[0].encode_bin(), p1.encode_bin(), "P1 stays first with unchanged bytes");
        assert_eq!(copies_keep[1].encode_bin(), p2.encode_bin(), "P2 stays second with unchanged bytes");
        let zeros_keep: Vec<&Span> = rows_keep.iter().filter(|s| s.span_id.is_zero()).collect();
        assert_eq!(zeros_keep.len(), 2);
        assert_eq!(zeros_keep[0].name, "z_earlier_start", "zero span IDs keep start_ns order");
        assert_eq!(zeros_keep[1].name, "z_later_start");

        let seg_start_only = ColumnarSegment::write_with_segment_options_order(
            &dir,
            92,
            &input,
            SegmentWriteOptions {
                min_lsn: 1,
                max_lsn: 4,
                key_ring: None,
                merkle_handle: None,
                allow_mmap: false,
                build_fst: false,
                profile: CompressionProfile::Fast,
                replaces_segment_id: None,
            },
            true,
        )
        .unwrap();
        let rows_start = seg_start_only.read_all_spans().unwrap();
        let copies_start: Vec<&Span> = rows_start.iter().filter(|s| s.span_id == sid).collect();
        assert_eq!(copies_start.len(), 2);
        assert_eq!(
            copies_start[0].encode_bin(),
            p2.encode_bin(),
            "start_order_only=true keeps legacy start_ns order (P2 before P1)"
        );
        assert_eq!(copies_start[1].encode_bin(), p1.encode_bin());

        drop(seg_keep);
        drop(seg_start_only);
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reencrypt_plaintext_segments_preserves_write_order_for_local_and_cold_files() {
        use crate::storage::object_store::InMemoryObjectStore;

        let ring = KeyRing::new(1, [0x5Au8; 32]);
        let s1 = vec![mk_span(TraceId::new_random(), 1, None)];
        let s2 = vec![mk_span(TraceId::new_random(), 2, None)];
        let s3 = vec![mk_span(TraceId::new_random(), 3, None)];

        // Case A (local plaintext re-encryption): seg 2 is plaintext while seg 3 is already
        // encrypted, so re-encryption rewrites seg 2 alone to a segment ID > 3 with replaces=Some(2).
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_reenc_local_sfr_{}",
                SpanId::new_random().to_hex()
            ));
            fs::create_dir_all(&dir).unwrap();
            let mut store = ColumnarStore::open(&dir).unwrap();
            let id1 = store.flush_spans(&s1, 1, 7).unwrap().zonemap.segment_id;
            let id2 = store.flush_spans(&s2, 1, 14).unwrap().zonemap.segment_id;
            store.key_ring = Some(ring.clone());
            let id3 = store.flush_spans(&s3, 1, 14).unwrap().zonemap.segment_id;
            assert_eq!((id1, id2, id3), (1, 2, 3));
            store.key_ring = None;

            assert!(store.reencrypt_plaintext_segments(&ring).unwrap());
            store.key_ring = Some(ring.clone());

            let seg3 = store.segments.iter().find(|s| s.zonemap.segment_id == id3).unwrap();
            assert_eq!(seg3.zonemap.replaces_segment_id, None);
            let rewritten_f2 = store
                .segments
                .iter()
                .find(|s| s.zonemap.replaces_segment_id == Some(id2))
                .expect("re-encrypted local file 2 must carry replaces_segment_id = Some(2)");
            assert!(rewritten_f2.zonemap.segment_id > id3);
            assert_eq!((rewritten_f2.zonemap.min_lsn, rewritten_f2.zonemap.max_lsn), (1, 14));
            assert!(segment_write_order_key(rewritten_f2) < segment_write_order_key(seg3));
            drop(store);

            let reopened = ColumnarStore::open_with_keyring(&dir, Some(ring.clone())).unwrap();
            let r_f2 = reopened
                .segments
                .iter()
                .find(|s| s.zonemap.replaces_segment_id == Some(id2))
                .expect("re-encrypted local file 2 tag 14 must survive reopen");
            let r_f3 = reopened.segments.iter().find(|s| s.zonemap.segment_id == id3).unwrap();
            assert!(segment_write_order_key(r_f2) < segment_write_order_key(r_f3));
            drop(reopened);
            let _ = fs::remove_dir_all(&dir);
        }

        // Case B (cold-remote plaintext re-encryption): seg 2 is a plaintext cold segment
        // while seg 3 is already encrypted, so re-encryption rewrites cold seg 2 to a new cold
        // segment ID > 3 with replaces=Some(2).
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_reenc_cold_sfr_{}",
                SpanId::new_random().to_hex()
            ));
            fs::create_dir_all(&dir).unwrap();
            let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let mut store = ColumnarStore::open(&dir).unwrap();
            let id1 = store.flush_spans(&s1, 1, 7).unwrap().zonemap.segment_id;
            let (id2, f2_path) = {
                let seg = store.flush_spans(&s2, 1, 14).unwrap();
                (seg.zonemap.segment_id, seg.path.clone())
            };
            let remote_key = format!("cold/seg_{id2:08}.tseg");
            obj_store.put(&remote_key, &fs::read(&f2_path).unwrap()).unwrap();
            assert!(store
                .mark_segment_cold(id2, remote_key, Arc::clone(&obj_store))
                .unwrap());

            store.key_ring = Some(ring.clone());
            let id3 = store.flush_spans(&s3, 1, 14).unwrap().zonemap.segment_id;
            assert_eq!((id1, id2, id3), (1, 2, 3));
            store.key_ring = None;

            assert!(store.reencrypt_plaintext_segments(&ring).unwrap());
            store.key_ring = Some(ring.clone());

            let seg3 = store.segments.iter().find(|s| s.zonemap.segment_id == id3).unwrap();
            assert_eq!(seg3.zonemap.replaces_segment_id, None);
            let rewritten_cold_f2 = store
                .segments
                .iter()
                .find(|s| s.zonemap.replaces_segment_id == Some(id2))
                .expect("re-encrypted cold file 2 must carry replaces_segment_id = Some(2)");
            assert!(rewritten_cold_f2.is_cold_remote());
            assert!(rewritten_cold_f2.zonemap.segment_id > id3);
            assert_eq!(
                (rewritten_cold_f2.zonemap.min_lsn, rewritten_cold_f2.zonemap.max_lsn),
                (1, 14)
            );
            assert!(segment_write_order_key(rewritten_cold_f2) < segment_write_order_key(seg3));
            drop(store);

            let mut reopened = ColumnarStore::open_with_keyring(&dir, Some(ring.clone())).unwrap();
            reopened.attach_cold_store(Arc::clone(&obj_store)).unwrap();
            let r_f2 = reopened
                .segments
                .iter()
                .find(|s| s.zonemap.replaces_segment_id == Some(id2))
                .expect("re-encrypted cold file 2 tag 14 must survive reopen + attach");
            assert!(r_f2.is_cold_remote());
            let r_f3 = reopened.segments.iter().find(|s| s.zonemap.segment_id == id3).unwrap();
            assert!(segment_write_order_key(r_f2) < segment_write_order_key(r_f3));
            drop(reopened);
            let _ = fs::remove_dir_all(&dir);
        }

        // Case C: Multi-Raft shard (`!write_order()`) omits replaces_segment_id on re-encryption.
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_reenc_shard_sfr_{}",
                SpanId::new_random().to_hex()
            ));
            fs::create_dir_all(&dir).unwrap();
            let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let mut store = ColumnarStore::open(&dir).unwrap();
            store.set_multi_raft_member(true);
            store.flush_spans(&s1, 1, 7).unwrap();
            let (id2, f2_path) = {
                let seg = store.flush_spans(&s2, 1, 14).unwrap();
                (seg.zonemap.segment_id, seg.path.clone())
            };
            let remote_key = format!("cold/seg_{id2:08}.tseg");
            obj_store.put(&remote_key, &fs::read(&f2_path).unwrap()).unwrap();
            assert!(store
                .mark_segment_cold(id2, remote_key, Arc::clone(&obj_store))
                .unwrap());
            assert!(store.reencrypt_plaintext_segments(&ring).unwrap());
            assert!(
                store
                    .segments
                    .iter()
                    .all(|s| s.zonemap.replaces_segment_id.is_none()),
                "shard re-encryption must never write replaces_segment_id"
            );
            drop(store);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn deferred_cold_purge_replay_on_remount_preserves_write_order() {
        use crate::storage::object_store::InMemoryObjectStore;

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_deferred_cold_purge_sfr_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

        let tid_x = TraceId::new_random();
        let mut old_x = mk_span(tid_x, 10, None);
        old_x.user_id = "user_keep".into();
        let mut victim = mk_span(TraceId::new_random(), 11, None);
        victim.user_id = "user_erase_deferred".into();
        let mut new_x = mk_span(tid_x, 20, None);
        new_x.span_id = old_x.span_id;
        new_x.user_id = "user_keep".into();

        // Write files 1..4 and move files 2 and 3 to cold storage.
        let (f2_id, f3_id) = {
            let mut store = ColumnarStore::open(&dir).unwrap();
            store
                .flush_spans(&[mk_span(TraceId::new_random(), 1, None)], 1, 7)
                .unwrap();
            let (id2, p2) = {
                let s = store.flush_spans(&[old_x.clone(), victim], 1, 14).unwrap();
                (s.zonemap.segment_id, s.path.clone())
            };
            let (id3, p3) = {
                let s = store.flush_spans(&[new_x.clone()], 1, 14).unwrap();
                (s.zonemap.segment_id, s.path.clone())
            };
            store
                .flush_spans(&[mk_span(TraceId::new_random(), 30, None)], 1, 14)
                .unwrap();
            for (sid, p) in [(id2, p2), (id3, p3)] {
                let rk = format!("cold/seg_{sid:08}.tseg");
                obj_store.put(&rk, &fs::read(&p).unwrap()).unwrap();
                assert!(store.mark_segment_cold(sid, rk, Arc::clone(&obj_store)).unwrap());
            }
            (id2, id3)
        };

        // Reopen with cold store detached and record a deferred user purge targeting only file 2.
        {
            let mut store = ColumnarStore::open(&dir).unwrap();
            assert!(store.has_pending_cold());
            let _ = store.purge_user_during_replay("user_erase_deferred").unwrap();
            assert!(store.has_deferred_gdpr_purges());
        }

        // Reopen and re-attach cold store: mount_pending_cold_segments replays the deferred purge
        // on file 2, rewriting file 2 alone with replaces_segment_id = Some(2).
        {
            let mut store = ColumnarStore::open(&dir).unwrap();
            store.attach_cold_store(Arc::clone(&obj_store)).unwrap();
            assert!(!store.has_pending_cold());
            assert!(!store.has_deferred_gdpr_purges());

            let seg3 = store
                .segments
                .iter()
                .find(|s| s.zonemap.segment_id == f3_id)
                .expect("cold file 3 must keep its segment ID");
            assert_eq!(seg3.zonemap.replaces_segment_id, None);
            let rewritten_f2 = store
                .segments
                .iter()
                .find(|s| s.zonemap.replaces_segment_id == Some(f2_id))
                .expect("deferred-purge rewrite of file 2 must carry replaces_segment_id = Some(2)");
            assert!(rewritten_f2.zonemap.segment_id > f3_id);
            assert_eq!((rewritten_f2.zonemap.min_lsn, rewritten_f2.zonemap.max_lsn), (1, 14));
            let remaining = rewritten_f2.read_all_spans().unwrap();
            assert_eq!(remaining.len(), 1);
            assert_eq!(remaining[0].user_id, "user_keep");
            assert!(segment_write_order_key(rewritten_f2) < segment_write_order_key(seg3));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_local_segments_live_only_rewrite_preserves_write_order() {
        use crate::storage::compactor::ManifestCatalog;
        use crate::storage::object_store::InMemoryObjectStore;

        let s1 = vec![mk_span(TraceId::new_random(), 1, None)];
        let s2 = vec![
            mk_span(TraceId::new_random(), 2, None),
            mk_span(TraceId::new_random(), 3, None),
        ];
        let s3 = vec![mk_span(TraceId::new_random(), 4, None)];
        let s4 = vec![mk_span(TraceId::new_random(), 5, None)];

        // Standalone (`write_order() == true`): live-only upload rewrite preserves origin 2.
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_publish_live_only_sfr_{}",
                SpanId::new_random().to_hex()
            ));
            fs::create_dir_all(&dir).unwrap();
            let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let prefix = "pub_live_only_sfr";

            let mut store = ColumnarStore::open(&dir).unwrap();
            store.flush_spans(&s1, 1, 7).unwrap();
            let id2 = store.flush_spans(&s2, 1, 14).unwrap().zonemap.segment_id;
            let id3 = store.flush_spans(&s3, 1, 14).unwrap().zonemap.segment_id;
            store.flush_spans(&s4, 1, 14).unwrap();
            store.soft_delete_rows_in_segment(id2, &[0]).unwrap();

            store
                .publish_local_segments_to_object_store(Arc::clone(&obj_store), prefix, "w1")
                .unwrap();

            let catalog = ManifestCatalog::new(Arc::clone(&obj_store), prefix);
            let entries = catalog
                .load_latest()
                .unwrap()
                .unwrap()
                .all_segments(obj_store.as_ref())
                .unwrap();
            assert_eq!(entries.len(), 4);
            let rewritten_entry = entries
                .iter()
                .find(|e| e.segment_id > 4)
                .expect("live-only rewrite must allocate segment_id > 4");
            let seg3_entry = entries.iter().find(|e| e.segment_id == id3).unwrap();
            let remote_f2 = ColumnarSegment::open_remote(
                dir.join(&rewritten_entry.filename),
                rewritten_entry.object_key.clone(),
                rewritten_entry.file_size_bytes,
                Arc::clone(&obj_store),
                None,
            )
            .unwrap();
            let remote_f3 = ColumnarSegment::open_remote(
                dir.join(&seg3_entry.filename),
                seg3_entry.object_key.clone(),
                seg3_entry.file_size_bytes,
                Arc::clone(&obj_store),
                None,
            )
            .unwrap();
            assert_eq!(remote_f2.zonemap.replaces_segment_id, Some(id2));
            assert_eq!((remote_f2.zonemap.min_lsn, remote_f2.zonemap.max_lsn), (1, 14));
            assert_eq!(remote_f2.zonemap.row_count, 1);
            assert!(segment_write_order_key(&remote_f2) < segment_write_order_key(&remote_f3));
            drop(store);
            let _ = fs::remove_dir_all(&dir);
        }

        // Multi-Raft shard (`!write_order()`): live-only upload omits replaces_segment_id.
        {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_publish_live_only_shard_{}",
                SpanId::new_random().to_hex()
            ));
            fs::create_dir_all(&dir).unwrap();
            let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let prefix = "pub_live_only_shard";

            let mut store = ColumnarStore::open(&dir).unwrap();
            store.set_multi_raft_member(true);
            store.flush_spans(&s1, 1, 7).unwrap();
            let id2 = store.flush_spans(&s2, 1, 14).unwrap().zonemap.segment_id;
            store.flush_spans(&s3, 1, 14).unwrap();
            store.soft_delete_rows_in_segment(id2, &[0]).unwrap();
            store
                .publish_local_segments_to_object_store(Arc::clone(&obj_store), prefix, "w1")
                .unwrap();

            let catalog = ManifestCatalog::new(Arc::clone(&obj_store), prefix);
            for entry in catalog
                .load_latest()
                .unwrap()
                .unwrap()
                .all_segments(obj_store.as_ref())
                .unwrap()
            {
                let seg = ColumnarSegment::open_remote(
                    dir.join(&entry.filename),
                    entry.object_key,
                    entry.file_size_bytes,
                    Arc::clone(&obj_store),
                    None,
                )
                .unwrap();
                assert_eq!(seg.zonemap.replaces_segment_id, None);
            }
            drop(store);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn replace_segment_preserves_sibling_with_duplicate_segment_id() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_replace_seg_dup_id_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ColumnarStore::open(&dir).unwrap();

        let spans_a = vec![
            mk_span(TraceId::new_random(), 1, Some(JsonValue::String("a1".into()))),
            mk_span(TraceId::new_random(), 2, Some(JsonValue::String("a2".into()))),
            mk_span(TraceId::new_random(), 3, Some(JsonValue::String("a3".into()))),
        ];
        let seg_a = store.flush_spans(&spans_a, 1, 3).unwrap();
        assert_eq!(seg_a.zonemap.segment_id, 1);

        // Mount a second segment with the SAME numeric segment_id (1) under a distinct filename.
        let stage = dir.join("dup_stage");
        fs::create_dir_all(&stage).unwrap();
        let spans_b = vec![
            mk_span(TraceId::new_random(), 4, Some(JsonValue::String("b1".into()))),
            mk_span(TraceId::new_random(), 5, Some(JsonValue::String("b2".into()))),
        ];
        let written_b = ColumnarSegment::write(&stage, 1, 4, 5, &spans_b).unwrap();
        let src_b = written_b.path.clone();
        drop(written_b);
        let peer_path = dir.join("seg_00000001_peer.tseg");
        fs::copy(&src_b, &peer_path).unwrap();
        let src_b_tidx = tidx_path_for_segment(&src_b);
        if src_b_tidx.exists() {
            fs::copy(&src_b_tidx, tidx_path_for_segment(&peer_path)).unwrap();
        }
        let _ = fs::remove_dir_all(&stage);

        let seg_b = ColumnarSegment::open(&peer_path).unwrap();
        assert_eq!(seg_b.zonemap.segment_id, 1);
        store.swap_segments(vec![seg_b], &[], 5).unwrap();
        assert_eq!(store.segments.len(), 2);
        assert_eq!(store.segments[0].zonemap.segment_id, 1);
        assert_eq!(store.segments[1].zonemap.segment_id, 1);

        // Replace the first segment (id=1): the sibling segment with id=1 must remain intact!
        let kept_a = spans_a[1..].to_vec();
        let replaced = store.replace_segment(1, &kept_a, 3, None).unwrap();
        assert_eq!(replaced.segment.zonemap.segment_id, 2);
        assert_eq!(
            store.segments.len(),
            2,
            "replacing one duplicate-ID segment must keep the sibling mounted"
        );
        assert!(
            peer_path.exists(),
            "sibling duplicate-ID segment file must not be unlinked"
        );
        let manifest_txt = fs::read_to_string(dir.join("MANIFEST")).unwrap();
        assert!(
            manifest_txt.contains("seg_00000001_peer.tseg"),
            "MANIFEST must still list sibling segment; got: {manifest_txt}"
        );
        assert!(manifest_txt.contains("seg_00000002.tseg"));
        assert!(!manifest_txt.contains("seg=seg_00000001.tseg\n"));

        // Replacing the already-replaced path again must skip with Ok(None) and leave the sibling
        // sharing the same numeric segment_id untouched!
        let skipped = store
            .replace_segment_by_path(1, &dir.join("seg_00000001.tseg"), &kept_a, 3, None)
            .expect("already-replaced path must skip without error");
        assert!(
            skipped.is_none(),
            "already-replaced path must return Ok(None)"
        );
        assert_eq!(store.segments.len(), 2);
        assert!(peer_path.exists());

        let total_rows: usize = store
            .segments
            .iter()
            .map(|s| s.read_all_spans().unwrap().len())
            .sum();
        assert_eq!(total_rows, 4, "2 kept from A + 2 untouched from B");
        drop(replaced);
        drop(store);

        let reopened = ColumnarStore::open(&dir).unwrap();
        assert_eq!(reopened.segments.len(), 2);
        let reopened_rows: usize = reopened
            .segments
            .iter()
            .map(|s| s.read_all_spans().unwrap().len())
            .sum();
        assert_eq!(reopened_rows, 4);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn segment_id_mounted_once_counts_exact_mounts() {
        let dir = std::env::temp_dir().join(format!(
            "cs-mounted-once-{}",
            crate::model::ids::TraceId::new_random().to_hex()
        ));
        let mut store = ColumnarStore::open(&dir).unwrap();
        assert!(!store.segment_id_mounted_once(1));

        let s1 = Span {
            trace_id: crate::model::ids::TraceId::new_random(),
            span_id: crate::model::ids::SpanId::new_random(),
            name: "s1".into(),
            start_ns: 100,
            end_ns: 200,
            ..Default::default()
        };
        store.flush_spans(std::slice::from_ref(&s1), 1, 1).unwrap();
        assert!(store.segment_id_mounted_once(1));
        assert!(!store.segment_id_mounted_once(2));

        let stage = dir.join("stage_dup");
        std::fs::create_dir_all(&stage).unwrap();
        let written = ColumnarSegment::write(&stage, 1, 2, 2, &[s1]).unwrap();
        let dup_path = dir.join("seg_00000001_dup.tseg");
        std::fs::copy(&written.path, &dup_path).unwrap();
        drop(written);
        let _ = std::fs::remove_dir_all(&stage);

        let dup_seg = ColumnarSegment::open(&dup_path).unwrap();
        store.swap_segments(vec![dup_seg], &[], 0).unwrap();
        assert!(!store.segment_id_mounted_once(1));

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn soft_delete_lww_superseded_rows_by_path_targets_exact_segment_and_keeps_non_lww_rev() {
        let dir = std::env::temp_dir().join(format!(
            "cs-lww-by-path-{}",
            TraceId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut store = ColumnarStore::open(&dir).unwrap();

        let spans_first = vec![
            mk_span(TraceId::new_random(), 1, Some(JsonValue::String("a1".into()))),
            mk_span(TraceId::new_random(), 2, Some(JsonValue::String("a2".into()))),
        ];
        let seg_first = store.flush_spans(&spans_first, 1, 2).unwrap();
        assert_eq!(seg_first.zonemap.segment_id, 1);

        let stage = dir.join("stage_peer");
        fs::create_dir_all(&stage).unwrap();
        let spans_second = vec![
            mk_span(TraceId::new_random(), 3, Some(JsonValue::String("b1".into()))),
            mk_span(TraceId::new_random(), 4, Some(JsonValue::String("b2".into()))),
        ];
        let written = ColumnarSegment::write(&stage, 1, 3, 4, &spans_second).unwrap();
        let peer_path = dir.join("seg_00000001_peer.tseg");
        fs::copy(&written.path, &peer_path).unwrap();
        drop(written);
        let _ = fs::remove_dir_all(&stage);

        let peer_seg = ColumnarSegment::open(&peer_path).unwrap();
        store.swap_segments(vec![peer_seg], &[], 4).unwrap();
        assert_eq!(store.segments.len(), 2);
        assert_eq!(store.segments[0].zonemap.segment_id, 1);
        assert_eq!(store.segments[1].zonemap.segment_id, 1);

        let newly = store
            .soft_delete_lww_superseded_rows_in_segment_by_path(1, &peer_path, &[0])
            .unwrap();
        assert_eq!(newly, 1);
        assert_eq!(
            store.segments[0].live_row_count(),
            2,
            "first segment sharing segment_id 1 must remain untouched"
        );
        assert_eq!(
            store.segments[1].live_row_count(),
            1,
            "targeted peer segment must mark row 0 superseded"
        );
        assert!(store.segments[1].is_row_deleted(0));
        assert!(!store.segments[1].is_row_deleted(1));
        assert_eq!(
            store.segments[0].non_lww_tdv_revision(),
            0,
            "LWW supersede must not bump non_lww_tdv_revision on untouched segment"
        );
        assert_eq!(
            store.segments[1].non_lww_tdv_revision(),
            0,
            "LWW supersede must not bump non_lww_tdv_revision so running merges carry forward delta"
        );

        let missing = store
            .soft_delete_lww_superseded_rows_in_segment_by_path(
                1,
                &dir.join("seg_00000001_missing.tseg"),
                &[0],
            )
            .unwrap();
        assert_eq!(missing, 0);

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn has_whole_attr_prefix_distinguishes_whole_and_split_parents() {
        use crate::codec::json::JsonValue;
        use crate::storage::attr_store::MAX_ATTR_NESTING_DEPTH;

        let dir = std::env::temp_dir().join(format!(
            "tdb_col_whole_prefix_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();

        let mut span = mk_span(TraceId::new_random(), 1, None);
        span.attributes.insert(
            "messages".into(),
            JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([(
                "role".into(),
                JsonValue::String("user".into()),
            )]))]),
        );
        span.attributes.insert(
            "nested".into(),
            JsonValue::Object(BTreeMap::from([(
                "items".into(),
                JsonValue::Array(vec![JsonValue::String("v".into())]),
            )])),
        );
        span.attributes.insert(
            "llm".into(),
            JsonValue::Object(BTreeMap::from([(
                "provider".into(),
                JsonValue::String("x".into()),
            )])),
        );
        span.attributes.insert(
            "split_msgs".into(),
            JsonValue::Object(BTreeMap::from([(
                "0".into(),
                JsonValue::Object(BTreeMap::from([(
                    "role".into(),
                    JsonValue::String("user".into()),
                )])),
            )])),
        );
        span.attributes.insert(
            "llm.input_messages.0.message.role".into(),
            JsonValue::String("user".into()),
        );
        span.attributes.insert(
            "a.b".into(),
            JsonValue::Array(vec![JsonValue::String("v".into())]),
        );
        span.attributes.insert(
            "offloaded".into(),
            JsonValue::String(format!("{}deadbeef", crate::engine::ATTR_CDC_JSON_PREFIX)),
        );
        // Object reaching `MAX_ATTR_NESTING_DEPTH` is stored whole at the depth limit.
        let mut deep_val = JsonValue::Object(BTreeMap::from([(
            "leaf".into(),
            JsonValue::String("ok".into()),
        )]));
        for level in (1..=MAX_ATTR_NESTING_DEPTH).rev() {
            deep_val = JsonValue::Object(BTreeMap::from([(format!("d{level}"), deep_val)]));
        }
        span.attributes.insert("deep".into(), deep_val);
        let mut deep_child_path = String::from("deep");
        for level in 1..=MAX_ATTR_NESTING_DEPTH {
            deep_child_path.push_str(&format!(".d{level}"));
        }
        deep_child_path.push_str(".leaf.0");

        let seg_fresh =
            ColumnarSegment::write(&dir, 8204, 1, 1, std::slice::from_ref(&span)).unwrap();
        let seg_reopened = ColumnarSegment::open(&seg_fresh.path).unwrap();
        assert!(seg_fresh.sa02_dir.is_some());
        assert!(seg_reopened.sa02_dir.is_none());

        for (label, seg) in [("fresh", &seg_fresh), ("reopened", &seg_reopened)] {
            assert!(seg.has_whole_attr_prefix("messages.0.role"), "{label}");
            assert!(seg.has_whole_attr_prefix("Messages.0.Role"), "{label}");
            assert!(seg.has_whole_attr_prefix("messages[0].role"), "{label}");
            assert!(seg.has_whole_attr_prefix("nested.items.0"), "{label}");
            assert!(seg.has_whole_attr_prefix("nested.items[0]"), "{label}");
            assert!(seg.has_whole_attr_prefix("Nested.Items.0"), "{label}");
            assert!(seg.has_whole_attr_prefix("messages."), "{label}");
            assert!(seg.has_whole_attr_prefix("offloaded.0.role"), "{label}");
            assert!(seg.has_whole_attr_prefix(&deep_child_path), "{label}");
            assert!(!seg.has_whole_attr_prefix("messages"), "{label}");
            assert!(
                !seg.has_whole_attr_prefix("llm.input_messages.0.message.role"),
                "{label}: split plain object `llm` is not stored whole"
            );
            assert!(
                !seg.has_whole_attr_prefix("split_msgs.0.role"),
                "{label}: split plain object `split_msgs` is not stored whole"
            );
            assert!(!seg.has_whole_attr_prefix(".messages.0"), "{label}");
            assert!(!seg.has_whole_attr_prefix("[0].role"), "{label}");

            // Flat dotted array `a.b` is stored whole under `a.b`, but its first segment `a`
            // is NOT in `unindexed_attr_val_keys` (so row-path descent from `a` cannot happen).
            assert!(seg.has_whole_attr_prefix("a.b.0.c"), "{label}");
            assert!(seg.has_whole_attr_prefix("a.b[0].c"), "{label}");
            assert!(!seg.has_whole_attr_prefix("a.bc.0"), "{label}");
            assert!(!seg.zonemap.unindexed_attr_val_keys.contains("a"), "{label}");
        }

        // When a segment has a non-empty overflow tail (e.g. a mixed-type key), prefixes not in
        // dedicated columns count as stored whole without reading the tail.
        let mut s_tail_1 = mk_span(TraceId::new_random(), 2, None);
        s_tail_1.attributes.insert(
            "mixed".into(),
            JsonValue::Array(vec![JsonValue::String("a".into())]),
        );
        s_tail_1.attributes.insert(
            "split".into(),
            JsonValue::Object(BTreeMap::from([(
                "0".into(),
                JsonValue::Object(BTreeMap::from([(
                    "role".into(),
                    JsonValue::String("user".into()),
                )])),
            )])),
        );
        let mut s_tail_2 = mk_span(TraceId::new_random(), 3, None);
        s_tail_2
            .attributes
            .insert("mixed".into(), JsonValue::Int(42));
        let seg_tail_fresh =
            ColumnarSegment::write(&dir, 8205, 2, 3, &[s_tail_1, s_tail_2]).unwrap();
        let seg_tail_reopened = ColumnarSegment::open(&seg_tail_fresh.path).unwrap();
        for (label, seg) in [
            ("tail_fresh", &seg_tail_fresh),
            ("tail_reopened", &seg_tail_reopened),
        ] {
            assert!(seg.has_whole_attr_prefix("mixed.0"), "{label}");
            assert!(seg.has_whole_attr_prefix("Mixed.0"), "{label}");
            assert!(seg.has_whole_attr_prefix("split.0.role"), "{label}");
        }

        drop(seg_fresh);
        drop(seg_reopened);
        drop(seg_tail_fresh);
        drop(seg_tail_reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_lww_tombstone_marks_respects_policy_counts_and_stale_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_reconcile_lww_marks_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let make_span = |tenant: &str, id: u64, ver: i64, zero_sid: bool| -> Span {
            Span {
                trace_id: TraceId((id as u128).to_be_bytes()),
                span_id: if zero_sid {
                    SpanId::ZERO
                } else {
                    SpanId(id.to_be_bytes())
                },
                start_ns: id + 1,
                end_ns: id + 2,
                attributes: [
                    ("tenant_id".into(), JsonValue::String(tenant.into())),
                    ("_version".into(), JsonValue::Int(ver)),
                ]
                .into(),
                name: format!("s_{tenant}_{id}"),
                ..Span::default()
            }
        };

        let sp_b2 = make_span("beta", 20, 1, false);
        let sp_a1 = make_span("alpha", 10, 1, false);
        let sp_a3_v3 = make_span("alpha", 30, 3, false);
        let sp_zero = make_span("alpha", 40, 1, true);
        let sp_unmarked = make_span("beta", 50, 1, false);

        let mut tomb_store =
            crate::engine::LwwTombstoneStore::open(Some(dir.clone()), None, true).unwrap();
        for sp in [&sp_b2, &sp_a1, &sp_a3_v3, &sp_zero] {
            tomb_store
                .record_tombstone(&sp.lww_key(), 2, 1, None)
                .unwrap();
        }
        tomb_store.checkpoint(None, false).unwrap();
        let snap = tomb_store.snapshot();

        // 1. DropMatched: drops sp_b2 and sp_a1 (count = 2), keeps sp_a3_v3 (v3 > 2), sp_zero, sp_unmarked.
        let mut rows: Vec<(SpanLwwKey, SpanLwwMerger)> = [
            sp_b2.clone(),
            sp_unmarked.clone(),
            sp_a3_v3.clone(),
            sp_zero.clone(),
            sp_a1.clone(),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, sp)| {
            let k = sp.lww_key();
            let v = sp.lww_version();
            (k, SpanLwwMerger::new(v, false, i as u128, sp))
        })
        .collect();
        let mut refs = Vec::new();
        let mut state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut rows,
            "unit_drop",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::DropMatched,
            &mut refs,
            &mut state,
            || Ok(()),
        )
        .unwrap();
        assert!(!state.lookup_failed);
        assert!(!state.kept_marked_rows);
        assert_eq!(state.dropped_by_mark, 2);
        assert!(rows[0].1.best_deleted()); // sp_b2
        assert!(!rows[1].1.best_deleted()); // sp_unmarked
        assert!(!rows[2].1.best_deleted()); // sp_a3_v3
        assert!(!rows[3].1.best_deleted()); // sp_zero
        assert!(rows[4].1.best_deleted()); // sp_a1

        // 2. KeepMatchedAndLeaveUnreconciled with matching live row: keeps row and marks kept_marked_rows.
        let mut keep_rows = vec![(
            sp_a1.lww_key(),
            SpanLwwMerger::new(1, false, 0, sp_a1.clone()),
        )];
        let mut keep_state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut keep_rows,
            "unit_keep",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::KeepMatchedAndLeaveUnreconciled,
            &mut refs,
            &mut keep_state,
            || Ok(()),
        )
        .unwrap();
        assert!(!keep_state.lookup_failed);
        assert!(keep_state.kept_marked_rows);
        assert_eq!(keep_state.dropped_by_mark, 0);
        assert!(!keep_rows[0].1.best_deleted());

        // 3. KeepMatchedAndLeaveUnreconciled with only unmatched / v3 > tv rows: kept_marked_rows stays false.
        let mut nomatch_rows = vec![
            (
                sp_a3_v3.lww_key(),
                SpanLwwMerger::new(3, false, 0, sp_a3_v3.clone()),
            ),
            (
                sp_unmarked.lww_key(),
                SpanLwwMerger::new(1, false, 1, sp_unmarked.clone()),
            ),
        ];
        let mut nomatch_state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut nomatch_rows,
            "unit_keep_nomatch",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::KeepMatchedAndLeaveUnreconciled,
            &mut refs,
            &mut nomatch_state,
            || Ok(()),
        )
        .unwrap();
        assert!(!nomatch_state.lookup_failed);
        assert!(!nomatch_state.kept_marked_rows);
        assert_eq!(nomatch_state.dropped_by_mark, 0);

        // 4. Stale snapshot whose .rrun file was replaced by checkpoint(None, true) sets lookup_failed.
        tomb_store.checkpoint(None, true).unwrap();
        let mut fail_rows = vec![(
            sp_a1.lww_key(),
            SpanLwwMerger::new(1, false, 0, sp_a1.clone()),
        )];
        let mut fail_state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut fail_rows,
            "unit_stale",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::DropMatched,
            &mut refs,
            &mut fail_state,
            || Ok(()),
        )
        .unwrap();
        assert!(fail_state.lookup_failed);
        assert_eq!(fail_state.dropped_by_mark, 0);
        assert!(!fail_rows[0].1.best_deleted());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_lww_tombstone_marks_keep_and_preserve_dedup_barrier_and_display_ids() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_reconcile_lww_keep_dedup_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sp_late = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-custom-alpha","span_id":"step-1","name":"gone","output_text":"old_out","_version":1}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let sp_v1_full = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-custom-beta","span_id":"step-2","name":"deleted_name","output_text":"deleted_out","_version":1}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let sp_v3_partial = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-custom-beta","span_id":"step-2","status":"OK","_version":3}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(sp_v3_partial.has_incomplete_partial_mask());

        let mut tomb_store =
            crate::engine::LwwTombstoneStore::open(Some(dir.clone()), None, true).unwrap();
        tomb_store
            .record_tombstone(&sp_late.lww_key(), 2, 1, None)
            .unwrap();
        tomb_store
            .record_tombstone(&sp_v1_full.lww_key(), 2, 2, None)
            .unwrap();
        tomb_store.checkpoint(None, false).unwrap();
        let snap = tomb_store.snapshot();

        // 1. Late row (v1 <= mark v2) is kept, counted, and logged using SELECT display IDs (not hex).
        let mut late_rows = vec![(
            sp_late.lww_key(),
            SpanLwwMerger::new(1, false, 0, sp_late.clone()),
        )];
        let mut refs = Vec::new();
        let mut late_state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut late_rows,
            "unit_keep_dedup_late",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::KeepAndPreserveDedup,
            &mut refs,
            &mut late_state,
            || Ok(()),
        )
        .unwrap();
        assert!(late_state.kept_marked_rows);
        assert_eq!(late_state.kept_late_count, 1);
        assert_eq!(
            late_state.kept_late_sample,
            vec!["trace_id=trace-custom-alpha, span_id=step-1".to_string()]
        );
        assert!(!late_rows[0].1.best_deleted());

        // 2. Living partial row (v3 > mark v2) with older v1 copy in the same merger:
        //    mark v2 is pushed as a barrier so deleted v1 name/output_text do NOT backfill v3,
        //    and kept_late_count stays 0.
        let mut merger = SpanLwwMerger::new(1, false, 0, sp_v1_full.clone());
        merger.push(3, false, 1, sp_v3_partial.clone());
        let mut partial_rows = vec![(sp_v3_partial.lww_key(), merger)];
        let mut partial_state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut partial_rows,
            "unit_keep_dedup_partial",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::KeepAndPreserveDedup,
            &mut refs,
            &mut partial_state,
            || Ok(()),
        )
        .unwrap();
        assert!(!partial_state.kept_marked_rows);
        assert_eq!(partial_state.kept_late_count, 0);
        let (_, del, _, finalized) = partial_rows.pop().unwrap().1.finalize();
        assert!(!del);
        assert_eq!(finalized.name, "");
        assert_eq!(finalized.output_text, "");
        assert_eq!(finalized.status, SpanStatus::Ok);

        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn reconcile_lww_tombstone_marks_partial_backfill_barrier_only() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_reconcile_lww_partial_barrier_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sp_late = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-partial-a","span_id":"step-1","name":"gone","output_text":"old","_version":1}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let sp_v1_full = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-partial-b","span_id":"step-2","name":"chat","output_text":"old","status":"OK","_version":1}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let sp_v3_partial = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-partial-b","span_id":"step-2","status":"OK","_version":3}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let sp_v3_no_older = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-partial-c","span_id":"step-3","status":"OK","_version":3}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let sp_v1_under_v5 = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-partial-d","span_id":"step-4","name":"old","output_text":"v1","_version":1}"#,
            )
            .unwrap(),
        )
        .unwrap();
        let sp_v3_under_v5 = Span::from_json(
            &crate::codec::json::parse(
                r#"{"trace_id":"trace-partial-d","span_id":"step-4","status":"OK","_version":3}"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(sp_v3_partial.has_incomplete_partial_mask());
        assert!(sp_v3_no_older.has_incomplete_partial_mask());
        assert!(sp_v3_under_v5.has_incomplete_partial_mask());

        let mut tomb_store =
            crate::engine::LwwTombstoneStore::open(Some(dir.clone()), None, true).unwrap();
        tomb_store
            .record_tombstone(&sp_late.lww_key(), 2, 1, None)
            .unwrap();
        tomb_store
            .record_tombstone(&sp_v1_full.lww_key(), 2, 2, None)
            .unwrap();
        tomb_store
            .record_tombstone(&sp_v3_no_older.lww_key(), 2, 3, None)
            .unwrap();
        tomb_store
            .record_tombstone(&sp_v3_under_v5.lww_key(), 5, 4, None)
            .unwrap();
        tomb_store.checkpoint(None, false).unwrap();
        let snap = tomb_store.snapshot();

        let mut merger_v3 = SpanLwwMerger::new(1, false, 0, sp_v1_full.clone());
        merger_v3.push(3, false, 1, sp_v3_partial.clone());
        assert!(merger_v3.needs_older_backfill());
        assert!(merger_v3.has_older());

        let merger_v3_no_older = SpanLwwMerger::new(3, false, 0, sp_v3_no_older.clone());
        assert!(merger_v3_no_older.needs_older_backfill());
        assert!(!merger_v3_no_older.has_older());

        let mut merger_v3_under_v5 = SpanLwwMerger::new(1, false, 0, sp_v1_under_v5.clone());
        merger_v3_under_v5.push(3, false, 1, sp_v3_under_v5.clone());

        let mut rows = vec![
            (
                sp_late.lww_key(),
                SpanLwwMerger::new(1, false, 0, sp_late.clone()),
            ),
            (sp_v3_partial.lww_key(), merger_v3),
            (sp_v3_no_older.lww_key(), merger_v3_no_older),
            (sp_v3_under_v5.lww_key(), merger_v3_under_v5),
        ];
        let mut refs = Vec::new();
        let mut state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut rows,
            "unit_partial_barrier",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::PartialBackfillBarrierOnly,
            &mut refs,
            &mut state,
            || Ok(()),
        )
        .unwrap();
        assert!(!state.lookup_failed);
        assert!(!state.kept_marked_rows);
        assert_eq!(state.dropped_by_mark, 0);
        assert_eq!(state.kept_late_count, 0);

        let mut rows_it = rows.into_iter();
        let (_, r0) = rows_it.next().unwrap();
        let (_, r1) = rows_it.next().unwrap();
        let (_, r2) = rows_it.next().unwrap();
        let (_, r3) = rows_it.next().unwrap();

        assert!(!r0.best_deleted());
        let (_, del_b, _, fin_b) = r1.finalize();
        assert!(!del_b);
        assert_eq!(fin_b.name, "");
        assert_eq!(fin_b.output_text, "");
        assert_eq!(fin_b.status, SpanStatus::Ok);
        assert!(!r2.best_deleted());
        assert!(!r3.best_deleted());
        assert_eq!(r3.best_span().trace_id, sp_v3_under_v5.trace_id);
        assert_eq!(r3.best_span().span_id, sp_v3_under_v5.span_id);

        tomb_store.checkpoint(None, true).unwrap();
        let mut no_lookup_rows = vec![
            (
                sp_late.lww_key(),
                SpanLwwMerger::new(1, false, 0, sp_late.clone()),
            ),
            (
                sp_v3_no_older.lww_key(),
                SpanLwwMerger::new(3, false, 0, sp_v3_no_older.clone()),
            ),
        ];
        let mut no_lookup_state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut no_lookup_rows,
            "unit_partial_skip",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::PartialBackfillBarrierOnly,
            &mut refs,
            &mut no_lookup_state,
            || Ok(()),
        )
        .unwrap();
        assert!(!no_lookup_state.lookup_failed);

        let mut fail_merger = SpanLwwMerger::new(1, false, 0, sp_v1_full);
        fail_merger.push(3, false, 1, sp_v3_partial.clone());
        let mut fail_rows = vec![(sp_v3_partial.lww_key(), fail_merger)];
        let mut fail_state = LwwTombstonePassState::default();
        reconcile_lww_tombstone_marks(
            &mut fail_rows,
            "unit_partial_fail",
            |m| m,
            |m| m,
            &snap,
            None,
            LwwTombstoneMergePolicy::PartialBackfillBarrierOnly,
            &mut refs,
            &mut fail_state,
            || Ok(()),
        )
        .unwrap();
        assert!(fail_state.lookup_failed);

        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn segment_drop_guard_retired_with_second_handle_deletes_when_last_closes() {
        let dir = std::env::temp_dir().join(format!(
            "cs-guard-retired-last-{}",
            TraceId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let spans = vec![
            mk_span(TraceId::new_random(), 1, Some(JsonValue::String("a".into()))),
            mk_span(TraceId::new_random(), 2, Some(JsonValue::String("b".into()))),
        ];
        let seg1 = ColumnarSegment::write(&dir, 1, 1, 2, &spans).unwrap();
        let path = seg1.path.clone();
        let tdv = tdv_path_for_segment(&path);
        let staged_tdv = staged_tdv_path_for_segment(&path);
        let tidx = tidx_path_for_segment(&path);
        let dv = DeletionVector::from_rows(1, &[0]);
        fs::write(&tdv, dv.encode()).unwrap();
        assert!(path.exists());
        assert!(tdv.exists());

        let seg2 = ColumnarSegment::open_footer_only(&path).unwrap();
        fs::write(&staged_tdv, b"staged").unwrap();
        assert!(staged_tdv.exists());
        seg1.mark_unlink_on_drop();
        drop(seg1);

        assert!(path.exists(), "file must stay while second handle is open");
        assert!(tdv.exists(), ".tdv must stay while second handle is open");
        assert!(is_active_segment_guard(&dir, "seg_00000001.tseg"));

        drop(seg2);

        assert!(!path.exists(), "retired .tseg must be deleted when last handle closes");
        assert!(!tdv.exists(), "retired .tdv must be deleted when last handle closes");
        assert!(!staged_tdv.exists(), "retired .tdv.staged must be deleted when last handle closes");
        assert!(!tidx.exists(), "retired .tidx must be deleted when last handle closes");
        assert!(!is_active_segment_guard(&dir, "seg_00000001.tseg"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn segment_drop_guard_rewritten_name_clears_retired_and_keeps_new_file() {
        let dir = std::env::temp_dir().join(format!(
            "cs-guard-rewrite-keep-{}",
            TraceId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let old_spans = vec![mk_span(
            TraceId::new_random(),
            1,
            Some(JsonValue::String("old".into())),
        )];
        let seg1 = ColumnarSegment::write(&dir, 1, 1, 1, &old_spans).unwrap();
        let path = seg1.path.clone();
        let seg2 = ColumnarSegment::open_footer_only(&path).unwrap();

        seg1.mark_unlink_on_drop();
        drop(seg1);
        assert!(path.exists(), "old file stays while second handle is open");

        // Rewriting the same segment filename before the last old handle drops must clear
        // `retired` so neither the old handle nor the new handle deletes the new file.
        let new_spans = vec![
            mk_span(TraceId::new_random(), 2, Some(JsonValue::String("new1".into()))),
            mk_span(TraceId::new_random(), 3, Some(JsonValue::String("new2".into()))),
        ];
        let seg3 = ColumnarSegment::write(&dir, 1, 2, 3, &new_spans).unwrap();
        drop(seg2);
        assert!(path.exists(), "dropping old retired handle must not delete rewritten file");
        drop(seg3);
        assert!(path.exists(), "dropping new handle must keep rewritten file");
        assert!(!is_active_segment_guard(&dir, "seg_00000001.tseg"));

        let reopened = ColumnarSegment::open(&path).unwrap();
        assert_eq!(reopened.read_all_spans().unwrap().len(), 2);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn segment_drop_guard_held_for_restore_deletes_unmounted_and_keeps_mounted() {
        // Case A: retired file held by a restore guard and never mounted is deleted at release.
        {
            let dir = std::env::temp_dir().join(format!(
                "cs-guard-hold-unmounted-{}",
                TraceId::new_random().to_hex()
            ));
            let _ = fs::remove_dir_all(&dir);
            let mut store = ColumnarStore::open(&dir).unwrap();
            let spans = vec![
                mk_span(TraceId::new_random(), 1, Some(JsonValue::String("a".into()))),
                mk_span(TraceId::new_random(), 2, Some(JsonValue::String("b".into()))),
            ];
            let path = store.flush_spans(&spans, 1, 2).unwrap().path.clone();
            let reader = Arc::clone(&store.segments[0]);
            assert!(store.remove_segment_by_id(1).unwrap());

            let hold = SegmentDropGuard::acquire(&path);
            drop(reader);
            assert!(path.exists(), "retired file must remain while restore guard holds it");

            drop(hold);
            assert!(!path.exists(), "unmounted retired file must be deleted when restore guard releases");
            assert!(!is_active_segment_guard(&dir, "seg_00000001.tseg"));
            drop(store);
            let _ = fs::remove_dir_all(&dir);
        }

        // Case B: retired file held by a restore guard and mounted stays after release.
        {
            let dir = std::env::temp_dir().join(format!(
                "cs-guard-hold-mounted-{}",
                TraceId::new_random().to_hex()
            ));
            let _ = fs::remove_dir_all(&dir);
            let mut store = ColumnarStore::open(&dir).unwrap();
            let spans = vec![
                mk_span(TraceId::new_random(), 1, Some(JsonValue::String("a".into()))),
                mk_span(TraceId::new_random(), 2, Some(JsonValue::String("b".into()))),
            ];
            let path = store.flush_spans(&spans, 1, 2).unwrap().path.clone();
            let reader = Arc::clone(&store.segments[0]);
            assert!(store.remove_segment_by_id(1).unwrap());

            let hold = SegmentDropGuard::acquire(&path);
            drop(reader);
            assert!(path.exists(), "retired file must remain while restore guard holds it");

            let sid = store.register_restored_segment(&path).unwrap();
            assert_eq!(sid, 1);
            drop(hold);
            assert!(path.exists(), "mounted segment must stay after restore guard releases");

            drop(store);
            assert!(path.exists(), "mounted segment must remain on disk after store drop");
            assert!(!is_active_segment_guard(&dir, "seg_00000001.tseg"));

            let reopened = ColumnarStore::open(&dir).unwrap();
            assert_eq!(reopened.segments.len(), 1);
            assert_eq!(reopened.segments[0].read_all_spans().unwrap().len(), 2);
            drop(reopened);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn register_restored_segment_keeps_tdv_for_pending_cold_file() {
        use crate::storage::object_store::InMemoryObjectStore;

        let dir = std::env::temp_dir().join(format!(
            "cs-restore-pending-cold-tdv-{}",
            TraceId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

        let spans = vec![
            mk_span(TraceId::new_random(), 1, Some(JsonValue::String("a".into()))),
            mk_span(TraceId::new_random(), 2, Some(JsonValue::String("b".into()))),
            mk_span(TraceId::new_random(), 3, Some(JsonValue::String("c".into()))),
        ];
        let (seg_path, seg_bytes) = {
            let mut store = ColumnarStore::open(&dir).unwrap();
            let path = store.flush_spans(&spans, 1, 3).unwrap().path.clone();
            let deleted = store.soft_delete_rows_in_segment(1, &[1]).unwrap();
            assert_eq!(deleted, 1);
            let bytes = fs::read(&path).unwrap();
            let rkey = "cold/seg_00000001.tseg".to_string();
            obj_store.put(&rkey, &bytes).unwrap();
            assert!(store.mark_segment_cold(1, rkey, Arc::clone(&obj_store)).unwrap());
            assert!(!path.exists(), "mark_segment_cold removes local .tseg");
            assert!(tdv_path_for_segment(&path).exists(), "local .tdv must remain for cold segment");
            (path, bytes)
        };

        // Reopen without attaching the cold object store so the file sits in `pending_cold`.
        let mut store = ColumnarStore::open(&dir).unwrap();
        assert!(store.has_pending_cold());
        assert!(store.segments.is_empty());

        // Restore the .tseg file on disk and register it while it is still named in `pending_cold`.
        fs::write(&seg_path, &seg_bytes).unwrap();
        let sid = store.register_restored_segment(&seg_path).unwrap();
        assert_eq!(sid, 1);
        assert!(
            tdv_path_for_segment(&seg_path).exists(),
            "register_restored_segment must preserve .tdv for a file named in pending_cold"
        );
        assert_eq!(store.segments.len(), 1);
        assert_eq!(store.segments[0].deleted_row_count(), 1);
        assert_eq!(store.segments[0].live_row_count(), 2);

        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bucket_segment_metadata_comparison_detects_mounted_and_pending_cold_differences() {
        use crate::storage::tiering::{SegmentTierRecord, StorageTier};

        let root = std::env::temp_dir().join(format!(
            "tdb_bucket_meta_cmp_{}",
            SpanId::new_random().to_hex()
        ));
        let dir_x = root.join("x");
        let dir_y = root.join("y");
        let dir_z = root.join("z");
        let obj_store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());

        let make_span = |name: &str, user: &str, start_ns: u64| Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: name.into(),
            user_id: user.into(),
            start_ns,
            end_ns: start_ns + 100,
            ..Span::default()
        };
        let ts = 1_700_000_000_000_000_000u64;

        let mut store_x = ColumnarStore::open(&dir_x).unwrap();
        let seg_x = store_x.flush_spans(&[make_span("span_alpha", "user_x", ts)], 1, 1).unwrap();
        let x_bytes = fs::read(&seg_x.path).unwrap();
        let x_size = x_bytes.len() as u64;
        let rkey = "cold/node-x/segments/seg_00000001.tseg".to_string();
        obj_store.put(&rkey, &x_bytes).unwrap();
        assert!(store_x.mark_segment_cold(1, rkey.clone(), Arc::clone(&obj_store)).unwrap());
        assert!(store_x.has_bucket_segment_id(1));
        assert!(!store_x.has_bucket_segment_id(2));

        let open_mem = |bytes: &[u8]| -> ColumnarSegment {
            let mem = Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
            mem.put("segments/seg_00000001.tseg", bytes).unwrap();
            ColumnarSegment::open_remote_with_keyring(
                dir_x.join("seg_00000001.tseg"),
                "segments/seg_00000001.tseg".into(),
                bytes.len() as u64,
                mem,
                None,
            )
            .unwrap()
        };

        // Own copy matches mounted bucket segment.
        let own_copy = open_mem(&x_bytes);
        assert!(store_x.segments[0].matches_remote_metadata(&own_copy));
        assert_eq!(store_x.find_mismatched_bucket_object(1, &own_copy, None), None);

        // Foreign segment with identical times, row count, LSNs, and name/user lengths differs by section CRCs.
        let mut store_y = ColumnarStore::open(&dir_y).unwrap();
        let seg_y = store_y.flush_spans(&[make_span("span_bravo", "user_y", ts)], 1, 1).unwrap();
        let y_bytes = fs::read(&seg_y.path).unwrap();
        let y_cand = open_mem(&y_bytes);
        assert!(!store_x.segments[0].matches_remote_metadata(&y_cand));
        assert_eq!(
            store_x.find_mismatched_bucket_object(1, &y_cand, None).as_deref(),
            Some(rkey.as_str())
        );

        // Individual metadata differences (length, row count, start times, LSNs) are each caught.
        let mut diff_len = own_copy.clone();
        diff_len.file_size_bytes += 1;
        assert!(!store_x.segments[0].matches_remote_metadata(&diff_len));

        let mut diff_rows = own_copy.clone();
        diff_rows.zonemap.row_count += 1;
        assert!(!store_x.segments[0].matches_remote_metadata(&diff_rows));

        let mut diff_time = own_copy.clone();
        diff_time.zonemap.min_start_ns += 1;
        assert!(!store_x.segments[0].matches_remote_metadata(&diff_time));

        let mut diff_lsn = own_copy.clone();
        diff_lsn.zonemap.max_lsn += 1;
        assert!(!store_x.segments[0].matches_remote_metadata(&diff_lsn));

        let mut diff_crc = own_copy.clone();
        let (_, first_crc) = diff_crc
            .footer
            .section_crcs
            .iter_mut()
            .next()
            .expect("expected non-empty footer.section_crcs");
        *first_crc ^= 1;
        assert!(!store_x.segments[0].matches_remote_metadata(&diff_crc));

        // Detached pending_cold: checks length plus tier record row count and start times.
        drop(store_x);
        let pending_store = ColumnarStore::open(&dir_x).unwrap();
        assert!(pending_store.has_pending_cold());
        assert!(pending_store.has_bucket_segment_id(1));

        let rec_x = SegmentTierRecord {
            segment_id: 1,
            file_name: "seg_00000001.tseg".into(),
            tier: StorageTier::Cold,
            min_start_ns: ts,
            max_start_ns: ts,
            size_bytes: x_size,
            row_count: 1,
            cold_key: Some(rkey.clone()),
            tape_path: None,
            updated_ns: ts,
        };
        assert_eq!(
            pending_store.find_mismatched_bucket_object(1, &own_copy, Some(&rec_x)),
            None
        );

        // Two-span segment differs in length and row count.
        let mut store_z = ColumnarStore::open(&dir_z).unwrap();
        let seg_z = store_z
            .flush_spans(
                &[make_span("span_z1", "user_z", ts), make_span("span_z2", "user_z", ts + 5)],
                1,
                2,
            )
            .unwrap();
        let z_cand = open_mem(&fs::read(&seg_z.path).unwrap());
        assert_eq!(
            pending_store
                .find_mismatched_bucket_object(1, &z_cand, Some(&rec_x))
                .as_deref(),
            Some(rkey.as_str())
        );

        // Same file length with differing tier-record start time or row count is caught.
        let mut same_len_diff_time = own_copy.clone();
        same_len_diff_time.zonemap.min_start_ns = ts + 42;
        assert_eq!(
            pending_store
                .find_mismatched_bucket_object(1, &same_len_diff_time, Some(&rec_x))
                .as_deref(),
            Some(rkey.as_str())
        );
        let mut same_len_diff_rows = own_copy.clone();
        same_len_diff_rows.zonemap.row_count = 2;
        assert_eq!(
            pending_store
                .find_mismatched_bucket_object(1, &same_len_diff_rows, Some(&rec_x))
                .as_deref(),
            Some(rkey.as_str())
        );

        drop(pending_store);
        drop(store_y);
        drop(store_z);
        let _ = fs::remove_dir_all(&root);
    }
}
