//! Row-ID-Aligned Object-Storage FST + 128-Row Block-Bitpacked Inverted Index (`.tidx` / `TIX1`).
//!
//! Designed for petabyte-scale object-storage search with bounded RAM and sub-millisecond lookups:
//! - **Direct Row-ID alignment (`row_idx: u32`)**: postings store exact physical `.tseg` row indices
//!   (zero doc-ID translation table; intersects straight into `.tseg` 64-row SIMD masks and `.tdv`
//!   Roaring Deletion Vectors).
//! - **Dual-granularity indexing (zero 32K Bloom saturation)**:
//!   - Prefix `0x00`: Unified all-text case-folded word tokens (alphanumeric + `_`, len `2..=64`)
//!   - Prefix `0x01`: Core & payload word tokens
//!   - Prefix `0x02`: Attribute key & value word tokens
//!   - Prefix `0x03`: Core & payload ASCII 3-gram tokens
//!   - Prefix `0x04`: Attribute key & value ASCII 3-gram tokens
//! - **Front-coded 64-term dictionary blocks + tiny in-RAM Sparse FST Anchor Index**:
//!   `SegmentFstIndex::open` loads ONLY the 80B header + sparse anchor table (~1 anchor per 64 terms)
//!   + compact Roaring overflow bitmaps.
//! - **128-row Frame-of-Reference (FOR) Block-Bitpacked Delta Postings with 8B/block Skip Table**:
//!   Galloping / skip-pointer intersection jumps straight past non-overlapping 128-row blocks
//!   without decompressing them.
//! - **Coalesced Range Reads (`coalesce_byte_ranges`)**: merges scattered dictionary/posting byte
//!   ranges within `max_gap_bytes` (default `64 KiB`) into minimal contiguous HTTP Range GETs.
//! - **100% Mathematical Soundness**: spans exceeding per-span text/trigram budgets (or with
//!   unresolved Merkle-DAG blob refs during compaction) are recorded in `RoaringBitmap32` overflow
//!   sets and ALWAYS unioned into candidate results (zero false negatives!).

use std::collections::HashMap;
use std::fs::{self, File};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};

use crate::codec::json::JsonValue;
use crate::codec::varint;
use crate::crypto::aead::KeyRing;
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};
use crate::model::span::Span;
use crate::storage::deletion_vec::{DeletionVector, RoaringBitmap32};
use crate::storage::kernel_io::MmapRegion;
use crate::storage::merkle_dag::MerkleDagStore;
use crate::storage::object_store::ObjectStore;

/// Legacy plaintext `.tidx` magic bytes (`v1`, pre-Unicode-3-gram-folding).
pub const TIX1_MAGIC: &[u8; 4] = b"TIX1";
/// Current plaintext `.tidx` magic bytes (`v2`, Rust `char::to_lowercase()` Unicode case-folding).
pub const TIX2_MAGIC: &[u8; 4] = b"TIX2";
/// Active file header & trailing magic bytes for newly written plaintext `.tidx` sidecars (`TIX2`).
pub const TIX_MAGIC: &[u8; 4] = TIX2_MAGIC;
/// File header & trailing magic bytes for KMS/KeyRing AEAD-encrypted `.tidx` envelopes wrapping `TIX1`/`TIX2`.
pub const TIXE_MAGIC: &[u8; 4] = b"TIXE";
/// Legacy on-disk `.tidx` binary format version (`TIX1`, read-compatible).
pub const TIX_VERSION_V1: u32 = 1;
/// Current on-disk `TIX2` / `TIXE` binary format version (Unicode case-folded 3-grams).
pub const TIX_VERSION: u32 = 2;

#[inline]
fn is_plaintext_tix_magic(magic: &[u8]) -> bool {
    magic == TIX2_MAGIC || magic == TIX1_MAGIC
}

/// Returns `true` when `needle` can be accelerated by a `TIX2` `.tidx` 3-gram index:
/// either ASCII `len >= 3`, OR non-ASCII whose Rust `str::to_lowercase()` folds to ASCII `len >= 3`
/// (e.g. Kelvin sign `"\u{212A}elvin"` -> `"kelvin"`).
#[inline]
pub fn is_unicode_fold_queryable(needle: &str) -> bool {
    if needle.is_ascii() {
        needle.len() >= 3
    } else {
        let folded = needle.to_lowercase();
        folded.is_ascii() && folded.len() >= 3
    }
}
/// Fixed plaintext `TIX1` header byte size (`0..80`).
pub const TIX_HEADER_BYTES: usize = 80;
/// Fixed trailer byte size (`file_crc32c: u32` + magic `4B`).
pub const TIX_TRAILER_BYTES: usize = 8;
/// Fixed encrypted `TIXE` header byte size (`magic[4] + version[4] + seg_id[8] + sealed_len[8]`).
pub const TIXE_HEADER_BYTES: usize = 24;
/// Fixed encrypted `TIXE` trailer byte size (`outer_crc32c[4] + b"TIXE"[4]`).
pub const TIXE_TRAILER_BYTES: usize = 8;

/// Number of sorted terms per front-coded dictionary block.
pub const DICT_BLOCK_TERMS: usize = 64;
/// Number of sorted `row_idx: u32` postings per FOR-bitpacked delta block.
pub const POSTING_BLOCK_SIZE: usize = 128;

/// Namespace byte for unified all-text word tokens (core + payload + attributes).
pub const NS_ALL_WORD: u8 = 0x00;
/// Namespace byte for core & payload word tokens.
pub const NS_CORE_WORD: u8 = 0x01;
/// Namespace byte for attribute key/value word tokens.
pub const NS_ATTR_WORD: u8 = 0x02;
/// Namespace byte for core & payload ASCII 3-gram tokens.
pub const NS_CORE_TRIGRAM: u8 = 0x03;
/// Namespace byte for attribute key/value ASCII 3-gram tokens.
pub const NS_ATTR_TRIGRAM: u8 = 0x04;

/// Default gap threshold (`64 KiB`) for coalescing adjacent S3/NVMe byte-range reads.
pub const DEFAULT_COALESCE_GAP_BYTES: u64 = 64 * 1024;
/// Default maximum merged range size (`4 MiB`) for a single coalesced Range GET.
pub const DEFAULT_COALESCE_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Default per-span unique trigram cap per namespace before recording row in `overflow_rows`.
pub const DEFAULT_MAX_TRIGRAMS_PER_SPAN: usize = 4_096;
/// Default per-span unique word token cap per namespace before recording row in `overflow_rows`.
pub const DEFAULT_MAX_WORDS_PER_SPAN: usize = 4_096;
/// Default per-span raw text byte budget (`64 KiB`) per namespace before recording row in `overflow_rows`.
pub const DEFAULT_MAX_TEXT_BYTES_PER_SPAN: usize = 64 * 1024;

/// Maximum number of rarest unique trigrams fetched & intersected for a single substring query
/// (after verifying ALL unique trigrams exist in the dictionary).
const MAX_INTERSECT_TRIGRAMS: usize = 8;
/// Minimum indexed word token length in bytes.
const MIN_WORD_LEN: usize = 2;
/// Maximum indexed word token length in bytes.
const MAX_WORD_LEN: usize = 64;

// Zip-bomb & corrupt-file safety ceilings.
const MAX_TIDX_FILE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_TERM_COUNT: u64 = 50_000_000;
const MAX_DICT_BLOCKS: u32 = 1_000_000;
const MAX_DICT_BLOCK_BYTES: u32 = 2 * 1024 * 1024; // 2 MiB
const MAX_TERM_LEN: usize = 128;
const MAX_FOOTER_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
const MAX_POSTING_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

static TIDX_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ── Fast Non-Cryptographic Hasher for In-Memory Index Build (Zero External Crates) ───────────────

#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        while bytes.len() >= 8 {
            let v = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            h = (h.rotate_left(5) ^ v).wrapping_mul(K);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let v = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64;
            h = (h.rotate_left(5) ^ v).wrapping_mul(K);
            bytes = &bytes[4..];
        }
        for &b in bytes {
            h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(K);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(K);
    }
}

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

// ── Public Sidecar Path & Scope Helpers ──────────────────────────────────────────────────────────

/// Compute canonical `.tidx` sidecar path for a `.tseg` segment (`seg_00000001.tseg` -> `seg_00000001.tidx`).
pub fn tidx_path_for_segment(seg_path: &Path) -> PathBuf {
    if seg_path.extension().and_then(|e| e.to_str()) == Some("tseg") {
        seg_path.with_extension("tidx")
    } else {
        let mut os = seg_path.as_os_str().to_os_string();
        os.push(".tidx");
        PathBuf::from(os)
    }
}

/// Compute canonical remote S3 object key for a `.tidx` sidecar alongside a `.tseg` object key.
pub fn tidx_key_for_segment_key(seg_key: &str) -> String {
    if let Some(stem) = seg_key.strip_suffix(".tseg") {
        format!("{stem}.tidx")
    } else {
        format!("{seg_key}.tidx")
    }
}

/// Search namespace scope for FST inverted index candidate queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FstQueryScope {
    /// Searches BOTH core/payload text AND span attributes (`SEARCH_TEXT`).
    AllText,
    /// Searches ONLY core & payload columns (`name`, `model`, `output_text`, `input_messages`, `tool_args`, etc.).
    CoreAndPayload,
    /// Searches ONLY span `attributes` keys and values (`ANY_ATTR_CONTAINS` / `attributes->k ILIKE`).
    AttributesOnly,
}

// ── S3 / NVMe Byte-Range Coalescing ──────────────────────────────────────────────────────────────

/// A single contiguous byte range merged from one or more logical `(offset, len)` sub-requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoalescedRange {
    /// Start byte offset in the `.tidx` file/object.
    pub offset: u64,
    /// Total contiguous byte length to read (`>= 1`).
    pub len: u64,
    /// Sub-ranges packed inside this coalesced read: `(original_index, rel_offset_in_merged, sub_len)`.
    pub sub_ranges: Vec<(usize, usize, usize)>,
}

impl CoalescedRange {
    /// Inclusive end byte offset (`offset + len - 1`), ready for `ObjectStore::get_range`.
    #[inline]
    pub fn end_inclusive(&self) -> u64 {
        self.offset.saturating_add(self.len).saturating_sub(1)
    }
}

/// Telemetry counters returned by range-coalesced FST lookups.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RangeReadStats {
    pub logical_ranges: usize,
    pub coalesced_gets: usize,
    pub bytes_fetched: u64,
}

/// Merge nearby `(offset, len)` byte ranges separated by at most `max_gap_bytes` (capped at
/// `max_merged_bytes` per coalesced GET) into minimal contiguous reads!
///
/// Zero-length input ranges are omitted from the output; overlapping or duplicate ranges are
/// seamlessly deduplicated into the enclosing coalesced span.
pub fn coalesce_byte_ranges(
    ranges: &[(u64, u64)],
    max_gap_bytes: u64,
    max_merged_bytes: u64,
) -> Vec<CoalescedRange> {
    let mut items: Vec<(usize, u64, u64)> = ranges
        .iter()
        .enumerate()
        .filter_map(|(idx, &(off, len))| if len > 0 { Some((idx, off, len)) } else { None })
        .collect();
    if items.is_empty() {
        return Vec::new();
    }
    items.sort_by_key(|&(_, off, len)| (off, len));

    let mut out = Vec::new();
    let (first_idx, first_off, first_len) = items[0];
    let mut cur_start = first_off;
    let mut cur_end = first_off.saturating_add(first_len);
    let mut cur_subs = vec![(first_idx, 0usize, first_len as usize)];

    for (orig_idx, off, len) in items.into_iter().skip(1) {
        let next_end = off.saturating_add(len);
        let gap = off.saturating_sub(cur_end);
        let cand_end = cur_end.max(next_end);
        let cand_len = cand_end.saturating_sub(cur_start);
        let within_cap = max_merged_bytes == 0 || cand_len <= max_merged_bytes;

        if gap <= max_gap_bytes && within_cap {
            let rel = (off - cur_start) as usize;
            cur_subs.push((orig_idx, rel, len as usize));
            cur_end = cand_end;
        } else {
            out.push(CoalescedRange {
                offset: cur_start,
                len: cur_end.saturating_sub(cur_start),
                sub_ranges: cur_subs,
            });
            cur_start = off;
            cur_end = next_end;
            cur_subs = vec![(orig_idx, 0usize, len as usize)];
        }
    }

    out.push(CoalescedRange {
        offset: cur_start,
        len: cur_end.saturating_sub(cur_start),
        sub_ranges: cur_subs,
    });
    out
}

// ── 128-Row FOR Block-Bitpacked Delta Postings + Skip-Pointer Intersection ───────────────────────

#[derive(Debug, Clone, Copy)]
struct PostingBlockSkip {
    max_row_id: u32,
    count: u16,
    bit_width: u8,
    payload_off: usize,
    payload_len: usize,
}

/// Encode strictly ascending `row_ids` into 128-row Frame-of-Reference (FOR) Block-Bitpacked
/// Delta blocks preceded by a compact 8B/block skip table for galloping intersection.
pub fn encode_for_postings(row_ids: &[u32], out: &mut Vec<u8>) {
    if row_ids.is_empty() {
        varint::encode_u64(0, out);
        return;
    }
    let block_count = row_ids.len().div_ceil(POSTING_BLOCK_SIZE);
    varint::encode_u64(block_count as u64, out);

    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(block_count);
    let mut deltas_buf: Vec<u32> = Vec::with_capacity(POSTING_BLOCK_SIZE);

    for chunk in row_ids.chunks(POSTING_BLOCK_SIZE) {
        let count = chunk.len();
        let first_row = chunk[0];
        let max_row = chunk[count - 1];

        deltas_buf.clear();
        let mut max_delta = 0u32;
        for w in chunk.windows(2) {
            debug_assert!(w[1] > w[0], "postings must be strictly ascending");
            let d = (w[1] - w[0]) - 1;
            deltas_buf.push(d);
            max_delta |= d;
        }
        let bit_width: u8 = if max_delta == 0 {
            0
        } else {
            (32 - max_delta.leading_zeros()) as u8
        };

        let packed_bytes = (deltas_buf.len() * (bit_width as usize)).div_ceil(8);
        let payload_len = 4 + packed_bytes;
        debug_assert!(payload_len <= u16::MAX as usize);

        // Emit 8-byte skip entry: max_row_id (4B) + count_m1 (1B) + bit_width (1B) + payload_len (2B)
        out.extend_from_slice(&max_row.to_le_bytes());
        out.push((count - 1) as u8);
        out.push(bit_width);
        out.extend_from_slice(&(payload_len as u16).to_le_bytes());

        // Build block payload: first_row_id (4B) + packed_deltas
        let mut blk = Vec::with_capacity(payload_len);
        blk.extend_from_slice(&first_row.to_le_bytes());
        if bit_width > 0 && !deltas_buf.is_empty() {
            bitpack_u32_lsb(&deltas_buf, bit_width, &mut blk);
        }
        debug_assert_eq!(blk.len(), payload_len);
        payloads.push(blk);
    }

    for blk in payloads {
        out.extend_from_slice(&blk);
    }
}

#[inline]
fn bitpack_u32_lsb(vals: &[u32], bit_width: u8, out: &mut Vec<u8>) {
    let bw = bit_width as u32;
    let mask: u64 = (1u64 << bw) - 1;
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &v in vals {
        acc |= ((v as u64) & mask) << bits;
        bits += bw;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push(acc as u8);
    }
}

fn parse_for_skip_table(
    raw: &[u8],
    row_count: u32,
) -> Result<Vec<PostingBlockSkip>> {
    let mut pos = 0usize;
    let block_count_u64 = varint::decode_u64(raw, &mut pos)?;
    if block_count_u64 == 0 {
        if pos != raw.len() {
            return Err(DbError::Corruption("TIX1 trailing bytes in empty posting list".into()));
        }
        return Ok(Vec::new());
    }
    let max_blocks = (row_count as u64).div_ceil(POSTING_BLOCK_SIZE as u64).max(1);
    if block_count_u64 > max_blocks {
        return Err(DbError::Corruption(format!(
            "TIX1 posting block_count {block_count_u64} exceeds max {max_blocks}"
        )));
    }
    let block_count = block_count_u64 as usize;
    let skip_bytes = block_count
        .checked_mul(8)
        .ok_or_else(|| DbError::Corruption("TIX1 skip table byte overflow".into()))?;
    let payload_start = pos
        .checked_add(skip_bytes)
        .ok_or_else(|| DbError::Corruption("TIX1 skip table offset overflow".into()))?;
    if payload_start > raw.len() {
        return Err(DbError::Corruption("TIX1 truncated posting skip table".into()));
    }

    let mut skips = Vec::with_capacity(block_count);
    let mut payload_cursor = payload_start;
    let mut prev_max: Option<u32> = None;

    for i in 0..block_count {
        let off = pos + i * 8;
        let max_row_id = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        let count = (raw[off + 4] as u16) + 1;
        let bit_width = raw[off + 5];
        let payload_len = u16::from_le_bytes(raw[off + 6..off + 8].try_into().unwrap()) as usize;

        if count as usize > POSTING_BLOCK_SIZE {
            return Err(DbError::Corruption("TIX1 posting block count > 128".into()));
        }
        if bit_width > 32 {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid posting bit_width {bit_width}"
            )));
        }
        if row_count > 0 && max_row_id >= row_count {
            return Err(DbError::Corruption(format!(
                "TIX1 posting max_row_id {max_row_id} >= row_count {row_count}"
            )));
        }
        if let Some(pm) = prev_max
            && max_row_id <= pm
        {
            return Err(DbError::Corruption(
                "TIX1 posting block max_row_id not strictly ascending".into(),
            ));
        }
        prev_max = Some(max_row_id);

        let expected_packed = ((count as usize - 1) * (bit_width as usize)).div_ceil(8);
        let expected_len = 4 + expected_packed;
        if payload_len != expected_len {
            return Err(DbError::Corruption(format!(
                "TIX1 posting block payload_len {payload_len} != expected {expected_len}"
            )));
        }
        let next_cursor = payload_cursor
            .checked_add(payload_len)
            .ok_or_else(|| DbError::Corruption("TIX1 posting block offset overflow".into()))?;
        if next_cursor > raw.len() {
            return Err(DbError::Corruption("TIX1 truncated posting block payload".into()));
        }
        skips.push(PostingBlockSkip {
            max_row_id,
            count,
            bit_width,
            payload_off: payload_cursor,
            payload_len,
        });
        payload_cursor = next_cursor;
    }

    if payload_cursor != raw.len() {
        return Err(DbError::Corruption(
            "TIX1 trailing unparsed bytes in posting list".into(),
        ));
    }
    Ok(skips)
}

fn decode_for_block(
    blk_bytes: &[u8],
    sk: &PostingBlockSkip,
    row_count: u32,
    out: &mut Vec<u32>,
) -> Result<()> {
    out.clear();
    if blk_bytes.len() < 4 {
        return Err(DbError::Corruption("TIX1 truncated FOR block header".into()));
    }
    let first_row = u32::from_le_bytes(blk_bytes[0..4].try_into().unwrap());
    if row_count > 0 && first_row >= row_count {
        return Err(DbError::Corruption("TIX1 FOR block first_row out of bounds".into()));
    }
    let count = sk.count as usize;
    out.reserve(count);
    out.push(first_row);

    let mut cur = first_row;
    let delta_count = count - 1;
    if delta_count > 0 {
        if sk.bit_width == 0 {
            for _ in 0..delta_count {
                cur = cur
                    .checked_add(1)
                    .ok_or_else(|| DbError::Corruption("TIX1 FOR block row_id overflow".into()))?;
                out.push(cur);
            }
        } else {
            let packed = &blk_bytes[4..];
            let bw = sk.bit_width as u32;
            let mask: u64 = (1u64 << bw) - 1;
            let mut acc: u64 = 0;
            let mut bits: u32 = 0;
            let mut bpos = 0usize;
            for _ in 0..delta_count {
                while bits < bw {
                    if bpos >= packed.len() {
                        return Err(DbError::Corruption("TIX1 truncated bitpacked deltas".into()));
                    }
                    acc |= (packed[bpos] as u64) << bits;
                    bpos += 1;
                    bits += 8;
                }
                let delta_m1 = (acc & mask) as u32;
                acc >>= bw;
                bits -= bw;
                cur = cur
                    .checked_add(1)
                    .and_then(|v| v.checked_add(delta_m1))
                    .ok_or_else(|| DbError::Corruption("TIX1 FOR delta overflow".into()))?;
                out.push(cur);
            }
        }
    }

    if cur != sk.max_row_id {
        return Err(DbError::Corruption(format!(
            "TIX1 FOR block decoded max {cur} != skip max_row_id {}",
            sk.max_row_id
        )));
    }
    Ok(())
}

/// Fully decode a FOR block-bitpacked posting list into sorted `row_idx: u32` values.
pub fn decode_for_postings(raw: &[u8], row_count: u32) -> Result<Vec<u32>> {
    let skips = parse_for_skip_table(raw, row_count)?;
    let total: usize = skips.iter().map(|s| s.count as usize).sum();
    let mut out = Vec::with_capacity(total.min(row_count as usize));
    let mut blk_buf = Vec::with_capacity(POSTING_BLOCK_SIZE);
    let mut prev_last: Option<u32> = None;
    for sk in &skips {
        decode_for_block(
            &raw[sk.payload_off..sk.payload_off + sk.payload_len],
            sk,
            row_count,
            &mut blk_buf,
        )?;
        if let Some(pl) = prev_last
            && blk_buf[0] <= pl
        {
            return Err(DbError::Corruption(
                "TIX1 posting blocks overlap or not strictly ascending".into(),
            ));
        }
        prev_last = blk_buf.last().copied();
        out.extend_from_slice(&blk_buf);
    }
    Ok(out)
}

/// Galloping / skip-pointer intersection of sorted `candidates` against a compressed 128-row
/// FOR-bitpacked posting list `p_raw`.
///
/// Skips non-overlapping 128-row blocks in O(log B) WITHOUT decompressing them, and resolves
/// contiguous `bit_width == 0` runs and block boundary hits in O(1) with zero unpacking!
pub fn intersect_sorted_with_for_postings(
    candidates: &[u32],
    p_raw: &[u8],
    row_count: u32,
) -> Result<(Vec<u32>, usize)> {
    if candidates.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let skips = parse_for_skip_table(p_raw, row_count)?;
    if skips.is_empty() {
        return Ok((Vec::new(), 0));
    }

    let mut out = Vec::with_capacity(candidates.len());
    let mut b_idx = 0usize;
    let mut cached_blk_idx: Option<usize> = None;
    let mut blk_buf = Vec::with_capacity(POSTING_BLOCK_SIZE);
    let mut blocks_decompressed = 0usize;

    for &cand in candidates {
        // Galloping search forward in skip table for first block with `max_row_id >= cand`.
        if b_idx < skips.len() && skips[b_idx].max_row_id < cand {
            let mut step = 1usize;
            let mut lo = b_idx + 1;
            let mut hi = (b_idx + step).min(skips.len());
            while hi < skips.len() && skips[hi].max_row_id < cand {
                lo = hi + 1;
                step <<= 1;
                hi = (b_idx + step).min(skips.len());
            }
            let slice = &skips[lo..hi];
            b_idx = lo + slice.partition_point(|s| s.max_row_id < cand);
        }
        if b_idx >= skips.len() {
            break;
        }

        let sk = &skips[b_idx];
        let blk_bytes = &p_raw[sk.payload_off..sk.payload_off + sk.payload_len];
        let first_row = u32::from_le_bytes(blk_bytes[0..4].try_into().unwrap());
        if first_row > sk.max_row_id {
            return Err(DbError::Corruption(
                "TIX1 FOR block first_row > max_row_id".into(),
            ));
        }

        if cand < first_row {
            // Candidate falls strictly before this block — skip without decompressing!
            continue;
        }
        if cand == first_row || cand == sk.max_row_id {
            out.push(cand);
            continue;
        }
        if sk.count <= 2 {
            // Only `first_row` and `max_row_id` exist in this block; neither equaled `cand`.
            continue;
        }
        if sk.bit_width == 0 {
            // Contiguous run `[first_row ..= max_row_id]`: O(1) match without unpacking!
            if first_row.checked_add(sk.count as u32 - 1) != Some(sk.max_row_id) {
                return Err(DbError::Corruption(
                    "TIX1 inconsistent bit_width=0 FOR block bounds".into(),
                ));
            }
            out.push(cand);
            continue;
        }

        if cached_blk_idx != Some(b_idx) {
            decode_for_block(blk_bytes, sk, row_count, &mut blk_buf)?;
            cached_blk_idx = Some(b_idx);
            blocks_decompressed += 1;
        }
        if blk_buf.binary_search(&cand).is_ok() {
            out.push(cand);
        }
    }

    Ok((out, blocks_decompressed))
}

// ── Front-Coded 64-Term Dictionary Block Codec ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
struct DictTermMeta {
    doc_freq: u32,
    posting_rel_offset: u64,
    posting_byte_len: u64,
}

fn encode_dict_block(entries: &[(Vec<u8>, DictTermMeta)]) -> Vec<u8> {
    debug_assert!(!entries.is_empty() && entries.len() <= DICT_BLOCK_TERMS);
    let mut out = Vec::with_capacity(entries.len() * 18 + 8);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    let mut prev: &[u8] = &[];
    for (term, meta) in entries {
        let shared = prev
            .iter()
            .zip(term.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = &term[shared..];
        varint::encode_u64(shared as u64, &mut out);
        varint::encode_u64(suffix.len() as u64, &mut out);
        out.extend_from_slice(suffix);
        varint::encode_u64(meta.doc_freq as u64, &mut out);
        varint::encode_u64(meta.posting_rel_offset, &mut out);
        varint::encode_u64(meta.posting_byte_len, &mut out);
        prev = term.as_slice();
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn decode_dict_block_and_find(
    blk_raw: &[u8],
    postings_len: u64,
    row_count: u32,
    targets: &[&[u8]],
) -> Result<Vec<Option<DictTermMeta>>> {
    if blk_raw.len() < 6 {
        return Err(DbError::Corruption("TIX1 truncated dictionary block".into()));
    }
    let body = &blk_raw[..blk_raw.len() - 4];
    let stored_crc = u32::from_le_bytes(blk_raw[blk_raw.len() - 4..].try_into().unwrap());
    let computed_crc = crc32c(body);
    if stored_crc != computed_crc {
        return Err(DbError::Corruption(format!(
            "TIX1 dictionary block CRC32C mismatch (stored={stored_crc:#010x}, computed={computed_crc:#010x})"
        )));
    }

    let entry_count = u16::from_le_bytes(body[0..2].try_into().unwrap()) as usize;
    if entry_count == 0 || entry_count > DICT_BLOCK_TERMS {
        return Err(DbError::Corruption(format!(
            "TIX1 invalid dictionary block entry_count {entry_count}"
        )));
    }

    let mut pos = 2usize;
    let mut cur_term: Vec<u8> = Vec::with_capacity(MAX_TERM_LEN);
    let mut prev_term: Vec<u8> = Vec::with_capacity(MAX_TERM_LEN);
    let mut results = vec![None; targets.len()];

    for idx in 0..entry_count {
        let shared = varint::decode_u64(body, &mut pos)? as usize;
        let suffix_len = varint::decode_u64(body, &mut pos)? as usize;
        if idx == 0 && shared != 0 {
            return Err(DbError::Corruption(
                "TIX1 first dict block entry has non-zero shared prefix".into(),
            ));
        }
        if shared > prev_term.len() {
            return Err(DbError::Corruption(
                "TIX1 front-coded shared prefix exceeds previous term".into(),
            ));
        }
        let full_len = shared
            .checked_add(suffix_len)
            .ok_or_else(|| DbError::Corruption("TIX1 term length overflow".into()))?;
        if full_len == 0 || full_len > MAX_TERM_LEN {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid term length {full_len}"
            )));
        }
        let suf_end = pos
            .checked_add(suffix_len)
            .ok_or_else(|| DbError::Corruption("TIX1 term suffix offset overflow".into()))?;
        if suf_end > body.len() {
            return Err(DbError::Corruption("TIX1 truncated term suffix".into()));
        }

        cur_term.clear();
        cur_term.extend_from_slice(&prev_term[..shared]);
        cur_term.extend_from_slice(&body[pos..suf_end]);
        pos = suf_end;

        if idx > 0 && cur_term <= prev_term {
            return Err(DbError::Corruption(
                "TIX1 dictionary block terms not strictly ascending".into(),
            ));
        }

        let doc_freq_u64 = varint::decode_u64(body, &mut pos)?;
        let posting_rel_offset = varint::decode_u64(body, &mut pos)?;
        let posting_byte_len = varint::decode_u64(body, &mut pos)?;

        if doc_freq_u64 == 0 || (row_count > 0 && doc_freq_u64 > row_count as u64) {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid doc_freq {doc_freq_u64} (row_count={row_count})"
            )));
        }
        if posting_byte_len == 0 || posting_byte_len > MAX_POSTING_BYTES {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid posting_byte_len {posting_byte_len}"
            )));
        }
        let p_end = posting_rel_offset
            .checked_add(posting_byte_len)
            .ok_or_else(|| DbError::Corruption("TIX1 posting offset overflow".into()))?;
        if p_end > postings_len {
            return Err(DbError::Corruption(
                "TIX1 posting slice exceeds postings region".into(),
            ));
        }

        for (t_idx, &target) in targets.iter().enumerate() {
            if results[t_idx].is_none() && cur_term.as_slice() == target {
                results[t_idx] = Some(DictTermMeta {
                    doc_freq: doc_freq_u64 as u32,
                    posting_rel_offset,
                    posting_byte_len,
                });
            }
        }

        prev_term.clear();
        prev_term.extend_from_slice(&cur_term);
    }

    if pos != body.len() {
        return Err(DbError::Corruption(
            "TIX1 trailing bytes in dictionary block".into(),
        ));
    }
    Ok(results)
}

// ── TIX1 Header, Sparse Anchor Table & SegmentFstIndex Handle ────────────────────────────────────

/// Parsed 80-byte `TIX1` / `TIX2` file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TidxHeader {
    pub version: u32,
    pub seg_id: u64,
    pub row_count: u32,
    pub term_count: u64,
    pub dict_offset: u64,
    pub dict_len: u64,
    pub postings_offset: u64,
    pub postings_len: u64,
    pub footer_offset: u64,
    pub footer_len: u64,
}

impl TidxHeader {
    #[inline]
    pub fn expected_magic(&self) -> &'static [u8; 4] {
        if self.version == TIX_VERSION_V1 {
            TIX1_MAGIC
        } else {
            TIX2_MAGIC
        }
    }

    fn encode(&self) -> [u8; TIX_HEADER_BYTES] {
        let mut buf = [0u8; TIX_HEADER_BYTES];
        buf[0..4].copy_from_slice(self.expected_magic());
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..16].copy_from_slice(&self.seg_id.to_le_bytes());
        buf[16..20].copy_from_slice(&self.row_count.to_le_bytes());
        buf[20..24].copy_from_slice(&0u32.to_le_bytes()); // reserved flags
        buf[24..32].copy_from_slice(&self.term_count.to_le_bytes());
        buf[32..40].copy_from_slice(&self.dict_offset.to_le_bytes());
        buf[40..48].copy_from_slice(&self.dict_len.to_le_bytes());
        buf[48..56].copy_from_slice(&self.postings_offset.to_le_bytes());
        buf[56..64].copy_from_slice(&self.postings_len.to_le_bytes());
        buf[64..72].copy_from_slice(&self.footer_offset.to_le_bytes());
        buf[72..80].copy_from_slice(&self.footer_len.to_le_bytes());
        buf
    }

    fn decode(head: &[u8]) -> Result<Self> {
        if head.len() < TIX_HEADER_BYTES {
            return Err(DbError::Corruption("TIX truncated 80-byte header".into()));
        }
        let magic = &head[0..4];
        let ver = u32::from_le_bytes(head[4..8].try_into().unwrap());
        let valid_pair = (magic == TIX2_MAGIC && ver == TIX_VERSION)
            || (magic == TIX1_MAGIC && ver == TIX_VERSION_V1);
        if !valid_pair {
            if !is_plaintext_tix_magic(magic) {
                return Err(DbError::Corruption("invalid TIX1/TIX2 magic bytes".into()));
            }
            return Err(DbError::Corruption(format!("unsupported TIX version {ver}")));
        }
        let seg_id = u64::from_le_bytes(head[8..16].try_into().unwrap());
        let row_count = u32::from_le_bytes(head[16..20].try_into().unwrap());
        let term_count = u64::from_le_bytes(head[24..32].try_into().unwrap());
        let dict_offset = u64::from_le_bytes(head[32..40].try_into().unwrap());
        let dict_len = u64::from_le_bytes(head[40..48].try_into().unwrap());
        let postings_offset = u64::from_le_bytes(head[48..56].try_into().unwrap());
        let postings_len = u64::from_le_bytes(head[56..64].try_into().unwrap());
        let footer_offset = u64::from_le_bytes(head[64..72].try_into().unwrap());
        let footer_len = u64::from_le_bytes(head[72..80].try_into().unwrap());

        if term_count > MAX_TERM_COUNT {
            return Err(DbError::Corruption(format!(
                "TIX1 term_count {term_count} exceeds safety cap {MAX_TERM_COUNT}"
            )));
        }
        if !(16..=MAX_FOOTER_BYTES).contains(&footer_len) {
            return Err(DbError::Corruption(format!(
                "TIX1 footer_len {footer_len} out of safe bounds"
            )));
        }

        let dict_end = dict_offset
            .checked_add(dict_len)
            .ok_or_else(|| DbError::Corruption("TIX1 dict range overflow".into()))?;
        let post_end = postings_offset
            .checked_add(postings_len)
            .ok_or_else(|| DbError::Corruption("TIX1 postings range overflow".into()))?;
        let foot_end = footer_offset
            .checked_add(footer_len)
            .ok_or_else(|| DbError::Corruption("TIX1 footer range overflow".into()))?;
        let expected_file_len = foot_end
            .checked_add(TIX_TRAILER_BYTES as u64)
            .ok_or_else(|| DbError::Corruption("TIX1 file size overflow".into()))?;

        if expected_file_len > MAX_TIDX_FILE_BYTES {
            return Err(DbError::Corruption(format!(
                "TIX1 total size {expected_file_len} exceeds safety cap {MAX_TIDX_FILE_BYTES}"
            )));
        }
        if dict_offset < TIX_HEADER_BYTES as u64
            || dict_end > postings_offset
            || post_end > footer_offset
        {
            return Err(DbError::Corruption(
                "TIX1 overlapping or out-of-order section offsets".into(),
            ));
        }

        Ok(Self {
            version: ver,
            seg_id,
            row_count,
            term_count,
            dict_offset,
            dict_len,
            postings_offset,
            postings_len,
            footer_offset,
            footer_len,
        })
    }

    #[inline]
    fn expected_file_len(&self) -> u64 {
        self.footer_offset + self.footer_len + TIX_TRAILER_BYTES as u64
    }
}

#[derive(Debug, Clone)]
struct DictBlockAnchor {
    /// First sorted term in this 64-term dictionary block.
    first_term: Vec<u8>,
    /// Absolute file offset of this block inside `[dict_offset .. dict_offset + dict_len)`.
    block_offset: u64,
    /// Exact byte length of this block (including trailing 4B block CRC32C).
    block_len: u32,
}

type TidxRemoteFallback = Arc<RwLock<Option<(String, Arc<dyn ObjectStore>)>>>;

#[derive(Clone)]
enum TidxBacking {
    Local {
        path: PathBuf,
        mmap: Option<Arc<MmapRegion>>,
    },
    Remote {
        remote_key: String,
        store: Arc<dyn ObjectStore>,
    },
    Memory {
        bytes: Arc<Vec<u8>>,
        remote_key: Option<String>,
        encrypted: bool,
    },
}

/// Returns `true` if `bytes` begins with the `TIXE` AEAD-encrypted `.tidx` envelope header.
#[inline]
pub fn is_encrypted_tidx_envelope(bytes: &[u8]) -> bool {
    bytes.len() >= TIXE_HEADER_BYTES + TIXE_TRAILER_BYTES && &bytes[0..4] == TIXE_MAGIC
}

/// Wrap plaintext `TIX1` bytes inside an authenticated `TIXE` envelope encrypted via `KeyRing`
/// (NIST AES-256-GCM `TAE2` bound to AAD `tidx:{seg_id}` + outer `CRC32C` + `TIXE` magic).
pub fn seal_tidx_envelope(seg_id: u64, tix1_bytes: &[u8], key_ring: &KeyRing) -> Result<Vec<u8>> {
    let aad = format!("tidx:{seg_id}");
    let sealed = key_ring.encrypt(aad.as_bytes(), tix1_bytes)?;
    let total_len = TIXE_HEADER_BYTES
        .checked_add(sealed.len())
        .and_then(|v| v.checked_add(TIXE_TRAILER_BYTES))
        .ok_or_else(|| DbError::Storage("TIXE envelope size overflow".into()))?;
    if (total_len as u64) > MAX_TIDX_FILE_BYTES {
        return Err(DbError::Storage(format!(
            "TIXE envelope size {total_len} exceeds safety cap {MAX_TIDX_FILE_BYTES}"
        )));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(TIXE_MAGIC);
    out.extend_from_slice(&TIX_VERSION.to_le_bytes());
    out.extend_from_slice(&seg_id.to_le_bytes());
    out.extend_from_slice(&(sealed.len() as u64).to_le_bytes());
    out.extend_from_slice(&sealed);
    let outer_crc = crc32c(&out);
    out.extend_from_slice(&outer_crc.to_le_bytes());
    out.extend_from_slice(TIXE_MAGIC);
    Ok(out)
}

/// Verify and decrypt a `TIXE` envelope using `key_ring`, returning `(seg_id, plaintext_tix1_bytes)`.
pub fn open_tidx_envelope(envelope: &[u8], key_ring: &KeyRing) -> Result<(u64, Vec<u8>)> {
    let len = envelope.len();
    if len < TIXE_HEADER_BYTES + TIXE_TRAILER_BYTES {
        return Err(DbError::Corruption(format!(
            "truncated TIXE envelope ({len} bytes)"
        )));
    }
    if (len as u64) > MAX_TIDX_FILE_BYTES {
        return Err(DbError::Corruption(format!(
            "TIXE envelope exceeds max allowed size ({len} > {MAX_TIDX_FILE_BYTES})"
        )));
    }
    if &envelope[0..4] != TIXE_MAGIC || &envelope[len - 4..len] != TIXE_MAGIC {
        return Err(DbError::Corruption("invalid TIXE magic bytes".into()));
    }
    let ver = u32::from_le_bytes(envelope[4..8].try_into().unwrap());
    if ver != TIX_VERSION && ver != TIX_VERSION_V1 {
        return Err(DbError::Corruption(format!(
            "unsupported TIXE version {ver}"
        )));
    }
    let payload = &envelope[..len - TIXE_TRAILER_BYTES];
    let stored_crc =
        u32::from_le_bytes(envelope[len - TIXE_TRAILER_BYTES..len - 4].try_into().unwrap());
    let computed_crc = crc32c(payload);
    if stored_crc != computed_crc {
        return Err(DbError::Corruption(format!(
            "TIXE outer CRC32C mismatch (stored={stored_crc:#010x}, computed={computed_crc:#010x})"
        )));
    }
    let seg_id = u64::from_le_bytes(envelope[8..16].try_into().unwrap());
    let sealed_len = u64::from_le_bytes(envelope[16..24].try_into().unwrap());
    let expected_len = (TIXE_HEADER_BYTES as u64)
        .checked_add(sealed_len)
        .and_then(|v| v.checked_add(TIXE_TRAILER_BYTES as u64))
        .ok_or_else(|| DbError::Corruption("TIXE sealed_len overflow".into()))?;
    if expected_len != len as u64 {
        return Err(DbError::Corruption(format!(
            "TIXE envelope size mismatch: header expects {expected_len}, got {len}"
        )));
    }
    let sealed = &envelope[TIXE_HEADER_BYTES..TIXE_HEADER_BYTES + sealed_len as usize];
    let aad = format!("tidx:{seg_id}");
    let plaintext = key_ring.decrypt(aad.as_bytes(), sealed)?;
    Ok((seg_id, plaintext))
}

/// Handle to a Row-ID-Aligned `.tidx` FST + Block-Bitpacked Inverted Index sidecar.
///
/// Keeps ONLY the 80-byte header, tiny sparse block-anchor index (~1 entry per 64 terms),
/// and compact Roaring overflow bitmaps in RAM — dictionary blocks and posting lists are
/// fetched strictly on demand via zero-copy `mmap`/`pread` or coalesced S3 Range GETs
/// (or decrypted in-memory when KMS `TIXE` at-rest encryption is active).
#[derive(Clone)]
pub struct SegmentFstIndex {
    header: TidxHeader,
    file_size_bytes: u64,
    anchors: Vec<DictBlockAnchor>,
    core_overflow_rows: RoaringBitmap32,
    attr_overflow_rows: RoaringBitmap32,
    backing: TidxBacking,
    remote_fallback: TidxRemoteFallback,
}

impl std::fmt::Debug for SegmentFstIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentFstIndex")
            .field("seg_id", &self.header.seg_id)
            .field("row_count", &self.header.row_count)
            .field("term_count", &self.header.term_count)
            .field("dict_blocks", &self.anchors.len())
            .field("core_overflow", &self.core_overflow_rows.cardinality())
            .field("attr_overflow", &self.attr_overflow_rows.cardinality())
            .field("file_size_bytes", &self.file_size_bytes)
            .field("is_remote", &self.is_remote())
            .field("is_encrypted", &self.is_encrypted())
            .finish()
    }
}

impl SegmentFstIndex {
    /// Build a `.tidx` FST inverted index from physical-row-ordered `spans` (with optional
    /// `MerkleDagStore` access for offloaded payloads) and persist it atomically to `path`.
    pub fn build_and_save(
        path: &Path,
        seg_id: u64,
        spans: &[&Span],
        merkle: Option<&MerkleDagStore>,
    ) -> Result<Self> {
        Self::build_and_save_with_keyring(path, seg_id, spans, merkle, None)
    }

    /// Build a `.tidx` FST inverted index and persist it atomically to `path`, wrapping it in a
    /// KMS/KeyRing AEAD-encrypted `TIXE` envelope whenever `key_ring` is `Some(...)`.
    pub fn build_and_save_with_keyring(
        path: &Path,
        seg_id: u64,
        spans: &[&Span],
        merkle: Option<&MerkleDagStore>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        let tix1_bytes = Self::build_bytes(seg_id, spans, merkle)?;
        if let Some(kr) = key_ring {
            let sealed = seal_tidx_envelope(seg_id, &tix1_bytes, kr)?;
            save_atomic_bytes(path, &sealed)?;
            Self::from_decrypted_tix1(tix1_bytes, None, true)
        } else {
            save_atomic_bytes(path, &tix1_bytes)?;
            Self::open(path)
        }
    }

    /// Build a `.tidx` `TIX1` binary image in memory from physical-row-ordered `spans`.
    pub fn build_bytes(
        seg_id: u64,
        spans: &[&Span],
        merkle: Option<&MerkleDagStore>,
    ) -> Result<Vec<u8>> {
        let row_count = u32::try_from(spans.len()).map_err(|_| {
            DbError::InvalidArgument("segment span count exceeds u32::MAX for .tidx".into())
        })?;

        let mut builder = TidxBuilder::new(spans.len());
        for (idx, span) in spans.iter().enumerate() {
            builder.index_span(idx as u32, span, merkle);
        }
        builder.finish(seg_id, row_count)
    }

    /// O(1)-RAM open of a local `.tidx` file: loads ONLY the 80B header, tiny sparse anchor footer,
    /// and overflow bitmaps, verifying magic, bounds, and `footer_crc32c`!
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_internal(path.as_ref(), false, None)
    }

    /// Open a local `.tidx` file with optional KMS/KeyRing AEAD decryption (`TIXE`) and downgrade
    /// protection (rejects plaintext `TIX1` when `key_ring.is_some()`!).
    pub fn open_with_keyring(path: impl AsRef<Path>, key_ring: Option<&KeyRing>) -> Result<Self> {
        Self::open_internal(path.as_ref(), false, key_ring)
    }

    /// Open a local `.tidx` file AND verify full-file `file_crc32c` by streaming 64 KiB chunks
    /// (zero heap bloat; catches any 1-bit flip anywhere in dictionary or postings!).
    pub fn open_verified(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_internal(path.as_ref(), true, None)
    }

    /// Open a local `.tidx` file with full-file CRC32C verification + optional `KeyRing` decryption.
    pub fn open_verified_with_keyring(
        path: impl AsRef<Path>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        Self::open_internal(path.as_ref(), true, key_ring)
    }

    /// Open a local `.tidx` sidecar if present, returning `Ok(None)` cleanly if absent (legacy `.tseg`).
    pub fn open_optional(path: impl AsRef<Path>, verify_full_crc: bool) -> Result<Option<Self>> {
        Self::open_optional_with_keyring(path, verify_full_crc, None)
    }

    /// Open a local `.tidx` sidecar if present (supporting `TIXE` AEAD envelopes when `key_ring` is
    /// configured), returning `Ok(None)` cleanly if absent.
    pub fn open_optional_with_keyring(
        path: impl AsRef<Path>,
        verify_full_crc: bool,
        key_ring: Option<&KeyRing>,
    ) -> Result<Option<Self>> {
        let path = path.as_ref();
        match fs::metadata(path) {
            Ok(_) => Self::open_internal(path, verify_full_crc, key_ring).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn open_internal(
        path: &Path,
        verify_full_crc: bool,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        let mut f = File::open(path)?;
        let file_len = f.metadata()?.len();
        if file_len < (TIXE_HEADER_BYTES + TIXE_TRAILER_BYTES) as u64 {
            return Err(DbError::Corruption(format!(
                "truncated .tidx file {:?} ({file_len} bytes)",
                path
            )));
        }
        if file_len > MAX_TIDX_FILE_BYTES {
            return Err(DbError::Corruption(format!(
                ".tidx file {:?} exceeds max allowed size ({file_len} > {MAX_TIDX_FILE_BYTES})",
                path
            )));
        }

        let mut magic = [0u8; 4];
        f.read_exact(&mut magic)?;
        if &magic == TIXE_MAGIC {
            let kr = key_ring.ok_or_else(|| {
                DbError::Corruption(format!(
                    ".tidx file {:?} is TIXE AEAD-encrypted but no encryption key_ring was configured",
                    path
                ))
            })?;
            f.seek(SeekFrom::Start(0))?;
            let mut raw = vec![0u8; file_len as usize];
            f.read_exact(&mut raw)?;
            let (outer_seg_id, tix1_bytes) = open_tidx_envelope(&raw, kr)?;
            let idx = Self::from_decrypted_tix1(tix1_bytes, None, true)?;
            if idx.seg_id() != outer_seg_id {
                return Err(DbError::Corruption(format!(
                    "TIXE seg_id mismatch in {:?}: outer={outer_seg_id}, inner={}",
                    path,
                    idx.seg_id()
                )));
            }
            return Ok(idx);
        }

        if !is_plaintext_tix_magic(&magic) {
            return Err(DbError::Corruption(format!(
                "invalid .tidx magic bytes in {:?} (expected TIX2, TIX1, or TIXE)",
                path
            )));
        }
        if key_ring.is_some() {
            return Err(DbError::Corruption(format!(
                "plaintext TIX1 .tidx {:?} rejected while at-rest encryption is configured (downgrade protection)",
                path
            )));
        }
        if file_len < (TIX_HEADER_BYTES + TIX_TRAILER_BYTES) as u64 {
            return Err(DbError::Corruption(format!(
                "truncated TIX1 file {:?} ({file_len} bytes)",
                path
            )));
        }

        let mut head = [0u8; TIX_HEADER_BYTES];
        head[0..4].copy_from_slice(&magic);
        f.read_exact(&mut head[4..])?;
        let header = TidxHeader::decode(&head)?;
        if header.expected_file_len() != file_len {
            return Err(DbError::Corruption(format!(
                "TIX1 file size mismatch for {:?}: header expects {}, file has {file_len}",
                path,
                header.expected_file_len()
            )));
        }

        let tail_total = header.footer_len as usize + TIX_TRAILER_BYTES;
        let mut foot_and_tail = vec![0u8; tail_total];
        f.seek(SeekFrom::Start(header.footer_offset))?;
        f.read_exact(&mut foot_and_tail)?;

        let (anchors, core_overflow_rows, attr_overflow_rows) =
            parse_footer_and_trailer(&head, &header, &foot_and_tail)?;

        if verify_full_crc {
            verify_stream_file_crc(&mut f, file_len, header.expected_magic())?;
        }

        crate::storage::kernel_io::hint_segment_read(&f);
        let mmap = MmapRegion::map_file_readonly(&f, file_len as usize)
            .ok()
            .map(Arc::new);

        Ok(Self {
            header,
            file_size_bytes: file_len,
            anchors,
            core_overflow_rows,
            attr_overflow_rows,
            backing: TidxBacking::Local {
                path: path.to_path_buf(),
                mmap,
            },
            remote_fallback: Arc::new(RwLock::new(None)),
        })
    }

    /// Open a remote S3/ObjectStore `.tidx` using ONLY TWO tiny byte-range GETs (80B header +
    /// footer/trailer — zero full-object download, zero `HEAD` RPC needed!).
    pub fn open_remote(remote_key: String, store: Arc<dyn ObjectStore>) -> Result<Self> {
        Self::open_remote_with_keyring(remote_key, store, None)
    }

    /// Open a remote S3/ObjectStore `.tidx` with optional KMS `KeyRing` decryption (`TIXE`) and
    /// downgrade protection.
    pub fn open_remote_with_keyring(
        remote_key: String,
        store: Arc<dyn ObjectStore>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Self> {
        let head = store.get_range(&remote_key, 0, (TIX_HEADER_BYTES - 1) as u64)?;
        if head.len() < 4 {
            return Err(DbError::Corruption(format!(
                "short remote .tidx header read for '{remote_key}' ({} bytes)",
                head.len()
            )));
        }
        if &head[0..4] == TIXE_MAGIC {
            let kr = key_ring.ok_or_else(|| {
                DbError::Corruption(format!(
                    "remote .tidx '{remote_key}' is TIXE AEAD-encrypted but no encryption key_ring was configured"
                ))
            })?;
            if head.len() < TIXE_HEADER_BYTES {
                return Err(DbError::Corruption(format!(
                    "short remote TIXE header for '{remote_key}' ({} bytes)",
                    head.len()
                )));
            }
            let sealed_len = u64::from_le_bytes(head[16..24].try_into().unwrap());
            let expected_len = (TIXE_HEADER_BYTES as u64)
                .checked_add(sealed_len)
                .and_then(|v| v.checked_add(TIXE_TRAILER_BYTES as u64))
                .ok_or_else(|| DbError::Corruption("remote TIXE sealed_len overflow".into()))?;
            if expected_len > MAX_TIDX_FILE_BYTES {
                return Err(DbError::Corruption(format!(
                    "remote TIXE '{remote_key}' size {expected_len} exceeds safety cap {MAX_TIDX_FILE_BYTES}"
                )));
            }
            let raw = store.get_range(&remote_key, 0, expected_len - 1)?;
            if raw.len() as u64 != expected_len {
                return Err(DbError::Corruption(format!(
                    "short remote TIXE read for '{remote_key}': expected {expected_len}, got {}",
                    raw.len()
                )));
            }
            let (outer_seg_id, tix1_bytes) = open_tidx_envelope(&raw, kr)?;
            let idx = Self::from_decrypted_tix1(tix1_bytes, Some(remote_key.clone()), true)?;
            if idx.seg_id() != outer_seg_id {
                return Err(DbError::Corruption(format!(
                    "remote TIXE seg_id mismatch for '{remote_key}': outer={outer_seg_id}, inner={}",
                    idx.seg_id()
                )));
            }
            return Ok(idx);
        }

        if !is_plaintext_tix_magic(&head[0..4]) {
            return Err(DbError::Corruption(format!(
                "invalid remote .tidx magic for '{remote_key}'"
            )));
        }
        if key_ring.is_some() {
            return Err(DbError::Corruption(format!(
                "plaintext remote TIX1 '{remote_key}' rejected while at-rest encryption is configured (downgrade protection)"
            )));
        }
        if head.len() != TIX_HEADER_BYTES {
            return Err(DbError::Corruption(format!(
                "short remote TIX1 header read for '{remote_key}' ({} bytes)",
                head.len()
            )));
        }
        let header = TidxHeader::decode(&head)?;
        let file_len = header.expected_file_len();
        let foot_and_tail = store.get_range(&remote_key, header.footer_offset, file_len - 1)?;
        let expected_tail = header.footer_len as usize + TIX_TRAILER_BYTES;
        if foot_and_tail.len() != expected_tail {
            return Err(DbError::Corruption(format!(
                "short remote TIX1 footer read for '{remote_key}' ({} != {expected_tail})",
                foot_and_tail.len()
            )));
        }
        let (anchors, core_overflow_rows, attr_overflow_rows) =
            parse_footer_and_trailer(&head, &header, &foot_and_tail)?;

        let remote_fallback = Arc::new(RwLock::new(Some((remote_key.clone(), store.clone()))));
        Ok(Self {
            header,
            file_size_bytes: file_len,
            anchors,
            core_overflow_rows,
            attr_overflow_rows,
            backing: TidxBacking::Remote { remote_key, store },
            remote_fallback,
        })
    }

    /// Open a remote `.tidx` sidecar if present in `store`, returning `Ok(None)` cleanly on 404.
    pub fn open_remote_optional(
        remote_key: String,
        store: Arc<dyn ObjectStore>,
    ) -> Result<Option<Self>> {
        Self::open_remote_optional_with_keyring(remote_key, store, None)
    }

    /// Open a remote `.tidx` sidecar if present in `store` (supporting `TIXE` encryption when
    /// `key_ring` is configured), returning `Ok(None)` cleanly on 404.
    pub fn open_remote_optional_with_keyring(
        remote_key: String,
        store: Arc<dyn ObjectStore>,
        key_ring: Option<&KeyRing>,
    ) -> Result<Option<Self>> {
        match Self::open_remote_with_keyring(remote_key, store, key_ring) {
            Ok(idx) => Ok(Some(idx)),
            Err(DbError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Parse & full-file CRC32C-verify an in-memory `TIX1` byte buffer.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Self::from_bytes_with_keyring(bytes, None)
    }

    /// Parse & verify an in-memory `TIX1` or KMS-encrypted `TIXE` byte buffer.
    pub fn from_bytes_with_keyring(bytes: Vec<u8>, key_ring: Option<&KeyRing>) -> Result<Self> {
        if bytes.len() >= 4 && &bytes[0..4] == TIXE_MAGIC {
            let kr = key_ring.ok_or_else(|| {
                DbError::Corruption(
                    "TIXE AEAD-encrypted buffer requires encryption key_ring".into(),
                )
            })?;
            let (outer_seg_id, tix1_bytes) = open_tidx_envelope(&bytes, kr)?;
            let idx = Self::from_decrypted_tix1(tix1_bytes, None, true)?;
            if idx.seg_id() != outer_seg_id {
                return Err(DbError::Corruption(format!(
                    "TIXE seg_id mismatch: outer={outer_seg_id}, inner={}",
                    idx.seg_id()
                )));
            }
            return Ok(idx);
        }
        if key_ring.is_some() {
            return Err(DbError::Corruption(
                "plaintext TIX1 buffer rejected while at-rest encryption is configured (downgrade protection)".into(),
            ));
        }
        Self::from_decrypted_tix1(bytes, None, false)
    }

    fn from_decrypted_tix1(
        bytes: Vec<u8>,
        remote_key: Option<String>,
        encrypted: bool,
    ) -> Result<Self> {
        let file_len = bytes.len() as u64;
        if file_len < (TIX_HEADER_BYTES + TIX_TRAILER_BYTES) as u64 {
            return Err(DbError::Corruption(format!(
                "truncated TIX1 buffer ({file_len} bytes)"
            )));
        }
        if file_len > MAX_TIDX_FILE_BYTES {
            return Err(DbError::Corruption(format!(
                "TIX1 buffer exceeds max allowed size ({file_len})"
            )));
        }
        let head = &bytes[..TIX_HEADER_BYTES];
        let header = TidxHeader::decode(head)?;
        if header.expected_file_len() != file_len {
            return Err(DbError::Corruption(format!(
                "TIX1 buffer size mismatch: header expects {}, got {file_len}",
                header.expected_file_len()
            )));
        }
        let payload = &bytes[..bytes.len() - TIX_TRAILER_BYTES];
        let stored_file_crc = u32::from_le_bytes(
            bytes[bytes.len() - TIX_TRAILER_BYTES..bytes.len() - 4]
                .try_into()
                .unwrap(),
        );
        let computed_file_crc = crc32c(payload);
        if stored_file_crc != computed_file_crc {
            return Err(DbError::Corruption(format!(
                "TIX1 full-file CRC32C mismatch (stored={stored_file_crc:#010x}, computed={computed_file_crc:#010x})"
            )));
        }

        let foot_slice = &bytes[header.footer_offset as usize..];
        let (anchors, core_overflow_rows, attr_overflow_rows) =
            parse_footer_and_trailer(head, &header, foot_slice)?;

        Ok(Self {
            header,
            file_size_bytes: file_len,
            anchors,
            core_overflow_rows,
            attr_overflow_rows,
            backing: TidxBacking::Memory {
                bytes: Arc::new(bytes),
                remote_key,
                encrypted,
            },
            remote_fallback: Arc::new(RwLock::new(None)),
        })
    }

    /// Stream-verify the trailing full-file `CRC32C` checksum over the backing `.tidx` file/object.
    pub fn verify_file_crc(&self) -> Result<()> {
        match &self.backing {
            TidxBacking::Local { path, .. } => {
                let mut f = File::open(path)?;
                let len = f.metadata()?.len();
                if len != self.file_size_bytes {
                    return Err(DbError::Corruption(
                        "TIX1 backing file size changed unexpectedly".into(),
                    ));
                }
                verify_stream_file_crc(&mut f, len, self.header.expected_magic())
            }
            TidxBacking::Memory { bytes: buf, .. } => {
                let payload = &buf[..buf.len() - TIX_TRAILER_BYTES];
                let stored = u32::from_le_bytes(
                    buf[buf.len() - TIX_TRAILER_BYTES..buf.len() - 4]
                        .try_into()
                        .unwrap(),
                );
                let computed = crc32c(payload);
                if stored != computed {
                    return Err(DbError::Corruption(format!(
                        "TIX1 CRC32C mismatch (stored={stored:#010x}, computed={computed:#010x})"
                    )));
                }
                Ok(())
            }
            TidxBacking::Remote { remote_key, store } => {
                let buf = store.get(remote_key)?;
                if buf.len() as u64 != self.file_size_bytes {
                    return Err(DbError::Corruption(
                        "TIX1 remote object size mismatch".into(),
                    ));
                }
                let payload = &buf[..buf.len() - TIX_TRAILER_BYTES];
                let stored = u32::from_le_bytes(
                    buf[buf.len() - TIX_TRAILER_BYTES..buf.len() - 4]
                        .try_into()
                        .unwrap(),
                );
                let computed = crc32c(payload);
                if stored != computed {
                    return Err(DbError::Corruption(format!(
                        "TIX1 remote CRC32C mismatch (stored={stored:#010x}, computed={computed:#010x})"
                    )));
                }
                Ok(())
            }
        }
    }

    #[inline]
    pub fn header(&self) -> &TidxHeader {
        &self.header
    }

    /// Format version of this `.tidx` sidecar (`1` = legacy `TIX1`, `2` = Unicode-folded `TIX2`).
    #[inline]
    pub fn format_version(&self) -> u32 {
        self.header.version
    }

    #[inline]
    pub fn seg_id(&self) -> u64 {
        self.header.seg_id
    }

    #[inline]
    pub fn row_count(&self) -> u32 {
        self.header.row_count
    }

    #[inline]
    pub fn term_count(&self) -> u64 {
        self.header.term_count
    }

    #[inline]
    pub fn dict_block_count(&self) -> usize {
        self.anchors.len()
    }

    #[inline]
    pub fn file_size_bytes(&self) -> u64 {
        self.file_size_bytes
    }

    #[inline]
    pub fn core_overflow_rows(&self) -> &RoaringBitmap32 {
        &self.core_overflow_rows
    }

    #[inline]
    pub fn attr_overflow_rows(&self) -> &RoaringBitmap32 {
        &self.attr_overflow_rows
    }

    /// Total unique rows recorded in either core or attribute overflow sets.
    pub fn overflow_row_count(&self) -> u64 {
        if self.core_overflow_rows.is_empty() {
            return self.attr_overflow_rows.cardinality();
        }
        if self.attr_overflow_rows.is_empty() {
            return self.core_overflow_rows.cardinality();
        }
        let mut combined = self.core_overflow_rows.clone();
        combined.union_with(&self.attr_overflow_rows);
        combined.cardinality()
    }

    #[inline]
    pub fn is_remote(&self) -> bool {
        matches!(
            self.backing,
            TidxBacking::Remote { .. }
                | TidxBacking::Memory {
                    remote_key: Some(_),
                    ..
                }
        )
    }

    #[inline]
    pub fn is_encrypted(&self) -> bool {
        matches!(self.backing, TidxBacking::Memory { encrypted: true, .. })
    }

    #[inline]
    pub fn remote_key(&self) -> Option<&str> {
        match &self.backing {
            TidxBacking::Remote { remote_key, .. } => Some(remote_key.as_str()),
            TidxBacking::Memory { remote_key, .. } => remote_key.as_deref(),
            _ => None,
        }
    }

    pub(crate) fn set_remote_fallback(&self, key: String, store: Arc<dyn ObjectStore>) {
        if let Ok(mut g) = self.remote_fallback.write() {
            *g = Some((key, store));
        }
    }

    pub(crate) fn with_remote_backing(&self, key: String, store: Arc<dyn ObjectStore>) -> Self {
        let fb = Arc::new(RwLock::new(Some((key.clone(), store.clone()))));
        let backing = match &self.backing {
            // Encrypted `.tidx` keeps its authenticated decrypted `TIX1` image in RAM while
            // tracking its remote object key (never tries to range-read raw `TIXE` ciphertext!).
            TidxBacking::Memory {
                bytes,
                encrypted: true,
                ..
            } => TidxBacking::Memory {
                bytes: bytes.clone(),
                remote_key: Some(key),
                encrypted: true,
            },
            _ => TidxBacking::Remote {
                remote_key: key,
                store,
            },
        };
        Self {
            header: self.header,
            file_size_bytes: self.file_size_bytes,
            anchors: self.anchors.clone(),
            core_overflow_rows: self.core_overflow_rows.clone(),
            attr_overflow_rows: self.attr_overflow_rows.clone(),
            backing,
            remote_fallback: fb,
        }
    }

    /// Binary search the tiny in-RAM Sparse FST Anchor table (`O(log B)`, `<1 us`) to find the
    /// unique 64-term dictionary block that can contain `term`.
    #[inline]
    fn locate_dict_block(&self, term: &[u8]) -> Option<usize> {
        if self.anchors.is_empty() {
            return None;
        }
        let pos = self
            .anchors
            .partition_point(|a| a.first_term.as_slice() <= term);
        if pos == 0 { None } else { Some(pos - 1) }
    }

    /// Read a contiguous byte slice `[offset .. offset + len)` from the underlying backing
    /// (zero-copy `mmap`, thread-safe `pread`, remote `ObjectStore::get_range`, or in-memory slice).
    fn read_backing_range(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| DbError::Corruption("TIX1 range read offset overflow".into()))?;
        if end > self.file_size_bytes {
            return Err(DbError::Corruption(format!(
                "TIX1 range read [{offset}..{end}) exceeds file size {}",
                self.file_size_bytes
            )));
        }

        match &self.backing {
            TidxBacking::Memory { bytes: buf, .. } => {
                Ok(buf[offset as usize..end as usize].to_vec())
            }
            TidxBacking::Remote { remote_key, store } => {
                let got = store.get_range(remote_key, offset, end - 1)?;
                if got.len() as u64 != len {
                    return Err(DbError::Corruption(format!(
                        "short remote TIX1 range read for '{remote_key}': expected {len}, got {}",
                        got.len()
                    )));
                }
                Ok(got)
            }
            TidxBacking::Local { path, mmap } => {
                if let Some(mm) = mmap
                    && let Some(slice) = mm.slice(offset, len as usize)
                {
                    return Ok(slice.to_vec());
                }
                match read_local_file_range(path, offset, len as usize) {
                    Ok(buf) => Ok(buf),
                    Err(DbError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Some((rkey, store)) =
                            self.remote_fallback.read().ok().and_then(|g| g.clone())
                        {
                            let got = store.get_range(&rkey, offset, end - 1)?;
                            if got.len() as u64 != len {
                                return Err(DbError::Corruption(format!(
                                    "short remote fallback TIX1 range read: expected {len}, got {}",
                                    got.len()
                                )));
                            }
                            Ok(got)
                        } else {
                            Err(DbError::NotFound(format!(
                                "TIX1 sidecar {:?} missing locally with no remote fallback",
                                path
                            )))
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Query exact posting lists for arbitrary namespace-prefixed `terms` using ONLY coalesced
    /// byte-range reads supplied by `read_range(offset, len) -> Result<Vec<u8>>`.
    ///
    /// Executes at most two coalesced read rounds:
    /// 1. Coalesced read of ONLY the needed 64-term dictionary blocks.
    /// 2. Coalesced read of ONLY the matched terms' posting lists.
    pub fn query_terms_from_ranges<F>(
        &self,
        terms: &[Vec<u8>],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
        mut read_range: F,
    ) -> Result<(Vec<Option<Vec<u32>>>, RangeReadStats)>
    where
        F: FnMut(u64, u64) -> Result<Vec<u8>>,
    {
        let mut stats = RangeReadStats::default();
        if terms.is_empty() || self.anchors.is_empty() {
            return Ok((vec![None; terms.len()], stats));
        }

        // Round 1: map each term to its unique dictionary block and coalesce dict block reads.
        let metas = self.lookup_dict_metas_from_ranges(
            terms,
            max_gap_bytes,
            max_merged_bytes,
            &mut read_range,
            &mut stats,
        )?;

        // Round 2: coalesce posting list reads for all matched terms.
        let mut post_requests: Vec<(usize, u64, u64)> = Vec::new();
        for (i, m) in metas.iter().enumerate() {
            if let Some(meta) = m {
                let abs_off = self
                    .header
                    .postings_offset
                    .checked_add(meta.posting_rel_offset)
                    .ok_or_else(|| DbError::Corruption("TIX1 posting abs offset overflow".into()))?;
                post_requests.push((i, abs_off, meta.posting_byte_len));
            }
        }

        let mut results: Vec<Option<Vec<u32>>> = vec![None; terms.len()];
        if post_requests.is_empty() {
            return Ok((results, stats));
        }

        let raw_ranges: Vec<(u64, u64)> = post_requests.iter().map(|&(_, o, l)| (o, l)).collect();
        let coalesced = coalesce_byte_ranges(&raw_ranges, max_gap_bytes, max_merged_bytes);
        stats.logical_ranges += raw_ranges.len();
        stats.coalesced_gets += coalesced.len();

        for cr in coalesced {
            let buf = read_range(cr.offset, cr.len)?;
            if buf.len() as u64 != cr.len {
                return Err(DbError::Corruption(format!(
                    "short coalesced TIX1 posting read: expected {}, got {}",
                    cr.len,
                    buf.len()
                )));
            }
            stats.bytes_fetched += cr.len;
            for (req_idx, rel, sub_len) in cr.sub_ranges {
                let (term_idx, _, _) = post_requests[req_idx];
                let decoded = decode_for_postings(&buf[rel..rel + sub_len], self.header.row_count)?;
                results[term_idx] = Some(decoded);
            }
        }

        Ok((results, stats))
    }

    fn lookup_dict_metas_from_ranges<F>(
        &self,
        terms: &[Vec<u8>],
        max_gap_bytes: u64,
        max_merged_bytes: u64,
        read_range: &mut F,
        stats: &mut RangeReadStats,
    ) -> Result<Vec<Option<DictTermMeta>>>
    where
        F: FnMut(u64, u64) -> Result<Vec<u8>>,
    {
        let mut metas = vec![None; terms.len()];
        if terms.is_empty() || self.anchors.is_empty() {
            return Ok(metas);
        }

        // Group term indices by their unique candidate dictionary block.
        let mut block_to_terms: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut block_pos: FxHashMap<usize, usize> = FxHashMap::default();
        for (t_idx, term) in terms.iter().enumerate() {
            if let Some(b_idx) = self.locate_dict_block(term) {
                if let Some(&slot) = block_pos.get(&b_idx) {
                    block_to_terms[slot].1.push(t_idx);
                } else {
                    let slot = block_to_terms.len();
                    block_pos.insert(b_idx, slot);
                    block_to_terms.push((b_idx, vec![t_idx]));
                }
            }
        }
        if block_to_terms.is_empty() {
            return Ok(metas);
        }

        let dict_ranges: Vec<(u64, u64)> = block_to_terms
            .iter()
            .map(|&(b_idx, _)| {
                let a = &self.anchors[b_idx];
                (a.block_offset, a.block_len as u64)
            })
            .collect();
        let coalesced = coalesce_byte_ranges(&dict_ranges, max_gap_bytes, max_merged_bytes);
        stats.logical_ranges += dict_ranges.len();
        stats.coalesced_gets += coalesced.len();

        for cr in coalesced {
            let buf = read_range(cr.offset, cr.len)?;
            if buf.len() as u64 != cr.len {
                return Err(DbError::Corruption(format!(
                    "short coalesced TIX1 dict block read: expected {}, got {}",
                    cr.len,
                    buf.len()
                )));
            }
            stats.bytes_fetched += cr.len;
            for (slot_idx, rel, sub_len) in cr.sub_ranges {
                let (_, ref t_indices) = block_to_terms[slot_idx];
                let targets: Vec<&[u8]> = t_indices.iter().map(|&i| terms[i].as_slice()).collect();
                let found = decode_dict_block_and_find(
                    &buf[rel..rel + sub_len],
                    self.header.postings_len,
                    self.header.row_count,
                    &targets,
                )?;
                for (&t_idx, meta_opt) in t_indices.iter().zip(found) {
                    metas[t_idx] = meta_opt;
                }
            }
        }
        Ok(metas)
    }

    /// Intersect an `AND` list of namespace-prefixed terms using rarest-first fetching and
    /// 128-row FOR skip-pointer galloping intersection (without unioning overflow rows yet).
    fn intersect_terms_raw(
        &self,
        terms: &[Vec<u8>],
        max_fetch_terms: usize,
        stats: &mut RangeReadStats,
    ) -> Result<Vec<u32>> {
        if terms.is_empty() || self.anchors.is_empty() {
            return Ok(Vec::new());
        }
        let metas = self.lookup_dict_metas_from_ranges(
            terms,
            DEFAULT_COALESCE_GAP_BYTES,
            DEFAULT_COALESCE_MAX_BYTES,
            &mut |off, len| self.read_backing_range(off, len),
            stats,
        )?;
        self.intersect_resolved_metas(&metas, max_fetch_terms, stats)
    }

    fn intersect_resolved_metas(
        &self,
        metas: &[Option<DictTermMeta>],
        max_fetch_terms: usize,
        stats: &mut RangeReadStats,
    ) -> Result<Vec<u32>> {
        if metas.is_empty() {
            return Ok(Vec::new());
        }
        // If ANY mandatory term is missing from the dictionary -> exact 0 non-overflow matches!
        let mut present: Vec<DictTermMeta> = Vec::with_capacity(metas.len());
        for &m in metas {
            match m {
                Some(meta) => present.push(meta),
                None => return Ok(Vec::new()),
            }
        }

        // Order rarest-first by `doc_freq ASC` so we intersect the smallest posting list first!
        present.sort_by_key(|m| (m.doc_freq, m.posting_byte_len));
        if max_fetch_terms > 0 && present.len() > max_fetch_terms {
            present.truncate(max_fetch_terms);
        }

        // Fetch selected posting lists in ONE coalesced range-read round.
        let mut raw_ranges: Vec<(u64, u64)> = Vec::with_capacity(present.len());
        for m in &present {
            let abs_off = self
                .header
                .postings_offset
                .checked_add(m.posting_rel_offset)
                .ok_or_else(|| DbError::Corruption("TIX1 posting offset overflow".into()))?;
            raw_ranges.push((abs_off, m.posting_byte_len));
        }

        let coalesced = coalesce_byte_ranges(
            &raw_ranges,
            DEFAULT_COALESCE_GAP_BYTES,
            DEFAULT_COALESCE_MAX_BYTES,
        );
        stats.logical_ranges += raw_ranges.len();
        stats.coalesced_gets += coalesced.len();

        let mut posting_bufs: Vec<Vec<u8>> = vec![Vec::new(); present.len()];
        for cr in coalesced {
            let buf = self.read_backing_range(cr.offset, cr.len)?;
            if buf.len() as u64 != cr.len {
                return Err(DbError::Corruption(format!(
                    "short TIX1 posting range read: expected {}, got {}",
                    cr.len,
                    buf.len()
                )));
            }
            stats.bytes_fetched += cr.len;
            for (orig_idx, rel, sub_len) in cr.sub_ranges {
                posting_bufs[orig_idx] = buf[rel..rel + sub_len].to_vec();
            }
        }

        // Decode rarest posting list first, then gallop-intersect against remaining compressed lists!
        let mut candidates = decode_for_postings(&posting_bufs[0], self.header.row_count)?;
        for p_buf in posting_bufs.iter().skip(1) {
            if candidates.is_empty() {
                break;
            }
            let (next_cands, _) =
                intersect_sorted_with_for_postings(&candidates, p_buf, self.header.row_count)?;
            candidates = next_cands;
        }
        Ok(candidates)
    }

    fn overflow_rows_for_scope(&self, scope: FstQueryScope) -> Vec<u32> {
        match scope {
            FstQueryScope::CoreAndPayload => self.core_overflow_rows.iter(),
            FstQueryScope::AttributesOnly => self.attr_overflow_rows.iter(),
            FstQueryScope::AllText => {
                if self.core_overflow_rows.is_empty() {
                    self.attr_overflow_rows.iter()
                } else if self.attr_overflow_rows.is_empty() {
                    self.core_overflow_rows.iter()
                } else {
                    union_sorted_u32(
                        &self.core_overflow_rows.iter(),
                        &self.attr_overflow_rows.iter(),
                    )
                }
            }
        }
    }

    /// 100% mathematically sound substring candidate lookup (`SEARCH_TEXT` / `CONTAINS` / `ILIKE`).
    ///
    /// - Returns `Ok(None)` when `needle` is empty, `< 3` bytes, or non-ASCII (caller falls back to
    ///   full segment scan — guarantees 0 false negatives for Unicode case-folding & 1–2B needles).
    /// - Returns `Ok(Some(sorted_candidate_row_ids))` guaranteed to be a 100% sound superset of all
    ///   matching physical `row_idx: u32` rows (intersects 3-gram postings via 128-row skip pointers
    ///   and ALWAYS unions `overflow_rows`!).
    pub fn search_substring_rows(
        &self,
        needle: &str,
        scope: FstQueryScope,
    ) -> Result<Option<Vec<u32>>> {
        let (rows, _) = self.search_substring_rows_with_stats(needle, scope)?;
        Ok(rows)
    }

    /// Same as `search_substring_rows`, also returning coalesced range-read telemetry.
    pub fn search_substring_rows_with_stats(
        &self,
        needle: &str,
        scope: FstQueryScope,
    ) -> Result<(Option<Vec<u32>>, RangeReadStats)> {
        let mut stats = RangeReadStats::default();
        // Legacy `TIX1` (v1) indexes did NOT Unicode-case-fold non-ASCII characters (such as
        // Kelvin sign `'\u{212A}'` -> `'k'` or Turkish `'İ'` -> `"i\u{0307}"`) before extracting
        // ASCII 3-grams. Fall back soundly to full segment scan on `TIX1` whenever `needle` is
        // non-ASCII OR contains any ASCII letter producible by Unicode `char::to_lowercase()`
        // (`'k'`/`'K'` or `'i'`/`'I'`) so legacy v0.8 `.tidx` files NEVER produce false negatives!
        if self.header.version < TIX_VERSION
            && (!needle.is_ascii()
                || needle
                    .bytes()
                    .any(|b| matches!(b, b'k' | b'K' | b'i' | b'I')))
        {
            return Ok((None, stats));
        }

        let folded_owned: String;
        let effective_needle: &str = if needle.is_ascii() {
            if needle.len() < 3 {
                return Ok((None, stats));
            }
            needle
        } else {
            // Fold non-ASCII characters (e.g., Kelvin sign '\u{212A}' -> 'k') consistently with
            // Rust `str::to_lowercase()` used in `executor.rs`; fall back to full scan only if
            // the folded needle still contains non-ASCII bytes or is shorter than 3 bytes.
            folded_owned = needle.to_lowercase();
            if !folded_owned.is_ascii() || folded_owned.len() < 3 {
                return Ok((None, stats));
            }
            &folded_owned
        };

        let unique_tris = extract_unique_ascii_trigrams(effective_needle);
        if unique_tris.is_empty() {
            return Ok((None, stats));
        }

        let build_ns_terms = |ns: u8| -> Vec<Vec<u8>> {
            unique_tris
                .iter()
                .map(|tri| vec![ns, tri[0], tri[1], tri[2]])
                .collect()
        };

        let non_overflow = match scope {
            FstQueryScope::CoreAndPayload => {
                let terms = build_ns_terms(NS_CORE_TRIGRAM);
                self.intersect_terms_raw(&terms, MAX_INTERSECT_TRIGRAMS, &mut stats)?
            }
            FstQueryScope::AttributesOnly => {
                let terms = build_ns_terms(NS_ATTR_TRIGRAM);
                self.intersect_terms_raw(&terms, MAX_INTERSECT_TRIGRAMS, &mut stats)?
            }
            FstQueryScope::AllText => {
                // Any single-field substring match lives wholly in core/payload OR wholly in attributes!
                // Therefore `(∩ core_tris) ∪ (∩ attr_tris)` is 100% sound AND tighter than unified 3-grams.
                // Coalesce BOTH namespaces' dictionary lookups into a single Round-1 range-GET batch!
                let core_terms = build_ns_terms(NS_CORE_TRIGRAM);
                let attr_terms = build_ns_terms(NS_ATTR_TRIGRAM);
                let core_len = core_terms.len();
                let mut combined_terms = Vec::with_capacity(core_len + attr_terms.len());
                combined_terms.extend(core_terms);
                combined_terms.extend(attr_terms);

                let all_metas = self.lookup_dict_metas_from_ranges(
                    &combined_terms,
                    DEFAULT_COALESCE_GAP_BYTES,
                    DEFAULT_COALESCE_MAX_BYTES,
                    &mut |off, len| self.read_backing_range(off, len),
                    &mut stats,
                )?;
                let core_hits = self.intersect_resolved_metas(
                    &all_metas[..core_len],
                    MAX_INTERSECT_TRIGRAMS,
                    &mut stats,
                )?;
                let attr_hits = self.intersect_resolved_metas(
                    &all_metas[core_len..],
                    MAX_INTERSECT_TRIGRAMS,
                    &mut stats,
                )?;
                union_sorted_u32(&core_hits, &attr_hits)
            }
        };

        let overflow = self.overflow_rows_for_scope(scope);
        let merged = if overflow.is_empty() {
            non_overflow
        } else {
            union_sorted_u32(&non_overflow, &overflow)
        };
        Ok((Some(merged), stats))
    }

    /// Exact whole-word AND token intersection (`O(log V)` single-term lookup with zero substring
    /// false positives for tokenized queries / BM25 pre-filtering), always unioned with `overflow_rows`
    /// for 100% soundness.
    pub fn search_word_tokens(
        &self,
        words: &[&str],
        scope: FstQueryScope,
    ) -> Result<Vec<u32>> {
        if words.is_empty() {
            return Ok(Vec::new());
        }
        let ns = match scope {
            FstQueryScope::AllText => NS_ALL_WORD,
            FstQueryScope::CoreAndPayload => NS_CORE_WORD,
            FstQueryScope::AttributesOnly => NS_ATTR_WORD,
        };

        let mut terms: Vec<Vec<u8>> = Vec::with_capacity(words.len());
        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut impossible = false;
        for &w in words {
            let norm = w.to_lowercase();
            let nb = norm.as_bytes();
            if nb.len() < MIN_WORD_LEN || nb.len() > MAX_WORD_LEN {
                impossible = true;
                break;
            }
            let mut key = Vec::with_capacity(1 + nb.len());
            key.push(ns);
            key.extend_from_slice(nb);
            if seen.insert(key.clone()) {
                terms.push(key);
            }
        }

        let mut stats = RangeReadStats::default();
        let non_overflow = if impossible || terms.is_empty() {
            Vec::new()
        } else {
            self.intersect_terms_raw(&terms, 0, &mut stats)?
        };
        let overflow = self.overflow_rows_for_scope(scope);
        Ok(if overflow.is_empty() {
            non_overflow
        } else {
            union_sorted_u32(&non_overflow, &overflow)
        })
    }
}

// ── Streaming Builder (`TidxBuilder`) ────────────────────────────────────────────────────────────

struct TidxBuilder {
    core_words: FxHashMap<Vec<u8>, Vec<u32>>,
    attr_words: FxHashMap<Vec<u8>, Vec<u32>>,
    core_trigrams: FxHashMap<u32, Vec<u32>>,
    attr_trigrams: FxHashMap<u32, Vec<u32>>,
    core_overflow: RoaringBitmap32,
    attr_overflow: RoaringBitmap32,
    word_scratch: Vec<u8>,
    folded_scratch: Vec<u8>,
}

struct SpanBudgetState {
    bytes_scanned: usize,
    words_added: usize,
    trigrams_added: usize,
    overflowed: bool,
}

impl SpanBudgetState {
    #[inline]
    fn new() -> Self {
        Self {
            bytes_scanned: 0,
            words_added: 0,
            trigrams_added: 0,
            overflowed: false,
        }
    }
}

impl TidxBuilder {
    fn new(expected_spans: usize) -> Self {
        let cap_hint = expected_spans.min(8_192);
        Self {
            core_words: FxHashMap::with_capacity_and_hasher(cap_hint, Default::default()),
            attr_words: FxHashMap::with_capacity_and_hasher(cap_hint / 4 + 16, Default::default()),
            core_trigrams: FxHashMap::with_capacity_and_hasher(cap_hint.max(256), Default::default()),
            attr_trigrams: FxHashMap::with_capacity_and_hasher(256, Default::default()),
            core_overflow: RoaringBitmap32::new(),
            attr_overflow: RoaringBitmap32::new(),
            word_scratch: Vec::with_capacity(MAX_WORD_LEN),
            folded_scratch: Vec::with_capacity(256),
        }
    }

    fn index_span(&mut self, row_idx: u32, s: &Span, merkle: Option<&MerkleDagStore>) {
        // 1. Core & Payload namespace (`NS_CORE_WORD`, `NS_CORE_TRIGRAM`)
        let mut core_state = SpanBudgetState::new();

        let trace_hex = s.trace_id.to_hex();
        let span_hex = s.span_id.to_hex();
        let parent_hex = s.parent_span_id.map(|p| p.to_hex());

        for field in [
            trace_hex.as_str(),
            span_hex.as_str(),
            parent_hex.as_deref().unwrap_or(""),
            s.raw_trace_id().unwrap_or(""),
            s.raw_span_id().unwrap_or(""),
            s.raw_parent_span_id().unwrap_or(""),
            s.session_id.as_str(),
            s.conversation_id.as_str(),
            s.user_id.as_str(),
            s.agent_name.as_str(),
            s.agent_version.as_str(),
            s.generation_id.as_str(),
            s.rollout_group_id.as_str(),
            s.embodiment_id.as_str(),
            s.name.as_str(),
            s.operation_name.as_str(),
            s.kind.as_str(),
            s.provider.as_str(),
            s.model.as_str(),
            s.status.as_str(),
            s.status_message.as_str(),
            s.finish_reason.as_str(),
            s.tool_name.as_str(),
            s.mcp_method.as_str(),
            s.mcp_resource_uri.as_str(),
            s.experiment_id.as_str(),
            s.dataset_item_id.as_str(),
        ] {
            if core_state.overflowed {
                break;
            }
            if !field.is_empty() {
                self.feed_core_text(row_idx, field, &mut core_state);
            }
        }

        // Tags & SpanEvents
        for tag in &s.tags {
            if core_state.overflowed {
                break;
            }
            if !tag.is_empty() {
                self.feed_core_text(row_idx, tag, &mut core_state);
            }
        }
        for ev in &s.events {
            if core_state.overflowed {
                break;
            }
            if !ev.name.is_empty() {
                self.feed_core_text(row_idx, &ev.name, &mut core_state);
            }
            for (k, v) in &ev.attributes {
                if core_state.overflowed {
                    break;
                }
                self.feed_core_text(row_idx, k, &mut core_state);
                self.feed_json_into_core(row_idx, v, &mut core_state);
            }
        }

        // Heavy payload fields (inline OR Merkle-DAG offloaded)
        if !core_state.overflowed {
            if !s.output_text.is_empty() {
                self.feed_core_text(row_idx, &s.output_text, &mut core_state);
            } else if let Some(h) = s.output_blob_ref {
                if let Some(m) = merkle
                    && let Ok(b) = m.read_blob(h)
                {
                    let txt = String::from_utf8_lossy(&b);
                    self.feed_core_text(row_idx, &txt, &mut core_state);
                } else {
                    core_state.overflowed = true;
                }
            }
        }

        if !core_state.overflowed {
            if !s.tool_args.is_empty() {
                self.feed_core_text(row_idx, &s.tool_args, &mut core_state);
            } else if let Some(h) = s.tool_args_ref {
                if let Some(m) = merkle
                    && let Ok(b) = m.read_blob(h)
                {
                    let txt = String::from_utf8_lossy(&b);
                    self.feed_core_text(row_idx, &txt, &mut core_state);
                } else {
                    core_state.overflowed = true;
                }
            }
        }

        if !core_state.overflowed {
            if !s.tool_result.is_empty() {
                self.feed_core_text(row_idx, &s.tool_result, &mut core_state);
            } else if let Some(h) = s.tool_result_ref {
                if let Some(m) = merkle
                    && let Ok(b) = m.read_blob(h)
                {
                    let txt = String::from_utf8_lossy(&b);
                    self.feed_core_text(row_idx, &txt, &mut core_state);
                } else {
                    core_state.overflowed = true;
                }
            }
        }

        if !core_state.overflowed {
            if !s.input_messages.is_empty() {
                for msg in &s.input_messages {
                    if core_state.overflowed {
                        break;
                    }
                    self.feed_chat_message(row_idx, msg, &mut core_state);
                }
            } else if let Some(h) = s.context_dag_head {
                if let Some(m) = merkle
                    && let Ok(msgs) = m.reconstruct_messages(h)
                {
                    for msg in &msgs {
                        if core_state.overflowed {
                            break;
                        }
                        self.feed_chat_message(row_idx, msg, &mut core_state);
                    }
                } else {
                    core_state.overflowed = true;
                }
            }
        }

        if core_state.overflowed {
            self.core_overflow.insert(row_idx);
        }

        // 2. Attributes namespace (`NS_ATTR_WORD`, `NS_ATTR_TRIGRAM`)
        if !s.attributes.is_empty() {
            let mut attr_state = SpanBudgetState::new();
            for (k, v) in &s.attributes {
                if attr_state.overflowed {
                    break;
                }
                if !k.is_empty() {
                    self.feed_attr_text(row_idx, k, &mut attr_state);
                }
                self.feed_json_into_attr(row_idx, v, &mut attr_state);
            }
            if attr_state.overflowed {
                self.attr_overflow.insert(row_idx);
            }
        }
    }

    fn feed_chat_message(
        &mut self,
        row_idx: u32,
        msg: &crate::model::span::ChatMessage,
        state: &mut SpanBudgetState,
    ) {
        if !msg.role.is_empty() {
            self.feed_core_text(row_idx, &msg.role, state);
        }
        if !state.overflowed && !msg.content.is_empty() {
            self.feed_core_text(row_idx, &msg.content, state);
        }
        if !state.overflowed
            && let Some(ref name) = msg.name
            && !name.is_empty()
        {
            self.feed_core_text(row_idx, name, state);
        }
        if !state.overflowed
            && let Some(ref tcid) = msg.tool_call_id
            && !tcid.is_empty()
        {
            self.feed_core_text(row_idx, tcid, state);
        }
        for tc in &msg.tool_calls {
            if state.overflowed {
                break;
            }
            if !tc.id.is_empty() {
                self.feed_core_text(row_idx, &tc.id, state);
            }
            if !state.overflowed && !tc.name.is_empty() {
                self.feed_core_text(row_idx, &tc.name, state);
            }
            if !state.overflowed && !tc.arguments.is_empty() {
                self.feed_core_text(row_idx, &tc.arguments, state);
            }
        }
    }

    fn feed_json_into_core(
        &mut self,
        row_idx: u32,
        v: &JsonValue,
        state: &mut SpanBudgetState,
    ) {
        if state.overflowed {
            return;
        }
        match v {
            JsonValue::Null => {}
            JsonValue::String(s) => {
                if !s.is_empty() {
                    self.feed_core_text(row_idx, s, state);
                }
            }
            JsonValue::Int(i) => {
                let s = i.to_string();
                self.feed_core_text(row_idx, &s, state);
            }
            JsonValue::Float(f) => {
                let s = format!("{f}");
                self.feed_core_text(row_idx, &s, state);
            }
            JsonValue::Bool(b) => {
                self.feed_core_text(row_idx, if *b { "true" } else { "false" }, state);
            }
            JsonValue::Array(arr) => {
                for x in arr {
                    if state.overflowed {
                        break;
                    }
                    self.feed_json_into_core(row_idx, x, state);
                }
            }
            JsonValue::Object(map) => {
                for (k, val) in map {
                    if state.overflowed {
                        break;
                    }
                    if !k.is_empty() {
                        self.feed_core_text(row_idx, k, state);
                    }
                    self.feed_json_into_core(row_idx, val, state);
                }
            }
        }
    }

    fn feed_json_into_attr(
        &mut self,
        row_idx: u32,
        v: &JsonValue,
        state: &mut SpanBudgetState,
    ) {
        if state.overflowed {
            return;
        }
        match v {
            JsonValue::Null => {}
            JsonValue::String(s) => {
                if !s.is_empty() {
                    self.feed_attr_text(row_idx, s, state);
                }
            }
            JsonValue::Int(i) => {
                let s = i.to_string();
                self.feed_attr_text(row_idx, &s, state);
            }
            JsonValue::Float(f) => {
                let s = format!("{f}");
                self.feed_attr_text(row_idx, &s, state);
            }
            JsonValue::Bool(b) => {
                self.feed_attr_text(row_idx, if *b { "true" } else { "false" }, state);
            }
            JsonValue::Array(arr) => {
                for x in arr {
                    if state.overflowed {
                        break;
                    }
                    self.feed_json_into_attr(row_idx, x, state);
                }
            }
            JsonValue::Object(map) => {
                for (k, val) in map {
                    if state.overflowed {
                        break;
                    }
                    if !k.is_empty() {
                        self.feed_attr_text(row_idx, k, state);
                    }
                    self.feed_json_into_attr(row_idx, val, state);
                }
            }
        }
    }

    #[inline]
    fn feed_core_text(&mut self, row_idx: u32, text: &str, state: &mut SpanBudgetState) {
        feed_text_into_maps(
            row_idx,
            text,
            state,
            &mut self.core_words,
            &mut self.core_trigrams,
            &mut self.word_scratch,
            &mut self.folded_scratch,
        );
    }

    #[inline]
    fn feed_attr_text(&mut self, row_idx: u32, text: &str, state: &mut SpanBudgetState) {
        feed_text_into_maps(
            row_idx,
            text,
            state,
            &mut self.attr_words,
            &mut self.attr_trigrams,
            &mut self.word_scratch,
            &mut self.folded_scratch,
        );
    }

    fn finish(mut self, seg_id: u64, row_count: u32) -> Result<Vec<u8>> {
        // Sort each namespace independently (produces strict global lexicographical order!).
        let mut core_words: Vec<(Vec<u8>, Vec<u32>)> = self.core_words.into_iter().collect();
        core_words.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let mut attr_words: Vec<(Vec<u8>, Vec<u32>)> = self.attr_words.into_iter().collect();
        attr_words.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let mut core_tris: Vec<(u32, Vec<u32>)> = self.core_trigrams.into_iter().collect();
        core_tris.sort_unstable_by_key(|&(k, _)| k);

        let mut attr_tris: Vec<(u32, Vec<u32>)> = self.attr_trigrams.into_iter().collect();
        attr_tris.sort_unstable_by_key(|&(k, _)| k);

        let mut dict_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
        let mut postings_buf: Vec<u8> = Vec::with_capacity(128 * 1024);
        let mut anchors: Vec<DictBlockAnchor> = Vec::new();
        let mut cur_block: Vec<(Vec<u8>, DictTermMeta)> = Vec::with_capacity(DICT_BLOCK_TERMS);
        let mut term_count: u64 = 0;

        let flush_block = |cur_block: &mut Vec<(Vec<u8>, DictTermMeta)>,
                           dict_buf: &mut Vec<u8>,
                           anchors: &mut Vec<DictBlockAnchor>| {
            if cur_block.is_empty() {
                return;
            }
            let first_term = cur_block[0].0.clone();
            let block_rel_offset = dict_buf.len() as u64;
            let encoded = encode_dict_block(cur_block);
            let block_len = encoded.len() as u32;
            dict_buf.extend_from_slice(&encoded);
            anchors.push(DictBlockAnchor {
                first_term,
                block_offset: (TIX_HEADER_BYTES as u64) + block_rel_offset,
                block_len,
            });
            cur_block.clear();
        };

        let mut emit_term = |term_key: Vec<u8>, rows: &[u32]| {
            if rows.is_empty() {
                return;
            }
            let posting_rel_offset = postings_buf.len() as u64;
            encode_for_postings(rows, &mut postings_buf);
            let posting_byte_len = (postings_buf.len() as u64) - posting_rel_offset;
            cur_block.push((
                term_key,
                DictTermMeta {
                    doc_freq: rows.len() as u32,
                    posting_rel_offset,
                    posting_byte_len,
                },
            ));
            term_count += 1;
            if cur_block.len() == DICT_BLOCK_TERMS {
                flush_block(&mut cur_block, &mut dict_buf, &mut anchors);
            }
        };

        // 0x00: Unified All-Text Word Tokens (linear merge of sorted `core_words` + `attr_words`)
        {
            let (mut i, mut j) = (0usize, 0usize);
            while i < core_words.len() && j < attr_words.len() {
                match core_words[i].0.cmp(&attr_words[j].0) {
                    std::cmp::Ordering::Less => {
                        let mut key = Vec::with_capacity(1 + core_words[i].0.len());
                        key.push(NS_ALL_WORD);
                        key.extend_from_slice(&core_words[i].0);
                        emit_term(key, &core_words[i].1);
                        i += 1;
                    }
                    std::cmp::Ordering::Greater => {
                        let mut key = Vec::with_capacity(1 + attr_words[j].0.len());
                        key.push(NS_ALL_WORD);
                        key.extend_from_slice(&attr_words[j].0);
                        emit_term(key, &attr_words[j].1);
                        j += 1;
                    }
                    std::cmp::Ordering::Equal => {
                        let mut key = Vec::with_capacity(1 + core_words[i].0.len());
                        key.push(NS_ALL_WORD);
                        key.extend_from_slice(&core_words[i].0);
                        let merged = union_sorted_u32(&core_words[i].1, &attr_words[j].1);
                        emit_term(key, &merged);
                        i += 1;
                        j += 1;
                    }
                }
            }
            while i < core_words.len() {
                let mut key = Vec::with_capacity(1 + core_words[i].0.len());
                key.push(NS_ALL_WORD);
                key.extend_from_slice(&core_words[i].0);
                emit_term(key, &core_words[i].1);
                i += 1;
            }
            while j < attr_words.len() {
                let mut key = Vec::with_capacity(1 + attr_words[j].0.len());
                key.push(NS_ALL_WORD);
                key.extend_from_slice(&attr_words[j].0);
                emit_term(key, &attr_words[j].1);
                j += 1;
            }
        }

        // 0x01: Core & Payload Word Tokens
        for (w, rows) in core_words {
            let mut key = Vec::with_capacity(1 + w.len());
            key.push(NS_CORE_WORD);
            key.extend_from_slice(&w);
            emit_term(key, &rows);
        }

        // 0x02: Attribute Word Tokens
        for (w, rows) in attr_words {
            let mut key = Vec::with_capacity(1 + w.len());
            key.push(NS_ATTR_WORD);
            key.extend_from_slice(&w);
            emit_term(key, &rows);
        }

        // 0x03: Core & Payload 3-Grams (packed big-endian `u32` preserves exact lexicographical order!)
        for (tri, rows) in core_tris {
            let key = vec![
                NS_CORE_TRIGRAM,
                ((tri >> 16) & 0xFF) as u8,
                ((tri >> 8) & 0xFF) as u8,
                (tri & 0xFF) as u8,
            ];
            emit_term(key, &rows);
        }

        // 0x04: Attribute 3-Grams
        for (tri, rows) in attr_tris {
            let key = vec![
                NS_ATTR_TRIGRAM,
                ((tri >> 16) & 0xFF) as u8,
                ((tri >> 8) & 0xFF) as u8,
                (tri & 0xFF) as u8,
            ];
            emit_term(key, &rows);
        }

        flush_block(&mut cur_block, &mut dict_buf, &mut anchors);

        // Optimize overflow Roaring bitmaps before serializing into footer.
        self.core_overflow.run_optimize();
        self.attr_overflow.run_optimize();

        let core_ov_bytes = DeletionVector {
            seg_id,
            revision: 0,
            bitmap: self.core_overflow,
        }
        .encode();
        let attr_ov_bytes = DeletionVector {
            seg_id,
            revision: 0,
            bitmap: self.attr_overflow,
        }
        .encode();

        // Assemble footer body (anchors + overflow bitmaps) + 4B footer_crc32c
        let mut footer_body = Vec::with_capacity(
            12 + anchors.len() * 24 + core_ov_bytes.len() + attr_ov_bytes.len(),
        );
        footer_body.extend_from_slice(&(anchors.len() as u32).to_le_bytes());
        for a in &anchors {
            footer_body.extend_from_slice(&(a.first_term.len() as u16).to_le_bytes());
            footer_body.extend_from_slice(&a.first_term);
            footer_body.extend_from_slice(&a.block_offset.to_le_bytes());
            footer_body.extend_from_slice(&a.block_len.to_le_bytes());
        }
        footer_body.extend_from_slice(&(core_ov_bytes.len() as u32).to_le_bytes());
        footer_body.extend_from_slice(&core_ov_bytes);
        footer_body.extend_from_slice(&(attr_ov_bytes.len() as u32).to_le_bytes());
        footer_body.extend_from_slice(&attr_ov_bytes);

        let dict_offset = TIX_HEADER_BYTES as u64;
        let dict_len = dict_buf.len() as u64;
        let postings_offset = dict_offset + dict_len;
        let postings_len = postings_buf.len() as u64;
        let footer_offset = postings_offset + postings_len;
        let footer_len = (footer_body.len() + 4) as u64;

        let header = TidxHeader {
            version: TIX_VERSION,
            seg_id,
            row_count,
            term_count,
            dict_offset,
            dict_len,
            postings_offset,
            postings_len,
            footer_offset,
            footer_len,
        };
        let head_bytes = header.encode();
        // `footer_crc32c` covers `header || footer_body` so O(1) header+footer open detects ANY tamper!
        let footer_crc = crc32c_append(crc32c(&head_bytes), &footer_body);

        let total_len = (footer_offset + footer_len + TIX_TRAILER_BYTES as u64) as usize;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&head_bytes);
        out.extend_from_slice(&dict_buf);
        out.extend_from_slice(&postings_buf);
        out.extend_from_slice(&footer_body);
        out.extend_from_slice(&footer_crc.to_le_bytes());
        let file_crc = crc32c(&out);
        out.extend_from_slice(&file_crc.to_le_bytes());
        out.extend_from_slice(TIX_MAGIC);

        debug_assert_eq!(out.len(), total_len);
        Ok(out)
    }
}

// ── Text Tokenization & Trigram Extraction Helpers ───────────────────────────────────────────────

#[inline]
fn push_posting_dedup(map: &mut FxHashMap<u32, Vec<u32>>, key: u32, row_idx: u32) -> bool {
    let vec = map.entry(key).or_default();
    if vec.last().copied() != Some(row_idx) {
        vec.push(row_idx);
        true
    } else {
        false
    }
}

#[inline]
fn push_word_dedup(map: &mut FxHashMap<Vec<u8>, Vec<u32>>, word: &[u8], row_idx: u32) -> bool {
    if let Some(vec) = map.get_mut(word) {
        if vec.last().copied() != Some(row_idx) {
            vec.push(row_idx);
            true
        } else {
            false
        }
    } else {
        map.insert(word.to_vec(), vec![row_idx]);
        true
    }
}

fn feed_text_into_maps(
    row_idx: u32,
    text: &str,
    state: &mut SpanBudgetState,
    words_map: &mut FxHashMap<Vec<u8>, Vec<u32>>,
    tris_map: &mut FxHashMap<u32, Vec<u32>>,
    word_scratch: &mut Vec<u8>,
    folded_scratch: &mut Vec<u8>,
) {
    if state.overflowed || text.is_empty() {
        return;
    }
    if state.bytes_scanned.saturating_add(text.len()) > DEFAULT_MAX_TEXT_BYTES_PER_SPAN {
        state.overflowed = true;
        return;
    }
    state.bytes_scanned += text.len();

    word_scratch.clear();
    if text.is_ascii() {
        let bytes = text.as_bytes();
        // 1. ASCII fast-path 3-gram extraction (zero allocation).
        if bytes.len() >= 3 {
            for w in bytes.windows(3) {
                let c0 = w[0].to_ascii_lowercase() as u32;
                let c1 = w[1].to_ascii_lowercase() as u32;
                let c2 = w[2].to_ascii_lowercase() as u32;
                let packed = (c0 << 16) | (c1 << 8) | c2;
                if push_posting_dedup(tris_map, packed, row_idx) {
                    state.trigrams_added += 1;
                    if state.trigrams_added > DEFAULT_MAX_TRIGRAMS_PER_SPAN {
                        state.overflowed = true;
                        return;
                    }
                }
            }
        }

        // 2. ASCII fast-path case-folded word token extraction (alphanumeric + `_`, length 2..=64)
        let mut too_long = false;
        for &b in bytes {
            if b.is_ascii_alphanumeric() || b == b'_' {
                if word_scratch.len() < MAX_WORD_LEN {
                    word_scratch.push(b.to_ascii_lowercase());
                } else {
                    too_long = true;
                }
            } else {
                if !too_long
                    && word_scratch.len() >= MIN_WORD_LEN
                    && push_word_dedup(words_map, word_scratch, row_idx)
                {
                    state.words_added += 1;
                    if state.words_added > DEFAULT_MAX_WORDS_PER_SPAN {
                        state.overflowed = true;
                        return;
                    }
                }
                word_scratch.clear();
                too_long = false;
            }
        }
        if !too_long
            && word_scratch.len() >= MIN_WORD_LEN
            && push_word_dedup(words_map, word_scratch, row_idx)
        {
            state.words_added += 1;
            if state.words_added > DEFAULT_MAX_WORDS_PER_SPAN {
                state.overflowed = true;
            }
        }
    } else {
        // Non-ASCII path: fold consistently with Rust `char::to_lowercase()` (matching `executor.rs`
        // `str::to_lowercase()`!) so non-ASCII characters that lowercase to ASCII (e.g. Kelvin sign
        // '\u{212A}' -> 'k', Turkish dotted 'İ' -> "i\u{0307}") index their exact ASCII 3-grams!
        folded_scratch.clear();
        let mut enc = [0u8; 4];
        for c in text.chars() {
            if c.is_ascii() {
                folded_scratch.push((c as u8).to_ascii_lowercase());
            } else {
                for lc in c.to_lowercase() {
                    let s = lc.encode_utf8(&mut enc);
                    folded_scratch.extend_from_slice(s.as_bytes());
                }
            }
        }

        // 1. ASCII 3-gram extraction over Unicode case-folded UTF-8 bytes
        if folded_scratch.len() >= 3 {
            for w in folded_scratch.windows(3) {
                let (b0, b1, b2) = (w[0], w[1], w[2]);
                if (b0 | b1 | b2) < 0x80 {
                    let packed = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
                    if push_posting_dedup(tris_map, packed, row_idx) {
                        state.trigrams_added += 1;
                        if state.trigrams_added > DEFAULT_MAX_TRIGRAMS_PER_SPAN {
                            state.overflowed = true;
                            return;
                        }
                    }
                }
            }
        }

        // 2. Unicode case-folded word token extraction (alphanumeric + `_`, length 2..=64)
        let mut too_long = false;
        for c in text.chars() {
            if c.is_alphanumeric() || c == '_' {
                if c.is_ascii() {
                    if word_scratch.len() < MAX_WORD_LEN {
                        word_scratch.push((c as u8).to_ascii_lowercase());
                    } else {
                        too_long = true;
                    }
                } else {
                    for lc in c.to_lowercase() {
                        let s = lc.encode_utf8(&mut enc);
                        if word_scratch.len() + s.len() <= MAX_WORD_LEN {
                            word_scratch.extend_from_slice(s.as_bytes());
                        } else {
                            too_long = true;
                        }
                    }
                }
            } else {
                if !too_long
                    && word_scratch.len() >= MIN_WORD_LEN
                    && push_word_dedup(words_map, word_scratch, row_idx)
                {
                    state.words_added += 1;
                    if state.words_added > DEFAULT_MAX_WORDS_PER_SPAN {
                        state.overflowed = true;
                        return;
                    }
                }
                word_scratch.clear();
                too_long = false;
            }
        }
        if !too_long
            && word_scratch.len() >= MIN_WORD_LEN
            && push_word_dedup(words_map, word_scratch, row_idx)
        {
            state.words_added += 1;
            if state.words_added > DEFAULT_MAX_WORDS_PER_SPAN {
                state.overflowed = true;
            }
        }
    }
}

/// Extract deduplicated lowercased ASCII 3-grams from `needle` (caller guarantees ASCII & len >= 3).
fn extract_unique_ascii_trigrams(needle: &str) -> Vec<[u8; 3]> {
    let b = needle.as_bytes();
    if b.len() < 3 {
        return Vec::new();
    }
    let mut tris: Vec<[u8; 3]> = b
        .windows(3)
        .map(|w| {
            [
                w[0].to_ascii_lowercase(),
                w[1].to_ascii_lowercase(),
                w[2].to_ascii_lowercase(),
            ]
        })
        .collect();
    tris.sort_unstable();
    tris.dedup();
    tris
}

// ── Footer Parsing, CRC Streaming, Atomic Persistence & Set Algebra ──────────────────────────────

fn parse_footer_and_trailer(
    head: &[u8],
    header: &TidxHeader,
    foot_and_tail: &[u8],
) -> Result<(Vec<DictBlockAnchor>, RoaringBitmap32, RoaringBitmap32)> {
    let foot_len = header.footer_len as usize;
    if foot_and_tail.len() != foot_len + TIX_TRAILER_BYTES {
        return Err(DbError::Corruption("TIX1 footer+trailer length mismatch".into()));
    }
    let trailer = &foot_and_tail[foot_len..];
    if &trailer[4..8] != header.expected_magic() {
        return Err(DbError::Corruption("invalid TIX1/TIX2 trailing magic".into()));
    }

    let foot_body = &foot_and_tail[..foot_len - 4];
    let stored_foot_crc =
        u32::from_le_bytes(foot_and_tail[foot_len - 4..foot_len].try_into().unwrap());
    let computed_foot_crc = crc32c_append(crc32c(head), foot_body);
    if stored_foot_crc != computed_foot_crc {
        return Err(DbError::Corruption(format!(
            "TIX1 footer CRC32C mismatch (stored={stored_foot_crc:#010x}, computed={computed_foot_crc:#010x})"
        )));
    }

    let mut pos = 0usize;
    if foot_body.len() < 4 {
        return Err(DbError::Corruption("TIX1 truncated anchor count".into()));
    }
    let block_count = u32::from_le_bytes(foot_body[0..4].try_into().unwrap());
    pos += 4;
    if block_count > MAX_DICT_BLOCKS {
        return Err(DbError::Corruption(format!(
            "TIX1 anchor block_count {block_count} exceeds safety cap {MAX_DICT_BLOCKS}"
        )));
    }
    // Zip-bomb guard: each anchor entry occupies at least 15 bytes (`2 + >=1 + 8 + 4`).
    let min_anchor_bytes = (block_count as usize)
        .checked_mul(15)
        .and_then(|v| pos.checked_add(v))
        .ok_or_else(|| DbError::Corruption("TIX1 anchor table size overflow".into()))?;
    if min_anchor_bytes > foot_body.len() {
        return Err(DbError::Corruption(
            "TIX1 truncated anchor table (possible zip-bomb header)".into(),
        ));
    }

    let dict_end = header.dict_offset + header.dict_len;
    let mut anchors = Vec::with_capacity(block_count as usize);
    let mut prev_term: Option<Vec<u8>> = None;

    for _ in 0..block_count {
        if pos + 2 > foot_body.len() {
            return Err(DbError::Corruption("TIX1 truncated anchor term len".into()));
        }
        let tlen = u16::from_le_bytes(foot_body[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if tlen == 0 || tlen > MAX_TERM_LEN {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid anchor term len {tlen}"
            )));
        }
        let rec_end = pos
            .checked_add(tlen)
            .and_then(|v| v.checked_add(12))
            .ok_or_else(|| DbError::Corruption("TIX1 anchor record overflow".into()))?;
        if rec_end > foot_body.len() {
            return Err(DbError::Corruption("TIX1 truncated anchor record".into()));
        }
        let term = foot_body[pos..pos + tlen].to_vec();
        pos += tlen;
        let block_offset = u64::from_le_bytes(foot_body[pos..pos + 8].try_into().unwrap());
        let block_len = u32::from_le_bytes(foot_body[pos + 8..pos + 12].try_into().unwrap());
        pos += 12;

        if let Some(ref prev) = prev_term
            && term <= *prev
        {
            return Err(DbError::Corruption(
                "TIX1 anchor keys not strictly ascending".into(),
            ));
        }
        if !(6..=MAX_DICT_BLOCK_BYTES).contains(&block_len) {
            return Err(DbError::Corruption(format!(
                "TIX1 invalid dict block_len {block_len}"
            )));
        }
        let b_end = block_offset
            .checked_add(block_len as u64)
            .ok_or_else(|| DbError::Corruption("TIX1 dict block end overflow".into()))?;
        if block_offset < header.dict_offset || b_end > dict_end {
            return Err(DbError::Corruption(
                "TIX1 dict block bounds outside dictionary section".into(),
            ));
        }
        prev_term = Some(term.clone());
        anchors.push(DictBlockAnchor {
            first_term: term,
            block_offset,
            block_len,
        });
    }

    let core_ov = decode_len_prefixed_roaring(foot_body, &mut pos)?;
    let attr_ov = decode_len_prefixed_roaring(foot_body, &mut pos)?;
    if pos != foot_body.len() {
        return Err(DbError::Corruption(format!(
            "TIX1 trailing unparsed footer bytes ({pos} != {})",
            foot_body.len()
        )));
    }
    Ok((anchors, core_ov, attr_ov))
}

fn decode_len_prefixed_roaring(buf: &[u8], pos: &mut usize) -> Result<RoaringBitmap32> {
    let end_u32 = pos
        .checked_add(4)
        .ok_or_else(|| DbError::Corruption("TIX1 overflow bitmap len overflow".into()))?;
    if end_u32 > buf.len() {
        return Err(DbError::Corruption("TIX1 truncated overflow bitmap len".into()));
    }
    let blen = u32::from_le_bytes(buf[*pos..end_u32].try_into().unwrap()) as usize;
    *pos = end_u32;
    let body_end = pos
        .checked_add(blen)
        .ok_or_else(|| DbError::Corruption("TIX1 overflow bitmap end overflow".into()))?;
    if body_end > buf.len() {
        return Err(DbError::Corruption("TIX1 truncated overflow bitmap body".into()));
    }
    let dv = DeletionVector::decode(&buf[*pos..body_end])?;
    *pos = body_end;
    Ok(dv.bitmap)
}

fn verify_stream_file_crc(
    f: &mut File,
    file_len: u64,
    expected_magic: &[u8; 4],
) -> Result<()> {
    let payload_len = file_len
        .checked_sub(TIX_TRAILER_BYTES as u64)
        .ok_or_else(|| DbError::Corruption("TIX1 file shorter than trailer".into()))?;
    f.seek(SeekFrom::Start(0))?;
    let mut crc = 0u32;
    let mut remaining = payload_len;
    let mut chunk = [0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = (remaining as usize).min(chunk.len());
        f.read_exact(&mut chunk[..to_read])?;
        crc = crc32c_append(crc, &chunk[..to_read]);
        remaining -= to_read as u64;
    }
    let mut trailer = [0u8; TIX_TRAILER_BYTES];
    f.read_exact(&mut trailer)?;
    if &trailer[4..8] != expected_magic {
        return Err(DbError::Corruption("invalid TIX1/TIX2 trailing magic".into()));
    }
    let stored = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
    if stored != crc {
        return Err(DbError::Corruption(format!(
            "TIX1 full-file CRC32C mismatch (stored={stored:#010x}, computed={crc:#010x})"
        )));
    }
    Ok(())
}

fn read_local_file_range(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    let mut buf = vec![0u8; len];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.read_exact_at(&mut buf, offset)?;
    }
    #[cfg(not(unix))]
    {
        let mut f = f;
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut buf)?;
    }
    Ok(buf)
}

fn save_atomic_bytes(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let seq = TIDX_TMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let pid = std::process::id();
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{pid}.{seq}"));
    let tmp_path = PathBuf::from(tmp_os);

    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_data()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = File::open(parent).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// Linear-time deduplicating union of two strictly ascending `u32` slices.
pub(crate) fn union_sorted_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() {
        return b.to_vec();
    }
    if b.is_empty() {
        return a.to_vec();
    }
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

/// Linear-time intersection of two strictly ascending `u32` slices.
pub(crate) fn intersect_sorted_u32(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

// ── Unit Tests ───────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_for_postings_roundtrip_and_skip_intersection() {
        // Dense contiguous run (bit_width = 0) + sparse scattered rows across 50 blocks!
        let mut dense: Vec<u32> = (0..1_024).collect();
        for i in 0..4_000u32 {
            dense.push(2_000 + i * 3);
        }
        let mut encoded = Vec::new();
        encode_for_postings(&dense, &mut encoded);

        let decoded = decode_for_postings(&encoded, 20_000).unwrap();
        assert_eq!(decoded, dense);

        // Intersect sparse 5-row candidates -> must skip nearly ALL 40 blocks without unpacking!
        let cands = vec![10, 500, 1_500, 2_003, 13_997];
        let (hits, decompressed) =
            intersect_sorted_with_for_postings(&cands, &encoded, 20_000).unwrap();
        assert_eq!(hits, vec![10, 500, 2_003, 13_997]);
        // Rows 10 & 500 are in bit_width=0 runs (0 unpacks!), 1500 is before block (0 unpacks!),
        // 13997 is block max_row_id (0 unpacks!), leaving at most 1 block unpacked!
        assert!(
            decompressed <= 2,
            "skip-pointer intersection unpacked too many blocks: {decompressed}"
        );
    }

    #[test]
    fn test_coalesce_byte_ranges_clusters_and_cap() {
        let ranges = vec![
            (10_000, 1_000),
            (15_000, 2_000),
            (500_000, 500),
            (12_000, 800),
            (504_000, 1_200),
        ];
        let coalesced = coalesce_byte_ranges(&ranges, 64 * 1024, 4 * 1024 * 1024);
        assert_eq!(coalesced.len(), 2);
        assert_eq!(coalesced[0].offset, 10_000);
        assert_eq!(coalesced[0].len, 7_000);
        assert_eq!(coalesced[0].sub_ranges.len(), 3);
        assert_eq!(coalesced[1].offset, 500_000);
        assert_eq!(coalesced[1].len, 5_200);
        assert_eq!(coalesced[1].sub_ranges.len(), 2);
    }
}
