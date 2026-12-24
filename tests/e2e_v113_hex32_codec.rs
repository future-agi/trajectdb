//! Comprehensive E2E & Fuzz-Hardening Suite for Invention #4 (`COL_ENC_HEX32_TILED = 15`):
//! Native 16-Byte Binary `u128` + 1-Bit Empty Bitmap + Per-Tile Dictionary/BP128/Zstd Codec
//! for strictly 32-byte lowercase ASCII hex string columns (e.g., W3C/OTel `TraceId`).
//!
//! Covers:
//! 1. Exact on-disk tag verification (`CTSEG_CODEC_RAW = 0` + `COL_ENC_HEX32_TILED = 15`) and
//!    compression ratio (`>= 1.8x–2.5x` smaller than `COL_ENC_STRING_TILED_ZSTD = 8`) on realistic
//!    OTel `TraceId` distributions (73% `""`, 27% lowercase 32-hex with ~3 log lines/trace).
//! 2. 100% byte-for-byte lossless SQL round-trip across `SELECT`, `WHERE TraceId = ...`,
//!    `WHERE TraceId != ''`, `WHERE TraceId = ''`, `LIKE`, `GROUP BY TraceId`, `ORDER BY TraceId`,
//!    `MIN`/`MAX`/`COUNT(DISTINCT)`, `Nullable(String)` NULLs, all-empty tiles, `mode = 0` &
//!    `mode = 1` tiles, `OPTIMIZE TABLE ... FINAL` compaction, Whole-DB TDE (`CTSEG_CODEC_STRING_TILED_AEAD`),
//!    and `CHECK TABLE`.
//! 3. Negative auto-detection guards: uppercase hex `'A'..'F'`, non-32-byte strings, non-hex chars,
//!    all-empty columns, and `< 256`-row columns NEVER trigger `COL_ENC_HEX32_TILED` and round-trip
//!    100% losslessly (preserving case-sensitive equality!).
//! 4. Cold remote `CountingObjectStore` sparse self-join (`Q84`-like) + 2-table semi-join: proves
//!    `< 50%` of `TraceId` bytes fetched via per-tile Range-GETs, `0` bytes of `Body`, and 100%
//!    exact match against brute-force `COUNT(DISTINCT a.TraceId)`.
//! 5. Crafted/corrupted `COL_ENC_HEX32_TILED` payloads (`dict_len > non_empty_cnt`, OOB BP128 code,
//!    bad tile CRC32C, OOM `raw_tile_len`, invalid flags/tile_rows/num_tiles/mode, popcount mismatch,
//!    null/non-empty conflict, truncated/trailing bytes) injected into real `.ctseg` files: every
//!    case returns `Err(DbError::Corruption)` on `SELECT` and `passed == false` on `CHECK TABLE`
//!    without panicking or OOM!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use trajectdb::codec::bp128::encode_bp128_u64;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{KeyRing, derive_key_from_secret};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::{DbError, Result};
use trajectdb::storage::custom_tables::{
    ColumnEncryption, CustomColDef, CustomColType, CustomRow, CustomTableEngine, CustomTableSchema,
};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

const CTSEG_CODEC_RAW: u8 = 2;
const CTSEG_CODEC_STRING_TILED_AEAD: u8 = 6;
const COL_ENC_STRING_TILED_ZSTD: u8 = 8;
const COL_ENC_STRING_TILED_ZDF3: u8 = 13;
const COL_ENC_HEX32_TILED: u8 = 15;
const CT_TILE_ROWS: u32 = 32_768;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_e2e_v113_hex32_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Default, Clone)]
struct IoSnapshot {
    per_key_ranges: BTreeMap<String, Vec<(u64, u64)>>,
}

struct CountingObjectStore {
    inner: LocalFsObjectStore,
    per_key_ranges: Mutex<BTreeMap<String, Vec<(u64, u64)>>>,
}

impl CountingObjectStore {
    fn new(root: &Path) -> Result<Self> {
        Ok(Self {
            inner: LocalFsObjectStore::new(root)?,
            per_key_ranges: Mutex::new(BTreeMap::new()),
        })
    }

    fn reset_counts(&self) {
        self.per_key_ranges.lock().unwrap().clear();
    }

    fn snapshot(&self) -> IoSnapshot {
        IoSnapshot {
            per_key_ranges: self.per_key_ranges.lock().unwrap().clone(),
        }
    }

    fn record_read(&self, key: &str, start: u64, len: u64) {
        if len > 0 {
            self.per_key_ranges
                .lock()
                .unwrap()
                .entry(key.to_string())
                .or_default()
                .push((start, start + len - 1));
        }
    }

    fn inspect_raw(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
}

impl ObjectStore for CountingObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let out = self.inner.get(key)?;
        self.record_read(key, 0, out.len() as u64);
        Ok(out)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let out = self.inner.get_range(key, start, end_inclusive)?;
        self.record_read(key, start, out.len() as u64);
        Ok(out)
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

/// Deterministic high-entropy 128-bit TraceId generator (SplitMix-style avalanche).
#[inline]
fn synth_trace_u128(seed: u64) -> u128 {
    let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let hi = x ^ (x >> 31);
    let mut y = seed.wrapping_mul(0xD1B5_4A32_D192_ED03).wrapping_add(0x517C_C1B7_2722_0A95);
    y = (y ^ (y >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    y = (y ^ (y >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let lo = y ^ (y >> 31);
    ((hi as u128) << 64) | (lo as u128)
}

#[inline]
fn synth_trace_hex32(seed: u64) -> String {
    format!("{:032x}", synth_trace_u128(seed))
}

#[derive(Debug, Clone)]
struct ParsedDirCol {
    col_id: u32,
    col_name: String,
    col_type: String,
    non_null_count: u32,
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    block_crc32c: u32,
    zm_raw: Vec<u8>,
}

/// Parse a decrypted Whole-DB TDE directory: entries followed by either nothing or a valid
/// CRC32C-verified `CTS1` integer stats trailer (never a `CTX1` tile-index trailer).
fn parse_ctseg_dir_bytes(dir: &[u8]) -> Vec<ParsedDirCol> {
    let (out, pos) = parse_ctseg_dir_entries(dir);
    let tail = &dir[pos..];
    if !tail.is_empty() {
        assert!(
            tail.len() >= 12 && &tail[0..4] == b"CTS1",
            "TDE directory may only carry CTS1 trailer"
        );
        let count = u16::from_le_bytes(tail[6..8].try_into().unwrap()) as usize;
        assert_eq!(tail.len(), 8 + count * 28 + 4, "CTS1 trailer exact length");
        let crc = u32::from_le_bytes(tail[tail.len() - 4..].try_into().unwrap());
        assert_eq!(crc32c(&tail[..tail.len() - 4]), crc, "CTS1 trailer CRC32C");
    }
    out
}

/// Parse the `count` directory entries and return them with the number of bytes they occupy.
fn parse_ctseg_dir_entries(dir: &[u8]) -> (Vec<ParsedDirCol>, usize) {
    let count = u32::from_le_bytes(dir[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let col_id = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let name_len = u16::from_le_bytes(dir[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let col_name = std::str::from_utf8(&dir[pos..pos + name_len])
            .unwrap()
            .to_string();
        pos += name_len;
        let type_len = u16::from_le_bytes(dir[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let col_type = std::str::from_utf8(&dir[pos..pos + type_len])
            .unwrap()
            .to_string();
        pos += type_len;
        let non_null_count = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let offset = u64::from_le_bytes(dir[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let compressed_len = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let uncompressed_len = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let block_crc32c = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let zm_start = pos;
        let zm_tag = dir[pos];
        pos += 1;
        match zm_tag {
            0 => {}
            1..=3 => pos += 16,
            4 => {
                let min_len = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + min_len;
                let max_len = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + max_len;
            }
            other => panic!("unexpected zm tag {other}"),
        }
        let zm_raw = dir[zm_start..pos].to_vec();
        out.push(ParsedDirCol {
            col_id,
            col_name,
            col_type,
            non_null_count,
            offset,
            compressed_len,
            uncompressed_len,
            block_crc32c,
            zm_raw,
        });
    }
    (out, pos)
}

/// The directory bytes after the last entry are empty or valid CRC32C-verified additive trailer
/// frames (`CTX1` tile-index and/or `CTS1` per-column integer stats), consuming 100% of `tail`.
fn assert_ctseg_dir_tail(mut tail: &[u8]) {
    let mut saw_ctx1 = false;
    let mut saw_cts1 = false;
    while !tail.is_empty() {
        assert!(
            tail.len() >= 12,
            "{} stray bytes after the .ctseg directory entries",
            tail.len()
        );
        if &tail[0..4] == b"CTX1" && !saw_ctx1 {
            assert!(tail.len() >= 16, "truncated CTX1 trailer");
            let payload_len = u32::from_le_bytes(tail[8..12].try_into().unwrap()) as usize;
            let frame_len = 16 + payload_len;
            assert!(frame_len <= tail.len(), "tile-index trailer length");
            let payload = &tail[12..12 + payload_len];
            let crc = u32::from_le_bytes(tail[12 + payload_len..frame_len].try_into().unwrap());
            assert_eq!(crc32c(payload), crc, "tile-index trailer CRC32C");
            saw_ctx1 = true;
            tail = &tail[frame_len..];
        } else if &tail[0..4] == b"CTS1" && !saw_cts1 {
            let ver = u16::from_le_bytes(tail[4..6].try_into().unwrap());
            assert_eq!(ver, 1, "unexpected CTS1 trailer version");
            let count = u16::from_le_bytes(tail[6..8].try_into().unwrap()) as usize;
            let frame_len = 8 + count * 28 + 4;
            assert!(frame_len <= tail.len(), "CTS1 trailer length");
            let crc = u32::from_le_bytes(tail[frame_len - 4..frame_len].try_into().unwrap());
            assert_eq!(crc32c(&tail[..frame_len - 4]), crc, "CTS1 trailer CRC32C");
            saw_cts1 = true;
            tail = &tail[frame_len..];
        } else {
            panic!("unexpected bytes after the .ctseg directory entries: {:?}", &tail[0..4]);
        }
    }
}

/// Parse an unencrypted `.ctseg` binary directory into full entries (for inspection & rewriting).
fn parse_ctseg_dir(raw: &[u8]) -> (Vec<ParsedDirCol>, usize) {
    assert!(raw.len() >= 72, ".ctseg too short");
    let dir_len = u32::from_le_bytes(raw[56..60].try_into().unwrap()) as usize;
    let dir = &raw[64..64 + dir_len];
    let (cols, used) = parse_ctseg_dir_entries(dir);
    assert_ctseg_dir_tail(&dir[used..]);
    (cols, dir_len)
}

fn encode_parsed_dir(cols: &[ParsedDirCol]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(cols.len() as u32).to_le_bytes());
    for c in cols {
        buf.extend_from_slice(&c.col_id.to_le_bytes());
        buf.extend_from_slice(&(c.col_name.len() as u16).to_le_bytes());
        buf.extend_from_slice(c.col_name.as_bytes());
        buf.extend_from_slice(&(c.col_type.len() as u16).to_le_bytes());
        buf.extend_from_slice(c.col_type.as_bytes());
        buf.extend_from_slice(&c.non_null_count.to_le_bytes());
        buf.extend_from_slice(&c.offset.to_le_bytes());
        buf.extend_from_slice(&c.compressed_len.to_le_bytes());
        buf.extend_from_slice(&c.uncompressed_len.to_le_bytes());
        buf.extend_from_slice(&c.block_crc32c.to_le_bytes());
        buf.extend_from_slice(&c.zm_raw);
    }
    buf
}

/// Replace `target_col`'s compressed block inside a plaintext `.ctseg` file with
/// `[CTSEG_CODEC_RAW][new_raw_inner]`, updating offsets, block CRC32C, dir CRC32C, and file CRC32C
/// so outer framing checks pass and the inner codec parser/decoder sees the crafted payload directly.
/// An optional tile-index trailer describes the old blocks, so the rewritten directory holds the
/// entries only and the header's directory length is set to match.
fn rewrite_ctseg_col_raw_block(orig: &[u8], target_col: &str, new_raw_inner: &[u8]) -> Vec<u8> {
    let (mut cols, _orig_dir_len) = parse_ctseg_dir(orig);
    let mut blocks: Vec<Vec<u8>> = cols
        .iter()
        .map(|c| {
            let s = c.offset as usize;
            let e = s + c.compressed_len as usize;
            orig[s..e].to_vec()
        })
        .collect();
    let idx = cols
        .iter()
        .position(|c| c.col_name == target_col)
        .expect("target col in .ctseg");
    let mut wrapped = Vec::with_capacity(1 + new_raw_inner.len());
    wrapped.push(CTSEG_CODEC_RAW);
    wrapped.extend_from_slice(new_raw_inner);
    cols[idx].compressed_len = wrapped.len() as u32;
    cols[idx].uncompressed_len = new_raw_inner.len() as u32;
    cols[idx].block_crc32c = crc32c(&wrapped);
    blocks[idx] = wrapped;

    let dir_len = encode_parsed_dir(&cols).len();
    let mut cur_off = (64 + dir_len) as u64;
    for c in &mut cols {
        c.offset = cur_off;
        cur_off += c.compressed_len as u64;
    }
    let new_dir = encode_parsed_dir(&cols);
    assert_eq!(new_dir.len(), dir_len);

    let mut header_prefix = orig[..60].to_vec();
    header_prefix[56..60].copy_from_slice(&(dir_len as u32).to_le_bytes());
    let mut crc_in = Vec::with_capacity(60 + dir_len);
    crc_in.extend_from_slice(&header_prefix);
    crc_in.extend_from_slice(&new_dir);
    let dir_crc = crc32c(&crc_in);

    let mut out = Vec::new();
    out.extend_from_slice(&header_prefix);
    out.extend_from_slice(&dir_crc.to_le_bytes());
    out.extend_from_slice(&new_dir);
    for b in blocks {
        out.extend_from_slice(&b);
    }
    let file_crc = crc32c(&out);
    out.extend_from_slice(&file_crc.to_le_bytes());
    out.extend_from_slice(&orig[orig.len() - 4..]);
    out
}

fn find_table_ctseg_files(root: &Path, table: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(dir: &Path, table: &str, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                walk(&p, table, out);
            } else if p.extension().and_then(|e| e.to_str()) == Some("ctseg") {
                let s = p.to_string_lossy();
                if s.contains(&format!("/{table}/")) || s.contains(&format!("\\{table}\\")) {
                    out.push(p);
                }
            }
        }
    }
    walk(root, table, &mut out);
    out.sort();
    out
}

/// Inspect `(outer_codec, inner_tag, compressed_len)` of `col_name` in a plaintext `.ctseg` file.
fn inspect_ctseg_col(path: &Path, col_name: &str) -> (u8, u8, usize) {
    let raw = fs::read(path).unwrap();
    let (cols, _) = parse_ctseg_dir(&raw);
    let c = cols
        .iter()
        .find(|c| c.col_name == col_name)
        .unwrap_or_else(|| panic!("column '{col_name}' missing in {}", path.display()));
    let s = c.offset as usize;
    let block = &raw[s..s + c.compressed_len as usize];
    (block[0], block[1], block.len())
}

fn col_range_io(io: &IoSnapshot, key: &str, col_off: u64, col_len: u64) -> (u64, u64) {
    let col_end = col_off + col_len.saturating_sub(1);
    let mut gets = 0u64;
    let mut bytes = 0u64;
    if let Some(ranges) = io.per_key_ranges.get(key) {
        for &(rs, re) in ranges {
            let lo = rs.max(col_off);
            let hi = re.min(col_end);
            if lo <= hi {
                gets += 1;
                bytes += hi - lo + 1;
            }
        }
    }
    (gets, bytes)
}

fn open_cold_remote_db(
    scratch_dir: &Path,
    store: &Arc<CountingObjectStore>,
    prefix: &str,
) -> Result<TrajectDb> {
    store.reset_counts();
    let mut cfg = DbConfig::new(scratch_dir);
    cfg.read_only = true;
    cfg.cold_store = Some(Arc::clone(store) as Arc<dyn ObjectStore>);
    cfg.object_store_prefix = prefix.to_string();
    cfg.enable_query_cache = false;
    cfg.max_query_ms = Some(120_000);
    let db = TrajectDb::open(cfg)?;
    store.reset_counts();
    Ok(db)
}

/// Build a single-tile `COL_ENC_HEX32_TILED` raw block (without outer `CTSEG_CODEC_RAW` byte)
/// from an uncompressed tile payload, optionally overriding `raw_len` or `crc32c` for fuzz tests.
#[allow(clippy::too_many_arguments)]
fn build_hex32_single_tile_block(
    tile_rows: u32,
    num_tiles: u32,
    flags: u8,
    null_bm: Option<&[u8]>,
    uncomp_tile: &[u8],
    override_raw_len: Option<u32>,
    override_crc: Option<u32>,
    trailing_garbage: &[u8],
) -> Vec<u8> {
    let comp = zstd::bulk::compress(uncomp_tile, 1).unwrap();
    let raw_len = override_raw_len.unwrap_or(uncomp_tile.len() as u32);
    let comp_len = comp.len() as u32;
    let crc = override_crc.unwrap_or_else(|| crc32c(&comp));
    let mut out = Vec::new();
    out.push(COL_ENC_HEX32_TILED);
    out.extend_from_slice(&tile_rows.to_le_bytes());
    out.extend_from_slice(&num_tiles.to_le_bytes());
    out.push(flags);
    for t in 0..num_tiles {
        if t == 0 {
            out.extend_from_slice(&raw_len.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
        } else {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
        }
    }
    if let Some(nbm) = null_bm {
        out.extend_from_slice(nbm);
    }
    out.extend_from_slice(&comp);
    out.extend_from_slice(trailing_garbage);
    out
}

#[test]
fn hex32_otel_compression_ratio_vs_tiled_zstd() {
    // Realistic SearchBench `otel_logs` layout (`ORDER BY (ServiceName, Timestamp)`):
    // - 73% `""` (untraced services like `ad`/`cart`/`currency` grouped by ServiceName)
    // - 27% strictly lowercase 32-hex 128-bit TraceIds (~3 log lines/trace per traced service
    //   like `frontend`/`checkout`/`payment`, interleaved across each 32,768-row tile!).
    // Use 1,850,000 rows so distinct 32-byte traces (~151,673; ~4.63 MiB) exceed
    // `COL_ENC_DICT_STR_FDBP`'s `MAX_DICT_RAW_BYTES = 4 MiB` cap, ensuring the baseline table
    // intentionally encodes as `COL_ENC_STRING_TILED_ZSTD` (8) / `ZDF3` (13) for an exact
    // apples-to-apples compression comparison on identical data & entropy!
    let tmp = TempDirGuard::new("ratio");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.enable_query_cache = false;
    cfg.compression_profile = trajectdb::codec::compress::CompressionProfile::Fast;
    let db = TrajectDb::open(cfg).unwrap();
    db.custom_tables().set_memtable_max_rows(2_000_000);

    for tbl in ["otel_hex32_fast", "otel_baseline_zstd_fast"] {
        db.query(&format!(
            "CREATE TABLE {tbl} (
                `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                `TraceId` String CODEC(ZSTD(1))
            ) ENGINE = MergeTree ORDER BY (ServiceName)"
        ))
        .unwrap();
    }

    const N: usize = 1_850_000;
    const TRACED_ROWS: usize = (N * 27) / 100; // 499,500 rows (27%) -> ~151,673 distinct traces (~4.63 MiB > 4 MiB MAX_DICT_RAW_BYTES)!
    let non_empty_seen = TRACED_ROWS as u64;

    let build_row = |i: usize, uppercase_first: bool| -> CustomRow {
        let (svc, mut tid) = if i < TRACED_ROWS {
            // Traced services sorted together (`frontend`, `payment`): 100% non-empty 32-hex with
            // ~3 log lines per trace interleaved across each 32,768-row tile (raw tile = 1.18 MiB!).
            let tile_idx = (i / (CT_TILE_ROWS as usize)) as u64;
            let h = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((i as u64) >> 13);
            let local_trace = h % 11_000; // ~3 rows/trace in a 32,768-row tile
            let trace_id_num = tile_idx * 12_000 + local_trace;
            let svc = if i < TRACED_ROWS / 2 {
                "a_frontend"
            } else {
                "b_payment"
            };
            (svc, synth_trace_hex32(trace_id_num))
        } else {
            // Untraced services (73% of rows): empty TraceId `""`
            ("c_cart", String::new())
        };
        if uppercase_first && i == 0 {
            tid = tid.to_ascii_uppercase();
        }
        let mut r = BTreeMap::new();
        r.insert("ServiceName".into(), JsonValue::String(svc.into()));
        r.insert("TraceId".into(), JsonValue::String(tid));
        r
    };

    let hex_rows: Vec<CustomRow> = (0..N).map(|i| build_row(i, false)).collect();
    db.custom_tables()
        .insert_rows("otel_hex32_fast", hex_rows)
        .unwrap();
    db.custom_tables().flush_table("otel_hex32_fast").unwrap();
    db.query("OPTIMIZE TABLE otel_hex32_fast FINAL").unwrap();

    // Baseline table: identical distribution, with 1 single uppercase hex string on row 0 so
    // it cleanly falls back to `COL_ENC_STRING_TILED_ZSTD` / `ZDF3` with ZERO entropy change!
    let base_rows: Vec<CustomRow> = (0..N).map(|i| build_row(i, true)).collect();
    db.custom_tables()
        .insert_rows("otel_baseline_zstd_fast", base_rows)
        .unwrap();
    db.custom_tables()
        .flush_table("otel_baseline_zstd_fast")
        .unwrap();
    db.query("OPTIMIZE TABLE otel_baseline_zstd_fast FINAL")
        .unwrap();

    let hex_segs = find_table_ctseg_files(tmp.path(), "otel_hex32_fast");
    let base_segs = find_table_ctseg_files(tmp.path(), "otel_baseline_zstd_fast");
    assert_eq!(hex_segs.len(), 1);
    assert_eq!(base_segs.len(), 1);

    let (hex_outer, hex_inner, hex_bytes) = inspect_ctseg_col(&hex_segs[0], "TraceId");
    let (base_outer, base_inner, base_bytes) = inspect_ctseg_col(&base_segs[0], "TraceId");

    assert_eq!(hex_outer, CTSEG_CODEC_RAW);
    assert_eq!(
        hex_inner, COL_ENC_HEX32_TILED,
        "OTel TraceId must encode as COL_ENC_HEX32_TILED (15), got {hex_inner}"
    );
    assert_eq!(base_outer, CTSEG_CODEC_RAW);
    assert!(
        base_inner == COL_ENC_STRING_TILED_ZSTD || base_inner == COL_ENC_STRING_TILED_ZDF3,
        "Baseline TraceId must encode as COL_ENC_STRING_TILED_ZSTD (8) or ZDF3 (13), got {base_inner}"
    );

    let ratio = base_bytes as f64 / hex_bytes as f64;
    eprintln!(
        "[HEX32 RATIO] N={N} (73% empty, 27% 32-hex, ~3 rows/trace): \
         COL_ENC_HEX32_TILED={hex_bytes} B ({:.2} B/row) vs COL_ENC_STRING_TILED_ZSTD(tag={base_inner})={base_bytes} B ({:.2} B/row) => {ratio:.2}x smaller!",
        hex_bytes as f64 / N as f64,
        base_bytes as f64 / N as f64,
    );
    assert!(
        ratio >= 1.8,
        "Expected >= 1.8x size reduction for COL_ENC_HEX32_TILED vs COL_ENC_STRING_TILED_ZSTD: \
         hex32={hex_bytes} B, baseline={base_bytes} B, ratio={ratio:.2}x"
    );

    // Quick SQL count sanity check across both tables.
    let c_hex = db
        .query("SELECT count(*) FROM otel_hex32_fast WHERE TraceId != ''")
        .unwrap();
    let c_base = db
        .query("SELECT count(*) FROM otel_baseline_zstd_fast WHERE TraceId != ''")
        .unwrap();
    assert_eq!(c_hex.rows[0][0].as_i64(), Some(non_empty_seen as i64));
    assert_eq!(c_base.rows[0][0].as_i64(), Some(non_empty_seen as i64));
}

#[test]
fn hex32_full_sql_roundtrip_compaction_tde_and_check_table() {
    // 1. Plaintext multi-segment + NULLs + all-empty tile + mode=0 tile + mode=1 tile + compaction!
    let tmp = TempDirGuard::new("sql_roundtrip");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.custom_tables().set_memtable_max_rows(200_000);

    db.query(
        "CREATE TABLE hex_logs (
            `id` Int64,
            `ServiceName` LowCardinality(String),
            `TraceId` Nullable(String)
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();

    // Segment 0: 98,304 rows (3 full 32,768-row tiles):
    // - Tile 0: 73% `""`, 27% lowercase 32-hex with ~4x duplicates (triggers mode = 1!) + periodic NULLs
    // - Tile 1: ALL empty `""` and NULLs (triggers 0-byte all-empty tile!)
    // - Tile 2: 50% `""`, 50% ALL UNIQUE random 32-hex (triggers mode = 0!)
    const SEG0_ROWS: usize = 3 * (CT_TILE_ROWS as usize);
    const SEG1_ROWS: usize = 2_048;

    let mut truth: Vec<(i64, String, Option<String>)> = Vec::with_capacity(SEG0_ROWS + SEG1_ROWS);
    let mut seg0_batch: Vec<CustomRow> = Vec::with_capacity(SEG0_ROWS);

    let target_dup_tid = "0000deadbeef00001111222233334444".to_string();
    let target_uniq_tid = "ffffcafebabe99998888777766665555".to_string();

    for i in 0..SEG0_ROWS {
        let tile = i / (CT_TILE_ROWS as usize);
        let svc = if i % 2 == 0 { "frontend" } else { "payment" };
        let tid_opt: Option<String> = match tile {
            0 => {
                if i % 97 == 0 {
                    None // SQL NULL
                } else if i % 100 >= 27 {
                    Some(String::new())
                } else if i == 10 || i == 110 || i == 210 || i == 310 {
                    Some(target_dup_tid.clone())
                } else {
                    // ~4x duplicates -> mode = 1
                    Some(synth_trace_hex32((i / 4) as u64 + 100))
                }
            }
            1 => {
                // All-empty tile (mix of "" and NULL)
                if i % 131 == 0 {
                    None
                } else {
                    Some(String::new())
                }
            }
            _ => {
                // Tile 2: unique random 32-hex -> mode = 0
                if i == 2 * (CT_TILE_ROWS as usize) + 5 {
                    Some(target_uniq_tid.clone())
                } else if i % 2 == 0 {
                    Some(String::new())
                } else {
                    Some(synth_trace_hex32(10_000_000 + i as u64))
                }
            }
        };
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i as i64));
        r.insert("ServiceName".into(), JsonValue::String(svc.into()));
        r.insert(
            "TraceId".into(),
            tid_opt
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
        );
        seg0_batch.push(r);
        truth.push((i as i64, svc.to_string(), tid_opt));
    }

    db.custom_tables()
        .insert_rows("hex_logs", seg0_batch)
        .unwrap();
    db.custom_tables().flush_table("hex_logs").unwrap();

    // Verify Segment 0 on disk uses COL_ENC_HEX32_TILED (tag 15) AND Tile 1 has raw_len == 0!
    let segs_before = find_table_ctseg_files(tmp.path(), "hex_logs");
    assert_eq!(segs_before.len(), 1);
    let (outer, inner, _) = inspect_ctseg_col(&segs_before[0], "TraceId");
    assert_eq!(outer, CTSEG_CODEC_RAW);
    assert_eq!(inner, COL_ENC_HEX32_TILED);
    {
        let raw_file = fs::read(&segs_before[0]).unwrap();
        let (cols, _) = parse_ctseg_dir(&raw_file);
        let c = cols.iter().find(|c| c.col_name == "TraceId").unwrap();
        let blk = &raw_file[c.offset as usize..c.offset as usize + c.compressed_len as usize];
        // Descriptor for tile 1 is at offset 1 (outer) + 10 (inner hdr) + 1 * 20 = 31..39
        let t1_raw_len = u32::from_le_bytes(blk[31..35].try_into().unwrap());
        let t1_comp_len = u32::from_le_bytes(blk[35..39].try_into().unwrap());
        assert_eq!(t1_raw_len, 0, "all-empty Tile 1 must store raw_len == 0");
        assert_eq!(t1_comp_len, 0, "all-empty Tile 1 must store comp_len == 0");
    }

    // Segment 1 (for compaction test): 2,048 rows with more duplicates of `target_dup_tid` + NULLs
    let mut seg1_batch: Vec<CustomRow> = Vec::with_capacity(SEG1_ROWS);
    for j in 0..SEG1_ROWS {
        let id = (SEG0_ROWS + j) as i64;
        let svc = if j % 3 == 0 { "checkout" } else { "frontend" };
        let tid_opt = if j % 53 == 0 {
            None
        } else if j == 7 || j == 99 {
            Some(target_dup_tid.clone())
        } else if j % 4 != 0 {
            Some(String::new())
        } else {
            Some(synth_trace_hex32(500_000 + (j / 3) as u64))
        };
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert("ServiceName".into(), JsonValue::String(svc.into()));
        r.insert(
            "TraceId".into(),
            tid_opt
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
        );
        seg1_batch.push(r);
        truth.push((id, svc.to_string(), tid_opt));
    }
    db.custom_tables()
        .insert_rows("hex_logs", seg1_batch)
        .unwrap();
    db.custom_tables().flush_table("hex_logs").unwrap();

    // Compute ground truth metrics from `truth`.
    let expected_non_empty: i64 = truth
        .iter()
        .filter(|(_, _, t)| t.as_deref().is_some_and(|s| !s.is_empty()))
        .count() as i64;
    let expected_empty: i64 = truth
        .iter()
        .filter(|(_, _, t)| t.as_deref() == Some(""))
        .count() as i64;
    let expected_nulls: i64 = truth.iter().filter(|(_, _, t)| t.is_none()).count() as i64;
    let expected_dup_ids: Vec<i64> = truth
        .iter()
        .filter(|(_, _, t)| t.as_deref() == Some(target_dup_tid.as_str()))
        .map(|(id, _, _)| *id)
        .collect();
    let expected_uniq_ids: Vec<i64> = truth
        .iter()
        .filter(|(_, _, t)| t.as_deref() == Some(target_uniq_tid.as_str()))
        .map(|(id, _, _)| *id)
        .collect();
    let expected_like_prefix: i64 = truth
        .iter()
        .filter(|(_, _, t)| t.as_deref().is_some_and(|s| s.starts_with("0000dead")))
        .count() as i64;
    let mut group_counts: HashMap<String, i64> = HashMap::new();
    for (_, _, t) in &truth {
        if let Some(s) = t
            && !s.is_empty()
        {
            *group_counts.entry(s.clone()).or_insert(0) += 1;
        }
    }
    let expected_distinct_non_empty = group_counts.len() as i64;
    let expected_min = group_counts.keys().min().cloned().unwrap();
    let expected_max = group_counts.keys().max().cloned().unwrap();

    let verify_all_queries = |db: &TrajectDb, stage: &str| {
        // Full byte-for-byte SELECT round-trip across ALL 100,352 rows!
        let all = db
            .query("SELECT id, TraceId FROM hex_logs ORDER BY id ASC")
            .unwrap();
        assert_eq!(all.rows.len(), truth.len(), "{stage}: total row count");
        for (idx, row) in all.rows.iter().enumerate() {
            let expected_id = truth[idx].0;
            let expected_tid = &truth[idx].2;
            assert_eq!(row[0].as_i64(), Some(expected_id), "{stage}: id at {idx}");
            match expected_tid {
                None => assert!(
                    matches!(row[1], JsonValue::Null),
                    "{stage}: expected NULL at row {idx}, got {:?}",
                    row[1]
                ),
                Some(s) => assert_eq!(
                    row[1].as_str(),
                    Some(s.as_str()),
                    "{stage}: TraceId mismatch at row {idx}"
                ),
            }
        }

        // WHERE TraceId = '<target_dup>'
        let q_dup = db
            .query(&format!(
                "SELECT id FROM hex_logs WHERE TraceId = '{target_dup_tid}' ORDER BY id ASC"
            ))
            .unwrap();
        let got_dup: Vec<i64> = q_dup.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
        assert_eq!(got_dup, expected_dup_ids, "{stage}: WHERE TraceId = dup");

        // WHERE TraceId = '<target_uniq>' (in mode=0 Tile 2)
        let q_uniq = db
            .query(&format!(
                "SELECT id FROM hex_logs WHERE TraceId = '{target_uniq_tid}' ORDER BY id ASC"
            ))
            .unwrap();
        let got_uniq: Vec<i64> = q_uniq.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
        assert_eq!(got_uniq, expected_uniq_ids, "{stage}: WHERE TraceId = uniq");

        // WHERE TraceId != '' and WHERE TraceId = '' and IS NULL
        let q_ne = db
            .query("SELECT count(*) FROM hex_logs WHERE TraceId != ''")
            .unwrap();
        assert_eq!(
            q_ne.rows[0][0].as_i64(),
            Some(expected_non_empty),
            "{stage}: TraceId != ''"
        );
        let q_eq_empty = db
            .query("SELECT count(*) FROM hex_logs WHERE TraceId = ''")
            .unwrap();
        assert_eq!(
            q_eq_empty.rows[0][0].as_i64(),
            Some(expected_empty),
            "{stage}: TraceId = ''"
        );
        let q_null = db
            .query("SELECT count(*) FROM hex_logs WHERE TraceId IS NULL")
            .unwrap();
        assert_eq!(
            q_null.rows[0][0].as_i64(),
            Some(expected_nulls),
            "{stage}: TraceId IS NULL"
        );

        // LIKE predicate
        let q_like = db
            .query("SELECT count(*) FROM hex_logs WHERE TraceId LIKE '0000dead%'")
            .unwrap();
        assert_eq!(
            q_like.rows[0][0].as_i64(),
            Some(expected_like_prefix),
            "{stage}: LIKE"
        );

        // GROUP BY TraceId + HAVING / ORDER BY
        let q_gb = db
            .query(
                "SELECT TraceId, count(*) AS c FROM hex_logs \
                 WHERE TraceId != '' GROUP BY TraceId ORDER BY c DESC, TraceId ASC LIMIT 5",
            )
            .unwrap();
        assert_eq!(q_gb.rows[0][0].as_str(), Some(target_dup_tid.as_str()));
        assert_eq!(
            q_gb.rows[0][1].as_i64(),
            Some(expected_dup_ids.len() as i64),
            "{stage}: GROUP BY TraceId top count"
        );

        // MIN / MAX / COUNT(DISTINCT)
        let q_agg = db
            .query(
                "SELECT min(TraceId), max(TraceId), count(DISTINCT TraceId) \
                 FROM hex_logs WHERE TraceId != ''",
            )
            .unwrap();
        assert_eq!(
            q_agg.rows[0][0].as_str(),
            Some(expected_min.as_str()),
            "{stage}: min(TraceId)"
        );
        assert_eq!(
            q_agg.rows[0][1].as_str(),
            Some(expected_max.as_str()),
            "{stage}: max(TraceId)"
        );
        assert_eq!(
            q_agg.rows[0][2].as_i64(),
            Some(expected_distinct_non_empty),
            "{stage}: count(DISTINCT TraceId)"
        );

        // ORDER BY TraceId DESC LIMIT 3
        let q_ord = db
            .query("SELECT TraceId FROM hex_logs WHERE TraceId != '' ORDER BY TraceId DESC LIMIT 3")
            .unwrap();
        assert_eq!(
            q_ord.rows[0][0].as_str(),
            Some(expected_max.as_str()),
            "{stage}: ORDER BY TraceId DESC"
        );

        // CHECK TABLE integrity!
        let reports = db.custom_tables().check_table("hex_logs").unwrap();
        assert!(!reports.is_empty(), "{stage}: check_table must report parts");
        for rep in &reports {
            assert!(
                rep.passed,
                "{stage}: CHECK TABLE failed on {}: {}",
                rep.part_name, rep.message
            );
        }
    };

    verify_all_queries(&db, "pre-compaction");

    // Run `OPTIMIZE TABLE hex_logs FINAL` compaction!
    db.query("OPTIMIZE TABLE hex_logs FINAL").unwrap();

    // Verify compacted `.ctseg` STILL uses `COL_ENC_HEX32_TILED` (tag 15)!
    let segs_after = find_table_ctseg_files(tmp.path(), "hex_logs");
    assert_eq!(segs_after.len(), 1, "compaction must merge into 1 segment");
    let (c_outer, c_inner, _) = inspect_ctseg_col(&segs_after[0], "TraceId");
    assert_eq!(c_outer, CTSEG_CODEC_RAW);
    assert_eq!(
        c_inner, COL_ENC_HEX32_TILED,
        "compacted segment must preserve COL_ENC_HEX32_TILED (15), got {c_inner}"
    );

    verify_all_queries(&db, "post-compaction");
    drop(db);

    // 2. Whole-DB TDE round-trip + per-tile AEAD (`CTSEG_CODEC_STRING_TILED_AEAD`) + CHECK TABLE + fail-closed!
    let tmp_tde = TempDirGuard::new("tde");
    let master_key = derive_key_from_secret("v113-hex32-tde-master-secret");
    let kr = KeyRing::new(1, master_key);
    {
        let mut tcfg = DbConfig::new(tmp_tde.path());
        tcfg.enable_query_cache = false;
        tcfg.key_ring = Some(kr.clone());
        let tdb = TrajectDb::open(tcfg).unwrap();
        tdb.custom_tables().set_memtable_max_rows(100_000);

        tdb.query(
            "CREATE TABLE tde_traces (
                `id` Int64,
                `TraceId` Nullable(String)
            ) ENGINE = MergeTree ORDER BY (id)",
        )
        .unwrap();

        let mut rows_a = Vec::with_capacity(40_000);
        let mut rows_b = Vec::with_capacity(1_024);
        let mut tde_truth: Vec<(i64, Option<String>)> = Vec::with_capacity(41_024);
        for i in 0..41_024usize {
            let tid_opt = if i % 101 == 0 {
                None
            } else if i % 100 >= 27 {
                Some(String::new())
            } else {
                Some(synth_trace_hex32((i / 3) as u64 + 777))
            };
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(i as i64));
            r.insert(
                "TraceId".into(),
                tid_opt
                    .as_ref()
                    .map_or(JsonValue::Null, |s| JsonValue::String(s.clone())),
            );
            if i < 40_000 {
                rows_a.push(r);
            } else {
                rows_b.push(r);
            }
            tde_truth.push((i as i64, tid_opt));
        }

        tdb.custom_tables().insert_rows("tde_traces", rows_a).unwrap();
        tdb.custom_tables().flush_table("tde_traces").unwrap();
        tdb.custom_tables().insert_rows("tde_traces", rows_b).unwrap();
        tdb.custom_tables().flush_table("tde_traces").unwrap();

        // Confirm on-disk encrypted `.ctseg` contains ZERO plaintext TraceId strings!
        let tde_segs = find_table_ctseg_files(tmp_tde.path(), "tde_traces");
        assert_eq!(tde_segs.len(), 2);
        let sample_tid = synth_trace_hex32(777);
        for seg_p in &tde_segs {
            let bytes = fs::read(seg_p).unwrap();
            assert!(
                !bytes
                    .windows(sample_tid.len())
                    .any(|w| w == sample_tid.as_bytes()),
                "TDE .ctseg must NOT contain plaintext TraceId"
            );
        }

        // Verify SELECT, WHERE, GROUP BY, CHECK TABLE, and OPTIMIZE TABLE FINAL under Whole-DB TDE!
        let check_tde = |db: &TrajectDb, stage: &str| {
            let sel = db
                .query("SELECT id, TraceId FROM tde_traces ORDER BY id ASC")
                .unwrap();
            assert_eq!(sel.rows.len(), tde_truth.len());
            for (i, row) in sel.rows.iter().enumerate() {
                assert_eq!(row[0].as_i64(), Some(tde_truth[i].0));
                match &tde_truth[i].1 {
                    None => assert!(matches!(row[1], JsonValue::Null), "{stage}: null at {i}"),
                    Some(s) => assert_eq!(row[1].as_str(), Some(s.as_str()), "{stage}: tid at {i}"),
                }
            }
            let eq = db
                .query(&format!(
                    "SELECT count(*) FROM tde_traces WHERE TraceId = '{sample_tid}'"
                ))
                .unwrap();
            let exp_cnt = tde_truth
                .iter()
                .filter(|(_, t)| t.as_deref() == Some(sample_tid.as_str()))
                .count() as i64;
            assert_eq!(eq.rows[0][0].as_i64(), Some(exp_cnt), "{stage}: TDE WHERE =");

            let gb = db
                .query(
                    "SELECT count(DISTINCT TraceId) FROM tde_traces WHERE TraceId != ''",
                )
                .unwrap();
            let exp_dist: HashSet<&str> = tde_truth
                .iter()
                .filter_map(|(_, t)| t.as_deref().filter(|s| !s.is_empty()))
                .collect();
            assert_eq!(
                gb.rows[0][0].as_i64(),
                Some(exp_dist.len() as i64),
                "{stage}: TDE COUNT(DISTINCT)"
            );

            let reps = db.custom_tables().check_table("tde_traces").unwrap();
            assert!(!reps.is_empty());
            for rep in &reps {
                assert!(rep.passed, "{stage}: TDE CHECK TABLE failed: {}", rep.message);
            }
        };

        check_tde(&tdb, "tde-pre-compact");
        tdb.query("OPTIMIZE TABLE tde_traces FINAL").unwrap();
        check_tde(&tdb, "tde-post-compact");

        // Verify TDE persists across close & reopen with same KeyRing.
        drop(tdb);

        let mut reopen_cfg = DbConfig::new(tmp_tde.path());
        reopen_cfg.enable_query_cache = false;
        reopen_cfg.key_ring = Some(kr.clone());
        let reopened = TrajectDb::open(reopen_cfg).unwrap();
        check_tde(&reopened, "tde-reopened");
        drop(reopened);

        // Fail-closed: reopening with WRONG master key MUST fail!
        let wrong_kr = KeyRing::new(1, derive_key_from_secret("wrong-master-key"));
        let mut wrong_cfg = DbConfig::new(tmp_tde.path());
        wrong_cfg.key_ring = Some(wrong_kr);
        let wrong_open = TrajectDb::open(wrong_cfg);
        if let Ok(bad_db) = wrong_open {
            let q = bad_db.query("SELECT TraceId FROM tde_traces LIMIT 1");
            assert!(q.is_err(), "wrong TDE key must fail closed on query");
        }
    }

    // 3. Per-column `NamedKey` encryption (master KeyRing + dedicated named key for `TraceId`):
    //    proves `COL_ENC_HEX32_TILED` seals as `CTSEG_CODEC_STRING_TILED_AEAD = 6` per tile!
    {
        let tmp_nk = TempDirGuard::new("named_key_aead");
        let nk_ring = KeyRing::new(1, derive_key_from_secret("hex32-master-key-v1"));
        let mut nk_cfg = DbConfig::new(tmp_nk.path());
        nk_cfg.enable_query_cache = false;
        nk_cfg.key_ring = Some(nk_ring);
        let nk_db = TrajectDb::open(nk_cfg).unwrap();
        nk_db
            .create_named_encryption_key("trace_nk", derive_key_from_secret("hex32-named-key-v1"))
            .unwrap();
        let schema = CustomTableSchema::new(
            "nk_traces",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("TraceId", CustomColType::String)
                    .with_encryption(ColumnEncryption::NamedKey("trace_nk".into())),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        nk_db.custom_tables().create_table(schema, false).unwrap();
        let mut rows = Vec::with_capacity(40_000);
        for i in 0..40_000usize {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(i as i64));
            r.insert(
                "TraceId".into(),
                JsonValue::String(if i % 4 == 0 {
                    synth_trace_hex32((i / 12) as u64 + 42)
                } else {
                    String::new()
                }),
            );
            rows.push(r);
        }
        nk_db.custom_tables().insert_rows("nk_traces", rows).unwrap();
        nk_db.custom_tables().flush_table("nk_traces").unwrap();

        let segs = find_table_ctseg_files(tmp_nk.path(), "nk_traces");
        assert_eq!(segs.len(), 1);
        let raw = fs::read(&segs[0]).unwrap();
        let seg_id = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let dir_len = u32::from_le_bytes(raw[56..60].try_into().unwrap()) as usize;
        let dir_aad = format!("ctseg:dir:nk_traces:{seg_id}");
        let plain_dir = nk_db
            .custom_tables()
            .key_ring_clone()
            .unwrap()
            .decrypt(dir_aad.as_bytes(), &raw[64..64 + dir_len])
            .expect("decrypt TDE .ctseg directory");
        let cols = parse_ctseg_dir_bytes(&plain_dir);
        let c = cols
            .iter()
            .find(|c| c.col_name == "TraceId")
            .expect("TraceId entry");
        let outer = raw[c.offset as usize];
        assert_eq!(
            outer, CTSEG_CODEC_STRING_TILED_AEAD,
            "per-column encrypted COL_ENC_HEX32_TILED must seal as CTSEG_CODEC_STRING_TILED_AEAD (6), got {outer}"
        );

        let target = synth_trace_hex32(42);
        let q = nk_db
            .query(&format!(
                "SELECT count(*) FROM nk_traces WHERE TraceId = '{target}'"
            ))
            .unwrap();
        assert_eq!(q.rows[0][0].as_i64(), Some(3));
        for rep in nk_db.custom_tables().check_table("nk_traces").unwrap() {
            assert!(rep.passed, "NamedKey CHECK TABLE failed: {}", rep.message);
        }
    }
}

#[test]
fn hex32_negative_auto_detection_uppercase_and_non32_lossless() {
    let tmp = TempDirGuard::new("negative_detect");
    let mut cfg = DbConfig::new(tmp.path());
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    for tbl in ["t_upper", "t_len31", "t_len33", "t_nonhex", "t_allempty", "t_small"] {
        db.query(&format!(
            "CREATE TABLE {tbl} (`id` Int64, `TraceId` Nullable(String)) ENGINE = MergeTree ORDER BY (id)"
        ))
        .unwrap();
    }

    let mk_rows = |n: usize, special_idx: Option<usize>, special_val: Option<&str>| -> Vec<CustomRow> {
        (0..n)
            .map(|i| {
                let val = if special_idx == Some(i) {
                    special_val.map(|s| JsonValue::String(s.to_string())).unwrap_or(JsonValue::Null)
                } else if i % 3 == 0 {
                    JsonValue::String(String::new())
                } else {
                    JsonValue::String(synth_trace_hex32(i as u64 + 1))
                };
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(i as i64));
                r.insert("TraceId".into(), val);
                r
            })
            .collect()
    };

    // 1. Single uppercase hex row among 1,000 lowercase 32-hex rows.
    let upper_hex = "0123456789ABCDEF0123456789ABCDEF";
    let lower_hex = "0123456789abcdef0123456789abcdef";
    let mut upper_rows = mk_rows(1_000, Some(500), Some(upper_hex));
    upper_rows[501].insert("TraceId".into(), JsonValue::String(lower_hex.into()));
    db.custom_tables().insert_rows("t_upper", upper_rows).unwrap();
    db.custom_tables().flush_table("t_upper").unwrap();

    // 2. Single 31-byte hex string.
    let len31_rows = mk_rows(1_000, Some(777), Some("0123456789abcdef0123456789abcde"));
    db.custom_tables().insert_rows("t_len31", len31_rows).unwrap();
    db.custom_tables().flush_table("t_len31").unwrap();

    // 3. Single 33-byte hex string.
    let len33_rows = mk_rows(1_000, Some(777), Some("0123456789abcdef0123456789abcdef0"));
    db.custom_tables().insert_rows("t_len33", len33_rows).unwrap();
    db.custom_tables().flush_table("t_len33").unwrap();

    // 4. Single 32-byte string containing non-hex `'g'`.
    let nonhex_rows = mk_rows(1_000, Some(123), Some("0123456789abcdef0123456789abcdeg"));
    db.custom_tables().insert_rows("t_nonhex", nonhex_rows).unwrap();
    db.custom_tables().flush_table("t_nonhex").unwrap();

    // 5. All empty / NULL (`non_empty_count == 0`).
    let allempty_rows: Vec<CustomRow> = (0..1_000)
        .map(|i| {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(i as i64));
            r.insert(
                "TraceId".into(),
                if i % 10 == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::String(String::new())
                },
            );
            r
        })
        .collect();
    db.custom_tables().insert_rows("t_allempty", allempty_rows).unwrap();
    db.custom_tables().flush_table("t_allempty").unwrap();

    // 6. Too few rows (`100 < 256`).
    let small_rows = mk_rows(100, None, None);
    db.custom_tables().insert_rows("t_small", small_rows).unwrap();
    db.custom_tables().flush_table("t_small").unwrap();

    // NONE of these 6 tables may trigger `COL_ENC_HEX32_TILED` (tag 15)!
    for tbl in ["t_upper", "t_len31", "t_len33", "t_nonhex", "t_allempty", "t_small"] {
        let segs = find_table_ctseg_files(tmp.path(), tbl);
        assert_eq!(segs.len(), 1);
        let (outer, inner, _) = inspect_ctseg_col(&segs[0], "TraceId");
        assert!(
            !(outer == CTSEG_CODEC_RAW && inner == COL_ENC_HEX32_TILED),
            "table '{tbl}' MUST NOT encode as COL_ENC_HEX32_TILED (got outer={outer}, inner={inner})"
        );
    }

    // Verify 100% lossless case-sensitive round-trip on uppercase vs lowercase hex!
    let q_u = db
        .query(&format!("SELECT id, TraceId FROM t_upper WHERE TraceId = '{upper_hex}'"))
        .unwrap();
    assert_eq!(q_u.rows.len(), 1);
    assert_eq!(q_u.rows[0][0].as_i64(), Some(500));
    assert_eq!(q_u.rows[0][1].as_str(), Some(upper_hex));

    let q_l = db
        .query(&format!("SELECT id, TraceId FROM t_upper WHERE TraceId = '{lower_hex}'"))
        .unwrap();
    assert_eq!(q_l.rows.len(), 1);
    assert_eq!(q_l.rows[0][0].as_i64(), Some(501));
    assert_eq!(q_l.rows[0][1].as_str(), Some(lower_hex));

    // Verify len31, len33, nonhex exact strings round-trip losslessly!
    assert_eq!(
        db.query("SELECT TraceId FROM t_len31 WHERE id = 777").unwrap().rows[0][0].as_str(),
        Some("0123456789abcdef0123456789abcde")
    );
    assert_eq!(
        db.query("SELECT TraceId FROM t_len33 WHERE id = 777").unwrap().rows[0][0].as_str(),
        Some("0123456789abcdef0123456789abcdef0")
    );
    assert_eq!(
        db.query("SELECT TraceId FROM t_nonhex WHERE id = 123").unwrap().rows[0][0].as_str(),
        Some("0123456789abcdef0123456789abcdeg")
    );
}

#[test]
fn hex32_remote_counting_object_store_sparse_self_join_q84() {
    let tmp_writer = TempDirGuard::new("remote_writer");
    let tmp_obj = TempDirGuard::new("remote_obj");
    let tmp_reader = TempDirGuard::new("remote_reader");

    let writer = {
        let mut cfg = DbConfig::new(tmp_writer.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    };
    writer.custom_tables().set_memtable_max_rows(200_000);

    // Two tables: `otel_sj` (self-join Q84) and `otel_sj_rhs` (2-table semi-join exercising
    // `collect_filtered_distinct_str_keys` + `count_distinct_filtered_str_keys_in_set`!).
    for tbl in ["otel_sj", "otel_sj_rhs"] {
        writer
            .query(&format!(
                "CREATE TABLE {tbl} (
                    `TraceId` String CODEC(ZSTD(1)),
                    `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                    `Body` String CODEC(ZSTD(1)),
                    INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body))
                ) ENGINE = MergeTree ORDER BY (ServiceName)"
            ))
            .unwrap();
    }

    const NUM_SEGS: usize = 2;
    const ROWS_PER_SEG: usize = 4 * (CT_TILE_ROWS as usize); // 131,072 rows (4 full tiles/seg)

    let mut expected_a: HashSet<String> = HashSet::new();
    let mut expected_b: HashSet<String> = HashSet::new();
    let mut expected_a_with_empty: HashSet<String> = HashSet::new();
    let mut expected_b_with_empty: HashSet<String> = HashSet::new();

    for seg_i in 0..NUM_SEGS {
        let mut rows = Vec::with_capacity(ROWS_PER_SEG);
        for r in 0..ROWS_PER_SEG {
            // Active Side A ('frontend' + 'failed') and Side B ('payment') live ONLY in Tile 0 (25% < 75%)!
            // Remaining rows in Tiles 0..3 follow realistic OTel distribution (73% "", 27% 32-hex with ~3x dupes)
            // so TraceId uses COL_ENC_HEX32_TILED with compressed_len >> 16 KiB across all 4 tiles!
            let (tid, svc, body) = if r < 1_600 {
                let trace_bucket = (r / 2) % 500;
                let tid = synth_trace_hex32(1_000_000 + trace_bucket as u64);
                if r % 2 == 0 {
                    expected_a.insert(tid.clone());
                    expected_a_with_empty.insert(tid.clone());
                    (tid, "frontend", "failed checkout order")
                } else {
                    expected_b.insert(tid.clone());
                    expected_b_with_empty.insert(tid.clone());
                    (tid, "payment", "payment settled ok")
                }
            } else if r == 1_600 {
                expected_a_with_empty.insert(String::new());
                (String::new(), "frontend", "failed empty trace")
            } else if r == 1_601 {
                expected_b_with_empty.insert(String::new());
                (String::new(), "payment", "payment empty trace")
            } else if r < 1_800 {
                let tid = synth_trace_hex32(2_000_000 + (seg_i * 1000 + r) as u64);
                expected_a.insert(tid.clone());
                expected_a_with_empty.insert(tid.clone());
                (tid, "frontend", "failed lone side a")
            } else if r < 2_000 {
                let tid = synth_trace_hex32(3_000_000 + (seg_i * 1000 + r) as u64);
                expected_b.insert(tid.clone());
                expected_b_with_empty.insert(tid.clone());
                (tid, "payment", "payment lone side b")
            } else {
                // Tiles 0..3 background traffic: 73% "", 27% high-entropy 32-hex with ~2x dupes
                let tid = if (r % 100) < 27 {
                    synth_trace_hex32(
                        10_000_000 + ((seg_i as u64) << 24) + (r / 2) as u64,
                    )
                } else {
                    String::new()
                };
                (tid, "cart", "normal cart view event")
            };

            let mut row = BTreeMap::new();
            row.insert("TraceId".into(), JsonValue::String(tid));
            row.insert("ServiceName".into(), JsonValue::String(svc.into()));
            row.insert("Body".into(), JsonValue::String(body.into()));
            rows.push(row);
        }
        writer
            .custom_tables()
            .insert_rows("otel_sj", rows.clone())
            .unwrap();
        writer.custom_tables().flush_table("otel_sj").unwrap();
        writer
            .custom_tables()
            .insert_rows("otel_sj_rhs", rows)
            .unwrap();
        writer.custom_tables().flush_table("otel_sj_rhs").unwrap();
    }

    let expected_cnt = expected_a.intersection(&expected_b).count() as i64;
    let expected_cnt_with_empty = expected_a_with_empty
        .intersection(&expected_b_with_empty)
        .count() as i64;
    assert_eq!(expected_cnt, 500);
    assert_eq!(expected_cnt_with_empty, 501);

    // Publish to CountingObjectStore!
    let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
    let prefix = "hex32_q84";
    writer
        .custom_tables()
        .publish_to_object_store(counting.as_ref(), prefix, 1)
        .unwrap();

    // Verify EVERY `.ctseg` segment on the object store encoded `TraceId` as `COL_ENC_HEX32_TILED` (15)!
    let mut sj_col_maps: BTreeMap<String, BTreeMap<String, (u64, u64)>> = BTreeMap::new();
    for key in counting.list(prefix).unwrap() {
        if key.ends_with(".ctseg") && key.contains("/otel_sj/") {
            let raw = counting.inspect_raw(&key).unwrap();
            let (cols, _) = parse_ctseg_dir(&raw);
            let tid_c = cols.iter().find(|c| c.col_name == "TraceId").unwrap();
            let blk = &raw[tid_c.offset as usize..tid_c.offset as usize + tid_c.compressed_len as usize];
            assert_eq!(blk[0], CTSEG_CODEC_RAW);
            assert_eq!(
                blk[1], COL_ENC_HEX32_TILED,
                "remote .ctseg {key} must store TraceId as COL_ENC_HEX32_TILED (15), got {}",
                blk[1]
            );
            let mut m = BTreeMap::new();
            for c in cols {
                m.insert(c.col_name, (c.offset, c.compressed_len as u64));
            }
            sj_col_maps.insert(key, m);
        }
    }
    assert_eq!(sj_col_maps.len(), NUM_SEGS);

    // 1. Cold remote Q84 self-join (`a.TraceId != ''`) with single-term `matchPhrase` (zero Body GETs)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT count(DISTINCT a.TraceId) \
                 FROM otel_sj a JOIN otel_sj b ON a.TraceId = b.TraceId \
                 WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                 AND matchPhrase(a.Body, 'failed') AND b.ServiceName = 'payment'",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(res.rows[0][0].as_i64(), Some(expected_cnt));

        for (seg_key, cols) in &sj_col_maps {
            let (tid_off, tid_len) = cols["TraceId"];
            let (body_off, body_len) = cols["Body"];
            assert_eq!(
                col_range_io(&io, seg_key, body_off, body_len),
                (0, 0),
                "Self-join must read 0 bytes of Body on {seg_key}"
            );
            let (tid_gets, tid_bytes) = col_range_io(&io, seg_key, tid_off, tid_len);
            assert!(
                tid_gets <= 2,
                "Sparse COL_ENC_HEX32_TILED self-join must take <= 2 GETs on {seg_key}, got {tid_gets}"
            );
            assert!(
                tid_bytes < tid_len / 2,
                "Sparse COL_ENC_HEX32_TILED per-tile Range-GET must read < 50% of TraceId ({} B) on {seg_key}, read {tid_bytes} B (full={tid_len} B)",
                tid_len / 2
            );
            eprintln!(
                "[HEX32 SPARSE Q84] {seg_key}: TraceId fetched {tid_bytes} / {tid_len} B ({:.1}%) in {tid_gets} GETs, Body=0 B!",
                (tid_bytes as f64 / tid_len as f64) * 100.0
            );
        }
    }

    // 1b. Restored cold remote Q84 with case-sensitive `hasToken(a.Body, 'failed')`: exact count,
    //     TraceId stays sparse, and Body is read (bounded) for exact-case residual verification.
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT count(DISTINCT a.TraceId) \
                 FROM otel_sj a JOIN otel_sj b ON a.TraceId = b.TraceId \
                 WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                 AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(res.rows[0][0].as_i64(), Some(expected_cnt));
        let mut total_body_gets = 0u64;
        let mut total_body_bytes = 0u64;
        for (seg_key, cols) in &sj_col_maps {
            let (tid_off, tid_len) = cols["TraceId"];
            let (body_off, body_len) = cols["Body"];
            let (body_gets, body_bytes) = col_range_io(&io, seg_key, body_off, body_len);
            total_body_gets += body_gets;
            total_body_bytes += body_bytes;
            assert_eq!(
                body_gets, 1,
                "Self-join hasToken must read single-tile Body in exactly 1 GET on {seg_key}, got {body_gets}"
            );
            assert_eq!(
                body_bytes, body_len,
                "Self-join hasToken must read Body exactly once (1x block size) on {seg_key}: {body_bytes} / {body_len} B"
            );
            let (tid_gets, tid_bytes) = col_range_io(&io, seg_key, tid_off, tid_len);
            assert!(
                tid_gets <= 2,
                "Sparse COL_ENC_HEX32_TILED self-join (hasToken) must take <= 2 GETs on {seg_key}, got {tid_gets}"
            );
            assert!(
                tid_bytes < tid_len / 2,
                "Sparse COL_ENC_HEX32_TILED per-tile Range-GET (hasToken) must read < 50% of TraceId ({} B) on {seg_key}, read {tid_bytes} B (full={tid_len} B)",
                tid_len / 2
            );
        }
        assert_eq!(
            total_body_gets,
            sj_col_maps.len() as u64,
            "Self-join hasToken must read Body once per segment"
        );
        assert!(total_body_bytes > 0);
        let ctidx_gets: usize = io
            .per_key_ranges
            .iter()
            .filter(|(k, _)| k.ends_with(".ctidx"))
            .map(|(_, v)| v.len())
            .sum();
        let ctidx_bytes: u64 = io
            .per_key_ranges
            .iter()
            .filter(|(k, _)| k.ends_with(".ctidx"))
            .flat_map(|(_, v)| v.iter().map(|(_, len)| *len))
            .sum();
        let other_gets: usize = io
            .per_key_ranges
            .iter()
            .filter(|(k, _)| !k.ends_with(".ctseg") && !k.ends_with(".ctidx"))
            .map(|(_, v)| v.len())
            .sum();
        assert_eq!(
            ctidx_gets,
            sj_col_maps.len(),
            "Self-join hasToken must issue exactly 1 .ctidx posting GET per segment, got {ctidx_gets}"
        );
        assert!(
            ctidx_bytes > 0 && ctidx_bytes <= 128 * 1024,
            "Self-join hasToken .ctidx posting bytes must stay tightly bounded (<= 128 KiB), got {ctidx_bytes}"
        );
        assert_eq!(
            other_gets, 0,
            "Self-join hasToken must not read non-segment objects, got {other_gets}"
        );
        let upper_res = db
            .query(
                "SELECT count(DISTINCT a.TraceId) \
                 FROM otel_sj a JOIN otel_sj b ON a.TraceId = b.TraceId \
                 WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                 AND hasToken(a.Body, 'FAILED') AND b.ServiceName = 'payment'",
            )
            .unwrap();
        assert_eq!(
            upper_res.rows[0][0].as_i64(),
            Some(0),
            "case-sensitive Q84 hasToken(a.Body, 'FAILED') must not match lowercase 'failed'"
        );
        let all_lower_res = db
            .query(
                "SELECT count(DISTINCT a.TraceId) \
                 FROM otel_sj a JOIN otel_sj b ON a.TraceId = b.TraceId \
                 WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                 AND hasAllTokens(a.Body, ['failed']) AND b.ServiceName = 'payment'",
            )
            .unwrap();
        assert_eq!(
            all_lower_res.rows[0][0].as_i64(),
            Some(expected_cnt),
            "case-sensitive Q84 hasAllTokens(a.Body, ['failed']) must match exact-case 'failed'"
        );
        let all_upper_res = db
            .query(
                "SELECT count(DISTINCT a.TraceId) \
                 FROM otel_sj a JOIN otel_sj b ON a.TraceId = b.TraceId \
                 WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                 AND hasAllTokens(a.Body, ['FAILED']) AND b.ServiceName = 'payment'",
            )
            .unwrap();
        assert_eq!(
            all_upper_res.rows[0][0].as_i64(),
            Some(0),
            "case-sensitive Q84 hasAllTokens(a.Body, ['FAILED']) must not match lowercase 'failed'"
        );
    }

    // 2. Cold remote self-join WITHOUT `a.TraceId != ''` (must include `""` -> 501!)
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT count(DISTINCT a.TraceId) \
                 FROM otel_sj a JOIN otel_sj b ON a.TraceId = b.TraceId \
                 WHERE a.ServiceName = 'frontend' \
                 AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'",
            )
            .unwrap();
        assert_eq!(res.rows[0][0].as_i64(), Some(expected_cnt_with_empty));
    }

    // 3. Cold remote 2-table join (exercises native u128 `collect_filtered_distinct_str_keys` +
    //    `count_distinct_filtered_str_keys_in_set`!).
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT count(DISTINCT a.TraceId) \
                 FROM otel_sj a JOIN otel_sj_rhs b ON a.TraceId = b.TraceId \
                 WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                 AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'",
            )
            .unwrap();
        assert_eq!(res.rows[0][0].as_i64(), Some(expected_cnt));
    }
}

#[test]
fn hex32_corrupted_payloads_reject_without_panic_or_oom() {
    // Create a clean base table with 512 rows (1 tile, mode = 1), capture its valid `.ctseg` bytes,
    // and inject EVERY crafted corruption case into isolated copies!
    const N: usize = 512;
    let base_dir = TempDirGuard::new("corrupt_base");
    let orig_ctseg: Vec<u8>;
    let rel_seg_path: PathBuf;
    {
        let mut cfg = DbConfig::new(base_dir.path());
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.query(
            "CREATE TABLE fuzz_hex (`id` Int64, `TraceId` Nullable(String)) ENGINE = MergeTree ORDER BY (id)",
        )
        .unwrap();
        let rows: Vec<CustomRow> = (0..N)
            .map(|i| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(i as i64));
                r.insert(
                    "TraceId".into(),
                    if i % 4 == 0 {
                        JsonValue::String(synth_trace_hex32((i / 16) as u64 + 1))
                    } else {
                        JsonValue::String(String::new())
                    },
                );
                r
            })
            .collect();
        db.custom_tables().insert_rows("fuzz_hex", rows).unwrap();
        db.custom_tables().flush_table("fuzz_hex").unwrap();

        let segs = find_table_ctseg_files(base_dir.path(), "fuzz_hex");
        assert_eq!(segs.len(), 1);
        let (outer, inner, _) = inspect_ctseg_col(&segs[0], "TraceId");
        assert_eq!(outer, CTSEG_CODEC_RAW);
        assert_eq!(inner, COL_ENC_HEX32_TILED);
        orig_ctseg = fs::read(&segs[0]).unwrap();
        rel_seg_path = segs[0].strip_prefix(base_dir.path()).unwrap().to_path_buf();
    }

    let bm_len = N.div_ceil(8); // 64 bytes
    let valid_bm = {
        let mut bm = vec![0u8; bm_len];
        for i in 0..16 {
            bm[i >> 3] |= 1u8 << (i & 7);
        }
        bm // popcount = 16
    };

    let mut crafted_cases: Vec<(&str, Vec<u8>)> = Vec::new();

    // Case 1: mode = 1 with `dict_len > non_empty_cnt` (dict_len = 20, popcount = 16)!
    {
        let mut tile = Vec::new();
        tile.extend_from_slice(&valid_bm);
        tile.push(1u8); // mode 1
        tile.extend_from_slice(&20u32.to_le_bytes()); // dict_len = 20 > 16!
        for k in 0..20u128 {
            tile.extend_from_slice(&k.to_le_bytes());
        }
        let bp = encode_bp128_u64(&[0u64; 16]);
        tile.extend_from_slice(&16u32.to_le_bytes());
        tile.extend_from_slice(&(bp.len() as u32).to_le_bytes());
        tile.extend_from_slice(&bp);
        crafted_cases.push((
            "dict_len_gt_non_empty_cnt",
            build_hex32_single_tile_block(CT_TILE_ROWS, 1, 0, None, &tile, None, None, &[]),
        ));
    }

    // Case 2: mode = 1 with out-of-bounds BP128 code (`code = 5 >= dict_len = 2`)!
    {
        let mut tile = Vec::new();
        tile.extend_from_slice(&valid_bm);
        tile.push(1u8); // mode 1
        tile.extend_from_slice(&2u32.to_le_bytes()); // dict_len = 2
        tile.extend_from_slice(&1u128.to_le_bytes());
        tile.extend_from_slice(&2u128.to_le_bytes());
        let mut codes = vec![0u64; 16];
        codes[7] = 5; // OOB!
        let bp = encode_bp128_u64(&codes);
        tile.extend_from_slice(&16u32.to_le_bytes());
        tile.extend_from_slice(&(bp.len() as u32).to_le_bytes());
        tile.extend_from_slice(&bp);
        crafted_cases.push((
            "oob_bp128_code",
            build_hex32_single_tile_block(CT_TILE_ROWS, 1, 0, None, &tile, None, None, &[]),
        ));
    }

    // Case 3: bad tile CRC32C!
    {
        let mut tile = Vec::new();
        tile.extend_from_slice(&valid_bm);
        tile.push(0u8); // mode 0
        tile.extend_from_slice(&16u32.to_le_bytes());
        for k in 0..16u128 {
            tile.extend_from_slice(&k.to_le_bytes());
        }
        crafted_cases.push((
            "bad_tile_crc32c",
            build_hex32_single_tile_block(
                CT_TILE_ROWS,
                1,
                0,
                None,
                &tile,
                None,
                Some(0xDEAD_BEEF),
                &[],
            ),
        ));
    }

    // Case 4: OOM `raw_tile_len = u32::MAX` (must reject BEFORE allocating!)
    {
        let tile = vec![0u8; bm_len + 1];
        crafted_cases.push((
            "oom_raw_tile_len_u32_max",
            build_hex32_single_tile_block(
                CT_TILE_ROWS,
                1,
                0,
                None,
                &tile,
                Some(u32::MAX),
                None,
                &[],
            ),
        ));
        crafted_cases.push((
            "oom_raw_tile_len_200mib",
            build_hex32_single_tile_block(
                CT_TILE_ROWS,
                1,
                0,
                None,
                &tile,
                Some(200 * 1024 * 1024),
                None,
                &[],
            ),
        ));
    }

    // Case 5: invalid `flags`, `tile_rows`, `num_tiles`, and trailing garbage!
    {
        let tile = vec![0u8; bm_len + 1];
        crafted_cases.push((
            "invalid_flags",
            build_hex32_single_tile_block(CT_TILE_ROWS, 1, 0x02, None, &tile, None, None, &[]),
        ));
        crafted_cases.push((
            "invalid_tile_rows",
            build_hex32_single_tile_block(1024, 1, 0, None, &tile, None, None, &[]),
        ));
        crafted_cases.push((
            "invalid_num_tiles",
            build_hex32_single_tile_block(CT_TILE_ROWS, 3, 0, None, &tile, None, None, &[]),
        ));
        crafted_cases.push((
            "trailing_garbage",
            build_hex32_single_tile_block(CT_TILE_ROWS, 1, 0, None, &tile, None, None, &[0xFF]),
        ));
    }

    // Case 6: mode = 0 with `non_empty_cnt != popcount(non_empty_bm)`!
    {
        let mut tile = Vec::new();
        tile.extend_from_slice(&valid_bm); // popcount = 16
        tile.push(0u8);
        tile.extend_from_slice(&15u32.to_le_bytes()); // mismatch!
        for k in 0..15u128 {
            tile.extend_from_slice(&k.to_le_bytes());
        }
        crafted_cases.push((
            "mode0_popcount_mismatch",
            build_hex32_single_tile_block(CT_TILE_ROWS, 1, 0, None, &tile, None, None, &[]),
        ));
    }

    // Case 7: unknown `tile_mode = 7`!
    {
        let mut tile = Vec::new();
        tile.extend_from_slice(&valid_bm);
        tile.push(7u8);
        crafted_cases.push((
            "unknown_tile_mode",
            build_hex32_single_tile_block(CT_TILE_ROWS, 1, 0, None, &tile, None, None, &[]),
        ));
    }

    // Case 8: row marked BOTH NULL (in `null_bm`) and non-empty (in `non_empty_bm`)!
    {
        let mut tile = Vec::new();
        tile.extend_from_slice(&valid_bm);
        tile.push(0u8);
        tile.extend_from_slice(&16u32.to_le_bytes());
        for k in 0..16u128 {
            tile.extend_from_slice(&k.to_le_bytes());
        }
        let mut nbm = vec![0u8; bm_len];
        nbm[0] = 0x01; // row 0 is both NULL and non-empty!
        crafted_cases.push((
            "null_and_non_empty_conflict",
            build_hex32_single_tile_block(CT_TILE_ROWS, 1, 0x01, Some(&nbm), &tile, None, None, &[]),
        ));
    }

    // Helper: recursively copy `base_dir` into a fresh temp dir so each case tests in total isolation.
    fn copy_dir_all(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for ent in fs::read_dir(src).unwrap().flatten() {
            let sp = ent.path();
            let dp = dst.join(ent.file_name());
            if sp.is_dir() {
                copy_dir_all(&sp, &dp);
            } else {
                fs::copy(&sp, &dp).unwrap();
            }
        }
    }

    for (name, crafted_inner) in crafted_cases {
        let case_dir = TempDirGuard::new(&format!("corrupt_{name}"));
        copy_dir_all(base_dir.path(), case_dir.path());
        let mutated = rewrite_ctseg_col_raw_block(&orig_ctseg, "TraceId", &crafted_inner);
        fs::write(case_dir.path().join(&rel_seg_path), &mutated).unwrap();

        let mut cfg = DbConfig::new(case_dir.path());
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();

        // 1. CHECK TABLE MUST report the mutated `.ctseg` part as `passed == false` (no panic, no OOM)!
        let reports = db.custom_tables().check_table("fuzz_hex").unwrap();
        let seg_reps: Vec<_> = reports
            .iter()
            .filter(|r| r.part_name.ends_with(".ctseg"))
            .collect();
        assert_eq!(seg_reps.len(), 1, "case '{name}': expected 1 .ctseg part report");
        assert!(
            !seg_reps[0].passed,
            "case '{name}': CHECK TABLE must fail on corrupted COL_ENC_HEX32_TILED (msg: {})!",
            seg_reps[0].message
        );

        // 2. SELECT MUST return `Err(DbError::Corruption(_))` (no panic, no OOM)!
        let q_res = db.query("SELECT TraceId FROM fuzz_hex");
        assert!(
            matches!(q_res, Err(DbError::Corruption(_))),
            "case '{name}': expected Err(DbError::Corruption), got {q_res:?}"
        );

        // 3. Filtered query MUST also return `Err(DbError::Corruption(_))`!
        let f_res = db.query("SELECT count(*) FROM fuzz_hex WHERE TraceId != ''");
        assert!(
            matches!(f_res, Err(DbError::Corruption(_))),
            "case '{name}': expected Err(DbError::Corruption) on filter, got {f_res:?}"
        );
    }
}

// Standalone embedding API with an externally managed named-key vault (no whole-DB TDE):
// verifies plain vs NamedKey columns select distinct outer codecs despite matching types/values.
#[test]
fn hex32_named_key_only_roundtrip() {
    use trajectdb::storage::custom_tables::CustomTableStore;
    let dir = TempDirGuard::new("external_named");
    let open = || {
        let ring = KeyRing::new_named_vault_only();
        ring.register_named_key("fixture", [0x24; 32]).unwrap();
        assert!(!ring.has_master_key());
        CustomTableStore::open_with_keyring(dir.path(), Some(ring)).unwrap()
    };
    let store = open();
    let schema = CustomTableSchema::new(
        "hex_named",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("plain", CustomColType::String),
            CustomColDef::new("protected", CustomColType::String)
                .with_encryption(ColumnEncryption::NamedKey("fixture".into())),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();
    let rows = (0..40_000)
        .map(|i| {
            let value = JsonValue::String(synth_trace_hex32(i));
            BTreeMap::from([
                ("id".into(), JsonValue::Int(i as i64)),
                ("plain".into(), value.clone()),
                ("protected".into(), value),
            ])
        })
        .collect();
    store.insert_rows("hex_named", rows).unwrap();
    store.flush_table("hex_named").unwrap();
    let segments = find_table_ctseg_files(dir.path(), "hex_named");
    assert_eq!(segments.len(), 1);
    let (plain, _, _) = inspect_ctseg_col(&segments[0], "plain");
    let (encrypted, _, _) = inspect_ctseg_col(&segments[0], "protected");
    assert_ne!(plain, CTSEG_CODEC_STRING_TILED_AEAD);
    assert_eq!(encrypted, CTSEG_CODEC_STRING_TILED_AEAD);
    drop(store);
    let rows = open().scan_rows("hex_named", true).unwrap();
    assert_eq!(rows.len(), 40_000);
    assert!(rows.iter().all(|row| row["plain"] == row["protected"]));
}
