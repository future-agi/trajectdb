//! End-to-End Verification Suite for TrajectDB v1.12.0:
//! **Real `.ctseg` SQL Hot-Path + Persistent `ScopedWorkerPool` + Remote Object-Store `.ctseg`**
//!
//! Covers:
//! 1. `Bp128View<'a>` zero-copy range SIMD kernels & zone-map skips, `DecodedU64Col::Bp128`,
//!    `try_encode_alp_f64_raw` / `parse_alp_f64_raw` + range SIMD kernels, and
//!    `CompressedStringCol` (`Fdbp`/`Zdf3`) + `MorselTileGroupBy::group_by_compressed_str_tiles`.
//! 2. Additive `.ctseg` tags `9..=13` (`Int64Bp128`, `U64SeqBp128`, `Float64Alp`, `DictStrFdbp`,
//!    `StringTiledZdf3`) roundtrip, backward compatibility with legacy tags `0..=8`,
//!    Whole-DB TDE + per-column `NamedKey` encryption + crypto-shredding + `check_table`.
//! 3. `MergeTree ORDER BY` sort-on-compact (multi-segment & single unsorted segment),
//!    PGM index creation on sorted int keys, and per-32k-tile `FDBP` `(min_rank, max_rank)` pruning.
//! 4. 2-Phase late materialization, O(1) `MIN`/`MAX`/`COUNT(*)`/`COUNT(col)`/`COUNT(DISTINCT dict)`
//!    fast paths (including `> 2^53` integer exactness & TDE fail-closed enforcement), and
//!    vectorized 128-row L1 arithmetic agg kernels (`SUM`, `AVG`, `SUM(a*b)`, `SUM(a*(1-b))`,
//!    `SUM(a*(1-b)*(1+c))`) with and without NULLs.
//! 5. Persistent `ScopedWorkerPool` panic propagation + recovery, nested re-entrancy, and
//!    multi-threaded concurrency stress.
//! 6. TDE-safe bounded CLOCK-LRU `CtBlockCache`: warm hits, capacity eviction, `NamedKey` circumvention,
//!    TDE fail-closed enforcement, and invalidation across mutations/DDL/shredding.
//! 7. Streaming fact-table join probe API (`scan_segment_tiles_for_join`) AND remote
//!    object-store `publish_to_object_store` -> zero-local-copy `mount_from_object_store` -> lazy Range-GET
//!    byte-savings proof -> TDE remote security -> incremental `refresh_from_object_store`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use trajectdb::codec::bp128::{
    Bp128View, encode_bp128_i64, encode_bp128_u64, encode_delta_bp128_i64, encode_delta_bp128_u64,
};
use trajectdb::codec::columnar::{
    CompressedStringCol, DecodedU64Col, decode_string_column_compressed, decode_u64_column_rle,
    encode_string_column_freq_dict_bp128, encode_string_column_zdf3, encode_u64_column_bp128,
    encode_u64_column_delta_bp128, parse_alp_f64_raw, try_encode_alp_f64_raw,
};
use trajectdb::codec::compress::CompressionProfile;
use trajectdb::codec::json::JsonValue;
use trajectdb::codec::simd_arch::SimdCmpOp;
use trajectdb::crypto::aead::{KeyRing, derive_key_from_secret};
use trajectdb::error::{DbError, Result};
use trajectdb::query::morsel::{
    CompressedStrAggTile, MorselTileGroupBy, ScopedWorkerPool, SelectionVector, TileValueCol,
    materialize_selected_compressed_str, run_scoped, run_scoped_map,
};
use trajectdb::storage::custom_tables::{
    ColumnEncryption, CtAggExpr, CtColPred, CtJoinTileBatch, CustomColDef, CustomColType,
    CustomFastAgg, CustomRow, CustomTableEngine, CustomTableSchema, CustomTableStore,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "trajectdb_v112_moat_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_f64_close(actual: f64, expected: f64, label: &str) {
    let diff = (actual - expected).abs();
    let tol = 1e-4 * expected.abs().max(1.0);
    assert!(
        diff <= tol,
        "{label}: expected {expected}, got {actual} (diff={diff}, tol={tol})"
    );
}

fn json_as_f64(v: &JsonValue) -> f64 {
    match v {
        JsonValue::Int(i) => *i as f64,
        JsonValue::Float(f) => *f,
        other => panic!("expected numeric JsonValue, got {other:?}"),
    }
}

fn json_as_i64(v: &JsonValue) -> i64 {
    match v {
        JsonValue::Int(i) => *i,
        JsonValue::Float(f) => *f as i64,
        other => panic!("expected integer JsonValue, got {other:?}"),
    }
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_all_files(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Inspect plaintext `.ctseg` v2 file on disk and return `(col_name -> (outer_codec, inner_tag))`
/// for blocks stored with `CTSEG_CODEC_RAW = 2` (or outer codec byte for compressed blocks).
fn inspect_plaintext_ctseg_codecs_and_tags(path: &Path) -> HashMap<String, (u8, Option<u8>)> {
    let data = fs::read(path).expect("read ctseg file");
    let dir_len = u32::from_le_bytes(data[56..60].try_into().unwrap()) as usize;
    let dir = &data[64..64 + dir_len];
    let count = u32::from_le_bytes(dir[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = HashMap::new();
    for _ in 0..count {
        pos += 4; // col_id
        let name_len = u16::from_le_bytes(dir[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let col_name = std::str::from_utf8(&dir[pos..pos + name_len])
            .unwrap()
            .to_string();
        pos += name_len;
        let type_len = u16::from_le_bytes(dir[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2 + type_len;
        pos += 4; // non_null_count
        let offset = u64::from_le_bytes(dir[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        let comp_len = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        pos += 4; // uncompressed_len
        pos += 4; // crc32c
        let zm_tag = dir[pos];
        pos += 1;
        match zm_tag {
            0 => {}
            1..=3 => pos += 16,
            4 => {
                let min_l = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + min_l;
                let max_l = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + max_l;
            }
            other => panic!("unexpected zm_tag {other}"),
        }
        let block = &data[offset..offset + comp_len];
        let outer_codec = block[0];
        let inner_tag = if outer_codec == 2 && block.len() >= 2 {
            Some(block[1])
        } else {
            None
        };
        out.insert(col_name, (outer_codec, inner_tag));
    }
    out
}

/// Counting `ObjectStore` wrapper around `InMemoryObjectStore` to prove lazy Range-GETs
/// never download full `.ctseg` files and read strictly fewer bytes on selective projections.
struct CountingObjectStore {
    inner: InMemoryObjectStore,
    get_calls: AtomicUsize,
    get_bytes: AtomicU64,
    range_calls: AtomicUsize,
    range_bytes: AtomicU64,
    head_calls: AtomicUsize,
}

impl CountingObjectStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            get_calls: AtomicUsize::new(0),
            get_bytes: AtomicU64::new(0),
            range_calls: AtomicUsize::new(0),
            range_bytes: AtomicU64::new(0),
            head_calls: AtomicUsize::new(0),
        }
    }

    fn reset_read_counters(&self) {
        self.get_calls.store(0, Ordering::SeqCst);
        self.get_bytes.store(0, Ordering::SeqCst);
        self.range_calls.store(0, Ordering::SeqCst);
        self.range_bytes.store(0, Ordering::SeqCst);
        self.head_calls.store(0, Ordering::SeqCst);
    }

    fn stats(&self) -> (usize, u64, usize, u64, usize) {
        (
            self.get_calls.load(Ordering::SeqCst),
            self.get_bytes.load(Ordering::SeqCst),
            self.range_calls.load(Ordering::SeqCst),
            self.range_bytes.load(Ordering::SeqCst),
            self.head_calls.load(Ordering::SeqCst),
        )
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
        let bytes = self.inner.get(key)?;
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.get_bytes.fetch_add(bytes.len() as u64, Ordering::SeqCst);
        Ok(bytes)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.head_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.head_size(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let bytes = self.inner.get_range(key, start, end_inclusive)?;
        self.range_calls.fetch_add(1, Ordering::SeqCst);
        self.range_bytes
            .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        Ok(bytes)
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

// ── 1. Bp128View, DecodedU64Col::Bp128, ALP Raw, & CompressedStringCol Morsel Parity ─────────────

#[test]
fn test_01_bp128_view_alp_raw_decoded_u64_and_compressed_str_morsel_parity() {
    let n = 1_537usize;
    let uvals: Vec<u64> = (0..n)
        .map(|i| 10_000 + ((i / 128) as u64) * 500 + ((i * 7) % 100) as u64)
        .collect();
    let u_for = encode_bp128_u64(&uvals);
    let u_delta = encode_delta_bp128_u64(&uvals);

    for (label, raw) in [("for_u64", &u_for), ("delta_u64", &u_delta)] {
        let view = Bp128View::from_bytes(raw).expect("parse Bp128View u64");
        assert_eq!(view.len(), n);
        for &(start, len) in &[(0, n), (0, 256), (17, 300), (128, 384), (129, 259), (1400, 137)] {
            let mut dst = vec![0u64; len];
            let got = view.unpack_range_u64(start, len, &mut dst);
            assert_eq!(got, len, "{label} unpack_range_u64 len");
            assert_eq!(dst, uvals[start..start + len], "{label} unpack_range_u64 vals");

            let words = len.div_ceil(64);
            for op in [
                SimdCmpOp::Eq,
                SimdCmpOp::Neq,
                SimdCmpOp::Lt,
                SimdCmpOp::Le,
                SimdCmpOp::Gt,
                SimdCmpOp::Ge,
            ] {
                let target = 12_050u64;
                let mut mask = vec![0u64; words];
                let skipped = view.eval_cmp_mask_range(start, len, op, target, &mut mask);
                if len >= 512 && op != SimdCmpOp::Eq && op != SimdCmpOp::Neq {
                    assert!(skipped > 0, "{label} expected zone-map skips for {op:?}");
                }
                for (j, &v) in uvals[start..start + len].iter().enumerate() {
                    let expected = match op {
                        SimdCmpOp::Eq => v == target,
                        SimdCmpOp::Neq => v != target,
                        SimdCmpOp::Lt => v < target,
                        SimdCmpOp::Le => v <= target,
                        SimdCmpOp::Gt => v > target,
                        SimdCmpOp::Ge => v >= target,
                    };
                    let actual = ((mask[j >> 6] >> (j & 63)) & 1) != 0;
                    assert_eq!(actual, expected, "{label} cmp {op:?} at start={start} j={j}");
                }
            }

            let (lo, hi) = (11_500u64, 13_020u64);
            let mut bmask = vec![0u64; words];
            let bskipped = view.eval_between_mask_range(start, len, lo, hi, &mut bmask);
            if len >= 512 {
                assert!(bskipped > 0, "{label} expected between zone-map skips");
            }
            for (j, &v) in uvals[start..start + len].iter().enumerate() {
                let expected = v >= lo && v <= hi;
                let actual = ((bmask[j >> 6] >> (j & 63)) & 1) != 0;
                assert_eq!(actual, expected, "{label} between at start={start} j={j}");
            }
        }
    }

    // Signed i64 Bp128View range kernels (negative + positive across block boundaries).
    let ivals: Vec<i64> = (0..n)
        .map(|i| -50_000 + ((i / 128) as i64) * 10_000 + ((i * 13) % 200) as i64)
        .collect();
    let i_for = encode_bp128_i64(&ivals);
    let i_delta = encode_delta_bp128_i64(&ivals);
    for (label, raw) in [("for_i64", &i_for), ("delta_i64", &i_delta)] {
        let view = Bp128View::from_bytes(raw).expect("parse Bp128View i64");
        for &(start, len) in &[(0, n), (19, 311), (256, 512), (1000, 537)] {
            let mut dst = vec![0i64; len];
            assert_eq!(view.unpack_range_i64(start, len, &mut dst), len);
            assert_eq!(dst, ivals[start..start + len], "{label} unpack_range_i64");
            let words = len.div_ceil(64);
            let mut mask = vec![0u64; words];
            let skipped =
                view.eval_cmp_mask_i64_range(start, len, SimdCmpOp::Ge, -5_000, &mut mask);
            if len >= 512 {
                assert!(skipped > 0, "{label} expected signed zone-map skips");
            }
            for (j, &v) in ivals[start..start + len].iter().enumerate() {
                assert_eq!(
                    ((mask[j >> 6] >> (j & 63)) & 1) != 0,
                    v >= -5_000,
                    "{label} signed cmp at j={j}"
                );
            }
            let mut bmask = vec![0u64; words];
            view.eval_between_mask_i64_range(start, len, -20_000, 20_000, &mut bmask);
            for (j, &v) in ivals[start..start + len].iter().enumerate() {
                assert_eq!(
                    ((bmask[j >> 6] >> (j & 63)) & 1) != 0,
                    (-20_000..=20_000).contains(&v),
                    "{label} signed between at j={j}"
                );
            }
        }
    }

    // DecodedU64Col::Bp128 directly from decode_u64_column_rle (zero eager dense Vec<u64>).
    for enc in [
        encode_u64_column_bp128(&uvals),
        encode_u64_column_delta_bp128(&uvals),
    ] {
        let col = decode_u64_column_rle(&enc).expect("decode_u64_column_rle");
        assert!(
            matches!(col, DecodedU64Col::Bp128(_)),
            "expected DecodedU64Col::Bp128 without eager dense unpack"
        );
        assert_eq!(col.len(), n);
        for (i, &expected) in uvals.iter().enumerate() {
            assert_eq!(col.get(i), expected);
        }
        let mut mask = vec![0u64; n.div_ceil(64)];
        col.eval_between_mask(11_000, 14_000, &mut mask);
        let (sum, mn, mx, cnt) = col.agg_masked(&mask);
        let expected_vals: Vec<u64> = uvals
            .iter()
            .copied()
            .filter(|&v| (11_000..=14_000).contains(&v))
            .collect();
        assert_eq!(cnt, expected_vals.len() as u64);
        assert_eq!(u128::from(sum), expected_vals.iter().map(|&v| v as u128).sum::<u128>());
        assert_eq!(mn, *expected_vals.iter().min().unwrap());
        assert_eq!(mx, *expected_vals.iter().max().unwrap());
    }

    // Raw ALP f64 roundtrip + range kernels (exact IEEE-754 decimals + NaN + Inf + -0.0).
    let mut fvals: Vec<f64> = (0..1_024)
        .map(|i| (((i as i64) - 512) * 25 + 10_005) as f64 / 100.0)
        .collect();
    fvals[7] = f64::NAN;
    fvals[19] = f64::INFINITY;
    fvals[33] = f64::NEG_INFINITY;
    fvals[100] = -0.0;
    let raw_alp = try_encode_alp_f64_raw(&fvals).expect("ALP raw encode");
    let alp = parse_alp_f64_raw(&raw_alp).expect("ALP raw parse");
    for &(start, len) in &[(0, 1_024), (5, 300), (256, 512), (700, 324)] {
        let mut out = vec![0.0f64; len];
        assert_eq!(alp.unpack_range(start, len, &mut out), len);
        for (j, (&a, &e)) in out.iter().zip(fvals[start..start + len].iter()).enumerate() {
            if e.is_nan() {
                assert!(a.is_nan(), "expected NaN at start={start} j={j}");
            } else {
                assert_eq!(a.to_bits(), e.to_bits(), "bit-exact ALP at start={start} j={j}");
            }
        }
        let words = len.div_ceil(64);
        let mut mask = vec![0u64; words];
        alp.eval_cmp_mask_range(start, len, SimdCmpOp::Gt, 50.0, &mut mask);
        for (j, &e) in fvals[start..start + len].iter().enumerate() {
            assert_eq!(((mask[j >> 6] >> (j & 63)) & 1) != 0, e > 50.0);
        }
        let mut bmask = vec![0u64; words];
        alp.eval_between_mask_range(start, len, 10.0, 120.0, &mut bmask);
        for (j, &e) in fvals[start..start + len].iter().enumerate() {
            assert_eq!(
                ((bmask[j >> 6] >> (j & 63)) & 1) != 0,
                (10.0..=120.0).contains(&e)
            );
        }
    }

    // CompressedStringCol (`Fdbp` + `Zdf3`) + MorselTileGroupBy::group_by_compressed_str_tiles parity.
    let fdbp_strs: Vec<String> = (0..2_000)
        .map(|i| format!("region_{:02}", i % 19))
        .collect();
    let fdbp_enc = encode_string_column_freq_dict_bp128(&fdbp_strs);
    let fdbp_col = decode_string_column_compressed(&fdbp_enc).expect("decode compressed FDBP");
    assert!(matches!(fdbp_col, CompressedStringCol::Fdbp { .. }));

    let zdf3_strs: Vec<String> = (0..1_024)
        .map(|i| {
            format!(
                "https://api.trajectdb.io/v1/tenants/t{:02}/traces/trace_{:04}",
                i % 12,
                i % 17
            )
        })
        .collect();
    let zdf3_enc = encode_string_column_zdf3(&zdf3_strs, 256, 1).expect("encode ZDF3");
    let zdf3_col = decode_string_column_compressed(&zdf3_enc).expect("decode compressed ZDF3");
    assert!(matches!(zdf3_col, CompressedStringCol::Zdf3(_)));

    let sel = SelectionVector::from_indices((0..1_024u32).filter(|i| i % 3 == 0).collect(), 1_024);
    let mat_zdf3 = materialize_selected_compressed_str(&zdf3_col, &sel);
    assert_eq!(mat_zdf3.len(), sel.len());
    for (out, &idx) in mat_zdf3.iter().zip(sel.as_slice().iter()) {
        assert_eq!(out, &zdf3_strs[idx as usize]);
    }

    let fdbp_vals: Vec<f64> = (0..2_000).map(|i| (i as f64) * 1.5).collect();
    let fdbp_tile = CompressedStrAggTile {
        keys: &fdbp_col,
        values: TileValueCol::DenseF64(&fdbp_vals),
        key_nulls: None,
        val_nulls: None,
        selection: None,
    };
    let grouped_fdbp_vec = MorselTileGroupBy::group_by_compressed_str_tiles(&[fdbp_tile], 4, false);
    let grouped_fdbp: HashMap<String, _> = grouped_fdbp_vec
        .into_iter()
        .map(|(k, st)| (k.unwrap(), st))
        .collect();
    let mut expected_fdbp: HashMap<String, (u64, f64)> = HashMap::new();
    for (k, &v) in fdbp_strs.iter().zip(fdbp_vals.iter()) {
        let e = expected_fdbp.entry(k.clone()).or_insert((0, 0.0));
        e.0 += 1;
        e.1 += v;
    }
    assert_eq!(grouped_fdbp.len(), expected_fdbp.len());
    for (k, (ec, es)) in expected_fdbp {
        let st = &grouped_fdbp[&k];
        assert_eq!(st.row_count, ec);
        assert_f64_close(st.sum, es, &format!("fdbp group {k}"));
    }

    let zdf3_vals: Vec<f64> = (0..1_024).map(|i| (i as f64) * 0.5).collect();
    let zdf3_tile = CompressedStrAggTile {
        keys: &zdf3_col,
        values: TileValueCol::DenseF64(&zdf3_vals),
        key_nulls: None,
        val_nulls: None,
        selection: Some(sel.as_slice()),
    };
    let grouped_zdf3_vec = MorselTileGroupBy::group_by_compressed_str_tiles(&[zdf3_tile], 4, false);
    let grouped_zdf3: HashMap<String, _> = grouped_zdf3_vec
        .into_iter()
        .map(|(k, st)| (k.unwrap(), st))
        .collect();
    let mut expected_zdf3: HashMap<String, (u64, f64)> = HashMap::new();
    for &idx in sel.as_slice() {
        let e = expected_zdf3
            .entry(zdf3_strs[idx as usize].clone())
            .or_insert((0, 0.0));
        e.0 += 1;
        e.1 += zdf3_vals[idx as usize];
    }
    assert_eq!(grouped_zdf3.len(), expected_zdf3.len());
    for (k, (ec, es)) in expected_zdf3 {
        let st = &grouped_zdf3[&k];
        assert_eq!(st.row_count, ec);
        assert_f64_close(st.sum, es, &format!("zdf3 group {k}"));
    }
}

// ── 2. `.ctseg` Tags 9..=13, Legacy Tags 0..=8 Compat, Whole-DB TDE, NamedKey & Crypto-Shred ────

#[test]
fn test_02_ctseg_tags_9_to_13_legacy_compat_tde_named_key_and_crypto_shred() {
    // 2A. Plaintext tags 9..=13 emission + legacy small (<128 rows) tags 0..=6 backward compat.
    let tmp = TempDir::new("tags_9_13");
    let store = CustomTableStore::open_with_keyring_and_profile(
        &tmp.0,
        None,
        CompressionProfile::Balanced,
    )
    .expect("open plaintext store");

    let make_schema = |name: &str, with_named_key: bool| {
        let mut secret_col = CustomColDef::new("secret_url", CustomColType::String);
        if with_named_key {
            secret_col = secret_col.with_encryption(ColumnEncryption::NamedKey("pii_key".into()));
        }
        CustomTableSchema::new(
            name,
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("amount", CustomColType::Float64),
                CustomColDef::new("flag", CustomColType::Bool),
                CustomColDef::new("region", CustomColType::LowCardinality(Box::new(CustomColType::String))),
                CustomColDef::new("payload", CustomColType::String),
                CustomColDef::new("error_detail", CustomColType::Nullable(Box::new(CustomColType::String))),
                secret_col,
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        )
    };

    // Large 140,000-row table (5 tiles):
    // - `id` -> tag 9 (BP128), `__write_seq` -> tag 10 (Seq BP128), `amount` -> tag 11 (ALP),
    //   `region` -> tag 12 (FDBP)
    // - `error_detail` (> 65,536 distinct structured 120-byte traces across 5 tiles, ~50% NULL)
    //   -> skips FDBP and triggers tag 13 (`COL_ENC_STRING_TILED_ZDF3`)!
    store.create_table(make_schema("big_v112", false), false).unwrap();
    let n_big = 140_000usize;
    let templates: Vec<String> = (0..128usize)
        .map(|t| {
            format!(
                "ERR_TRACE_SERVICE_{t:03}:upstream_gateway_timeout_cluster_{:02}:namespace_prod_{:02}:retry_policy_exponential_backoff",
                t % 17,
                (t * 7) % 29
            )
        })
        .collect();
    let mut nd = String::with_capacity(n_big * 240);
    for i in 0..n_big {
        let amount = ((i % 9_999) as f64) * 0.25 + 1.5;
        let flag = if i % 2 == 0 { "true" } else { "false" };
        let region = format!("reg_{:02}", i % 16);
        let h = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let payload = format!(
            "https://analytics.trajectdb.internal/service/v12/events/shard_{:02}/req_{:06}?ok=1",
            i % 32,
            i
        );
        let secret = format!("user_{i:06}@example.org");
        if i % 2 == 0 {
            let tpl = &templates[(h as usize) % templates.len()];
            let _ = writeln!(
                nd,
                "{{\"id\":{i},\"amount\":{amount:.2},\"flag\":{flag},\"region\":\"{region}\",\"payload\":\"{payload}\",\"error_detail\":\"{tpl}:req_{i:06}\",\"secret_url\":\"{secret}\"}}"
            );
        } else {
            let _ = writeln!(
                nd,
                "{{\"id\":{i},\"amount\":{amount:.2},\"flag\":{flag},\"region\":\"{region}\",\"payload\":\"{payload}\",\"error_detail\":null,\"secret_url\":\"{secret}\"}}"
            );
        }
    }
    assert_eq!(
        store.insert_json_each_row_columnar("big_v112", nd.as_bytes()).unwrap(),
        Some(n_big)
    );
    store.compact_table("big_v112").unwrap();

    // Verify on-disk inner encoding tags genuinely exercise 9, 10, 11, 12, 13!
    let seg_path = fs::read_dir(tmp.0.join("custom_tables").join("big_v112"))
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
        .expect("find compacted .ctseg");
    let tags = inspect_plaintext_ctseg_codecs_and_tags(&seg_path);
    assert_eq!(tags["id"], (2, Some(9)), "id must use RAW + COL_ENC_INT64_BP128 (9)");
    assert_eq!(
        tags["__write_seq"],
        (2, Some(10)),
        "__write_seq must use RAW + COL_ENC_U64_SEQ_BP128 (10)"
    );
    assert_eq!(
        tags["amount"],
        (2, Some(11)),
        "amount must use RAW + COL_ENC_FLOAT64_ALP (11)"
    );
    assert_eq!(
        tags["region"],
        (2, Some(12)),
        "region must use RAW + COL_ENC_DICT_STR_FDBP (12)"
    );
    assert_eq!(
        tags["error_detail"],
        (2, Some(13)),
        "sparse structured error_detail must use RAW + COL_ENC_STRING_TILED_ZDF3 (13)"
    );
    assert!(
        matches!(tags["payload"], (2, Some(8)) | (2, Some(13))),
        "payload must use tiled Zstd (8) or ZDF3 (13)"
    );

    // Integrity check MUST pass on tags 9..=13!
    let reports = store.check_table("big_v112").unwrap();
    assert!(!reports.is_empty());
    assert!(reports.iter().all(|r| r.passed), "check_table failed: {reports:?}");

    // Legacy small (<128 rows) table emits legacy inner tags (0..=6) and works seamlessly.
    store.create_table(make_schema("legacy_small", false), false).unwrap();
    let mut small_nd = String::new();
    for i in 0..64usize {
        let _ = writeln!(
            small_nd,
            "{{\"id\":{i},\"amount\":{:.2},\"flag\":{},\"region\":\"reg_{}\",\"payload\":\"p_{i}\",\"secret_url\":\"u_{i}\"}}",
            (i as f64) * 1.25,
            i % 2 == 0,
            i % 4
        );
    }
    store.insert_json_each_row_columnar("legacy_small", small_nd.as_bytes()).unwrap();
    store.flush_table("legacy_small").unwrap();
    let small_rows = store.scan_rows("legacy_small", false).unwrap();
    assert_eq!(small_rows.len(), 64);
    assert!(store.check_table("legacy_small").unwrap().iter().all(|r| r.passed));

    // Reopen store from disk and verify exact roundtrip on big_v112 (tags 9..=13).
    let reopened = CustomTableStore::open(&tmp.0).expect("reopen plaintext store");
    let agg = reopened
        .aggregate_columnar_fast_multi_topk(
            "big_v112",
            false,
            &[
                CtColPred::GteNum("id".into(), 10_000.0),
                CtColPred::LtNum("id".into(), 20_000.0),
                CtColPred::Like {
                    col: "payload".into(),
                    pattern: "%shard_07%".into(),
                    case_insensitive: false,
                    negated: false,
                },
            ],
            &["region".into()],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::SumCol("amount".into()),
            ],
            None,
        )
        .unwrap()
        .expect("vectorized agg on tags 9..=13");
    let mut exp_by_reg: HashMap<String, (i64, f64)> = HashMap::new();
    for i in 10_000..20_000usize {
        if i % 32 == 7 {
            let e = exp_by_reg
                .entry(format!("reg_{:02}", i % 16))
                .or_insert((0, 0.0));
            e.0 += 1;
            e.1 += ((i % 9_999) as f64) * 0.25 + 1.5;
        }
    }
    assert_eq!(agg.len(), exp_by_reg.len());
    for (keys, vals) in agg {
        let reg = keys[0].as_str().unwrap();
        let (ec, es) = exp_by_reg[reg];
        assert_eq!(json_as_i64(&vals[0]), ec);
        assert_f64_close(json_as_f64(&vals[1]), es, reg);
    }

    // Verify tag 13 (`COL_ENC_STRING_TILED_ZDF3`) LIKE filter + NULL handling parity!
    let zdf3_agg = reopened
        .aggregate_columnar_fast_multi_topk(
            "big_v112",
            false,
            &[CtColPred::Like {
                col: "error_detail".into(),
                pattern: "%ERR_TRACE_SERVICE_005%".into(),
                case_insensitive: false,
                negated: false,
            }],
            &[],
            &[CustomFastAgg::CountStar, CustomFastAgg::CountCol("error_detail".into())],
            None,
        )
        .unwrap()
        .expect("ZDF3 LIKE agg");
    let exp_err_005 = (0..n_big)
        .filter(|&i| {
            i.is_multiple_of(2)
                && (((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) as usize) % templates.len())
                    == 5
        })
        .count() as i64;
    assert_eq!(json_as_i64(&zdf3_agg[0].1[0]), exp_err_005);
    assert_eq!(json_as_i64(&zdf3_agg[0].1[1]), exp_err_005);

    // 2B. Whole-DB TDE + Per-Column `NamedKey` encryption + crypto-shredding on tags 9..=13!
    let tmp_tde = TempDir::new("tags_9_13_tde");
    let master_key = derive_key_from_secret("v112-track1-master-tde-secret");
    let pii_key = derive_key_from_secret("v112-track1-named-pii-secret");
    let wrong_key = derive_key_from_secret("v112-track1-wrong-secret");
    let kr = KeyRing::new(1, master_key);
    kr.register_named_key("pii_key", pii_key).unwrap();

    let tde_store = CustomTableStore::open_with_keyring_and_profile(
        &tmp_tde.0,
        Some(kr.clone()),
        CompressionProfile::Balanced,
    )
    .expect("open TDE store");
    tde_store
        .create_table(make_schema("tde_v112", true), false)
        .unwrap();

    let canary_payload = "CANARY_ZDF3_TDE_SECRET_991122";
    let canary_pii = "CANARY_NAMED_PII_SSN_884422";
    let mut tde_nd = String::with_capacity(n_big * 190);
    for i in 0..n_big {
        let amount = ((i % 1_000) as f64) * 0.5 + 10.0;
        let payload = if i == 500 {
            format!("https://secret.internal/{canary_payload}/row_{i}")
        } else {
            format!(
                "https://analytics.trajectdb.internal/tde/v12/shard_{:02}/row_{i:06}",
                i % 32
            )
        };
        let secret = if i == 35_000 {
            format!("pii_{canary_pii}")
        } else {
            format!("pii_user_{i:06}@corp.example")
        };
        if i % 2 == 0 {
            let h = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let tpl = &templates[(h as usize) % templates.len()];
            let _ = writeln!(
                tde_nd,
                "{{\"id\":{i},\"amount\":{amount:.2},\"flag\":true,\"region\":\"reg_{:02}\",\"payload\":\"{payload}\",\"error_detail\":\"{tpl}:tde_{i:06}\",\"secret_url\":\"{secret}\"}}",
                i % 16
            );
        } else {
            let _ = writeln!(
                tde_nd,
                "{{\"id\":{i},\"amount\":{amount:.2},\"flag\":true,\"region\":\"reg_{:02}\",\"payload\":\"{payload}\",\"error_detail\":null,\"secret_url\":\"{secret}\"}}",
                i % 16
            );
        }
    }
    tde_store
        .insert_json_each_row_columnar("tde_v112", tde_nd.as_bytes())
        .unwrap();
    tde_store.compact_table("tde_v112").unwrap();

    // Zero plaintext canaries anywhere on disk!
    let mut disk_files = Vec::new();
    collect_all_files(&tmp_tde.0, &mut disk_files);
    assert!(!disk_files.is_empty());
    for f in &disk_files {
        let bytes = fs::read(f).unwrap();
        assert!(
            !contains_subslice(&bytes, canary_payload.as_bytes()),
            "TDE ZDF3 canary leaked in {}",
            f.display()
        );
        assert!(
            !contains_subslice(&bytes, canary_pii.as_bytes()),
            "NamedKey canary leaked in {}",
            f.display()
        );
    }

    // `check_table` passes on Whole-DB TDE + NamedKey with tags 9..=13!
    let tde_reports = tde_store.check_table("tde_v112").unwrap();
    assert!(
        !tde_reports.is_empty() && tde_reports.iter().all(|r| r.passed),
        "TDE check_table failed: {tde_reports:?}"
    );

    // Dead-tile skipping query on TDE ZDF3 (only touches tile 0: id < 1_000).
    let t0_res = tde_store
        .aggregate_columnar_fast_multi_topk(
            "tde_v112",
            false,
            &[
                CtColPred::LtNum("id".into(), 1_000.0),
                CtColPred::Like {
                    col: "payload".into(),
                    pattern: format!("%{canary_payload}%"),
                    case_insensitive: false,
                    negated: false,
                },
            ],
            &[],
            &[CustomFastAgg::CountStar],
            None,
        )
        .unwrap()
        .expect("TDE ZDF3 query");
    assert_eq!(json_as_i64(&t0_res[0].1[0]), 1);

    // Reopen without key / with wrong key MUST fail closed!
    let no_key_res = CustomTableStore::open(&tmp_tde.0).and_then(|s| s.scan_rows("tde_v112", false));
    assert!(no_key_res.is_err(), "opening/scanning TDE store without key must fail closed");
    let wrong_key_res = CustomTableStore::open_with_keyring(&tmp_tde.0, Some(KeyRing::new(1, wrong_key)))
        .and_then(|s| s.scan_rows("tde_v112", false));
    assert!(wrong_key_res.is_err(), "wrong master key must fail closed");

    // Instant crypto-shredding of `pii_key`: reading `secret_url` fails closed while `amount`/`payload` succeed!
    kr.shred_named_key("pii_key").unwrap();
    tde_store.purge_memtables_for_key("pii_key");
    tde_store.set_key_ring(Some(kr.clone()));

    let non_pii_res = tde_store
        .aggregate_columnar_fast_multi_topk(
            "tde_v112",
            false,
            &[CtColPred::LtNum("id".into(), 100.0)],
            &[],
            &[CustomFastAgg::CountStar, CustomFastAgg::SumCol("amount".into())],
            None,
        )
        .unwrap()
        .expect("non-shredded columns must still succeed");
    assert_eq!(json_as_i64(&non_pii_res[0].1[0]), 100);

    let pii_err = tde_store.aggregate_columnar_fast_multi_topk(
        "tde_v112",
        false,
        &[CtColPred::Like {
            col: "secret_url".into(),
            pattern: "%pii_%".into(),
            case_insensitive: false,
            negated: false,
        }],
        &[],
        &[CustomFastAgg::CountStar],
        None,
    );
    assert!(
        matches!(pii_err, Err(DbError::PermissionDenied(_))),
        "querying shredded NamedKey column must return PermissionDenied, got {pii_err:?}"
    );
}

// ── 3. MergeTree ORDER BY Sort-on-Compact + PGM Index + FDBP Per-Tile Zone-Map Pruning ─────────

#[test]
fn test_03_mergetree_order_by_sort_on_compact_and_fdbp_tile_pruning() {
    let tmp = TempDir::new("sort_on_compact");
    let store = CustomTableStore::open(&tmp.0).unwrap();

    // 3A. String-date leading ORDER BY (l_shipdate, l_orderkey) across 2 unsorted segments (70,000 rows = 3 tiles).
    let li_schema = CustomTableSchema::new(
        "lineitem_sorted",
        vec![
            CustomColDef::new("l_orderkey", CustomColType::Int64),
            CustomColDef::new(
                "l_shipdate",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("l_extendedprice", CustomColType::Float64),
            CustomColDef::new("l_discount", CustomColType::Float64),
        ],
        CustomTableEngine::MergeTree,
        vec!["l_shipdate".into(), "l_orderkey".into()],
    );
    store.create_table(li_schema, false).unwrap();

    let n = 70_000usize;
    let mut expected_q06 = 0.0f64;
    let mut expected_count = 0i64;
    // Generate deterministically shuffled rows across 3 years (`1993-01-01` .. `1995-12-28`).
    for batch in 0..2usize {
        let mut nd = String::with_capacity(35_000 * 96);
        for j in 0..35_000usize {
            let i = batch * 35_000 + j;
            let scrambled = (i.wrapping_mul(2654435761) >> 16) % n;
            let year = 1993 + (scrambled % 3);
            let month = 1 + ((scrambled / 3) % 12);
            let day = 1 + ((scrambled / 36) % 28);
            let shipdate = format!("{year:04}-{month:02}-{day:02}");
            let orderkey = (scrambled as i64) * 3 + 1;
            let price = 100.0 + ((i % 500) as f64) * 1.25;
            let disc = ((i % 10) as f64) * 0.01;
            if shipdate.as_str() >= "1994-01-01"
                && shipdate.as_str() <= "1994-03-28"
                && (0.04..=0.07).contains(&disc)
            {
                expected_q06 += price * disc;
                expected_count += 1;
            }
            let _ = writeln!(
                nd,
                "{{\"l_orderkey\":{orderkey},\"l_shipdate\":\"{shipdate}\",\"l_extendedprice\":{price:.2},\"l_discount\":{disc:.2}}}"
            );
        }
        store
            .insert_json_each_row_columnar("lineitem_sorted", nd.as_bytes())
            .unwrap();
        store.flush_table("lineitem_sorted").unwrap();
    }

    let report = store.compact_table("lineitem_sorted").unwrap();
    assert_eq!(store.table_disk_stats("lineitem_sorted").unwrap().segment_count, 1);
    assert_eq!(report.rows_after, n);

    // Verify physical sort order after compaction!
    let scanned = store.scan_rows("lineitem_sorted", false).unwrap();
    assert_eq!(scanned.len(), n);
    for pair in scanned.windows(2) {
        let k0 = (
            pair[0]["l_shipdate"].as_str().unwrap(),
            pair[0]["l_orderkey"].as_i64().unwrap(),
        );
        let k1 = (
            pair[1]["l_shipdate"].as_str().unwrap(),
            pair[1]["l_orderkey"].as_i64().unwrap(),
        );
        assert!(k0 <= k1, "compacted MergeTree not sorted: {k0:?} > {k1:?}");
    }

    // Verify filtered TPC-H Q06-style agg on sorted FDBP `l_shipdate` matches ground truth!
    let q06 = store
        .aggregate_columnar_fast_multi_topk(
            "lineitem_sorted",
            false,
            &[
                CtColPred::GteStr("l_shipdate".into(), "1994-01-01".into()),
                CtColPred::LteStr("l_shipdate".into(), "1994-03-28".into()),
                CtColPred::GteNum("l_discount".into(), 0.04),
                CtColPred::LteNum("l_discount".into(), 0.07),
            ],
            &[],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::SumExpr(CtAggExpr::Mul(
                    Box::new(CtAggExpr::Col("l_extendedprice".into())),
                    Box::new(CtAggExpr::Col("l_discount".into())),
                )),
            ],
            None,
        )
        .unwrap()
        .expect("sorted Q06 agg");
    assert_eq!(json_as_i64(&q06[0].1[0]), expected_count);
    assert_f64_close(json_as_f64(&q06[0].1[1]), expected_q06, "sorted Q06 revenue");

    // 3B. Single unsorted segment with integer-leading ORDER BY (l_orderkey) -> sort-on-compact builds PgmIndex!
    let int_schema = CustomTableSchema::new(
        "int_sorted_single",
        vec![
            CustomColDef::new("l_orderkey", CustomColType::Int64),
            CustomColDef::new("val", CustomColType::Float64),
        ],
        CustomTableEngine::MergeTree,
        vec!["l_orderkey".into()],
    );
    store.create_table(int_schema, false).unwrap();
    let mut single_nd = String::with_capacity(n * 48);
    let mut exp_narrow_cnt = 0i64;
    let mut exp_narrow_sum = 0.0f64;
    for i in 0..n {
        // Reverse order (unsorted single segment!)
        let key = (n - 1 - i) as i64 * 10;
        let val = (i % 100) as f64 + 0.5;
        if (10_000..=12_000).contains(&key) {
            exp_narrow_cnt += 1;
            exp_narrow_sum += val;
        }
        let _ = writeln!(single_nd, "{{\"l_orderkey\":{key},\"val\":{val:.2}}}");
    }
    store
        .insert_json_each_row_columnar("int_sorted_single", single_nd.as_bytes())
        .unwrap();
    store.flush_table("int_sorted_single").unwrap();
    assert_eq!(
        store.table_pgm_indexed_segments("int_sorted_single").unwrap(),
        0,
        "unsorted segment must not have PGM index before compaction"
    );

    store.compact_table("int_sorted_single").unwrap();
    assert_eq!(
        store.table_pgm_indexed_segments("int_sorted_single").unwrap(),
        1,
        "single unsorted segment MUST be sorted on compact and gain a PgmIndex!"
    );

    let narrow = store
        .aggregate_columnar_fast_multi_topk(
            "int_sorted_single",
            false,
            &[
                CtColPred::GteNum("l_orderkey".into(), 10_000.0),
                CtColPred::LteNum("l_orderkey".into(), 12_000.0),
            ],
            &[],
            &[CustomFastAgg::CountStar, CustomFastAgg::SumCol("val".into())],
            None,
        )
        .unwrap()
        .expect("PGM narrow range agg");
    assert_eq!(json_as_i64(&narrow[0].1[0]), exp_narrow_cnt);
    assert_f64_close(json_as_f64(&narrow[0].1[1]), exp_narrow_sum, "PGM narrow sum");
    assert!(
        store.last_scan_pgm_tiles_skipped("int_sorted_single").unwrap() > 0,
        "expected PGM tile skipping on narrow range over 3-tile sorted segment"
    );
}

// ── 4. 2-Phase Late Mat, O(1) Fast Paths, & Vectorized 128-Row L1 Arith Agg Kernels ────────────

#[test]
fn test_04_two_phase_late_mat_o1_fast_paths_and_vectorized_128_agg_kernels() {
    let tmp = TempDir::new("vec_agg_o1");
    let store = CustomTableStore::open(&tmp.0).unwrap();

    let schema = CustomTableSchema::new(
        "metrics_v112",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("big_id", CustomColType::Int64),
            CustomColDef::new("price", CustomColType::Float64),
            CustomColDef::new("disc", CustomColType::Float64),
            CustomColDef::new("tax", CustomColType::Float64),
            CustomColDef::new("nullable_val", CustomColType::Nullable(Box::new(CustomColType::Float64))),
            CustomColDef::new(
                "cat",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            ),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();

    let n = 68_000usize; // 3 tiles (32768 + 32768 + 2464)
    let big_base: i64 = (1i64 << 54) + 777; // > 2^53 to prove O(1) MIN/MAX preserves exact i64!
    let mut nd = String::with_capacity(n * 140);
    let mut exp_sum_price = 0.0f64;
    let mut exp_sum_mul = 0.0f64;
    let mut exp_sum_disc_price = 0.0f64;
    let mut exp_sum_charge = 0.0f64;
    let mut exp_null_cnt = 0i64;
    let mut exp_null_sum = 0.0f64;
    let mut exp_filt_cnt = 0i64;
    let mut exp_filt_mul = 0.0f64;
    let mut exp_filt_disc_price = 0.0f64;
    let mut exp_filt_charge = 0.0f64;
    let mut exp_filt_null_sum = 0.0f64;
    let mut exp_filt_null_cnt = 0i64;

    for i in 0..n {
        let big_id = if i == 0 {
            i64::MIN
        } else {
            big_base + (i as i64)
        };
        let price = 50.0 + ((i % 400) as f64) * 0.5;
        let disc = ((i % 11) as f64) * 0.01;
        let tax = ((i % 9) as f64) * 0.01;
        let has_null = i % 5 == 0;
        let nv = ((i % 200) as f64) * 0.25;
        let cat = format!("cat_{:02}", i % 23);

        exp_sum_price += price;
        exp_sum_mul += price * disc;
        exp_sum_disc_price += price * (1.0 - disc);
        exp_sum_charge += price * (1.0 - disc) * (1.0 + tax);
        if !has_null {
            exp_null_cnt += 1;
            exp_null_sum += nv;
        }
        if (35_000..45_000).contains(&i) && (0.03..=0.07).contains(&disc) {
            exp_filt_cnt += 1;
            exp_filt_mul += price * disc;
            exp_filt_disc_price += price * (1.0 - disc);
            exp_filt_charge += price * (1.0 - disc) * (1.0 + tax);
            if !has_null {
                exp_filt_null_cnt += 1;
                exp_filt_null_sum += nv;
            }
        }
        if has_null {
            let _ = writeln!(
                nd,
                "{{\"id\":{i},\"big_id\":{big_id},\"price\":{price:.2},\"disc\":{disc:.2},\"tax\":{tax:.2},\"nullable_val\":null,\"cat\":\"{cat}\"}}"
            );
        } else {
            let _ = writeln!(
                nd,
                "{{\"id\":{i},\"big_id\":{big_id},\"price\":{price:.2},\"disc\":{disc:.2},\"tax\":{tax:.2},\"nullable_val\":{nv:.2},\"cat\":\"{cat}\"}}"
            );
        }
    }
    store
        .insert_json_each_row_columnar("metrics_v112", nd.as_bytes())
        .unwrap();
    store.compact_table("metrics_v112").unwrap();

    // 4A. O(1) unfiltered MIN/MAX/COUNT(*)/COUNT(col) including exact i64 > 2^53 & i64::MIN!
    let o1_minmax = store
        .aggregate_columnar_fast_multi_topk(
            "metrics_v112",
            false,
            &[],
            &[],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::CountCol("nullable_val".into()),
                CustomFastAgg::MinCol("big_id".into()),
                CustomFastAgg::MaxCol("big_id".into()),
                CustomFastAgg::MinCol("cat".into()),
                CustomFastAgg::MaxCol("cat".into()),
            ],
            None,
        )
        .unwrap()
        .expect("O(1) zone-map agg");
    let v = &o1_minmax[0].1;
    assert_eq!(v[0], JsonValue::Int(n as i64));
    assert_eq!(v[1], JsonValue::Int(exp_null_cnt));
    assert_eq!(v[2], JsonValue::Int(i64::MIN), "exact i64::MIN preserved");
    assert_eq!(
        v[3],
        JsonValue::Int(big_base + (n as i64 - 1)),
        "exact i64 > 2^53 preserved without f64 precision loss"
    );
    assert_eq!(v[4].as_str(), Some("cat_00"));
    assert_eq!(v[5].as_str(), Some("cat_22"));

    // 4B. O(1) unfiltered single-segment COUNT(DISTINCT DictStrFdbp) from dict.len()!
    let o1_dist = store
        .aggregate_columnar_fast_multi_topk(
            "metrics_v112",
            false,
            &[],
            &[],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::CountDistinctCol("cat".into()),
            ],
            None,
        )
        .unwrap()
        .expect("O(1) dict count distinct");
    assert_eq!(o1_dist[0].1[0], JsonValue::Int(n as i64));
    assert_eq!(o1_dist[0].1[1], JsonValue::Int(23));

    // 4C. Vectorized 128-row L1 arithmetic agg kernels (unfiltered + NULLs)!
    let expr_mul = CtAggExpr::Mul(
        Box::new(CtAggExpr::Col("price".into())),
        Box::new(CtAggExpr::Col("disc".into())),
    );
    let expr_disc_price = CtAggExpr::Mul(
        Box::new(CtAggExpr::Col("price".into())),
        Box::new(CtAggExpr::Sub(
            Box::new(CtAggExpr::Const(1.0)),
            Box::new(CtAggExpr::Col("disc".into())),
        )),
    );
    let expr_charge = CtAggExpr::Mul(
        Box::new(expr_disc_price.clone()),
        Box::new(CtAggExpr::Add(
            Box::new(CtAggExpr::Const(1.0)),
            Box::new(CtAggExpr::Col("tax".into())),
        )),
    );
    let arith_aggs = vec![
        CustomFastAgg::CountStar,
        CustomFastAgg::CountCol("nullable_val".into()),
        CustomFastAgg::SumCol("price".into()),
        CustomFastAgg::AvgCol("nullable_val".into()),
        CustomFastAgg::SumExpr(expr_mul.clone()),
        CustomFastAgg::SumExpr(expr_disc_price.clone()),
        CustomFastAgg::SumExpr(expr_charge.clone()),
    ];

    let full_arith = store
        .aggregate_columnar_fast_multi_topk("metrics_v112", false, &[], &[], &arith_aggs, None)
        .unwrap()
        .expect("vectorized unfiltered arith agg");
    let fv = &full_arith[0].1;
    assert_eq!(json_as_i64(&fv[0]), n as i64);
    assert_eq!(json_as_i64(&fv[1]), exp_null_cnt);
    assert_f64_close(json_as_f64(&fv[2]), exp_sum_price, "unfiltered sum price");
    assert_f64_close(
        json_as_f64(&fv[3]),
        exp_null_sum / (exp_null_cnt as f64),
        "unfiltered avg nullable",
    );
    assert_f64_close(json_as_f64(&fv[4]), exp_sum_mul, "unfiltered sum(price*disc)");
    assert_f64_close(
        json_as_f64(&fv[5]),
        exp_sum_disc_price,
        "unfiltered sum(price*(1-disc))",
    );
    assert_f64_close(
        json_as_f64(&fv[6]),
        exp_sum_charge,
        "unfiltered sum(price*(1-disc)*(1+tax))",
    );

    // 4D. 2-Phase Late Materialization: selective filter touching ONLY tile 1 (35_000..45_000)!
    let filt_arith = store
        .aggregate_columnar_fast_multi_topk(
            "metrics_v112",
            false,
            &[
                CtColPred::GteNum("id".into(), 35_000.0),
                CtColPred::LtNum("id".into(), 45_000.0),
                CtColPred::GteNum("disc".into(), 0.03),
                CtColPred::LteNum("disc".into(), 0.07),
            ],
            &[],
            &arith_aggs,
            None,
        )
        .unwrap()
        .expect("filtered 2-phase arith agg");
    let sfv = &filt_arith[0].1;
    assert_eq!(json_as_i64(&sfv[0]), exp_filt_cnt);
    assert_eq!(json_as_i64(&sfv[1]), exp_filt_null_cnt);
    assert_f64_close(
        json_as_f64(&sfv[3]),
        exp_filt_null_sum / (exp_filt_null_cnt as f64),
        "filtered avg nullable",
    );
    assert_f64_close(json_as_f64(&sfv[4]), exp_filt_mul, "filtered sum(price*disc)");
    assert_f64_close(
        json_as_f64(&sfv[5]),
        exp_filt_disc_price,
        "filtered sum(price*(1-disc))",
    );
    assert_f64_close(
        json_as_f64(&sfv[6]),
        exp_filt_charge,
        "filtered sum(price*(1-disc)*(1+tax))",
    );

    // 4E. 2-Phase Late Materialization 0-hit short-circuit!
    let zero_hit = store
        .aggregate_columnar_fast_multi_topk(
            "metrics_v112",
            false,
            &[
                CtColPred::GteNum("id".into(), 10_000.0),
                CtColPred::LtNum("id".into(), 20_000.0),
                CtColPred::EqStr("cat".into(), "cat_DOES_NOT_EXIST".into()),
            ],
            &[],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::SumCol("price".into()),
                CustomFastAgg::MinCol("price".into()),
            ],
            None,
        )
        .unwrap()
        .expect("0-hit short-circuit agg");
    assert_eq!(zero_hit[0].1[0], JsonValue::Int(0));
    assert_eq!(zero_hit[0].1[1], JsonValue::Null);
    assert_eq!(zero_hit[0].1[2], JsonValue::Null);
}

// ── 5. Persistent ScopedWorkerPool Panic Safety, Nested Re-entrancy & Concurrency ──────────────

#[test]
fn test_05_scoped_worker_pool_panic_reentrancy_and_concurrency() {
    // 5A. Panic propagation + pool stays 100% healthy afterward.
    let pool = ScopedWorkerPool::new(4);
    assert_eq!(pool.worker_count(), 4);

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        pool.run_scoped(16, |idx| {
            if idx == 7 {
                panic!("intentional worker panic #{idx}");
            }
        });
    }));
    assert!(panicked.is_err(), "panic in worker task must propagate to caller");

    // Pool must still execute subsequent waves cleanly without hang or lost tasks!
    let acc = AtomicUsize::new(0);
    pool.run_scoped(64, |i| {
        acc.fetch_add(i + 1, Ordering::Relaxed);
    });
    assert_eq!(acc.load(Ordering::SeqCst), 64 * 65 / 2);

    // 5B. Nested `run_scoped` inside `run_scoped` (re-entrancy without deadlock).
    let nested_sum = AtomicUsize::new(0);
    run_scoped(12, |outer| {
        let inner = run_scoped_map(4, 10, |j| outer * 10 + j);
        nested_sum.fetch_add(inner.iter().sum::<usize>(), Ordering::Relaxed);
    });
    let expected_nested: usize = (0..120).sum();
    assert_eq!(nested_sum.load(Ordering::SeqCst), expected_nested);

    // 5C. High-concurrency multi-caller stress on global pool (10 OS threads x 25 waves).
    let handles: Vec<_> = (0..10usize)
        .map(|tid| {
            std::thread::spawn(move || {
                for wave in 0..25usize {
                    let n = 32 + (tid + wave) % 17;
                    let out = run_scoped_map(0, n, |i| (tid * 1_000 + wave * 50 + i) as u64);
                    let expected: u64 = (0..n).map(|i| (tid * 1_000 + wave * 50 + i) as u64).sum();
                    assert_eq!(out.into_iter().sum::<u64>(), expected);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("stress caller thread failed");
    }
}

// ── 6. CLOCK-LRU Block Cache: Warm Hits, Bounded Eviction, TDE Safety, NamedKey Bypass ─────────

#[test]
fn test_06_clock_lru_block_cache_tde_safety_eviction_and_invalidation() {
    let tmp = TempDir::new("clock_lru_cache");
    let master_key = derive_key_from_secret("v112-cache-tde-master");
    let named_key = derive_key_from_secret("v112-cache-named-secret");
    let kr = KeyRing::new(1, master_key);
    kr.register_named_key("sec_key", named_key).unwrap();

    let store = CustomTableStore::open_with_keyring(&tmp.0, Some(kr.clone())).unwrap();
    let schema = CustomTableSchema::new(
        "cache_tbl",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("amount", CustomColType::Float64),
            CustomColDef::new("note", CustomColType::String),
            CustomColDef::new("secret_col", CustomColType::String)
                .with_encryption(ColumnEncryption::NamedKey("sec_key".into())),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    store.create_table(schema, false).unwrap();

    let n = 10_000usize;
    let mut nd = String::with_capacity(n * 110);
    for i in 0..n {
        let _ = writeln!(
            nd,
            "{{\"id\":{i},\"amount\":{:.2},\"note\":\"note_payload_item_{i:06}_abcdef\",\"secret_col\":\"sec_val_{i:06}\"}}",
            (i as f64) * 1.5
        );
    }
    store
        .insert_json_each_row_columnar("cache_tbl", nd.as_bytes())
        .unwrap();
    store.compact_table("cache_tbl").unwrap();

    // 6A. NamedKey column MUST circumvention CLOCK-LRU cache completely (0 cache hits & 0 entries added)!
    let (h0, _, _, e0) = store.block_cache_stats();
    for _ in 0..3 {
        let r = store
            .aggregate_columnar_fast_multi_topk(
                "cache_tbl",
                false,
                &[CtColPred::Like {
                    col: "secret_col".into(),
                    pattern: "%sec_val_0001%".into(),
                    case_insensitive: false,
                    negated: false,
                }],
                &[],
                &[CustomFastAgg::CountStar],
                None,
            )
            .unwrap()
            .expect("named key query");
        assert_eq!(json_as_i64(&r[0].1[0]), 100);
    }
    let (h1, _, _, e1) = store.block_cache_stats();
    assert_eq!(h1, h0, "NamedKey column must never hit CLOCK-LRU cache");
    assert_eq!(e1, e0, "NamedKey column must never be inserted into CLOCK-LRU cache");

    // 6B. Normal/TDE columns warm CLOCK-LRU cache and hit on repeat scans.
    for _ in 0..3 {
        let r = store
            .aggregate_columnar_fast_multi_topk(
                "cache_tbl",
                false,
                &[CtColPred::GteNum("id".into(), 500.0)],
                &[],
                &[CustomFastAgg::SumCol("amount".into())],
                None,
            )
            .unwrap()
            .expect("warm query");
        assert!(json_as_f64(&r[0].1[0]) > 0.0);
    }
    let (hits_warm, _misses_warm, used_warm, entries_warm) = store.block_cache_stats();
    assert!(hits_warm > 0, "expected warm CLOCK-LRU cache hits");
    assert!(entries_warm > 0 && used_warm > 0, "expected cached entries");

    // 6C. TDE fail-closed enforcement: clearing KeyRing invalidates cache AND rejects reads!
    store.set_key_ring(None);
    let (_, _, _, entries_after_kr) = store.block_cache_stats();
    assert_eq!(entries_after_kr, 0, "set_key_ring must invalidate block cache");
    let denied = store.aggregate_columnar_fast_multi_topk(
        "cache_tbl",
        false,
        &[CtColPred::GteNum("id".into(), 500.0)],
        &[],
        &[CustomFastAgg::SumCol("amount".into())],
        None,
    );
    assert!(denied.is_err(), "query without KeyRing on TDE store MUST fail closed");

    // Wrong master key also fails closed even for O(1) metadata aggregates!
    store.set_key_ring(Some(KeyRing::new(1, derive_key_from_secret("wrong-cache-key"))));
    let wrong_o1 = store.aggregate_columnar_fast_multi_topk(
        "cache_tbl",
        false,
        &[],
        &[],
        &[CustomFastAgg::CountStar, CustomFastAgg::MinCol("id".into())],
        None,
    );
    assert!(wrong_o1.is_err(), "wrong master key must fail closed on O(1) path");

    // Restore valid KeyRing and test bounded eviction capacity!
    store.set_key_ring(Some(kr.clone()));
    let tiny_cap = 32 * 1024;
    store.set_block_cache_capacity_bytes(tiny_cap);
    let _ = store
        .aggregate_columnar_fast_multi_topk(
            "cache_tbl",
            false,
            &[CtColPred::Like {
                col: "note".into(),
                pattern: "%note_payload%".into(),
                case_insensitive: false,
                negated: false,
            }],
            &[],
            &[CustomFastAgg::CountStar, CustomFastAgg::SumCol("amount".into())],
            None,
        )
        .unwrap();
    let (_, _, used_capped, _) = store.block_cache_stats();
    assert!(
        used_capped <= tiny_cap,
        "CLOCK-LRU used_bytes ({used_capped}) exceeded capacity ({tiny_cap})"
    );

    // 6D. Cache invalidation on update_where, delete_where, truncate_table, drop_table!
    store.set_block_cache_capacity_bytes(16 * 1024 * 1024);
    let _ = store
        .aggregate_columnar_fast_multi_topk(
            "cache_tbl",
            false,
            &[CtColPred::GteNum("id".into(), 0.0)],
            &[],
            &[CustomFastAgg::SumCol("amount".into())],
            None,
        )
        .unwrap();
    assert!(store.block_cache_stats().3 > 0);

    let updated = store
        .update_where(
            "cache_tbl",
            |row| row.get("id").and_then(JsonValue::as_i64) == Some(1),
            |row| {
                row.insert("amount".into(), JsonValue::Float(999_999.0));
                Ok(())
            },
            None,
            true,
            None,
        )
        .unwrap();
    assert_eq!(updated, 1);
    assert_eq!(store.block_cache_stats().3, 0, "update_where must invalidate cache");

    // Re-warm then delete_where!
    let _ = store
        .aggregate_columnar_fast_multi_topk(
            "cache_tbl",
            false,
            &[CtColPred::GteNum("id".into(), 0.0)],
            &[],
            &[CustomFastAgg::SumCol("amount".into())],
            None,
        )
        .unwrap();
    let deleted = store
        .delete_where("cache_tbl", |row| {
            row.get("id").and_then(JsonValue::as_i64).is_some_and(|v| v < 10)
        })
        .unwrap();
    assert_eq!(deleted, 10);
    assert_eq!(store.block_cache_stats().3, 0, "delete_where must invalidate cache");

    let cnt_after_del = store
        .aggregate_columnar_fast_multi_topk(
            "cache_tbl",
            false,
            &[],
            &[],
            &[CustomFastAgg::CountStar],
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(json_as_i64(&cnt_after_del[0].1[0]), (n - 10) as i64);

    store.truncate_table("cache_tbl", false, None, true, None).unwrap();
    assert_eq!(store.block_cache_stats().3, 0, "truncate_table must invalidate cache");
    assert_eq!(store.scan_rows("cache_tbl", false).unwrap().len(), 0);

    assert!(store.drop_table("cache_tbl").unwrap());
    assert_eq!(store.block_cache_stats().3, 0, "drop_table must invalidate cache");
}

// ── 7. Streaming Join Probe API + Remote Object-Store Lazy Range-GET Mounting ─────────────────

#[test]
fn test_07_streaming_join_probe_and_remote_object_store_lazy_range_get_fagi_p01() {
    let tmp = TempDir::new("remote_fagi_p01");
    let writer = CustomTableStore::open(&tmp.0).unwrap();

    // Wide 10-column table (35,000 rows in segment + 500 rows in memtable) so selective 2-column
    // remote queries demonstrably fetch far fewer bytes than the full `.ctseg` file!
    let schema = CustomTableSchema::new(
        "wide_facts",
        vec![
            CustomColDef::new("k", CustomColType::Int64),
            CustomColDef::new("dim_id", CustomColType::Int64),
            CustomColDef::new("amount", CustomColType::Float64),
            CustomColDef::new("active", CustomColType::Bool),
            CustomColDef::new(
                "region",
                CustomColType::LowCardinality(Box::new(CustomColType::String)),
            ),
            CustomColDef::new("wide_text_1", CustomColType::String),
            CustomColDef::new("wide_text_2", CustomColType::String),
            CustomColDef::new("wide_text_3", CustomColType::String),
            CustomColDef::new("wide_text_4", CustomColType::String),
            CustomColDef::new("wide_text_5", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["k".into()],
    );
    writer.create_table(schema, false).unwrap();

    let n_seg = 35_000usize;
    let mut nd = String::with_capacity(n_seg * 360);
    for i in 0..n_seg {
        let dim_id = (i % 100) as i64;
        let amount = ((i % 500) as f64) * 0.5 + 1.0;
        let active = i % 3 != 0;
        let region = format!("r_{:02}", i % 10);
        // High-entropy wide strings so the 5 untouched columns dominate `.ctseg` file size.
        let h1 = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let h2 = h1.rotate_left(17).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let h3 = h2.rotate_left(23).wrapping_mul(0x94D0_49BB_1331_11EB);
        let _ = writeln!(
            nd,
            "{{\"k\":{i},\"dim_id\":{dim_id},\"amount\":{amount:.2},\"active\":{active},\"region\":\"{region}\",\
              \"wide_text_1\":\"w1_{h1:016x}_{h2:016x}_{i:06}\",\
              \"wide_text_2\":\"w2_{h2:016x}_{h3:016x}_{i:06}\",\
              \"wide_text_3\":\"w3_{h3:016x}_{h1:016x}_{i:06}\",\
              \"wide_text_4\":\"w4_{h1:016x}_{h3:016x}_{i:06}\",\
              \"wide_text_5\":\"w5_{h2:016x}_{h1:016x}_{i:06}\"}}"
        );
    }
    writer
        .insert_json_each_row_columnar("wide_facts", nd.as_bytes())
        .unwrap();
    writer.flush_table("wide_facts").unwrap();

    // Add 200 live rows into memtable to test `scan_segment_tiles_for_join` across BOTH segments & memtable!
    let mut mem_rows = Vec::with_capacity(200);
    for j in 0..200usize {
        let i = n_seg + j;
        let mut r: CustomRow = BTreeMap::new();
        r.insert("k".into(), JsonValue::Int(i as i64));
        r.insert("dim_id".into(), JsonValue::Int((i % 100) as i64));
        r.insert("amount".into(), JsonValue::Float(((i % 500) as f64) * 0.5 + 1.0));
        r.insert("active".into(), JsonValue::Bool(!i.is_multiple_of(3)));
        r.insert("region".into(), JsonValue::String(format!("r_{:02}", i % 10)));
        r.insert("wide_text_1".into(), JsonValue::String(format!("mem_w1_{i}")));
        r.insert("wide_text_2".into(), JsonValue::String(format!("mem_w2_{i}")));
        r.insert("wide_text_3".into(), JsonValue::String(format!("mem_w3_{i}")));
        r.insert("wide_text_4".into(), JsonValue::String(format!("mem_w4_{i}")));
        r.insert("wide_text_5".into(), JsonValue::String(format!("mem_w5_{i}")));
        mem_rows.push(r);
    }
    writer.insert_rows("wide_facts", mem_rows).unwrap();

    // 7A. Streaming `scan_segment_tiles_for_join` probe parity (segments + memtable + filter)!
    let dim_filter: HashSet<i64> = [3, 17, 42, 88].into_iter().collect();
    let probe_agg: Mutex<(u64, f64, HashMap<String, u64>)> =
        Mutex::new((0, 0.0, HashMap::new()));
    let streamed = writer
        .scan_segment_tiles_for_join(
            "wide_facts",
            false,
            &[CtColPred::GteNum("k".into(), 5_000.0)],
            &["dim_id", "amount", "active", "region", "wide_text_1"],
            |batch: CtJoinTileBatch<'_>| {
                let mut local_cnt = 0u64;
                let mut local_sum = 0.0f64;
                let mut local_regs: HashMap<String, u64> = HashMap::new();
                for r in 0..batch.row_count {
                    if batch.cols[2].bool_at(r) != Some(true) {
                        continue;
                    }
                    let Some(did) = batch.cols[0].i64_at(r) else {
                        continue;
                    };
                    if !dim_filter.contains(&did) {
                        continue;
                    }
                    let amt = batch.cols[1].f64_at(r).unwrap_or(0.0);
                    let reg = std::str::from_utf8(batch.cols[3].bytes_at(r).unwrap()).unwrap();
                    assert!(batch.cols[4].bytes_at(r).is_some());
                    local_cnt += 1;
                    local_sum += amt;
                    *local_regs.entry(reg.to_string()).or_insert(0) += 1;
                }
                let mut g = probe_agg.lock().unwrap();
                g.0 += local_cnt;
                g.1 += local_sum;
                for (k, v) in local_regs {
                    *g.2.entry(k).or_insert(0) += v;
                }
                Ok(())
            },
        )
        .unwrap();
    assert!(streamed, "expected streaming join probe to execute directly");

    let mut exp_cnt = 0u64;
    let mut exp_sum = 0.0f64;
    let mut exp_regs: HashMap<String, u64> = HashMap::new();
    for i in 5_000..(n_seg + 200) {
        if i % 3 != 0 && dim_filter.contains(&((i % 100) as i64)) {
            exp_cnt += 1;
            exp_sum += ((i % 500) as f64) * 0.5 + 1.0;
            *exp_regs.entry(format!("r_{:02}", i % 10)).or_insert(0) += 1;
        }
    }
    let (got_cnt, got_sum, got_regs) = probe_agg.into_inner().unwrap();
    assert_eq!(got_cnt, exp_cnt);
    assert_f64_close(got_sum, exp_sum, "streaming join probe sum");
    assert_eq!(got_regs, exp_regs);

    // 7B. Publish to ObjectStore -> Zero-Local-Disk Mount -> Lazy Selective Range-GET!
    let obj_store = Arc::new(CountingObjectStore::new());
    let manifest_key_e1 = writer
        .publish_to_object_store(obj_store.as_ref(), "fagi/tenant1", 1)
        .expect("publish epoch 1");
    assert!(
        manifest_key_e1.contains("custom_tables/manifest_e0000000000000001_")
            && manifest_key_e1.ends_with(".json"),
        "unexpected manifest key: {manifest_key_e1}"
    );

    let ctseg_keys: Vec<String> = obj_store
        .list("fagi/tenant1/custom_tables/wide_facts/")
        .unwrap()
        .into_iter()
        .filter(|k| k.ends_with(".ctseg"))
        .collect();
    assert!(!ctseg_keys.is_empty());
    let full_ctseg_bytes: u64 = ctseg_keys
        .iter()
        .map(|k| obj_store.head_size(k).unwrap().unwrap())
        .sum();
    assert!(full_ctseg_bytes > 500_000, "expected substantial wide .ctseg size ({full_ctseg_bytes})");

    // Mount lazily from object store (reads ONLY manifest + headers/dirs/footers).
    let mounted = CustomTableStore::mount_from_object_store(
        obj_store.clone(),
        "fagi/tenant1",
        None,
    )
    .expect("mount remote CustomTableStore");
    assert_eq!(mounted.mounted_epoch(), 1);

    // Reset counters AFTER mount, then execute a selective 2-column query (`k`, `amount`)!
    obj_store.reset_read_counters();
    let remote_res = mounted
        .aggregate_columnar_fast_multi_topk(
            "wide_facts",
            false,
            &[
                CtColPred::GteNum("k".into(), 10_000.0),
                CtColPred::LtNum("k".into(), 25_000.0),
            ],
            &[],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::SumCol("amount".into()),
            ],
            None,
        )
        .unwrap()
        .expect("remote lazy Range-GET agg");
    let local_res = writer
        .aggregate_columnar_fast_multi_topk(
            "wide_facts",
            false,
            &[
                CtColPred::GteNum("k".into(), 10_000.0),
                CtColPred::LtNum("k".into(), 25_000.0),
            ],
            &[],
            &[
                CustomFastAgg::CountStar,
                CustomFastAgg::SumCol("amount".into()),
            ],
            None,
        )
        .unwrap()
        .expect("local agg parity");
    assert_eq!(json_as_i64(&remote_res[0].1[0]), json_as_i64(&local_res[0].1[0]));
    assert_f64_close(
        json_as_f64(&remote_res[0].1[1]),
        json_as_f64(&local_res[0].1[1]),
        "remote vs local sum parity",
    );

    let (get_calls, get_bytes, range_calls, range_bytes, _heads) = obj_store.stats();
    assert_eq!(
        get_calls, 0,
        "lazy remote .ctseg query MUST NEVER call full-object get() (got {get_calls}, {get_bytes}B)"
    );
    assert!(range_calls > 0, "expected lazy Range-GET calls");
    assert!(
        range_bytes < full_ctseg_bytes / 2,
        "selective 2-column remote query read {range_bytes} B vs full .ctseg {full_ctseg_bytes} B — expected <50%!"
    );

    // 7C. Incremental `refresh_from_object_store` picks up Epoch 2 segments & invalidates cache!
    let mut nd2 = String::with_capacity(5_000 * 180);
    for j in 0..5_000usize {
        let i = n_seg + 200 + j;
        let _ = writeln!(
            nd2,
            "{{\"k\":{i},\"dim_id\":{},\"amount\":10.0,\"active\":true,\"region\":\"r_01\",\
              \"wide_text_1\":\"e2_a_{i}\",\"wide_text_2\":\"e2_b_{i}\",\"wide_text_3\":\"e2_c_{i}\",\
              \"wide_text_4\":\"e2_d_{i}\",\"wide_text_5\":\"e2_e_{i}\"}}",
            i % 100
        );
    }
    writer
        .insert_json_each_row_columnar("wide_facts", nd2.as_bytes())
        .unwrap();
    writer
        .publish_to_object_store(obj_store.as_ref(), "fagi/tenant1", 2)
        .expect("publish epoch 2");

    let refreshed_epoch = mounted
        .refresh_from_object_store(obj_store.clone(), "fagi/tenant1", None)
        .expect("refresh epoch 2");
    assert_eq!(refreshed_epoch, 2);
    assert_eq!(mounted.mounted_epoch(), 2);

    let cnt_e2 = mounted
        .aggregate_columnar_fast_multi_topk(
            "wide_facts",
            false,
            &[],
            &[],
            &[CustomFastAgg::CountStar],
            None,
        )
        .unwrap()
        .expect("epoch 2 count");
    assert_eq!(json_as_i64(&cnt_e2[0].1[0]), (n_seg + 200 + 5_000) as i64);

    // 7D. Whole-DB TDE Remote Publish -> Mount (zero plaintext in ObjectStore + fail-closed)!
    let tmp_rtde = TempDir::new("remote_fagi_tde");
    let tde_kr = KeyRing::new(1, derive_key_from_secret("remote-fagi-tde-master"));
    let wrong_kr = KeyRing::new(1, derive_key_from_secret("remote-fagi-tde-wrong"));
    let tde_writer = CustomTableStore::open_with_keyring(&tmp_rtde.0, Some(tde_kr.clone())).unwrap();
    tde_writer
        .create_table(
            CustomTableSchema::new(
                "secret_remote",
                vec![
                    CustomColDef::new("id", CustomColType::Int64),
                    CustomColDef::new("msg", CustomColType::String),
                ],
                CustomTableEngine::MergeTree,
                vec!["id".into()],
            ),
            false,
        )
        .unwrap();
    let remote_canary = "CANARY_REMOTE_FAGI_OBJECTSTORE_774411";
    let mut r_nd = String::new();
    for i in 0..500usize {
        let msg = if i == 42 {
            format!("secret_{remote_canary}")
        } else {
            format!("opaque_msg_{i:04}")
        };
        let _ = writeln!(r_nd, "{{\"id\":{i},\"msg\":\"{msg}\"}}");
    }
    tde_writer
        .insert_json_each_row_columnar("secret_remote", r_nd.as_bytes())
        .unwrap();

    let tde_obj = Arc::new(CountingObjectStore::new());
    tde_writer
        .publish_to_object_store(tde_obj.as_ref(), "fagi/tde", 1)
        .expect("publish TDE epoch 1");

    // Verify zero plaintext canary bytes anywhere in the ObjectStore!
    for key in tde_obj.list("fagi/tde").unwrap() {
        let bytes = tde_obj.inner.get(&key).unwrap();
        assert!(
            !contains_subslice(&bytes, remote_canary.as_bytes()),
            "TDE remote object '{key}' leaked plaintext canary!"
        );
    }

    // Mounting without KeyRing or with wrong KeyRing MUST fail closed!
    assert!(
        CustomTableStore::mount_from_object_store(tde_obj.clone(), "fagi/tde", None).is_err(),
        "mounting encrypted remote manifest without KeyRing must fail closed"
    );
    assert!(
        CustomTableStore::mount_from_object_store_with_keyring(
            tde_obj.clone(),
            "fagi/tde",
            None,
            Some(wrong_kr),
        )
        .is_err(),
        "mounting encrypted remote store with wrong KeyRing must fail closed"
    );

    // Mounting with valid KeyRing succeeds with 100% exact parity!
    let tde_mounted = CustomTableStore::mount_from_object_store_with_keyring(
        tde_obj.clone(),
        "fagi/tde",
        None,
        Some(tde_kr),
    )
    .expect("mount TDE remote store");
    tde_obj.reset_read_counters();
    let hit = tde_mounted
        .aggregate_columnar_fast_multi_topk(
            "secret_remote",
            false,
            &[CtColPred::Like {
                col: "msg".into(),
                pattern: format!("%{remote_canary}%"),
                case_insensitive: false,
                negated: false,
            }],
            &[],
            &[CustomFastAgg::CountStar],
            None,
        )
        .unwrap()
        .expect("TDE remote query");
    assert_eq!(json_as_i64(&hit[0].1[0]), 1);
    assert_eq!(tde_obj.stats().0, 0, "TDE remote query must use lazy Range-GET, not get()");
}
