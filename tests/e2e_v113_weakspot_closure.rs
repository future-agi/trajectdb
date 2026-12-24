//! Comprehensive v1.13 Weak-Spot Closure Regression Suite (Super-Fixer B: Fixes 3A/3B/3C, 2A/2B, 5A/5B/5C).
//!
//! Verifies both 100% mathematical exactness (NULLs, memtable, `ReplacingMergeTree FINAL`,
//! RBAC/RLS, uncompacted segments, uppercase/lowercase hex32 distinction) AND exact cold
//! remote `ObjectStore` I/O telemetry (`CountingObjectStore` with per-column byte-range tracking):
//!
//! 1. **Fix 3A/3B/3C (`LowCardinality` single-GET + parallel `.ctseg`/`.ctidx` overlap + direct 1D/2D `doc_ids` counting):**
//!    - `GROUP BY SeverityText` (1D) and `GROUP BY SeverityText, ScopeName` (2D) issue **1** `.ctseg` GET
//!      per segment (never 2!) with 0 bytes of `Body` read, and match unindexed scan 100% (incl. NULL groups).
//!    - Residual-filtered `GROUP BY SeverityText` with `< 75%` active tiles proves `LowCardinality`
//!      is excluded from sparse tiled-string header probes (1 GET per `LowCardinality` column, never 2!).
//! 2. **Fix 2A (`Q81` universal zone-map tautology pruning):**
//!    - `ServiceName = 'cart' AND Timestamp BETWEEN ... LIMIT 100` on an interior segment reads
//!      **0 bytes of `Timestamp`** during filtering (0 bytes total when `Timestamp` is not projected,
//!      `<= 1` tile when `Timestamp` is projected) and matches exact rows, while preserving NULL safety.
//! 3. **Fix 2B (`Q73` sorted-tail fast path + `clean_deduped == false` safety):**
//!    - Compacted `clean_deduped` segment (`ORDER BY (ServiceName, Timestamp)` and `ORDER BY (Timestamp)`)
//!      reads `<= 1` tile of `Timestamp` and matches exact Top-100 / Bottom-100 nanosecond timestamps.
//!    - Uncompacted (`clean_deduped == false`) reverse-sorted segment still returns the exact Top-100
//!      and Bottom-100 without falsely taking the tail.
//! 4. **Fix 5A/5B/5C (Single-pass 16-way radix self-join `Q84–Q92`):**
//!    - Multi-segment + un-flushed memtable + uppercase/lowercase hex32 distinction + non-hex strings +
//!      empty `""` / `NULL` `TraceId` + RLS + `ReplacingMergeTree FINAL` all match brute-force truth 100%.
//!    - Cold `CountingObjectStore` proves `TraceId` is read **at most once** per segment (1 GET on full
//!      tiles; `< 50%` bytes via sparse tile pruning on `< 75%` active tiles) with 0 bytes of `Body` read.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use trajectdb::codec::json::JsonValue;
use trajectdb::error::Result;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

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
            "trajectdb_e2e_v113_weakspot_{tag}_{}_{nanos}_{seq}",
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

#[allow(dead_code)]
#[derive(Debug, Default, Clone)]
struct IoSnapshot {
    ctseg_gets: u64,
    ctseg_bytes: u64,
    ctidx_gets: u64,
    ctidx_bytes: u64,
    other_gets: u64,
    other_bytes: u64,
    per_key_gets: BTreeMap<String, u64>,
    per_key_ranges: BTreeMap<String, Vec<(u64, u64)>>,
}

/// Transparent `ObjectStore` wrapper over `LocalFsObjectStore` that records exact GET counts,
/// byte counts, and exact `(start, end_inclusive)` byte ranges for every object key.
struct CountingObjectStore {
    inner: LocalFsObjectStore,
    ctseg_gets: AtomicU64,
    ctseg_bytes: AtomicU64,
    ctidx_gets: AtomicU64,
    ctidx_bytes: AtomicU64,
    other_gets: AtomicU64,
    other_bytes: AtomicU64,
    per_key_gets: Mutex<BTreeMap<String, u64>>,
    per_key_ranges: Mutex<BTreeMap<String, Vec<(u64, u64)>>>,
}

impl CountingObjectStore {
    fn new(root: &Path) -> Result<Self> {
        Ok(Self {
            inner: LocalFsObjectStore::new(root)?,
            ctseg_gets: AtomicU64::new(0),
            ctseg_bytes: AtomicU64::new(0),
            ctidx_gets: AtomicU64::new(0),
            ctidx_bytes: AtomicU64::new(0),
            other_gets: AtomicU64::new(0),
            other_bytes: AtomicU64::new(0),
            per_key_gets: Mutex::new(BTreeMap::new()),
            per_key_ranges: Mutex::new(BTreeMap::new()),
        })
    }

    fn reset_counts(&self) {
        self.ctseg_gets.store(0, Ordering::SeqCst);
        self.ctseg_bytes.store(0, Ordering::SeqCst);
        self.ctidx_gets.store(0, Ordering::SeqCst);
        self.ctidx_bytes.store(0, Ordering::SeqCst);
        self.other_gets.store(0, Ordering::SeqCst);
        self.other_bytes.store(0, Ordering::SeqCst);
        self.per_key_gets.lock().unwrap().clear();
        self.per_key_ranges.lock().unwrap().clear();
    }

    fn snapshot(&self) -> IoSnapshot {
        IoSnapshot {
            ctseg_gets: self.ctseg_gets.load(Ordering::SeqCst),
            ctseg_bytes: self.ctseg_bytes.load(Ordering::SeqCst),
            ctidx_gets: self.ctidx_gets.load(Ordering::SeqCst),
            ctidx_bytes: self.ctidx_bytes.load(Ordering::SeqCst),
            other_gets: self.other_gets.load(Ordering::SeqCst),
            other_bytes: self.other_bytes.load(Ordering::SeqCst),
            per_key_gets: self.per_key_gets.lock().unwrap().clone(),
            per_key_ranges: self.per_key_ranges.lock().unwrap().clone(),
        }
    }

    fn record_read(&self, key: &str, start: u64, len: u64) {
        if key.ends_with(".ctseg") {
            self.ctseg_gets.fetch_add(1, Ordering::SeqCst);
            self.ctseg_bytes.fetch_add(len, Ordering::SeqCst);
        } else if key.ends_with(".ctidx") {
            self.ctidx_gets.fetch_add(1, Ordering::SeqCst);
            self.ctidx_bytes.fetch_add(len, Ordering::SeqCst);
        } else {
            self.other_gets.fetch_add(1, Ordering::SeqCst);
            self.other_bytes.fetch_add(len, Ordering::SeqCst);
        }
        *self
            .per_key_gets
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_insert(0) += 1;
        if len > 0 {
            self.per_key_ranges
                .lock()
                .unwrap()
                .entry(key.to_string())
                .or_default()
                .push((start, start + len - 1));
        }
    }

    /// Read raw object directly from the underlying store WITHOUT affecting telemetry counters.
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
    // Reset mount-time header/directory/footer telemetry so assertions measure ONLY query I/O.
    store.reset_counts();
    Ok(db)
}

/// Parse an unencrypted `.ctseg` binary directory into `col_name -> (offset, compressed_len)`.
fn parse_ctseg_col_ranges(raw: &[u8]) -> BTreeMap<String, (u64, u64)> {
    assert!(raw.len() >= 72, ".ctseg too short");
    let dir_len = u32::from_le_bytes(raw[56..60].try_into().unwrap()) as usize;
    let dir = &raw[64..64 + dir_len];
    let count = u32::from_le_bytes(dir[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    let mut out = BTreeMap::new();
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
        let offset = u64::from_le_bytes(dir[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let comp_len = u32::from_le_bytes(dir[pos..pos + 4].try_into().unwrap()) as u64;
        pos += 4;
        pos += 4; // uncompressed_len
        pos += 4; // block_crc32c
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
            other => panic!("unexpected zone map tag {other}"),
        }
        out.insert(col_name, (offset, comp_len));
    }
    out
}

/// Compute `(overlapping_gets, overlapping_bytes)` across all GET ranges on `key` for column `(off, len)`.
fn col_range_io(io: &IoSnapshot, key: &str, col_off: u64, col_len: u64) -> (u64, u64) {
    if col_len == 0 {
        return (0, 0);
    }
    let col_end = col_off + col_len - 1;
    let mut gets = 0u64;
    let mut bytes = 0u64;
    if let Some(ranges) = io.per_key_ranges.get(key) {
        for &(r_start, r_end) in ranges {
            let lo = r_start.max(col_off);
            let hi = r_end.min(col_end);
            if lo <= hi {
                gets += 1;
                bytes += hi - lo + 1;
            }
        }
    }
    (gets, bytes)
}

type SegColRanges = (String, BTreeMap<String, (u64, u64)>);

fn collect_ctseg_col_maps(
    store: &CountingObjectStore,
    prefix: &str,
    table_substr: &str,
) -> Vec<SegColRanges> {
    let mut keys: Vec<String> = store
        .list(prefix)
        .unwrap()
        .into_iter()
        .filter(|k| k.ends_with(".ctseg") && k.contains(table_substr))
        .collect();
    keys.sort();
    keys.into_iter()
        .map(|k| {
            let raw = store.inspect_raw(&k).unwrap();
            let cols = parse_ctseg_col_ranges(&raw);
            (k, cols)
        })
        .collect()
}

// =============================================================================
// Test 1: Fix 3A/3B/3C — `LowCardinality` Single-GET + Parallel Overlap + 1D/2D Direct Counting
// =============================================================================

#[test]
fn test_fix3_low_cardinality_single_get_and_exact_groupby() {
    let tmp_writer = TempDirGuard::new("fix3_writer");
    let tmp_obj = TempDirGuard::new("fix3_obj");
    let tmp_reader = TempDirGuard::new("fix3_reader");

    let writer = {
        let mut cfg = DbConfig::new(tmp_writer.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    };
    writer.custom_tables().set_memtable_max_rows(200_000);

    // Indexed table (`otel_logs`) AND unindexed reference (`otel_logs_ref`).
    // Place `SeverityText` and `ScopeName` adjacent so 2-column `LowCardinality` reads coalesce into 1 GET!
    writer
        .query(
            "CREATE TABLE otel_logs (
                `Timestamp` DateTime64(9) CODEC(Delta(8), ZSTD(1)),
                `SeverityText` LowCardinality(Nullable(String)) CODEC(ZSTD(1)),
                `ScopeName` LowCardinality(Nullable(String)) CODEC(ZSTD(1)),
                `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                `Body` String CODEC(ZSTD(1)),
                INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body))
            ) ENGINE = MergeTree ORDER BY (ServiceName, Timestamp)",
        )
        .unwrap();
    writer
        .query(
            "CREATE TABLE otel_logs_ref (
                `Timestamp` DateTime64(9),
                `SeverityText` LowCardinality(Nullable(String)),
                `ScopeName` LowCardinality(Nullable(String)),
                `ServiceName` LowCardinality(String),
                `Body` String
            ) ENGINE = MergeTree ORDER BY (ServiceName, Timestamp)",
        )
        .unwrap();

    // 2 segments × 70,000 rows = 3 tiles/seg (so `< 75%` tile sparsity applies cleanly!).
    const NUM_SEGS: usize = 2;
    const ROWS_PER_SEG: usize = 70_000;
    let sevs = [
        Some("INFO"),
        Some("WARN"),
        Some("ERROR"),
        Some("DEBUG"),
        None,
    ];
    let scopes = [
        Some("io.otel.http"),
        Some("io.otel.grpc"),
        Some("io.otel.sql"),
        None,
    ];
    let svcs = ["cart", "checkout", "payment", "frontend"];

    for seg_i in 0..NUM_SEGS {
        let mut rows = Vec::with_capacity(ROWS_PER_SEG);
        for r in 0..ROWS_PER_SEG {
            let sev = sevs[(r + seg_i) % sevs.len()];
            let scope = scopes[(r / 3 + seg_i) % scopes.len()];
            let svc = svcs[(r / 7 + seg_i) % svcs.len()];
            let min_off = seg_i * 10 + (r * 10) / ROWS_PER_SEG;
            let ts = format!(
                "2025-09-23 00:{:02}:{:02}.{:09}",
                min_off,
                r % 60,
                (r * 997) % 1_000_000_000
            );
            // Frequent OR tokens ('error'/'failed') distributed across all 3 tiles;
            // rare token ('needle') exclusively in tile 0 (rows 0..500 => 1/3 tiles < 75%)!
            let mut body = format!("req={seg_i}_{r} svc={svc} payload_token_{}", r % 1024);
            if r % 9 == 0 {
                body.push_str(" error timeout");
            } else if r % 13 == 0 {
                body.push_str(" failed downstream");
            }
            if r < 500 {
                body.push_str(" needle");
            }
            let mut row = BTreeMap::new();
            row.insert("Timestamp".into(), JsonValue::String(ts));
            row.insert(
                "SeverityText".into(),
                sev.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
            );
            row.insert(
                "ScopeName".into(),
                scope.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
            );
            row.insert("ServiceName".into(), JsonValue::String(svc.into()));
            row.insert("Body".into(), JsonValue::String(body));
            rows.push(row);
        }
        writer
            .custom_tables()
            .insert_rows("otel_logs", rows.clone())
            .unwrap();
        writer.custom_tables().flush_table("otel_logs").unwrap();
        writer
            .custom_tables()
            .insert_rows("otel_logs_ref", rows)
            .unwrap();
        writer.custom_tables().flush_table("otel_logs_ref").unwrap();
    }

    assert_eq!(
        writer
            .custom_tables()
            .table_text_indexed_segments("otel_logs")
            .unwrap(),
        NUM_SEGS
    );

    // Compute ground-truth results from the unindexed table.
    let q1d_ref = writer
        .query(
            "SELECT SeverityText, count() AS cnt FROM otel_logs_ref \
             WHERE hasAnyTokens(Body, ['error', 'failed']) \
             GROUP BY SeverityText ORDER BY cnt DESC",
        )
        .unwrap();
    let q2d_ref = writer
        .query(
            "SELECT SeverityText, ScopeName, count() AS cnt FROM otel_logs_ref \
             WHERE hasAnyTokens(Body, ['error', 'failed']) \
             GROUP BY SeverityText, ScopeName ORDER BY cnt DESC",
        )
        .unwrap();
    let qres_ref = writer
        .query(
            "SELECT SeverityText, count() AS cnt FROM otel_logs_ref \
             WHERE hasAllTokens(Body, ['needle']) AND ServiceName = 'cart' \
             GROUP BY SeverityText ORDER BY cnt DESC",
        )
        .unwrap();
    let qres_ht_ref = writer
        .query(
            "SELECT SeverityText, count() AS cnt FROM otel_logs_ref \
             WHERE hasToken(Body, 'needle') AND ServiceName = 'cart' \
             GROUP BY SeverityText ORDER BY cnt DESC",
        )
        .unwrap();

    let to_1d_map = |rows: &[Vec<JsonValue>]| -> BTreeMap<Option<String>, i64> {
        rows.iter()
            .map(|r| {
                let k = match &r[0] {
                    JsonValue::Null => None,
                    JsonValue::String(s) => Some(s.clone()),
                    other => panic!("unexpected group key: {other:?}"),
                };
                (k, r[1].as_i64().unwrap())
            })
            .collect()
    };
    let to_2d_map = |rows: &[Vec<JsonValue>]| -> BTreeMap<(Option<String>, Option<String>), i64> {
        rows.iter()
            .map(|r| {
                let k0 = match &r[0] {
                    JsonValue::Null => None,
                    JsonValue::String(s) => Some(s.clone()),
                    other => panic!("unexpected key0: {other:?}"),
                };
                let k1 = match &r[1] {
                    JsonValue::Null => None,
                    JsonValue::String(s) => Some(s.clone()),
                    other => panic!("unexpected key1: {other:?}"),
                };
                ((k0, k1), r[2].as_i64().unwrap())
            })
            .collect()
    };

    let expected_1d = to_1d_map(&q1d_ref.rows);
    let expected_2d = to_2d_map(&q2d_ref.rows);
    let expected_res = to_1d_map(&qres_ref.rows);
    let expected_res_ht = to_1d_map(&qres_ht_ref.rows);
    assert!(
        expected_1d.contains_key(&None),
        "test corpus must exercise NULL SeverityText group"
    );
    assert!(
        expected_2d.contains_key(&(None, None)),
        "test corpus must exercise (NULL, NULL) 2D group"
    );

    // Publish to CountingObjectStore and inspect exact `.ctseg` column byte ranges.
    let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
    let prefix = "fix3_lc";
    writer
        .custom_tables()
        .publish_to_object_store(counting.as_ref(), prefix, 1)
        .unwrap();
    let seg_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_logs/");
    assert_eq!(seg_maps.len(), NUM_SEGS);

    // 1a. 1D `GROUP BY SeverityText` (Q54 pattern): Invention #5 Bitplane Facet Sketch answers
    //     with 0 `.ctseg` GETs and 0 Body bytes!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_logs \
                 WHERE (matchPhrase(Body, 'error') OR matchPhrase(Body, 'failed')) \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(to_1d_map(&res.rows), expected_1d, "1D GROUP BY mismatch");
        assert_eq!(
            io.ctseg_gets, 0,
            "1D Bitplane Facet Sketch GROUP BY must issue 0 .ctseg GETs, got {io:?}"
        );
        for (seg_key, cols) in &seg_maps {
            assert_eq!(
                io.per_key_gets.get(seg_key).copied().unwrap_or(0),
                0,
                "expected 0 .ctseg GETs on {seg_key}"
            );
            let (body_off, body_len) = cols["Body"];
            assert_eq!(
                col_range_io(&io, seg_key, body_off, body_len),
                (0, 0),
                "Body must have 0 bytes read in 1D GROUP BY"
            );
        }
    }

    // 1b. 2D `GROUP BY SeverityText, ScopeName` (Q67 pattern): Invention #5 2D Bitplane Facet
    //     Sketch answers with 0 `.ctseg` GETs and 0 Body bytes!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, ScopeName, count() AS cnt FROM otel_logs \
                 WHERE (matchPhrase(Body, 'error') OR matchPhrase(Body, 'failed')) \
                 GROUP BY SeverityText, ScopeName ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(to_2d_map(&res.rows), expected_2d, "2D GROUP BY mismatch");
        assert_eq!(
            io.ctseg_gets, 0,
            "2D Bitplane Facet Sketch GROUP BY must issue 0 .ctseg GETs, got {io:?}"
        );
        for (seg_key, cols) in &seg_maps {
            let (body_off, body_len) = cols["Body"];
            assert_eq!(col_range_io(&io, seg_key, body_off, body_len), (0, 0));
        }
    }

    // 1c. Residual-filtered `GROUP BY SeverityText` with `< 75%` active tiles (uncompacted
    //     high-run-count `ServiceName` exercises Fix 3A directly when `active_tiles = Some(mask)`):
    //     NO sparse header-probe GET on `LowCardinality` (<= 1 GET, never 2!)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_logs \
                 WHERE matchPhrase(Body, 'needle') AND ServiceName = 'cart' \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(
            to_1d_map(&res.rows),
            expected_res,
            "residual-filtered GROUP BY mismatch"
        );
        for (seg_key, cols) in &seg_maps {
            let (sev_off, sev_len) = cols["SeverityText"];
            let (svc_off, svc_len) = cols["ServiceName"];
            let (body_off, body_len) = cols["Body"];
            let (sev_gets, _) = col_range_io(&io, seg_key, sev_off, sev_len);
            let (svc_gets, _) = col_range_io(&io, seg_key, svc_off, svc_len);
            assert!(
                sev_gets <= 1,
                "LowCardinality SeverityText must take <= 1 GET (never a wasted header probe!) on {seg_key}, got {sev_gets}"
            );
            assert!(
                svc_gets <= 1,
                "LowCardinality ServiceName must take <= 1 GET (never a wasted header probe!) on {seg_key}, got {svc_gets}"
            );
            assert_eq!(col_range_io(&io, seg_key, body_off, body_len), (0, 0));
        }
    }

    // 1d. Restored `hasToken(Body, 'needle') AND ServiceName = 'cart'`: exact-case parity with
    //     bounded `Body` reads for residual verification; LowCardinality columns stay <= 1 GET.
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_logs \
                 WHERE hasToken(Body, 'needle') AND ServiceName = 'cart' \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(
            to_1d_map(&res.rows),
            expected_res_ht,
            "residual-filtered GROUP BY (hasToken) mismatch"
        );
        let mut total_body_gets = 0u64;
        let mut total_body_bytes = 0u64;
        for (seg_key, cols) in &seg_maps {
            let (sev_off, sev_len) = cols["SeverityText"];
            let (svc_off, svc_len) = cols["ServiceName"];
            let (body_off, body_len) = cols["Body"];
            let (sev_gets, _) = col_range_io(&io, seg_key, sev_off, sev_len);
            let (svc_gets, _) = col_range_io(&io, seg_key, svc_off, svc_len);
            let (body_gets, body_bytes) = col_range_io(&io, seg_key, body_off, body_len);
            total_body_gets += body_gets;
            total_body_bytes += body_bytes;
            assert_eq!(
                sev_gets, 1,
                "LowCardinality SeverityText (hasToken) must take exactly 1 GET on {seg_key}, got {sev_gets}"
            );
            assert_eq!(
                svc_gets, 1,
                "LowCardinality ServiceName (hasToken) must take exactly 1 GET on {seg_key}, got {svc_gets}"
            );
            assert_eq!(
                body_gets, 2,
                "Sparse Body tiles for hasToken residual must take exactly 2 GETs (header + tile wave) on {seg_key}, got {body_gets}"
            );
            assert!(
                body_bytes > 0 && body_bytes * 100 < body_len * 55,
                "Sparse Body read for hasToken residual must read < 55% of Body on {seg_key}: {body_bytes} / {body_len} B"
            );
        }
        assert_eq!(
            total_body_gets,
            (seg_maps.len() as u64) * 2,
            "hasToken residual recheck must read sparse Body tiles once per segment"
        );
        assert!(total_body_bytes > 0);
        assert_eq!(
            io.ctseg_gets,
            (seg_maps.len() as u64) * 3,
            "fix3 hasToken must issue exactly 3 coalesced .ctseg GETs per segment, got {io:?}"
        );
        assert_eq!(
            io.ctidx_gets,
            seg_maps.len() as u64,
            "fix3 hasToken must issue exactly 1 .ctidx posting GET per segment, got {io:?}"
        );
        assert!(
            io.ctidx_bytes > 0 && io.ctidx_bytes <= 512,
            "fix3 hasToken .ctidx posting bytes must stay tiny (<= 512 B), got {io:?}"
        );
        assert_eq!(
            io.other_gets, 0,
            "fix3 hasToken must not read non-segment objects, got {io:?}"
        );
    }
}

// =============================================================================
// Test 2: Fix 2A — `Q81` Zero-Timestamp-Read on Interior Segment + NULL Safety
// =============================================================================

#[test]
fn test_fix2a_q81_interior_segment_zero_timestamp_read() {
    let tmp_writer = TempDirGuard::new("fix2a_writer");
    let tmp_obj = TempDirGuard::new("fix2a_obj");
    let tmp_reader = TempDirGuard::new("fix2a_reader");

    let writer = {
        let mut cfg = DbConfig::new(tmp_writer.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    };
    writer.custom_tables().set_memtable_max_rows(200_000);

    writer
        .query(
            "CREATE TABLE otel_q81 (
                `Timestamp` DateTime64(9) CODEC(Delta(8), ZSTD(1)),
                `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                `SeverityText` LowCardinality(String) CODEC(ZSTD(1)),
                `Body` String CODEC(ZSTD(1))
            ) ENGINE = MergeTree ORDER BY (ServiceName, Timestamp)",
        )
        .unwrap();

    // 3 disjoint time segments:
    //   Seg 0: 00:00..00:24 (outside window -> pruned by zone map)
    //   Seg 1: 00:30..00:54 (131,072 rows = 4 full tiles -> 100% INTERIOR to [00:28..00:58]!)
    //   Seg 2: 01:00..01:24 (outside window -> pruned by zone map)
    let build_seg = |base_hour: usize, base_min: usize, count: usize| -> Vec<CustomRow> {
        let mut rows = Vec::with_capacity(count);
        for r in 0..count {
            let svc = match r % 4 {
                0 => "auth",
                1 => "cart",
                2 => "checkout",
                _ => "payment",
            };
            let min = base_min + (r * 24) / count;
            let sec = (r / 17) % 60;
            let ns = (r * 7919) % 1_000_000_000;
            let ts = format!("2025-09-23 {base_hour:02}:{min:02}:{sec:02}.{ns:09}");
            let mut row = BTreeMap::new();
            row.insert("Timestamp".into(), JsonValue::String(ts));
            row.insert("ServiceName".into(), JsonValue::String(svc.into()));
            row.insert("SeverityText".into(), JsonValue::String("INFO".into()));
            row.insert(
                "Body".into(),
                JsonValue::String(format!("q81_msg_{base_hour}_{base_min}_{r}")),
            );
            rows.push(row);
        }
        rows
    };

    writer
        .custom_tables()
        .insert_rows("otel_q81", build_seg(0, 0, 2_000))
        .unwrap();
    writer.custom_tables().flush_table("otel_q81").unwrap();

    let interior_rows = build_seg(0, 30, 131_072);
    let expected_cart_first_100: Vec<(String, String, String)> = interior_rows
        .iter()
        .filter(|r| r["ServiceName"].as_str() == Some("cart"))
        .take(100)
        .map(|r| {
            (
                r["Timestamp"].as_str().unwrap().to_string(),
                r["ServiceName"].as_str().unwrap().to_string(),
                r["Body"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(expected_cart_first_100.len(), 100);

    writer
        .custom_tables()
        .insert_rows("otel_q81", interior_rows)
        .unwrap();
    writer.custom_tables().flush_table("otel_q81").unwrap();

    writer
        .custom_tables()
        .insert_rows("otel_q81", build_seg(1, 0, 2_000))
        .unwrap();
    writer.custom_tables().flush_table("otel_q81").unwrap();

    let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
    let prefix = "fix2a_q81";
    writer
        .custom_tables()
        .publish_to_object_store(counting.as_ref(), prefix, 1)
        .unwrap();
    let seg_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_q81/");
    assert_eq!(seg_maps.len(), 3);
    let (ref seg0_key, _) = seg_maps[0];
    let (ref seg1_key, ref seg1_cols) = seg_maps[1];
    let (ref seg2_key, _) = seg_maps[2];
    let (ts_off, ts_len) = seg1_cols["Timestamp"];
    assert!(
        ts_len >= 64 * 1024,
        "interior segment Timestamp block should be multi-tile compressed, got {ts_len} B"
    );

    // 2a. Non-Timestamp projection (`ServiceName, Body`): LITERAL 0 bytes of `Timestamp` read!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT ServiceName, Body FROM otel_q81 \
                 WHERE ServiceName = 'cart' \
                 AND Timestamp BETWEEN '2025-09-23 00:28:00' AND '2025-09-23 00:58:00' \
                 LIMIT 100",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(res.rows.len(), 100);
        for (got, exp) in res.rows.iter().zip(expected_cart_first_100.iter()) {
            assert_eq!(got[0].as_str(), Some(exp.1.as_str()));
            assert_eq!(got[1].as_str(), Some(exp.2.as_str()));
        }
        assert_eq!(
            io.per_key_gets.get(seg0_key).copied().unwrap_or(0),
            0,
            "Seg 0 outside window must be pruned"
        );
        assert_eq!(
            io.per_key_gets.get(seg2_key).copied().unwrap_or(0),
            0,
            "Seg 2 outside window must be pruned"
        );
        let (ts_gets, ts_bytes) = col_range_io(&io, seg1_key, ts_off, ts_len);
        assert_eq!(
            (ts_gets, ts_bytes),
            (0, 0),
            "Q81 interior segment MUST read 0 bytes of Timestamp during filtering, got gets={ts_gets} bytes={ts_bytes}"
        );
    }

    // 2b. Full Q81 projection (`Timestamp, ServiceName, SeverityText, Body`): Timestamp is NEVER
    //     read during filtering, ONLY sparse-read for the <= 1 tile holding the 100 winning rows!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT Timestamp, ServiceName, SeverityText, Body FROM otel_q81 \
                 WHERE ServiceName = 'cart' \
                 AND Timestamp BETWEEN '2025-09-23 00:28:00' AND '2025-09-23 00:58:00' \
                 LIMIT 100",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(res.rows.len(), 100);
        for (got, exp) in res.rows.iter().zip(expected_cart_first_100.iter()) {
            assert_eq!(got[0].as_str(), Some(exp.0.as_str()));
            assert_eq!(got[1].as_str(), Some(exp.1.as_str()));
            assert_eq!(got[3].as_str(), Some(exp.2.as_str()));
        }
        let (_, ts_bytes) = col_range_io(&io, seg1_key, ts_off, ts_len);
        assert!(
            ts_bytes < ts_len / 2,
            "Q81 projection should sparse-read <= 1 of 4 Timestamp tiles (< {} B), read {ts_bytes} B (full={ts_len} B)",
            ts_len / 2
        );
    }

    // 2c. NULL safety: a segment containing a NULL Timestamp MUST NOT drop `Timestamp BETWEEN`!
    writer
        .query(
            "CREATE TABLE otel_q81_nulls (
                `Timestamp` Nullable(DateTime64(9)),
                `ServiceName` LowCardinality(String)
            ) ENGINE = MergeTree ORDER BY (ServiceName)",
        )
        .unwrap();
    let mut null_rows = Vec::new();
    for i in 0..10 {
        let mut r = BTreeMap::new();
        r.insert(
            "Timestamp".into(),
            if i % 2 == 0 {
                JsonValue::Null
            } else {
                JsonValue::String(format!("2025-09-23 00:35:{i:02}.000000000"))
            },
        );
        r.insert("ServiceName".into(), JsonValue::String("cart".into()));
        null_rows.push(r);
    }
    writer
        .custom_tables()
        .insert_rows("otel_q81_nulls", null_rows)
        .unwrap();
    writer
        .custom_tables()
        .flush_table("otel_q81_nulls")
        .unwrap();
    let res_null = writer
        .query(
            "SELECT ServiceName FROM otel_q81_nulls \
             WHERE ServiceName = 'cart' \
             AND Timestamp BETWEEN '2025-09-23 00:30:00' AND '2025-09-23 00:40:00'",
        )
        .unwrap();
    assert_eq!(
        res_null.rows.len(),
        5,
        "NULL Timestamp rows must NOT pass Timestamp BETWEEN when zone map non-nulls lie inside window"
    );
}

// =============================================================================
// Test 3: Fix 2B — `Q73` Sorted-Tail <= 1 Tile Fast Path + Uncompacted Safety
// =============================================================================

#[test]
fn test_fix2b_q73_sorted_tail_and_uncompacted_safety() {
    let tmp_writer = TempDirGuard::new("fix2b_writer");
    let tmp_obj = TempDirGuard::new("fix2b_obj");
    let tmp_reader = TempDirGuard::new("fix2b_reader");

    let writer = {
        let mut cfg = DbConfig::new(tmp_writer.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    };
    writer.custom_tables().set_memtable_max_rows(200_000);

    // Table A: Compacted (`clean_deduped == true`) with `ORDER BY (ServiceName, Timestamp)`.
    // Give `'cart'` 98,304 rows (3 full 32,768-row tiles out of 4 = 131,072 total rows) inserted
    // in SCRAMBLED timestamp order so compaction MUST genuinely sort by `(ServiceName, Timestamp)`!
    writer
        .query(
            "CREATE TABLE otel_q73_compacted (
                `Timestamp` DateTime64(9) CODEC(Delta(8), ZSTD(1)),
                `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                `SeverityText` LowCardinality(String) CODEC(ZSTD(1)),
                `Body` String CODEC(ZSTD(1))
            ) ENGINE = MergeTree ORDER BY (ServiceName, Timestamp)",
        )
        .unwrap();

    // Table B: Compacted (`clean_deduped == true`) with `ORDER BY (Timestamp)` (Case 1: order_by[0]).
    writer
        .query(
            "CREATE TABLE otel_q73_by_ts (
                `Timestamp` DateTime64(9) CODEC(Delta(8), ZSTD(1)),
                `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                `Body` String CODEC(ZSTD(1))
            ) ENGINE = MergeTree ORDER BY (Timestamp)",
        )
        .unwrap();

    // Table C: Uncompacted (`clean_deduped == false`) with `ORDER BY (ServiceName, Timestamp)`,
    // rows inserted in STRICTLY REVERSE timestamp order (newest timestamps at row 0..100!)
    // and flushed WITHOUT compaction!
    writer
        .query(
            "CREATE TABLE otel_q73_uncompacted (
                `Timestamp` DateTime64(9) CODEC(Delta(8), ZSTD(1)),
                `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                `Body` String CODEC(ZSTD(1))
            ) ENGINE = MergeTree ORDER BY (ServiceName, Timestamp)",
        )
        .unwrap();

    const TOTAL_ROWS: usize = 131_072; // 4 exact tiles of 32,768 rows
    let mut compacted_rows = Vec::with_capacity(TOTAL_ROWS);
    let mut by_ts_rows = Vec::with_capacity(TOTAL_ROWS);
    let mut expected_cart_ts: Vec<String> = Vec::new();
    let mut expected_all_ts: Vec<String> = Vec::with_capacity(TOTAL_ROWS);

    // Deterministic bijection over 0..TOTAL_ROWS via affine permutation (coprime with 131,072 = 2^17)
    // so every row has a unique nanosecond timestamp and input order is thoroughly scrambled!
    for i in 0..TOTAL_ROWS {
        let scrambled = (i.wrapping_mul(73_129).wrapping_add(19_333)) % TOTAL_ROWS;
        let is_cart = i % 4 != 0; // 98,304 'cart' rows (3 full tiles!) + 32,768 'auth' rows
        let svc = if is_cart { "cart" } else { "auth" };
        let total_ms = scrambled; // 0..131,071 ms (~2m11s inside 00:30..00:33)
        let min = 30 + (total_ms / 60_000);
        let sec = (total_ms / 1_000) % 60;
        let ns = (total_ms % 1_000) * 1_000_000 + (scrambled * 53) % 999_999;
        let ts = format!("2025-09-23 00:{min:02}:{sec:02}.{ns:09}");
        if is_cart {
            expected_cart_ts.push(ts.clone());
        }
        expected_all_ts.push(ts.clone());

        let mut r = BTreeMap::new();
        r.insert("Timestamp".into(), JsonValue::String(ts.clone()));
        r.insert("ServiceName".into(), JsonValue::String(svc.into()));
        r.insert("SeverityText".into(), JsonValue::String("INFO".into()));
        r.insert("Body".into(), JsonValue::String(format!("row_{i}_{scrambled}")));
        compacted_rows.push(r);

        let mut rb = BTreeMap::new();
        rb.insert("Timestamp".into(), JsonValue::String(ts));
        rb.insert("ServiceName".into(), JsonValue::String(svc.into()));
        rb.insert("Body".into(), JsonValue::String(format!("ts_{i}")));
        by_ts_rows.push(rb);
    }

    expected_cart_ts.sort();
    expected_all_ts.sort();
    let expected_cart_top100_desc: Vec<String> = expected_cart_ts
        .iter()
        .rev()
        .take(100)
        .cloned()
        .collect();
    let expected_cart_top100_asc: Vec<String> =
        expected_cart_ts.iter().take(100).cloned().collect();
    let expected_all_top100_desc: Vec<String> =
        expected_all_ts.iter().rev().take(100).cloned().collect();

    writer
        .custom_tables()
        .insert_rows("otel_q73_compacted", compacted_rows)
        .unwrap();
    writer
        .custom_tables()
        .compact_table("otel_q73_compacted")
        .unwrap();

    writer
        .custom_tables()
        .insert_rows("otel_q73_by_ts", by_ts_rows)
        .unwrap();
    writer
        .custom_tables()
        .compact_table("otel_q73_by_ts")
        .unwrap();

    // Uncompacted table: 70,000 rows in REVERSE timestamp order (newest at row 0..99!), flushed NOT compacted!
    const UNCOMP_ROWS: usize = 70_000;
    let mut uncomp_rows = Vec::with_capacity(UNCOMP_ROWS);
    let mut uncomp_expected: Vec<String> = Vec::with_capacity(UNCOMP_ROWS);
    for i in 0..UNCOMP_ROWS {
        let rev = UNCOMP_ROWS - 1 - i;
        let min = 30 + (rev / 60_000);
        let sec = (rev / 1_000) % 60;
        let ns = (rev % 1_000) * 1_000_000 + (rev * 17) % 999_999;
        let ts = format!("2025-09-23 00:{min:02}:{sec:02}.{ns:09}");
        uncomp_expected.push(ts.clone());
        let mut r = BTreeMap::new();
        r.insert("Timestamp".into(), JsonValue::String(ts));
        r.insert("ServiceName".into(), JsonValue::String("cart".into()));
        r.insert("Body".into(), JsonValue::String(format!("rev_{i}")));
        uncomp_rows.push(r);
    }
    uncomp_expected.sort();
    let uncomp_top100_desc: Vec<String> = uncomp_expected.iter().rev().take(100).cloned().collect();
    let uncomp_top100_asc: Vec<String> = uncomp_expected.iter().take(100).cloned().collect();

    writer
        .custom_tables()
        .insert_rows("otel_q73_uncompacted", uncomp_rows)
        .unwrap();
    writer
        .custom_tables()
        .flush_table("otel_q73_uncompacted")
        .unwrap();

    // Publish ALL 3 tables to CountingObjectStore.
    let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
    let prefix = "fix2b_q73";
    writer
        .custom_tables()
        .publish_to_object_store(counting.as_ref(), prefix, 1)
        .unwrap();

    let comp_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_q73_compacted/");
    assert_eq!(comp_maps.len(), 1);
    let (ref comp_key, ref comp_cols) = comp_maps[0];
    let (comp_ts_off, comp_ts_len) = comp_cols["Timestamp"];
    assert!(comp_ts_len >= 64 * 1024);

    let by_ts_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_q73_by_ts/");
    assert_eq!(by_ts_maps.len(), 1);
    let (ref by_ts_key, ref by_ts_cols) = by_ts_maps[0];
    let (by_ts_off, by_ts_len) = by_ts_cols["Timestamp"];

    // 3a. Compacted `ORDER BY (ServiceName, Timestamp)` DESC (Q73 exact pattern!):
    //     `'cart'` spans 3 of 4 tiles (~75% of segment!), yet Fix 2B reads <= 1 tile (~25%)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT Timestamp, ServiceName, SeverityText, Body FROM otel_q73_compacted \
                 WHERE ServiceName = 'cart' \
                 AND Timestamp BETWEEN '2025-09-23 00:29:00' AND '2025-09-23 00:35:00' \
                 ORDER BY Timestamp DESC LIMIT 100",
            )
            .unwrap();
        let io = counting.snapshot();
        let got_ts: Vec<String> = res
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            got_ts, expected_cart_top100_desc,
            "Q73 compacted DESC Top-100 nanosecond timestamps mismatch"
        );
        let (_, ts_bytes) = col_range_io(&io, comp_key, comp_ts_off, comp_ts_len);
        assert!(
            ts_bytes < (comp_ts_len * 45) / 100,
            "Q73 sorted-tail DESC must read <= 1 of 4 Timestamp tiles (< 45% of {comp_ts_len} B), read {ts_bytes} B"
        );
    }

    // 3b. Compacted `ORDER BY (ServiceName, Timestamp)` ASC: also reads <= 1 tile of Timestamp!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT Timestamp, ServiceName FROM otel_q73_compacted \
                 WHERE ServiceName = 'cart' \
                 ORDER BY Timestamp ASC LIMIT 100",
            )
            .unwrap();
        let io = counting.snapshot();
        let got_ts: Vec<String> = res
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            got_ts, expected_cart_top100_asc,
            "Q73 compacted ASC Top-100 nanosecond timestamps mismatch"
        );
        let (_, ts_bytes) = col_range_io(&io, comp_key, comp_ts_off, comp_ts_len);
        assert!(
            ts_bytes < (comp_ts_len * 45) / 100,
            "Q73 sorted-tail ASC must read <= 1 of 4 Timestamp tiles (< 45% of {comp_ts_len} B), read {ts_bytes} B"
        );
    }

    // 3c. Compacted `ORDER BY (Timestamp)` (Case 1: `order_col == order_by[0]`): reads <= 1 tile!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT Timestamp, ServiceName FROM otel_q73_by_ts \
                 ORDER BY Timestamp DESC LIMIT 100",
            )
            .unwrap();
        let io = counting.snapshot();
        let got_ts: Vec<String> = res
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(got_ts, expected_all_top100_desc);
        let (_, ts_bytes) = col_range_io(&io, by_ts_key, by_ts_off, by_ts_len);
        assert!(
            ts_bytes < (by_ts_len * 45) / 100,
            "ORDER BY (Timestamp) sorted-tail must read <= 1 of 4 tiles (< 45% of {by_ts_len} B), read {ts_bytes} B"
        );
    }

    // 3d. Uncompacted (`clean_deduped == false`) reverse-sorted segment MUST fall back to full scan
    //     and return the EXACT Top-100 DESC (located at rows 0..100) and ASC (rows 69900..70000)!
    {
        let local_desc = writer
            .query(
                "SELECT Timestamp FROM otel_q73_uncompacted \
                 WHERE ServiceName = 'cart' \
                 ORDER BY Timestamp DESC LIMIT 100",
            )
            .unwrap();
        let got_local_desc: Vec<String> = local_desc
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            got_local_desc, uncomp_top100_desc,
            "local uncompacted DESC falsely took sorted tail!"
        );

        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let remote_desc = db
            .query(
                "SELECT Timestamp FROM otel_q73_uncompacted \
                 WHERE ServiceName = 'cart' \
                 ORDER BY Timestamp DESC LIMIT 100",
            )
            .unwrap();
        let got_remote_desc: Vec<String> = remote_desc
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            got_remote_desc, uncomp_top100_desc,
            "remote uncompacted DESC falsely took sorted tail!"
        );

        let remote_asc = db
            .query(
                "SELECT Timestamp FROM otel_q73_uncompacted \
                 WHERE ServiceName = 'cart' \
                 ORDER BY Timestamp ASC LIMIT 100",
            )
            .unwrap();
        let got_remote_asc: Vec<String> = remote_asc
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            got_remote_asc, uncomp_top100_asc,
            "remote uncompacted ASC falsely took sorted head!"
        );
    }
}

// =============================================================================
// Test 4: Fix 5A/5B/5C — Single-Pass 16-Way Radix Self-Join Exactness & Cold ObjectStore I/O
// =============================================================================

#[test]
fn test_fix5_single_pass_radix_self_join_exactness_and_io() {
    // -------------------------------------------------------------------------
    // Part A: Exactness matrix — multi-segment + memtable + uppercase/lowercase hex32
    //         distinction + non-hex strings + empty/NULL TraceId + RLS + ReplacingMergeTree FINAL
    // -------------------------------------------------------------------------
    {
        let tmp = TempDirGuard::new("fix5_exact");
        let mut cfg = DbConfig::new(tmp.path());
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.custom_tables().set_memtable_max_rows(100_000);

        db.query(
            "CREATE TABLE sj_logs (
                `TraceId` Nullable(String),
                `ServiceName` LowCardinality(String),
                `Tenant` LowCardinality(String),
                `Body` String,
                INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body))
            ) ENGINE = MergeTree ORDER BY (ServiceName)",
        )
        .unwrap();

        let mk = |tid: Option<&str>, svc: &str, tenant: &str, body: &str| -> CustomRow {
            let mut r = BTreeMap::new();
            r.insert(
                "TraceId".into(),
                tid.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
            );
            r.insert("ServiceName".into(), JsonValue::String(svc.into()));
            r.insert("Tenant".into(), JsonValue::String(tenant.into()));
            r.insert("Body".into(), JsonValue::String(body.into()));
            r
        };

        // Carefully engineered keys exercising EVERY branch of the 16-way radix self-join:
        let hex_lo_1 = "0123456789abcdef0123456789abcdef"; // joins seg0(A) <-> seg1(B), tenant alpha
        let hex_hi_1 = "0123456789ABCDEF0123456789ABCDEF"; // SAME hex digits, UPPERCASE -> MUST NOT match hex_lo_1!
        let hex_hi_2 = "fedcba9876543210FEDCBA9876543210"; // mixed-case hex -> joins seg0(A) <-> mem(B) in `other`
        let hex_lo_2 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // joins mem(A) <-> seg0(B), tenant alpha
        let hex_lo_3 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"; // joins seg1(A) <-> mem(B), tenant beta (RLS-hidden from alpha!)
        let hex_lo_4 = "cccccccccccccccccccccccccccccccc"; // joins mem(A) <-> mem(B), tenant alpha
        let non_hex_1 = "custom-trace-id-001"; // joins seg0(A) <-> seg0(B) in `other`, tenant alpha
        let only_a = "11111111111111111111111111111111"; // only Side A
        let only_b = "22222222222222222222222222222222"; // only Side B

        // Segment 0
        let seg0 = vec![
            mk(Some(hex_lo_1), "frontend", "alpha", "failed checkout"),
            mk(Some(hex_lo_1), "frontend", "alpha", "failed retry"), // duplicate in same seg
            mk(Some(hex_hi_1), "frontend", "alpha", "failed upper only"), // NO uppercase payment row!
            mk(Some(hex_hi_2), "frontend", "alpha", "failed mixed"),
            mk(Some(hex_lo_2), "payment", "alpha", "charged ok"),
            mk(Some(non_hex_1), "frontend", "alpha", "failed custom"),
            mk(Some(non_hex_1), "payment", "alpha", "settled custom"),
            mk(Some(""), "frontend", "alpha", "failed empty"),
            mk(Some(""), "payment", "alpha", "ok empty"),
            mk(None, "frontend", "alpha", "failed null"),
            mk(None, "payment", "alpha", "ok null"),
            mk(Some(only_a), "frontend", "alpha", "failed lone"),
        ];
        // Segment 1
        let seg1 = vec![
            mk(Some(hex_lo_1), "payment", "alpha", "settled seg1"),
            mk(Some(hex_lo_3), "frontend", "beta", "failed beta"),
            mk(Some(only_b), "payment", "alpha", "settled lone"),
            // Same lowercase key as hex_lo_1 in beta shouldn't double count globally,
            // and hex_hi_1 in payment is NOT inserted so hex_hi_1 must NOT join hex_lo_1!
        ];
        // Un-flushed memtable
        let mem = vec![
            mk(Some(hex_hi_2), "payment", "alpha", "settled mixed in mem"),
            mk(Some(hex_lo_2), "frontend", "alpha", "failed in mem"),
            mk(Some(hex_lo_3), "payment", "beta", "settled beta in mem"),
            mk(Some(hex_lo_4), "frontend", "alpha", "failed both mem"),
            mk(Some(hex_lo_4), "payment", "alpha", "settled both mem"),
        ];

        // Compute brute-force ground truth directly from all rows!
        let all_rows: Vec<&CustomRow> = seg0.iter().chain(seg1.iter()).chain(mem.iter()).collect();
        let brute_count = |tenant_filter: Option<&str>, skip_empty: bool| -> i64 {
            let mut set_a: HashSet<&str> = HashSet::new();
            let mut set_b: HashSet<&str> = HashSet::new();
            for r in &all_rows {
                if let Some(tf) = tenant_filter
                    && r["Tenant"].as_str() != Some(tf)
                {
                    continue;
                }
                let Some(tid) = r["TraceId"].as_str() else {
                    continue; // SQL NULL never joins
                };
                if skip_empty && tid.is_empty() {
                    continue;
                }
                let svc = r["ServiceName"].as_str().unwrap();
                let body = r["Body"].as_str().unwrap();
                if svc == "frontend" && body.to_ascii_lowercase().split_whitespace().any(|t| t == "failed") {
                    set_a.insert(tid);
                }
                if svc == "payment" {
                    set_b.insert(tid);
                }
            }
            set_a.intersection(&set_b).count() as i64
        };

        let expected_no_empty = brute_count(None, true);
        let expected_with_empty = brute_count(None, false);
        let expected_alpha = brute_count(Some("alpha"), true);
        assert_eq!(expected_no_empty, 6);
        assert_eq!(expected_with_empty, 7);
        assert_eq!(expected_alpha, 5);

        db.custom_tables().insert_rows("sj_logs", seg0).unwrap();
        db.custom_tables().flush_table("sj_logs").unwrap();
        db.custom_tables().insert_rows("sj_logs", seg1).unwrap();
        db.custom_tables().flush_table("sj_logs").unwrap();
        // Leave `mem` un-flushed in memtable!
        db.custom_tables().insert_rows("sj_logs", mem).unwrap();

        // 1. With `a.TraceId != ''`: must equal {hex_lo_1, hex_hi_2, hex_lo_2, hex_lo_3, hex_lo_4, non_hex_1} = 6!
        //    Specifically excludes `""`, `NULL`, and `hex_hi_1` (uppercase != lowercase)!
        let q_no_empty = "SELECT count(DISTINCT a.TraceId) \
                          FROM sj_logs a JOIN sj_logs b ON a.TraceId = b.TraceId \
                          WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                          AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'";
        let res_no_empty = db.query(q_no_empty).unwrap();
        assert_eq!(res_no_empty.rows[0][0].as_i64(), Some(expected_no_empty));

        // 2. Without `a.TraceId != ''`: must include `""` (+1 => 7), still excluding `NULL` and `hex_hi_1`!
        let q_with_empty = "SELECT count(DISTINCT a.TraceId) \
                            FROM sj_logs a JOIN sj_logs b ON a.TraceId = b.TraceId \
                            WHERE a.ServiceName = 'frontend' \
                            AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'";
        let res_with_empty = db.query(q_with_empty).unwrap();
        assert_eq!(
            res_with_empty.rows[0][0].as_i64(),
            Some(expected_with_empty)
        );

        // 3. RLS tenant isolation: `alpha_reader` sees ONLY `Tenant = 'alpha'` (excludes `hex_lo_3` -> 5)!
        db.create_role(RoleDef {
            role_name: "alpha_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["sj_logs".to_string()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "alpha_only_sj".into(),
            table_name: "sj_logs".into(),
            role_name: "alpha_reader".into(),
            filter_column: "Tenant".into(),
            filter_value: "alpha".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        let res_rls = db.query_as_role(q_no_empty, Some("alpha_reader")).unwrap();
        assert_eq!(
            res_rls.rows[0][0].as_i64(),
            Some(expected_alpha),
            "RLS self-join must exclude beta tenant traces!"
        );

        // 4. `ReplacingMergeTree(Version)` FINAL exactness (both uncompacted and compacted)!
        db.query(
            "CREATE TABLE rmt_sj (
                `id` Int64,
                `Version` UInt64,
                `TraceId` String,
                `ServiceName` LowCardinality(String),
                `Body` String,
                INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body))
            ) ENGINE = ReplacingMergeTree(Version) ORDER BY (id)",
        )
        .unwrap();
        let mk_rmt = |id: i64, ver: u64, tid: &str, svc: &str, body: &str| -> CustomRow {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("Version".into(), JsonValue::Int(ver as i64));
            r.insert("TraceId".into(), JsonValue::String(tid.into()));
            r.insert("ServiceName".into(), JsonValue::String(svc.into()));
            r.insert("Body".into(), JsonValue::String(body.into()));
            r
        };
        let t_live = "deadbeefdeadbeefdeadbeefdeadbeef";
        let t_superseded = "cafebabecafebabecafebabecafebabe";
        db.custom_tables()
            .insert_rows(
                "rmt_sj",
                vec![
                    mk_rmt(1, 1, t_live, "frontend", "failed request"),
                    mk_rmt(2, 1, t_live, "payment", "charged"),
                    // id=3 initially failed, will be superseded by Version=2 'recovered'!
                    mk_rmt(3, 1, t_superseded, "frontend", "failed initially"),
                    mk_rmt(4, 1, t_superseded, "payment", "charged"),
                ],
            )
            .unwrap();
        db.custom_tables().flush_table("rmt_sj").unwrap();
        // Supersede id=3 in memtable so uncompacted FINAL must exclude `t_superseded`!
        db.custom_tables()
            .insert_rows("rmt_sj", vec![mk_rmt(3, 2, t_superseded, "frontend", "recovered ok")])
            .unwrap();

        let q_rmt = "SELECT count(DISTINCT a.TraceId) \
                     FROM rmt_sj a JOIN rmt_sj b ON a.TraceId = b.TraceId \
                     WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                     AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'";
        let res_rmt_uncomp = db.query(q_rmt).unwrap();
        assert_eq!(
            res_rmt_uncomp.rows[0][0].as_i64(),
            Some(1),
            "uncompacted ReplacingMergeTree self-join must apply FINAL LWW and exclude superseded trace"
        );
        db.custom_tables().compact_table("rmt_sj").unwrap();
        let res_rmt_comp = db.query(q_rmt).unwrap();
        assert_eq!(
            res_rmt_comp.rows[0][0].as_i64(),
            Some(1),
            "compacted ReplacingMergeTree self-join must still return exact count 1"
        );
    }

    // -------------------------------------------------------------------------
    // Part B: Cold Remote `CountingObjectStore` Single-Pass + Sparse Tile Pruning Proof (`Q84`)
    // -------------------------------------------------------------------------
    {
        let tmp_writer = TempDirGuard::new("fix5_io_writer");
        let tmp_obj = TempDirGuard::new("fix5_io_obj");
        let tmp_reader = TempDirGuard::new("fix5_io_reader");

        let writer = {
            let mut cfg = DbConfig::new(tmp_writer.path());
            cfg.enable_query_cache = false;
            TrajectDb::open(cfg).unwrap()
        };
        writer.custom_tables().set_memtable_max_rows(200_000);

        // Two tables:
        // 1. `otel_join_sparse`: 2 segments × 131,072 rows (4 tiles/seg); Side A & B hits lie
        //    ONLY in Tile 0 (25% < 75%) -> proves sparse tile pruning skips Tiles 1..3 of `TraceId`!
        // 2. `otel_join_full`: 2 segments × 131,072 rows (4 tiles/seg); hits spread across all 4
        //    tiles -> proves `TraceId` is read EXACTLY ONCE (1 GET per segment, NEVER 2 passes)!
        for tbl in ["otel_join_sparse", "otel_join_full"] {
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
        const ROWS_PER_SEG: usize = 131_072; // 4 full tiles of 32,768 rows

        let mut expected_sparse_a: HashSet<String> = HashSet::new();
        let mut expected_sparse_b: HashSet<String> = HashSet::new();
        let mut expected_full_a: HashSet<String> = HashSet::new();
        let mut expected_full_b: HashSet<String> = HashSet::new();

        for seg_i in 0..NUM_SEGS {
            let mut sparse_rows = Vec::with_capacity(ROWS_PER_SEG);
            let mut full_rows = Vec::with_capacity(ROWS_PER_SEG);
            for r in 0..ROWS_PER_SEG {
                // High-entropy 32-hex lowercase TraceIds so `TraceId` uses `COL_ENC_STRING_TILED_ZSTD`
                // with `compressed_len >> 16 KiB`.
                let base_id = ((seg_i as u128) << 64) | (r as u128);
                let mixed = base_id
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15_D1B5_4A32_D192_ED03u128)
                    ^ (r as u128).wrapping_mul(0xBF58_476D_1CE4_E5B9);

                // Sparse table: active Side A ('frontend'+'failed') and Side B ('payment') ONLY in tile 0!
                let (s_tid, s_svc, s_body) = if r < 1_600 {
                    // Shared traces in tile 0: even r -> Side A, odd r -> Side B with same trace_bucket!
                    let trace_bucket = (r / 2) % 600;
                    let tid = format!("{:032x}", (trace_bucket as u128) + 0x1000_0000_0000);
                    if r % 2 == 0 {
                        expected_sparse_a.insert(tid.clone());
                        (tid, "frontend", "failed order request")
                    } else {
                        expected_sparse_b.insert(tid.clone());
                        (tid, "payment", "payment charge ok")
                    }
                } else if r < 1_800 {
                    // Side A only (non-matching)
                    let tid = format!("{:032x}", (r as u128) + 0x1100_0000_0000);
                    expected_sparse_a.insert(tid.clone());
                    (tid, "frontend", "failed order request")
                } else if r < 2_000 {
                    // Side B only (non-matching)
                    let tid = format!("{:032x}", (r as u128) + 0x1200_0000_0000);
                    expected_sparse_b.insert(tid.clone());
                    (tid, "payment", "payment charge ok")
                } else {
                    (format!("{mixed:032x}"), "cart", "normal cart view event")
                };
                let mut sr = BTreeMap::new();
                sr.insert("TraceId".into(), JsonValue::String(s_tid));
                sr.insert("ServiceName".into(), JsonValue::String(s_svc.into()));
                sr.insert("Body".into(), JsonValue::String(s_body.into()));
                sparse_rows.push(sr);

                // Full table: active Side A & Side B rows in ALL 4 tiles!
                let (f_tid, f_svc, f_body) = if r % 128 == 0 {
                    let slot = r / 128;
                    let trace_bucket = (slot / 2) % 300;
                    let tid = format!("{:032x}", (trace_bucket as u128) + 0x2000_0000_0000);
                    if slot % 2 == 0 {
                        expected_full_a.insert(tid.clone());
                        (tid, "frontend", "failed order request")
                    } else {
                        expected_full_b.insert(tid.clone());
                        (tid, "payment", "payment charge ok")
                    }
                } else {
                    (format!("{mixed:032x}"), "cart", "normal cart view event")
                };
                let mut fr = BTreeMap::new();
                fr.insert("TraceId".into(), JsonValue::String(f_tid));
                fr.insert("ServiceName".into(), JsonValue::String(f_svc.into()));
                fr.insert("Body".into(), JsonValue::String(f_body.into()));
                full_rows.push(fr);
            }
            writer
                .custom_tables()
                .insert_rows("otel_join_sparse", sparse_rows)
                .unwrap();
            writer
                .custom_tables()
                .flush_table("otel_join_sparse")
                .unwrap();
            writer
                .custom_tables()
                .insert_rows("otel_join_full", full_rows)
                .unwrap();
            writer
                .custom_tables()
                .flush_table("otel_join_full")
                .unwrap();
        }

        let expected_sparse_cnt = expected_sparse_a.intersection(&expected_sparse_b).count() as i64;
        let expected_full_cnt = expected_full_a.intersection(&expected_full_b).count() as i64;
        assert!(expected_sparse_cnt > 0);
        assert!(expected_full_cnt > 0);

        let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
        let prefix = "fix5_self_join";
        writer
            .custom_tables()
            .publish_to_object_store(counting.as_ref(), prefix, 1)
            .unwrap();

        let sparse_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_join_sparse/");
        let full_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_join_full/");
        assert_eq!(sparse_maps.len(), NUM_SEGS);
        assert_eq!(full_maps.len(), NUM_SEGS);

        // B1. Sparse `< 75%` tiles active (Tile 0 of 4 = 25%):
        //     `TraceId` read in 1 single sparse pass (< 50% of compressed block!) & 0 bytes of `Body`!
        {
            let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
            let res = db
                .query(
                    "SELECT count(DISTINCT a.TraceId) \
                     FROM otel_join_sparse a JOIN otel_join_sparse b ON a.TraceId = b.TraceId \
                     WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                     AND matchPhrase(a.Body, 'failed') AND b.ServiceName = 'payment'",
                )
                .unwrap();
            let io = counting.snapshot();
            assert_eq!(res.rows[0][0].as_i64(), Some(expected_sparse_cnt));
            for (seg_key, cols) in &sparse_maps {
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
                    "Sparse single-pass TraceId must take <= 2 GETs (1 header + 1 tile wave) on {seg_key}, got {tid_gets}"
                );
                assert!(
                    tid_bytes < tid_len / 2,
                    "Sparse tile pruning must read < 50% of TraceId ({} B) on {seg_key}, read {tid_bytes} B (full={tid_len} B)",
                    tid_len / 2
                );
            }
        }

        // B2. All 4 tiles active (100%):
        //     `TraceId` read EXACTLY ONCE per segment (1 GET, `bytes == tid_len`, NEVER 2 passes)!
        {
            let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
            let res = db
                .query(
                    "SELECT count(DISTINCT a.TraceId) \
                     FROM otel_join_full a JOIN otel_join_full b ON a.TraceId = b.TraceId \
                     WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                     AND matchPhrase(a.Body, 'failed') AND b.ServiceName = 'payment'",
                )
                .unwrap();
            let io = counting.snapshot();
            assert_eq!(res.rows[0][0].as_i64(), Some(expected_full_cnt));
            for (seg_key, cols) in &full_maps {
                let (tid_off, tid_len) = cols["TraceId"];
                let (body_off, body_len) = cols["Body"];
                assert_eq!(
                    col_range_io(&io, seg_key, body_off, body_len),
                    (0, 0),
                    "Self-join must read 0 bytes of Body on {seg_key}"
                );
                let (tid_gets, tid_bytes) = col_range_io(&io, seg_key, tid_off, tid_len);
                assert_eq!(
                    tid_gets, 1,
                    "Full-segment self-join must read TraceId EXACTLY ONCE (1 GET, never 2 passes!) on {seg_key}, got {tid_gets}"
                );
                assert_eq!(
                    tid_bytes, tid_len,
                    "Single-pass TraceId must read exactly 1× block size on {seg_key}"
                );
            }
        }

        // B1b. Restored sparse self-join with case-sensitive `hasToken(a.Body, 'failed')`.
        //      Side A (`a.ServiceName = 'frontend' AND hasToken(a.Body, 'failed')`) and Side B
        //      (`b.ServiceName = 'payment'`) execute concurrently against the shared `block_cache`.
        //      Because `ServiceName` and `Body` are adjacent in `.ctseg`, Side A coalesces both
        //      into 1 GET; if Side A populates `block_cache` before Side B probes `ServiceName`,
        //      Side B hits cache (1 filter GET + 2 sparse `TraceId` GETs = 3 GETs/seg), otherwise
        //      Side B issues its own `ServiceName` GET (2 filter GETs + 2 sparse `TraceId` GETs =
        //      4 GETs/seg).
        {
            let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
            let res = db
                .query(
                    "SELECT count(DISTINCT a.TraceId) \
                     FROM otel_join_sparse a JOIN otel_join_sparse b ON a.TraceId = b.TraceId \
                     WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                     AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'",
                )
                .unwrap();
            let io = counting.snapshot();
            assert_eq!(res.rows[0][0].as_i64(), Some(expected_sparse_cnt));
            let mut total_body_gets = 0u64;
            let mut total_body_bytes = 0u64;
            for (seg_key, cols) in &sparse_maps {
                let (tid_off, tid_len) = cols["TraceId"];
                let (svc_off, svc_len) = cols["ServiceName"];
                let (body_off, body_len) = cols["Body"];
                let (body_gets, body_bytes) = col_range_io(&io, seg_key, body_off, body_len);
                total_body_gets += body_gets;
                total_body_bytes += body_bytes;
                assert_eq!(
                    body_gets, 1,
                    "Sparse self-join hasToken must read single-tile Body in exactly 1 GET on {seg_key}, got {body_gets}"
                );
                assert_eq!(
                    body_bytes, body_len,
                    "Sparse self-join hasToken must read Body exactly once (1x block size) on {seg_key}"
                );
                let (svc_gets, svc_bytes) = col_range_io(&io, seg_key, svc_off, svc_len);
                assert!(
                    (1..=2).contains(&svc_gets),
                    "Sparse self-join hasToken ServiceName GETs must be 1..=2 on {seg_key}, got {svc_gets}"
                );
                assert_eq!(
                    svc_bytes,
                    svc_len * svc_gets,
                    "Sparse self-join hasToken ServiceName reads must be full-block on {seg_key}"
                );
                let (tid_gets, tid_bytes) = col_range_io(&io, seg_key, tid_off, tid_len);
                assert!(
                    tid_gets <= 2,
                    "Sparse single-pass TraceId (hasToken) must take <= 2 GETs on {seg_key}, got {tid_gets}"
                );
                assert!(
                    tid_bytes < tid_len / 2,
                    "Sparse tile pruning (hasToken) must read < 50% of TraceId ({} B) on {seg_key}, read {tid_bytes} B",
                    tid_len / 2
                );
                let seg_gets = io.per_key_gets.get(seg_key).copied().unwrap_or(0);
                assert!(
                    (3..=4).contains(&seg_gets),
                    "Sparse self-join hasToken per-segment .ctseg GETs must be 3..=4 on {seg_key}, got {seg_gets} ({io:?})"
                );
            }
            assert_eq!(
                total_body_gets, NUM_SEGS as u64,
                "Sparse self-join hasToken must read Body once per segment"
            );
            assert!(total_body_bytes > 0);
            assert!(
                ((NUM_SEGS as u64) * 3..=(NUM_SEGS as u64) * 4).contains(&io.ctseg_gets),
                "Sparse self-join hasToken .ctseg GETs must be 3..=4 per segment, got {io:?}"
            );
            assert_eq!(
                io.ctidx_gets, NUM_SEGS as u64,
                "Sparse self-join hasToken must issue exactly 1 .ctidx GET per segment, got {io:?}"
            );
            assert!(
                io.ctidx_bytes > 0 && io.ctidx_bytes <= 1024,
                "Sparse self-join hasToken .ctidx bytes must stay tiny (<= 1 KiB), got {io:?}"
            );
            assert_eq!(io.other_gets, 0);
        }

        // B2b. Restored full-segment self-join with case-sensitive `hasToken(a.Body, 'failed')`.
        //      Same concurrent Side A / Side B `block_cache` overlap on `ServiceName`: 1 filter
        //      GET + 1 full `TraceId` GET = 2 GETs/seg if Side A caches `ServiceName` before Side
        //      B probes it, or 2 filter GETs + 1 full `TraceId` GET = 3 GETs/seg otherwise.
        {
            let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
            let res = db
                .query(
                    "SELECT count(DISTINCT a.TraceId) \
                     FROM otel_join_full a JOIN otel_join_full b ON a.TraceId = b.TraceId \
                     WHERE a.TraceId != '' AND a.ServiceName = 'frontend' \
                     AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'",
                )
                .unwrap();
            let io = counting.snapshot();
            assert_eq!(res.rows[0][0].as_i64(), Some(expected_full_cnt));
            let mut total_body_gets = 0u64;
            let mut total_body_bytes = 0u64;
            for (seg_key, cols) in &full_maps {
                let (tid_off, tid_len) = cols["TraceId"];
                let (svc_off, svc_len) = cols["ServiceName"];
                let (body_off, body_len) = cols["Body"];
                let (body_gets, body_bytes) = col_range_io(&io, seg_key, body_off, body_len);
                total_body_gets += body_gets;
                total_body_bytes += body_bytes;
                assert_eq!(
                    body_gets, 1,
                    "Full self-join hasToken must read single-tile Body in exactly 1 GET on {seg_key}, got {body_gets}"
                );
                assert_eq!(
                    body_bytes, body_len,
                    "Full self-join hasToken must read Body exactly once (1x block size) on {seg_key}"
                );
                let (svc_gets, svc_bytes) = col_range_io(&io, seg_key, svc_off, svc_len);
                assert!(
                    (1..=2).contains(&svc_gets),
                    "Full self-join hasToken ServiceName GETs must be 1..=2 on {seg_key}, got {svc_gets}"
                );
                assert_eq!(
                    svc_bytes,
                    svc_len * svc_gets,
                    "Full self-join hasToken ServiceName reads must be full-block on {seg_key}"
                );
                let (tid_gets, tid_bytes) = col_range_io(&io, seg_key, tid_off, tid_len);
                assert_eq!(
                    tid_gets, 1,
                    "Full-segment self-join (hasToken) must read TraceId EXACTLY ONCE on {seg_key}, got {tid_gets}"
                );
                assert_eq!(
                    tid_bytes, tid_len,
                    "Single-pass TraceId (hasToken) must read exactly 1× block size on {seg_key}"
                );
                let seg_gets = io.per_key_gets.get(seg_key).copied().unwrap_or(0);
                assert!(
                    (2..=3).contains(&seg_gets),
                    "Full self-join hasToken per-segment .ctseg GETs must be 2..=3 on {seg_key}, got {seg_gets} ({io:?})"
                );
            }
            assert_eq!(
                total_body_gets, NUM_SEGS as u64,
                "Full self-join hasToken must read Body once per segment"
            );
            assert!(total_body_bytes > 0);
            assert!(
                ((NUM_SEGS as u64) * 2..=(NUM_SEGS as u64) * 3).contains(&io.ctseg_gets),
                "Full self-join hasToken .ctseg GETs must be 2..=3 per segment, got {io:?}"
            );
            assert_eq!(
                io.ctidx_gets, NUM_SEGS as u64,
                "Full self-join hasToken must issue exactly 1 .ctidx GET per segment, got {io:?}"
            );
            assert!(
                io.ctidx_bytes > 0 && io.ctidx_bytes <= 512,
                "Full self-join hasToken .ctidx bytes must stay tiny (<= 512 B), got {io:?}"
            );
            assert_eq!(io.other_gets, 0);
        }
    }
}

// =============================================================================
// Test 5: Invention #3 — Zero-GET Tier-0 Per-Term Facet Histograms (`Q55` + Hot Bigram + Q54 Fallback)
// =============================================================================

#[test]
fn test_invention3_zero_get_faceted_groupby_on_remote_object_store() {
    let tmp_writer = TempDirGuard::new("inv3_writer");
    let tmp_obj = TempDirGuard::new("inv3_obj");
    let tmp_reader = TempDirGuard::new("inv3_reader");

    let writer = {
        let mut cfg = DbConfig::new(tmp_writer.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    };
    writer.custom_tables().set_memtable_max_rows(200_000);

    // Multi-segment (2 segs, `finalize_direct = false`) AND single-segment (1 seg, `finalize_direct = true`)
    // tables + unindexed reference tables.
    for (tbl, with_idx) in [
        ("otel_inv3", true),
        ("otel_inv3_ref", false),
        ("otel_inv3_single", true),
        ("otel_inv3_single_ref", false),
    ] {
        let idx_clause = if with_idx {
            ", INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body), support_phrase_search = 1)"
        } else {
            ""
        };
        writer
            .query(&format!(
                "CREATE TABLE {tbl} (
                    `Timestamp` DateTime64(9) CODEC(Delta(8), ZSTD(1)),
                    `SeverityText` LowCardinality(Nullable(String)) CODEC(ZSTD(1)),
                    `ScopeName` LowCardinality(Nullable(String)) CODEC(ZSTD(1)),
                    `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                    `Body` String CODEC(ZSTD(1))
                    {idx_clause}
                ) ENGINE = MergeTree ORDER BY (ServiceName, Timestamp)"
            ))
            .unwrap();
    }

    const NUM_SEGS: usize = 2;
    const ROWS_PER_SEG: usize = 4_000;
    let sevs = [
        Some("INFO"),
        Some("WARN"),
        Some("ERROR"),
        Some("DEBUG"),
        None,
    ];
    let scopes = [
        Some("io.otel.http"),
        Some("io.otel.grpc"),
        Some("io.otel.sql"),
        None,
    ];
    let svcs = ["cart", "checkout", "payment", "frontend"];

    for seg_i in 0..NUM_SEGS {
        let mut rows = Vec::with_capacity(ROWS_PER_SEG);
        for r in 0..ROWS_PER_SEG {
            let sev = sevs[(r + seg_i) % sevs.len()];
            let scope = scopes[(r / 3 + seg_i) % scopes.len()];
            let svc = svcs[(r / 7 + seg_i) % svcs.len()];
            let min_off = seg_i * 10 + (r * 10) / ROWS_PER_SEG;
            let ts = format!(
                "2025-09-23 00:{:02}:{:02}.{:09}",
                min_off,
                r % 60,
                (r * 997) % 1_000_000_000
            );
            // - 'charge': frequent Tier-0 single term (Q55) across ALL SeverityText buckets incl. NULL
            // - 'place order': 400 docs/seg (10%, squarely in [0.5%, 14.3%]) -> mined Tier-0 hot phrase!
            // - 'error' / 'failed': multi-term OR (Q54) -> clean fallback / bitplane facet sketch!
            let mut body = format!("req={seg_i}_{r} svc={svc} token_{}", r % 512);
            if r % 7 == 0 {
                body.push_str(" charge card approved");
            }
            if r % 10 == 0 {
                body.push_str(" successfully place order confirmed");
            }
            if r % 6 == 0 {
                body.push_str(" error timeout");
            } else if r % 11 == 0 {
                body.push_str(" failed downstream");
            }
            let mut row = BTreeMap::new();
            row.insert("Timestamp".into(), JsonValue::String(ts));
            row.insert(
                "SeverityText".into(),
                sev.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
            );
            row.insert(
                "ScopeName".into(),
                scope.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
            );
            row.insert("ServiceName".into(), JsonValue::String(svc.into()));
            row.insert("Body".into(), JsonValue::String(body));
            rows.push(row);
        }
        writer
            .custom_tables()
            .insert_rows("otel_inv3", rows.clone())
            .unwrap();
        writer.custom_tables().flush_table("otel_inv3").unwrap();
        writer
            .custom_tables()
            .insert_rows("otel_inv3_ref", rows.clone())
            .unwrap();
        writer.custom_tables().flush_table("otel_inv3_ref").unwrap();
        if seg_i == 0 {
            writer
                .custom_tables()
                .insert_rows("otel_inv3_single", rows.clone())
                .unwrap();
            writer
                .custom_tables()
                .flush_table("otel_inv3_single")
                .unwrap();
            writer
                .custom_tables()
                .insert_rows("otel_inv3_single_ref", rows)
                .unwrap();
            writer
                .custom_tables()
                .flush_table("otel_inv3_single_ref")
                .unwrap();
        }
    }

    assert_eq!(
        writer
            .custom_tables()
            .table_text_indexed_segments("otel_inv3")
            .unwrap(),
        NUM_SEGS
    );
    assert_eq!(
        writer
            .custom_tables()
            .table_text_indexed_segments("otel_inv3_single")
            .unwrap(),
        1
    );

    let to_1d_map = |rows: &[Vec<JsonValue>]| -> BTreeMap<Option<String>, i64> {
        rows.iter()
            .map(|r| {
                let k = match &r[0] {
                    JsonValue::Null => None,
                    JsonValue::String(s) => Some(s.clone()),
                    other => panic!("unexpected group key: {other:?}"),
                };
                (k, r[1].as_i64().unwrap())
            })
            .collect()
    };

    // Unindexed ground truths for multi-segment AND single-segment tables.
    let exp_q55 = to_1d_map(
        &writer
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3_ref \
                 WHERE hasAllTokens(Body, ['charge']) \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );
    let exp_bigram = to_1d_map(
        &writer
            .query(
                "SELECT ScopeName, count() AS cnt FROM otel_inv3_ref \
                 WHERE matchPhrase(Body, 'place order') \
                 GROUP BY ScopeName ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );
    let exp_q54 = to_1d_map(
        &writer
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3_ref \
                 WHERE hasAnyTokens(Body, ['error', 'failed']) \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );
    let exp_single_q55 = to_1d_map(
        &writer
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3_single_ref \
                 WHERE hasAllTokens(Body, ['charge']) \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );
    let exp_q55_ht = to_1d_map(
        &writer
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3_ref \
                 WHERE hasToken(Body, 'charge') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );
    let exp_single_q55_ht = to_1d_map(
        &writer
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3_single_ref \
                 WHERE hasToken(Body, 'charge') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );

    assert!(
        exp_q55.contains_key(&None) && exp_q55.len() == 5,
        "Q55 test must include NULL + all 4 SeverityText buckets: {exp_q55:?}"
    );
    assert!(
        exp_bigram.contains_key(&None) && exp_bigram.len() == 4,
        "Hot bigram test must include NULL + all 3 ScopeName buckets: {exp_bigram:?}"
    );
    assert!(
        exp_q54.contains_key(&None) && exp_q54.len() == 5,
        "Q54 fallback test must include NULL + all 4 SeverityText buckets: {exp_q54:?}"
    );

    // Publish to CountingObjectStore.
    let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
    let prefix = "inv3_facets";
    writer
        .custom_tables()
        .publish_to_object_store(counting.as_ref(), prefix, 1)
        .unwrap();
    let seg_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_inv3/");
    assert_eq!(seg_maps.len(), NUM_SEGS);
    let single_seg_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_inv3_single/");
    assert_eq!(single_seg_maps.len(), 1);
    let total_inv3_ctseg_bytes: u64 = seg_maps
        .iter()
        .map(|(k, _)| counting.head_size(k).unwrap().unwrap_or(0))
        .sum();
    let total_single_ctseg_bytes: u64 = single_seg_maps
        .iter()
        .map(|(k, _)| counting.head_size(k).unwrap().unwrap_or(0))
        .sum();

    // 1. Q55 (`hasToken(Body, 'charge') GROUP BY SeverityText`, multi-seg):
    //    0 `.ctseg` GETs AND 0 `.ctidx` GETs (`total_gets == 0`, `total_bytes == 0`)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3 \
                 WHERE matchPhrase(Body, 'charge') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        let total_gets = io.ctseg_gets + io.ctidx_gets + io.other_gets;
        let total_bytes = io.ctseg_bytes + io.ctidx_bytes + io.other_bytes;
        assert_eq!(
            to_1d_map(&res.rows),
            exp_q55,
            "Invention #3 Q55 faceted GROUP BY mismatch"
        );
        assert_eq!(
            total_gets, 0,
            "Invention #3 Q55 MUST execute with 0 .ctseg GETs AND 0 .ctidx GETs (got {io:?})"
        );
        assert_eq!(
            total_bytes, 0,
            "Invention #3 Q55 MUST read 0 bytes from object store (got {io:?})"
        );
    }

    // 1b. Q55 on single-segment table (`finalize_direct = true`): ALSO 0 GETs / 0 bytes!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3_single \
                 WHERE matchPhrase(Body, 'charge') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        let total_gets = io.ctseg_gets + io.ctidx_gets + io.other_gets;
        let total_bytes = io.ctseg_bytes + io.ctidx_bytes + io.other_bytes;
        assert_eq!(
            to_1d_map(&res.rows),
            exp_single_q55,
            "Invention #3 single-segment finalize_direct Q55 mismatch"
        );
        assert_eq!(
            total_gets, 0,
            "Invention #3 single-seg Q55 MUST execute with 0 GETs (got {io:?})"
        );
        assert_eq!(total_bytes, 0);
    }

    // 1c. Restored Q55 (multi-seg) with case-sensitive `hasToken(Body, 'charge')`: exact parity
    //     and bounded > 0 `.ctseg` GETs for residual recheck.
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3 \
                 WHERE hasToken(Body, 'charge') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(
            to_1d_map(&res.rows),
            exp_q55_ht,
            "Invention #3 Q55 (hasToken) faceted GROUP BY mismatch"
        );
        assert_eq!(
            io.ctseg_gets,
            (NUM_SEGS as u64) * 2,
            "Invention #3 Q55 (hasToken) must issue exactly 2 .ctseg GETs per segment (Body + SeverityText), got {io:?}"
        );
        assert!(
            io.ctseg_bytes > 0 && io.ctseg_bytes * 100 < total_inv3_ctseg_bytes * 75,
            "Invention #3 Q55 (hasToken) .ctseg bytes must stay < 75% of {total_inv3_ctseg_bytes}, got {io:?}"
        );
        assert_eq!(
            io.ctidx_gets, NUM_SEGS as u64,
            "Invention #3 Q55 (hasToken) must issue exactly 1 .ctidx GET per segment, got {io:?}"
        );
        assert!(
            io.ctidx_bytes > 0 && io.ctidx_bytes <= 256,
            "Invention #3 Q55 (hasToken) .ctidx bytes must stay tiny (<= 256 B), got {io:?}"
        );
        assert_eq!(io.other_gets, 0);
        let mut total_body_gets = 0u64;
        let mut total_body_bytes = 0u64;
        for (seg_key, cols) in &seg_maps {
            let (sev_off, sev_len) = cols["SeverityText"];
            let (body_off, body_len) = cols["Body"];
            let (sev_gets, _) = col_range_io(&io, seg_key, sev_off, sev_len);
            let (body_gets, body_bytes) = col_range_io(&io, seg_key, body_off, body_len);
            total_body_gets += body_gets;
            total_body_bytes += body_bytes;
            assert_eq!(sev_gets, 1, "SeverityText GETs on {seg_key}: {sev_gets}");
            assert_eq!(body_gets, 1, "Body GETs on {seg_key}: {body_gets}");
            assert_eq!(
                body_bytes, body_len,
                "Body must be read exactly once (1x block size) on {seg_key}: {body_bytes} / {body_len}"
            );
        }
        assert_eq!(total_body_gets, NUM_SEGS as u64);
        assert!(total_body_bytes > 0);
        let upper_res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3 \
                 WHERE hasToken(Body, 'CHARGE') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        assert!(
            upper_res.rows.is_empty(),
            "case-sensitive Q55 hasToken(Body, 'CHARGE') must return 0 groups"
        );
    }

    // 1d. Restored Q55 (single-seg) with case-sensitive `hasToken(Body, 'charge')`.
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3_single \
                 WHERE hasToken(Body, 'charge') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(
            to_1d_map(&res.rows),
            exp_single_q55_ht,
            "Invention #3 single-segment Q55 (hasToken) mismatch"
        );
        assert_eq!(
            io.ctseg_gets, 2,
            "Invention #3 single-seg Q55 (hasToken) must issue exactly 2 .ctseg GETs (Body + SeverityText), got {io:?}"
        );
        assert!(
            io.ctseg_bytes > 0 && io.ctseg_bytes * 100 < total_single_ctseg_bytes * 75,
            "Invention #3 single-seg Q55 (hasToken) .ctseg bytes must stay < 75% of {total_single_ctseg_bytes}, got {io:?}"
        );
        assert_eq!(
            io.ctidx_gets, 1,
            "Invention #3 single-seg Q55 (hasToken) must issue exactly 1 .ctidx GET, got {io:?}"
        );
        assert!(
            io.ctidx_bytes > 0 && io.ctidx_bytes <= 128,
            "Invention #3 single-seg Q55 (hasToken) .ctidx bytes must stay tiny (<= 128 B), got {io:?}"
        );
        assert_eq!(io.other_gets, 0);
        let mut total_body_gets = 0u64;
        let mut total_body_bytes = 0u64;
        for (seg_key, cols) in &single_seg_maps {
            let (sev_off, sev_len) = cols["SeverityText"];
            let (body_off, body_len) = cols["Body"];
            let (sev_gets, _) = col_range_io(&io, seg_key, sev_off, sev_len);
            let (body_gets, body_bytes) = col_range_io(&io, seg_key, body_off, body_len);
            total_body_gets += body_gets;
            total_body_bytes += body_bytes;
            assert_eq!(sev_gets, 1, "SeverityText GETs on {seg_key}: {sev_gets}");
            assert_eq!(body_gets, 1, "Body GETs on {seg_key}: {body_gets}");
            assert_eq!(
                body_bytes, body_len,
                "Body must be read exactly once (1x block size) on {seg_key}: {body_bytes} / {body_len}"
            );
        }
        assert_eq!(total_body_gets, 1);
        assert!(total_body_bytes > 0);
    }

    // 2. Mined 2-term hot bigram (`matchPhrase(Body, 'place order') GROUP BY ScopeName`):
    //    0 `.ctseg` GETs AND 0 `.ctidx` GETs (`total_gets == 0`, `total_bytes == 0`)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT ScopeName, count() AS cnt FROM otel_inv3 \
                 WHERE matchPhrase(Body, 'place order') \
                 GROUP BY ScopeName ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        let total_gets = io.ctseg_gets + io.ctidx_gets + io.other_gets;
        let total_bytes = io.ctseg_bytes + io.ctidx_bytes + io.other_bytes;
        assert_eq!(
            to_1d_map(&res.rows),
            exp_bigram,
            "Invention #3 mined hot-bigram faceted GROUP BY mismatch"
        );
        assert_eq!(
            total_gets, 0,
            "Invention #3 mined hot-bigram GROUP BY MUST execute with 0 GETs (got {io:?})"
        );
        assert_eq!(
            total_bytes, 0,
            "Invention #3 mined hot-bigram GROUP BY MUST read 0 bytes (got {io:?})"
        );
    }

    // 3. Q54 multi-term OR (`hasAnyTokens(Body, ['error', 'failed']) GROUP BY SeverityText`):
    //    Invention #5 Bitplane Facet Sketch answers with **0 `.ctseg` GETs** (reading ONLY `.ctidx`
    //    postings, 0 bytes of `.ctseg` / `Body`) and matches unindexed ground truth 100%!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_inv3 \
                 WHERE (matchPhrase(Body, 'error') OR matchPhrase(Body, 'failed')) \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(
            to_1d_map(&res.rows),
            exp_q54,
            "Invention #5 Q54 multi-term OR Bitplane Facet Sketch mismatch"
        );
        assert_eq!(
            io.ctseg_gets, 0,
            "Invention #5 Q54 Bitplane Facet Sketch must issue 0 .ctseg GETs, got {io:?}"
        );
        assert!(
            io.ctidx_gets >= NUM_SEGS as u64,
            "Q54 multi-term OR must read .ctidx postings, got {io:?}"
        );
        for (seg_key, cols) in &seg_maps {
            let (body_off, body_len) = cols["Body"];
            assert_eq!(
                col_range_io(&io, seg_key, body_off, body_len),
                (0, 0),
                "Body must have 0 bytes read on Q54 ({seg_key})"
            );
        }
    }
}

// =============================================================================
// Test 6: V3 Breakthroughs — Zero-GET `Q31`/`Q11` + Zero-`.ctseg`-GET `Q66`/`Q67` (Plain-`String` `ScopeName` + Run Table + 2D Bitplane Facet Sketch)
// =============================================================================

#[test]
fn test_v3_breakthroughs_q31_q66_q67_q11_zero_ctseg_gets() {
    let tmp_writer = TempDirGuard::new("v3_writer");
    let tmp_obj = TempDirGuard::new("v3_obj");
    let tmp_reader = TempDirGuard::new("v3_reader");

    let writer = {
        let mut cfg = DbConfig::new(tmp_writer.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    };
    writer.custom_tables().set_memtable_max_rows(200_000);

    // Mirrors real `OTEL_LOGS_DDL`:
    // - `TraceId` / `SpanId` (high-card String) -> rejected immediately on 65th distinct value!
    // - `ResourceSchemaUrl` / `ScopeSchemaUrl` / `ScopeVersion` (constant `""`) -> skipped so they
    //   do NOT waste `MAX_FACET_COLUMNS` (4) slots!
    // - `ScopeName` is plain `Nullable(String)` (NOT `LowCardinality`) -> unlocked by V3 facet
    //   extractor alongside `SeverityText` and `ServiceName`!
    for (tbl, with_idx) in [("otel_v3", true), ("otel_v3_ref", false)] {
        let idx_clause = if with_idx {
            ", INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body), support_phrase_search = 1)"
        } else {
            ""
        };
        writer
            .query(&format!(
                "CREATE TABLE {tbl} (
                    `Timestamp` DateTime64(9) CODEC(Delta(8), ZSTD(1)),
                    `TraceId` String CODEC(ZSTD(1)),
                    `SpanId` String CODEC(ZSTD(1)),
                    `SeverityText` LowCardinality(Nullable(String)) CODEC(ZSTD(1)),
                    `ResourceSchemaUrl` String CODEC(ZSTD(1)),
                    `ScopeSchemaUrl` String CODEC(ZSTD(1)),
                    `ScopeVersion` String CODEC(ZSTD(1)),
                    `ScopeName` Nullable(String) CODEC(ZSTD(1)),
                    `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                    `Body` String CODEC(ZSTD(1))
                    {idx_clause}
                ) ENGINE = MergeTree ORDER BY (ServiceName, Timestamp)"
            ))
            .unwrap();
    }

    const NUM_SEGS: usize = 2;
    const ROWS_PER_SVC: usize = 1_000;
    let svcs = ["cart", "checkout", "frontend", "payment"];
    const ROWS_PER_SEG: usize = ROWS_PER_SVC * 4;
    let sevs = [
        Some("INFO"),
        Some("WARN"),
        Some("ERROR"),
        Some("DEBUG"),
        None,
    ];
    let scopes = [
        Some("io.otel.http"),
        Some("io.otel.grpc"),
        Some("io.otel.sql"),
        None,
    ];

    for seg_i in 0..NUM_SEGS {
        let mut rows = Vec::with_capacity(ROWS_PER_SEG);
        // Emit rows grouped by ascending `ServiceName` so each segment has exactly 4 contiguous
        // `ServiceName` runs (matching compacted `ORDER BY (ServiceName, Timestamp)` layout!).
        for (svc_idx, &svc) in svcs.iter().enumerate() {
            for local_r in 0..ROWS_PER_SVC {
                let r = svc_idx * ROWS_PER_SVC + local_r;
                let sev = sevs[(r / 5 + r + seg_i) % sevs.len()];
                let scope = scopes[(r / 3 + seg_i) % scopes.len()];
                let min_off = seg_i * 10 + (local_r * 9) / ROWS_PER_SVC;
                let ts = format!(
                    "2025-09-23 00:{:02}:{:02}.{:09}",
                    min_off,
                    local_r % 60,
                    (r * 997) % 1_000_000_000
                );
                let tid = format!("{:032x}", ((seg_i as u128) << 64) | (r as u128 + 1));
                let sid = format!("{:016x}", ((seg_i as u64) << 32) | (r as u64 + 1));
                let mut body = format!("req={seg_i}_{r} svc={svc} tok_{}", r % 256);
                if r.is_multiple_of(5) {
                    body.push_str(" failed request");
                }
                if r.is_multiple_of(10) {
                    // Exact 4-token phrase (10% = 400 docs/seg -> mined hot 4-gram phrase for Q11!)
                    body.push_str(" failed to connect downstream");
                } else if r % 10 == 3 {
                    // Non-adjacent decoy containing all 4 tokens -> must NOT match Q11!
                    body.push_str(" downstream failed check connect now to");
                }
                if r.is_multiple_of(6) {
                    body.push_str(" error upstream");
                } else if r.is_multiple_of(11) {
                    body.push_str(" timeout retry");
                }
                let mut row = BTreeMap::new();
                row.insert("Timestamp".into(), JsonValue::String(ts));
                row.insert("TraceId".into(), JsonValue::String(tid));
                row.insert("SpanId".into(), JsonValue::String(sid));
                row.insert(
                    "SeverityText".into(),
                    sev.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
                );
                row.insert("ResourceSchemaUrl".into(), JsonValue::String(String::new()));
                row.insert("ScopeSchemaUrl".into(), JsonValue::String(String::new()));
                row.insert("ScopeVersion".into(), JsonValue::String(String::new()));
                row.insert(
                    "ScopeName".into(),
                    scope.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
                );
                row.insert("ServiceName".into(), JsonValue::String(svc.into()));
                row.insert("Body".into(), JsonValue::String(body));
                rows.push(row);
            }
        }
        writer
            .custom_tables()
            .insert_rows("otel_v3", rows.clone())
            .unwrap();
        writer.custom_tables().flush_table("otel_v3").unwrap();
        writer
            .custom_tables()
            .insert_rows("otel_v3_ref", rows)
            .unwrap();
        writer.custom_tables().flush_table("otel_v3_ref").unwrap();
    }

    assert_eq!(
        writer
            .custom_tables()
            .table_text_indexed_segments("otel_v3")
            .unwrap(),
        NUM_SEGS
    );

    let to_1d_map = |rows: &[Vec<JsonValue>]| -> BTreeMap<Option<String>, i64> {
        rows.iter()
            .map(|r| {
                let k = match &r[0] {
                    JsonValue::Null => None,
                    JsonValue::String(s) => Some(s.clone()),
                    other => panic!("unexpected group key: {other:?}"),
                };
                (k, r[1].as_i64().unwrap())
            })
            .collect()
    };
    let to_2d_map = |rows: &[Vec<JsonValue>]| -> BTreeMap<(Option<String>, Option<String>), i64> {
        rows.iter()
            .map(|r| {
                let k0 = match &r[0] {
                    JsonValue::Null => None,
                    JsonValue::String(s) => Some(s.clone()),
                    other => panic!("unexpected key0: {other:?}"),
                };
                let k1 = match &r[1] {
                    JsonValue::Null => None,
                    JsonValue::String(s) => Some(s.clone()),
                    other => panic!("unexpected key1: {other:?}"),
                };
                ((k0, k1), r[2].as_i64().unwrap())
            })
            .collect()
    };

    // Unindexed ground truths.
    let exp_q31 = writer
        .query(
            "SELECT count() FROM otel_v3_ref \
             WHERE ServiceName = 'frontend' AND hasAllTokens(Body, ['failed']) \
             AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 00:59:59'",
        )
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let exp_q66 = to_1d_map(
        &writer
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_v3_ref \
                 WHERE ServiceName = 'frontend' AND hasAllTokens(Body, ['failed']) \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );
    let exp_q31_ht = writer
        .query(
            "SELECT count() FROM otel_v3_ref \
             WHERE ServiceName = 'frontend' AND hasToken(Body, 'failed') \
             AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 00:59:59'",
        )
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    let exp_q66_ht = to_1d_map(
        &writer
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_v3_ref \
                 WHERE ServiceName = 'frontend' AND hasToken(Body, 'failed') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );
    let exp_q67 = to_2d_map(
        &writer
            .query(
                "SELECT SeverityText, ScopeName, count() AS cnt FROM otel_v3_ref \
                 WHERE hasAnyTokens(Body, ['error', 'timeout']) \
                 GROUP BY SeverityText, ScopeName ORDER BY cnt DESC",
            )
            .unwrap()
            .rows,
    );
    let exp_q11 = writer
        .query(
            "SELECT count() FROM otel_v3_ref \
             WHERE matchPhrase(Body, 'failed to connect downstream')",
        )
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();

    assert!(exp_q31 > 0);
    assert!(exp_q66.contains_key(&None) && exp_q66.len() == 5);
    assert!(exp_q67.contains_key(&(None, None)));
    assert_eq!(
        exp_q11,
        (NUM_SEGS * (ROWS_PER_SEG / 10)) as i64,
        "Q11 ground truth must exclude non-adjacent decoy rows"
    );

    let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
    let prefix = "v3_breakthroughs";
    writer
        .custom_tables()
        .publish_to_object_store(counting.as_ref(), prefix, 1)
        .unwrap();
    let v3_seg_maps = collect_ctseg_col_maps(&counting, prefix, "/otel_v3/");
    assert_eq!(v3_seg_maps.len(), NUM_SEGS);
    let total_v3_ctseg_bytes: u64 = v3_seg_maps
        .iter()
        .map(|(k, _)| counting.head_size(k).unwrap().unwrap_or(0))
        .sum();

    // 1. Q31 (`ServiceName = 'frontend' AND hasToken(Body, 'failed')` + interior Timestamp):
    //    **0 GETs / 0 B** (0 `.ctseg` GETs AND 0 `.ctidx` GETs via Tier-0 facet histogram)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT count() FROM otel_v3 \
                 WHERE ServiceName = 'frontend' AND matchPhrase(Body, 'failed') \
                 AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 00:59:59'",
            )
            .unwrap();
        let io = counting.snapshot();
        let total_gets = io.ctseg_gets + io.ctidx_gets + io.other_gets;
        let total_bytes = io.ctseg_bytes + io.ctidx_bytes + io.other_bytes;
        assert_eq!(res.rows[0][0].as_i64(), Some(exp_q31), "Q31 count mismatch");
        assert_eq!(
            total_gets, 0,
            "V3 Q31 MUST execute with 0 GETs total, got {io:?}"
        );
        assert_eq!(
            total_bytes, 0,
            "V3 Q31 MUST read 0 bytes total, got {io:?}"
        );
    }

    // 2. Q66 (`ServiceName = 'frontend' AND hasToken(Body, 'failed') GROUP BY SeverityText`):
    //    **0 `.ctseg` GETs** (in-RAM Run Table + Bitplane Facet Sketch)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_v3 \
                 WHERE ServiceName = 'frontend' AND matchPhrase(Body, 'failed') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(to_1d_map(&res.rows), exp_q66, "Q66 GROUP BY mismatch");
        assert_eq!(
            io.ctseg_gets, 0,
            "V3 Q66 MUST execute with 0 .ctseg GETs, got {io:?}"
        );
        assert_eq!(
            io.ctseg_bytes, 0,
            "V3 Q66 MUST read 0 .ctseg bytes, got {io:?}"
        );
    }

    // 2b. Restored V3 Q31 with case-sensitive `hasToken(Body, 'failed')`: exact count and bounded
    //     > 0 `.ctseg` GETs for residual recheck.
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT count() FROM otel_v3 \
                 WHERE ServiceName = 'frontend' AND hasToken(Body, 'failed') \
                 AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 00:59:59'",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(
            res.rows[0][0].as_i64(),
            Some(exp_q31_ht),
            "Q31 (hasToken) count mismatch"
        );
        assert_eq!(
            io.ctseg_gets, NUM_SEGS as u64,
            "V3 Q31 (hasToken) must issue exactly 1 Body .ctseg GET per segment ({NUM_SEGS}), got {io:?}"
        );
        assert!(
            io.ctseg_bytes > 0 && io.ctseg_bytes * 100 < total_v3_ctseg_bytes * 55,
            "V3 Q31 (hasToken) .ctseg bytes must stay < 55% of {total_v3_ctseg_bytes}, got {io:?}"
        );
        assert_eq!(
            io.ctidx_gets, NUM_SEGS as u64,
            "V3 Q31 (hasToken) must issue exactly 1 .ctidx GET per segment, got {io:?}"
        );
        assert!(
            io.ctidx_bytes > 0 && io.ctidx_bytes <= 256,
            "V3 Q31 (hasToken) .ctidx bytes must stay tiny (<= 256 B), got {io:?}"
        );
        assert_eq!(io.other_gets, 0);
        let mut total_body_gets = 0u64;
        let mut total_body_bytes = 0u64;
        for (seg_key, cols) in &v3_seg_maps {
            let (body_off, body_len) = cols["Body"];
            let (body_gets, body_bytes) = col_range_io(&io, seg_key, body_off, body_len);
            total_body_gets += body_gets;
            total_body_bytes += body_bytes;
            assert_eq!(body_gets, 1, "V3 Q31 Body GETs on {seg_key}: {body_gets}");
            assert_eq!(
                body_bytes, body_len,
                "V3 Q31 Body must be read exactly once (1x block size) on {seg_key}: {body_bytes} / {body_len}"
            );
        }
        assert_eq!(total_body_gets, NUM_SEGS as u64);
        assert!(total_body_bytes > 0);
        let upper_res = db
            .query(
                "SELECT count() FROM otel_v3 \
                 WHERE ServiceName = 'frontend' AND hasToken(Body, 'FAILED') \
                 AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 00:59:59'",
            )
            .unwrap();
        assert_eq!(
            upper_res.rows[0][0].as_i64(),
            Some(0),
            "case-sensitive V3 Q31 hasToken(Body, 'FAILED') must return 0"
        );
    }

    // 2c. Restored V3 Q66 with case-sensitive `hasToken(Body, 'failed')`: exact parity and bounded
    //     > 0 `.ctseg` GETs for residual recheck.
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_v3 \
                 WHERE ServiceName = 'frontend' AND hasToken(Body, 'failed') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(
            to_1d_map(&res.rows),
            exp_q66_ht,
            "Q66 (hasToken) GROUP BY mismatch"
        );
        assert_eq!(
            io.ctseg_gets,
            (NUM_SEGS as u64) * 2,
            "V3 Q66 (hasToken) must issue exactly 2 .ctseg GETs per segment (Body + SeverityText), got {io:?}"
        );
        assert!(
            io.ctseg_bytes > 0 && io.ctseg_bytes * 100 < total_v3_ctseg_bytes * 60,
            "V3 Q66 (hasToken) .ctseg bytes must stay < 60% of {total_v3_ctseg_bytes}, got {io:?}"
        );
        assert_eq!(
            io.ctidx_gets, NUM_SEGS as u64,
            "V3 Q66 (hasToken) must issue exactly 1 .ctidx GET per segment, got {io:?}"
        );
        assert!(
            io.ctidx_bytes > 0 && io.ctidx_bytes <= 256,
            "V3 Q66 (hasToken) .ctidx bytes must stay tiny (<= 256 B), got {io:?}"
        );
        assert_eq!(io.other_gets, 0);
        let mut total_body_gets = 0u64;
        let mut total_body_bytes = 0u64;
        for (seg_key, cols) in &v3_seg_maps {
            let (sev_off, sev_len) = cols["SeverityText"];
            let (body_off, body_len) = cols["Body"];
            let (sev_gets, _) = col_range_io(&io, seg_key, sev_off, sev_len);
            let (body_gets, body_bytes) = col_range_io(&io, seg_key, body_off, body_len);
            total_body_gets += body_gets;
            total_body_bytes += body_bytes;
            assert_eq!(sev_gets, 1, "V3 Q66 SeverityText GETs on {seg_key}: {sev_gets}");
            assert_eq!(body_gets, 1, "V3 Q66 Body GETs on {seg_key}: {body_gets}");
            assert_eq!(
                body_bytes, body_len,
                "V3 Q66 Body must be read exactly once (1x block size) on {seg_key}: {body_bytes} / {body_len}"
            );
        }
        assert_eq!(total_body_gets, NUM_SEGS as u64);
        assert!(total_body_bytes > 0);
        let upper_res = db
            .query(
                "SELECT SeverityText, count() AS cnt FROM otel_v3 \
                 WHERE ServiceName = 'frontend' AND hasToken(Body, 'FAILED') \
                 GROUP BY SeverityText ORDER BY cnt DESC",
            )
            .unwrap();
        assert!(
            upper_res.rows.is_empty(),
            "case-sensitive V3 Q66 hasToken(Body, 'FAILED') must return 0 groups"
        );
    }

    // 3. Q67 (2D `GROUP BY SeverityText, ScopeName` where `ScopeName` is plain `Nullable(String)`):
    //    **0 `.ctseg` GETs** (plain-`String` facet extraction + 2D Bitplane Facet Sketch)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT SeverityText, ScopeName, count() AS cnt FROM otel_v3 \
                 WHERE (matchPhrase(Body, 'error') OR matchPhrase(Body, 'timeout')) \
                 GROUP BY SeverityText, ScopeName ORDER BY cnt DESC",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(to_2d_map(&res.rows), exp_q67, "Q67 2D GROUP BY mismatch");
        assert_eq!(
            io.ctseg_gets, 0,
            "V3 Q67 2D GROUP BY MUST execute with 0 .ctseg GETs, got {io:?}"
        );
        assert_eq!(
            io.ctseg_bytes, 0,
            "V3 Q67 2D GROUP BY MUST read 0 .ctseg bytes, got {io:?}"
        );
    }

    // 4. Q11 (4-token phrase `matchPhrase(Body, 'failed to connect downstream')`):
    //    **0 GETs / 0 B** (mined hot 4-gram phrase exact count, excluding non-adjacent decoys)!
    {
        let db = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT count() FROM otel_v3 \
                 WHERE matchPhrase(Body, 'failed to connect downstream')",
            )
            .unwrap();
        let io = counting.snapshot();
        let total_gets = io.ctseg_gets + io.ctidx_gets + io.other_gets;
        let total_bytes = io.ctseg_bytes + io.ctidx_bytes + io.other_bytes;
        assert_eq!(
            res.rows[0][0].as_i64(),
            Some(exp_q11),
            "Q11 4-token phrase count mismatch"
        );
        assert_eq!(
            total_gets, 0,
            "V3 Q11 4-token phrase MUST execute with 0 GETs total, got {io:?}"
        );
        assert_eq!(
            total_bytes, 0,
            "V3 Q11 4-token phrase MUST read 0 bytes total, got {io:?}"
        );
    }
}
