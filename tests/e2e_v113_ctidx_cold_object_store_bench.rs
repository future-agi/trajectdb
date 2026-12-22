//! Real Cold `ObjectStore` (S3-Path) Exact GETs & Bytes Telemetry across ALL 92 SearchBench Queries.
//!
//! - Default fast smoke test (`test_cold_object_store_zero_body_and_zero_timestamp_reads`):
//!   Builds a 4-segment `otel_logs`-like table, publishes it to a `CountingObjectStore` wrapping
//!   `LocalFsObjectStore`, mounts a cold read-only `TrajectDb` from `ObjectStore`, and enforces
//!   hard assertions on exact `ObjectStore` GETs & bytes for Q01, Q61, Q33, and Q68.
//! - `#[ignore]` full 1M 92-query cold `ObjectStore` telemetry benchmark
//!   (`bench_1m_92_queries_cold_object_store_io`):
//!   Publishes `benchmarks/searchbench/data/trajectdb_v2_diet_1m` (`otel_logs`, 1,000,000 rows) to
//!   a temporary `LocalFsObjectStore` wrapped in `CountingObjectStore`, mounts a brand-new cold
//!   read-only `TrajectDb` BEFORE EVERY QUERY (so `LruBlockCache` + Tier-1/doc_len caches start
//!   100% cold for every single query), runs all 92 queries from `queries_trajectdb.sql` via the
//!   real SQL executor (`db.query`), measures mount-time metadata I/O separately from per-query
//!   execution I/O, and writes `benchmarks/searchbench/v2_cold_object_store_io_1m.json`.
//!
//! Set `TRAJECTDB_SEARCHBENCH_REPORT` to write timings and I/O to another path. Set
//! `TRAJECTDB_SEARCHBENCH_ROWS` to a new JSONL path to capture every result, then run
//! `python3 benchmarks/searchbench/compare_cold.py <path>` and
//! `python3 benchmarks/searchbench/compare_fixture.py <path>` for result checks.
//! Use the public fixture only. The optional JSONL includes log bodies.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::error::Result;
use trajectdb::storage::custom_tables::{CustomRow, CustomTableStore};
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
            "trajectdb_e2e_v113_cold_os_{tag}_{}_{nanos}_{seq}",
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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct IoSnapshot {
    ctseg_gets: u64,
    ctseg_bytes: u64,
    ctidx_gets: u64,
    ctidx_bytes: u64,
    other_gets: u64,
    other_bytes: u64,
}

impl IoSnapshot {
    fn total_gets(&self) -> u64 {
        self.ctseg_gets + self.ctidx_gets + self.other_gets
    }

    fn total_bytes(&self) -> u64 {
        self.ctseg_bytes + self.ctidx_bytes + self.other_bytes
    }

    fn add(&mut self, rhs: IoSnapshot) {
        self.ctseg_gets += rhs.ctseg_gets;
        self.ctseg_bytes += rhs.ctseg_bytes;
        self.ctidx_gets += rhs.ctidx_gets;
        self.ctidx_bytes += rhs.ctidx_bytes;
        self.other_gets += rhs.other_gets;
        self.other_bytes += rhs.other_bytes;
    }
}

/// Transparent `ObjectStore` wrapper over `LocalFsObjectStore` that records exact GET counts and
/// bytes transferred, separated into `.ctseg`, `.ctidx`, and other metadata objects.
struct CountingObjectStore {
    inner: LocalFsObjectStore,
    ctseg_gets: AtomicU64,
    ctseg_bytes: AtomicU64,
    ctidx_gets: AtomicU64,
    ctidx_bytes: AtomicU64,
    other_gets: AtomicU64,
    other_bytes: AtomicU64,
    per_key_bytes: Mutex<BTreeMap<String, u64>>,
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
            per_key_bytes: Mutex::new(BTreeMap::new()),
        })
    }

    fn reset_counts(&self) {
        self.ctseg_gets.store(0, Ordering::SeqCst);
        self.ctseg_bytes.store(0, Ordering::SeqCst);
        self.ctidx_gets.store(0, Ordering::SeqCst);
        self.ctidx_bytes.store(0, Ordering::SeqCst);
        self.other_gets.store(0, Ordering::SeqCst);
        self.other_bytes.store(0, Ordering::SeqCst);
        self.per_key_bytes.lock().unwrap().clear();
    }

    fn snapshot(&self) -> IoSnapshot {
        IoSnapshot {
            ctseg_gets: self.ctseg_gets.load(Ordering::SeqCst),
            ctseg_bytes: self.ctseg_bytes.load(Ordering::SeqCst),
            ctidx_gets: self.ctidx_gets.load(Ordering::SeqCst),
            ctidx_bytes: self.ctidx_bytes.load(Ordering::SeqCst),
            other_gets: self.other_gets.load(Ordering::SeqCst),
            other_bytes: self.other_bytes.load(Ordering::SeqCst),
        }
    }

    fn inspect_raw(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn record_read(&self, key: &str, bytes: u64) {
        if key.ends_with(".ctseg") {
            self.ctseg_gets.fetch_add(1, Ordering::SeqCst);
            self.ctseg_bytes.fetch_add(bytes, Ordering::SeqCst);
        } else if key.ends_with(".ctidx") {
            self.ctidx_gets.fetch_add(1, Ordering::SeqCst);
            self.ctidx_bytes.fetch_add(bytes, Ordering::SeqCst);
        } else {
            self.other_gets.fetch_add(1, Ordering::SeqCst);
            self.other_bytes.fetch_add(bytes, Ordering::SeqCst);
        }
        *self
            .per_key_bytes
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_insert(0) += bytes;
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
        self.record_read(key, out.len() as u64);
        Ok(out)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let out = self.inner.get_range(key, start, end_inclusive)?;
        self.record_read(key, out.len() as u64);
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
) -> Result<(TrajectDb, IoSnapshot, f64)> {
    store.reset_counts();
    let t0 = Instant::now();
    let mut cfg = DbConfig::new(scratch_dir);
    cfg.read_only = true;
    cfg.cold_store = Some(Arc::clone(store) as Arc<dyn ObjectStore>);
    cfg.object_store_prefix = prefix.to_string();
    cfg.enable_query_cache = false;
    cfg.max_query_ms = Some(120_000);
    let db = TrajectDb::open(cfg)?;
    let mount_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let mount_io = store.snapshot();
    store.reset_counts();
    Ok((db, mount_io, mount_ms))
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

// =============================================================================
// (a) Default Fast Smoke Test: Cold ObjectStore Zero-Body, Zero-Timestamp & Sparse Tile Reads
// =============================================================================

#[test]
fn test_cold_object_store_zero_body_and_zero_timestamp_reads() {
    let tmp_writer = TempDirGuard::new("smoke_writer");
    let tmp_obj = TempDirGuard::new("smoke_obj");
    let tmp_reader = TempDirGuard::new("smoke_reader");

    // 1. Build a 4-segment `otel_logs`-like table with 2 full/partial tiles per segment
    //    (40,000 rows/seg × 4 segments = 160,000 rows total) so per-tile Range-GETs are observable.
    let writer = {
        let mut cfg = DbConfig::new(tmp_writer.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).expect("open writer db")
    };
    writer.custom_tables().set_memtable_max_rows(100_000);
    writer
        .query(
            "CREATE TABLE otel_logs (
                `Timestamp` DateTime64(9) CODEC(Delta(8), ZSTD(1)),
                `ServiceName` LowCardinality(String) CODEC(ZSTD(1)),
                `SeverityText` LowCardinality(String) CODEC(ZSTD(1)),
                `Body` String CODEC(ZSTD(1)),
                INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body), support_phrase_search = 1)
            ) ENGINE = MergeTree ORDER BY (ServiceName, Timestamp)",
        )
        .expect("create otel_logs table");

    const NUM_SEGS: usize = 4;
    const ROWS_PER_SEG: usize = 65_536; // 2 equal 32,768-row tiles per segment (8 equal tiles total)
    let mut expected_error_total: i64 = 0;
    let mut expected_error_by_minute: BTreeMap<i64, i64> = BTreeMap::new();
    let mut expected_charge_rows: usize = 0;
    let mut rng_state = 0x9E37_79B9_7F4A_7C15u64;

    // Base epoch: 2025-09-23 00:00:00 UTC in nanoseconds.
    const BASE_EPOCH_SECS: i64 = 1_758_585_600;

    for seg_i in 0..NUM_SEGS {
        let mut rows: Vec<CustomRow> = Vec::with_capacity(ROWS_PER_SEG);
        for r in 0..ROWS_PER_SEG {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let h1 = rng_state;
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let h2 = rng_state;

            // Seg 0: 00:00..00:04, Seg 1: 00:05..00:09, Seg 2: 00:10..00:14, Seg 3: 00:15..00:19
            let minute_offset = (seg_i * 5 + (r * 5) / ROWS_PER_SEG) as i64;
            let sec_in_min = (r % 60) as i64;
            let nanos = (r % 1_000_000) as i64;
            let ts_str = format!(
                "2025-09-23 00:{:02}:{:02}.{:09}",
                minute_offset, sec_in_min, nanos
            );
            let minute_ns = (BASE_EPOCH_SECS + minute_offset * 60) * 1_000_000_000;

            let is_error = r % 20 == 0;
            // Rare `"charge"` token ONLY in Tile 0 (rows 0..40) of Segment 0 => 1 of 8 equal tiles!
            let is_charge = seg_i == 0 && r < 40;
            // Checkout failed-order rows across segments, with >= 250 exclusively in Tile 1 of
            // Segment 3 (rows 50_000..50_250) so Q68 top-100 DESC prunes Segs 0..2 AND Tile 0 of Seg 3!
            let is_checkout_fail = (50_000..50_250).contains(&r) || (seg_i < 3 && r == 100);

            let svc = if is_checkout_fail {
                "checkout"
            } else if is_charge {
                "payment"
            } else if r % 3 == 0 {
                "frontend"
            } else {
                "cart"
            };
            let sev = if is_error || is_checkout_fail {
                "ERROR"
            } else {
                "INFO"
            };

            let mut body = format!(
                "svc={svc} seg={seg_i} seq={r} payload={h1:016x}-{h2:016x} detail_blob_{:08x}",
                (h1 ^ h2) as u32
            );
            if is_error {
                body.push_str(" error upstream timeout");
                expected_error_total += 1;
                *expected_error_by_minute.entry(minute_ns).or_insert(0) += 1;
            }
            if is_charge {
                // Vary TF so BM25 ranking is non-trivial.
                for _ in 0..=(r % 3) {
                    body.push_str(" charge");
                }
                expected_charge_rows += 1;
            }
            if is_checkout_fail {
                body.push_str(" failed to place order");
            }

            let mut row = BTreeMap::new();
            row.insert("Timestamp".into(), JsonValue::String(ts_str));
            row.insert("ServiceName".into(), JsonValue::String(svc.into()));
            row.insert("SeverityText".into(), JsonValue::String(sev.into()));
            row.insert("Body".into(), JsonValue::String(body));
            rows.push(row);
        }
        writer.custom_tables().insert_rows("otel_logs", rows).unwrap();
        writer.custom_tables().flush_table("otel_logs").unwrap();
    }

    assert_eq!(
        writer
            .custom_tables()
            .table_disk_stats("otel_logs")
            .unwrap()
            .segment_count,
        NUM_SEGS
    );
    assert_eq!(
        writer
            .custom_tables()
            .table_text_indexed_segments("otel_logs")
            .unwrap(),
        NUM_SEGS
    );

    // 2. Publish to `CountingObjectStore` wrapping `LocalFsObjectStore`.
    let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
    let prefix = "smoke_searchbench";
    writer
        .custom_tables()
        .publish_to_object_store(counting.as_ref(), prefix, 1)
        .unwrap();

    let keys = counting.list(prefix).unwrap();
    let mut total_ctseg_bytes: u64 = 0;
    let mut total_ctidx_bytes: u64 = 0;
    let mut total_body_col_bytes: u64 = 0;
    let mut total_ts_col_bytes: u64 = 0;
    let mut ctseg_count = 0usize;
    let mut ctidx_count = 0usize;
    for k in &keys {
        let sz = counting.head_size(k).unwrap().unwrap_or(0);
        if k.ends_with(".ctseg") {
            total_ctseg_bytes += sz;
            let raw = counting.inspect_raw(k).unwrap();
            let cols = parse_ctseg_col_ranges(&raw);
            total_body_col_bytes += cols["Body"].1;
            total_ts_col_bytes += cols["Timestamp"].1;
            ctseg_count += 1;
        } else if k.ends_with(".ctidx") {
            total_ctidx_bytes += sz;
            ctidx_count += 1;
        }
    }
    assert_eq!(ctseg_count, NUM_SEGS);
    assert_eq!(ctidx_count, NUM_SEGS);
    assert!(
        total_ctseg_bytes > 1_000_000,
        "expected multi-MiB published .ctseg corpus, got {total_ctseg_bytes} B"
    );
    assert!(
        total_body_col_bytes > 0 && total_body_col_bytes < total_ctseg_bytes,
        "expected non-empty Body column strictly smaller than full .ctseg corpus"
    );
    assert!(
        total_ts_col_bytes > 0 && total_body_col_bytes + total_ts_col_bytes < total_ctseg_bytes,
        "expected non-empty Timestamp column with Body+Timestamp strictly smaller than full .ctseg corpus"
    );

    // 3. Q01: `hasAllTokens(Body, ['error'])` => 0 `.ctseg` GETs AND 0 `.ctidx` posting GETs (Tier-0 df only!).
    {
        let (db, _mount_io, _) = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query("SELECT count() FROM otel_logs WHERE hasAllTokens(Body, ['error'])")
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_i64(), Some(expected_error_total));
        assert_eq!(
            io.ctseg_gets, 0,
            "Q01 hasAllTokens must hit 0 .ctseg GETs on cold ObjectStore, got {io:?}"
        );
        assert_eq!(
            io.ctseg_bytes, 0,
            "Q01 hasAllTokens must read 0 .ctseg bytes on cold ObjectStore, got {io:?}"
        );
        assert_eq!(
            io.ctidx_gets, 0,
            "Q01 hasAllTokens must hit 0 .ctidx posting GETs (Tier-0 exact df only!), got {io:?}"
        );
        assert_eq!(
            io.ctidx_bytes, 0,
            "Q01 hasAllTokens must read 0 .ctidx posting bytes (Tier-0 exact df only!), got {io:?}"
        );
    }

    // 3b. Q01 (case-sensitive `hasToken`): `.ctidx` pre-filters candidates and exact-case
    //     residual recheck scans bounded candidate `Body` tiles from `.ctseg` (unlike Tier-0
    //     `hasAllTokens`).
    {
        let (db, _mount_io, _) = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query("SELECT count() FROM otel_logs WHERE hasToken(Body, 'error')")
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_i64(), Some(expected_error_total));
        assert_eq!(
            io.ctseg_gets,
            NUM_SEGS as u64,
            "Q01 hasToken must issue exactly 1 Body .ctseg GET per segment ({NUM_SEGS}), got {io:?}"
        );
        assert_eq!(
            io.ctseg_bytes,
            total_body_col_bytes,
            "Q01 hasToken must read exactly the summed Body column bytes ({total_body_col_bytes} B, 0 B of Timestamp/ServiceName/SeverityText), got {io:?}"
        );
        assert_eq!(
            io.ctidx_gets,
            NUM_SEGS as u64,
            "Q01 hasToken must issue exactly 1 .ctidx posting GET per segment ({NUM_SEGS}), got {io:?}"
        );
        assert!(
            io.ctidx_bytes > 0 && io.ctidx_bytes <= 256 && io.ctidx_bytes * 1000 < total_ctidx_bytes,
            "Q01 hasToken .ctidx posting bytes must be > 0, <= 256 B, and < 0.1% of total_ctidx_bytes ({total_ctidx_bytes}), got {io:?}"
        );
        assert_eq!(
            io.other_gets, 0,
            "Q01 hasToken must not read non-segment objects, got {io:?}"
        );
        let upper_res = db
            .query("SELECT count() FROM otel_logs WHERE hasToken(Body, 'ERROR')")
            .unwrap();
        assert_eq!(
            upper_res.rows[0][0].as_i64(),
            Some(0),
            "case-sensitive hasToken(Body, 'ERROR') must not match lowercase 'error'"
        );
    }

    // 4. Q61: `hasAllTokens` + `GROUP BY toStartOfMinute(Timestamp)` => 0 `.ctseg` GETs.
    {
        let (db, _mount_io, _) = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt \
                 FROM otel_logs \
                 WHERE hasAllTokens(Body, ['error']) \
                 GROUP BY minute ORDER BY minute",
            )
            .unwrap();
        let io = counting.snapshot();
        let got_by_min: BTreeMap<i64, i64> = res
            .rows
            .iter()
            .map(|r| (r[0].as_i64().unwrap(), r[1].as_i64().unwrap()))
            .collect();
        assert_eq!(got_by_min, expected_error_by_minute);
        assert_eq!(
            io.ctseg_gets, 0,
            "Q61 hasAllTokens must hit 0 .ctseg GETs (0 bytes of Timestamp & Body!), got {io:?}"
        );
        assert_eq!(
            io.ctseg_bytes, 0,
            "Q61 hasAllTokens must read 0 .ctseg bytes (0 bytes of Timestamp & Body!), got {io:?}"
        );
    }

    // 4b. Q61 (case-sensitive `hasToken`): exact-case residual recheck reads bounded `.ctseg`
    //     and `.ctidx` GETs.
    {
        let (db, _mount_io, _) = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt \
                 FROM otel_logs \
                 WHERE hasToken(Body, 'error') \
                 GROUP BY minute ORDER BY minute",
            )
            .unwrap();
        let io = counting.snapshot();
        let got_by_min: BTreeMap<i64, i64> = res
            .rows
            .iter()
            .map(|r| (r[0].as_i64().unwrap(), r[1].as_i64().unwrap()))
            .collect();
        assert_eq!(got_by_min, expected_error_by_minute);
        assert_eq!(
            io.ctseg_gets,
            (NUM_SEGS as u64) * 2,
            "Q61 hasToken must issue exactly 2 .ctseg GETs per segment (Body + Timestamp = {}), got {io:?}",
            (NUM_SEGS as u64) * 2
        );
        assert_eq!(
            io.ctseg_bytes,
            total_body_col_bytes + total_ts_col_bytes,
            "Q61 hasToken must read exactly the summed Body + Timestamp column bytes ({} B, 0 B of ServiceName/SeverityText), got {io:?}",
            total_body_col_bytes + total_ts_col_bytes
        );
        assert_eq!(
            io.ctidx_gets,
            NUM_SEGS as u64,
            "Q61 hasToken must issue exactly 1 .ctidx posting GET per segment ({NUM_SEGS}), got {io:?}"
        );
        assert!(
            io.ctidx_bytes > 0 && io.ctidx_bytes <= 256 && io.ctidx_bytes * 1000 < total_ctidx_bytes,
            "Q61 hasToken .ctidx posting bytes must be > 0, <= 256 B, and < 0.1% of total_ctidx_bytes ({total_ctidx_bytes}), got {io:?}"
        );
        assert_eq!(
            io.other_gets, 0,
            "Q61 hasToken must not read non-segment objects, got {io:?}"
        );
        let upper_res = db
            .query(
                "SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt \
                 FROM otel_logs \
                 WHERE hasToken(Body, 'ERROR') \
                 GROUP BY minute ORDER BY minute",
            )
            .unwrap();
        assert!(
            upper_res.rows.is_empty(),
            "case-sensitive Q61 hasToken(Body, 'ERROR') must return 0 groups, got {:?}",
            upper_res.rows
        );
    }

    // 5. Q33: `BM25_SCORE` => reads ONLY sparse `.ctseg` tiles via per-tile Range-GETs!
    {
        let (db, _mount_io, _) = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT Timestamp, ServiceName, Body FROM otel_logs \
                 WHERE hasToken(Body, 'charge') \
                 ORDER BY BM25_SCORE(Body, 'charge') DESC LIMIT 100",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(res.rows.len(), expected_charge_rows);
        assert!(
            io.ctseg_gets > 0,
            "Q33 must read sparse .ctseg tiles for Body/Timestamp/ServiceName projection"
        );
        assert!(
            io.ctseg_bytes * 4 < total_ctseg_bytes,
            "Q33 sparse 40-row BM25 over 4 segments (8 tiles) must read < 25% of total .ctseg ({total_ctseg_bytes} B), read {} B ({io:?})",
            io.ctseg_bytes
        );
    }

    // 6. Q68: `recent ORDER BY Timestamp DESC LIMIT 100` => sparse per-tile Range-GETs!
    {
        let (db, _mount_io, _) = open_cold_remote_db(tmp_reader.path(), &counting, prefix).unwrap();
        let res = db
            .query(
                "SELECT Timestamp, ServiceName, SeverityText, Body FROM otel_logs \
                 WHERE ServiceName = 'checkout' AND hasAllTokens(Body, ['failed', 'order']) \
                   AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 00:30:00' \
                 ORDER BY Timestamp DESC LIMIT 100",
            )
            .unwrap();
        let io = counting.snapshot();
        assert_eq!(res.rows.len(), 100);
        // Verify strictly non-increasing timestamps and all rows from the latest segment (00:15..00:19).
        let mut prev_ts: Option<String> = None;
        for row in &res.rows {
            let ts = row[0].as_str().unwrap().to_string();
            assert!(
                ts.starts_with("2025-09-23 00:1"),
                "expected top-100 DESC from latest segment (00:15..00:19), got {ts}"
            );
            if let Some(ref prev) = prev_ts {
                assert!(prev >= &ts, "timestamps not DESC: {prev} < {ts}");
            }
            prev_ts = Some(ts);
        }
        assert!(io.ctseg_gets > 0, "Q68 must materialize projected columns");
        assert!(
            io.ctseg_bytes * 2 < total_ctseg_bytes,
            "Q68 recent ORDER BY Timestamp DESC LIMIT 100 over 4 segments must read < 50% of total .ctseg ({total_ctseg_bytes} B), read {} B ({io:?})",
            io.ctseg_bytes
        );
    }
}

// =============================================================================
// (b) `#[ignore]` Full 1M 92-Query Cold `ObjectStore` Telemetry Benchmark
// =============================================================================

struct ParsedQuery {
    id: String,
    task: String,
    filter: String,
    sql: String,
}

fn parse_queries_sql(path: &Path) -> Vec<ParsedQuery> {
    let raw = fs::read_to_string(path).expect("read queries_trajectdb.sql");
    let mut out = Vec::new();
    let mut cur_id: Option<String> = None;
    let mut cur_task = String::new();
    let mut cur_filter = String::new();
    for line_raw in raw.lines() {
        let line = line_raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("--") {
            let meta = rest.trim();
            if let Some(tok) = meta.split_whitespace().next()
                && tok.starts_with('Q')
                && tok.len() >= 2
                && tok[1..].bytes().all(|b| b.is_ascii_digit())
            {
                cur_id = Some(tok.to_ascii_uppercase());
                cur_task.clear();
                cur_filter.clear();
                for part in meta.split_whitespace().skip(1) {
                    if let Some(v) = part.strip_prefix("task=") {
                        cur_task = v.to_string();
                    } else if let Some(v) = part.strip_prefix("filter=") {
                        cur_filter = v.to_string();
                    }
                }
            }
            continue;
        }
        if let Some(id) = cur_id.take() {
            let sql = line.trim_end_matches(';').to_string();
            out.push(ParsedQuery {
                id,
                task: std::mem::take(&mut cur_task),
                filter: std::mem::take(&mut cur_filter),
                sql,
            });
        }
    }
    out
}

/// Exact 57-shared query IDs supported by all 4 engines in `hippo-20261105`.
const SHARED_57_QIDS: &[&str] = &[
    "Q01", "Q02", "Q03", "Q04", "Q05", "Q06", "Q07", "Q08", "Q09", "Q10", "Q11", "Q12", "Q14",
    "Q15", "Q16", "Q17", "Q18", "Q19", "Q20", "Q21", "Q25", "Q26", "Q27", "Q28", "Q29", "Q30",
    "Q31", "Q32", "Q54", "Q55", "Q56", "Q57", "Q58", "Q60", "Q61", "Q62", "Q63", "Q64", "Q65",
    "Q66", "Q67", "Q68", "Q69", "Q70", "Q71", "Q72", "Q73", "Q74", "Q75", "Q76", "Q77", "Q78",
    "Q79", "Q80", "Q81", "Q82", "Q83",
];

fn is_shared_57(qid: &str) -> bool {
    SHARED_57_QIDS.contains(&qid)
}

fn geomean(vals: &[f64]) -> f64 {
    let pos: Vec<f64> = vals.iter().copied().filter(|&v| v > 0.0).collect();
    if pos.is_empty() {
        return 0.0;
    }
    let sum_ln: f64 = pos.iter().map(|v| v.ln()).sum();
    (sum_ln / pos.len() as f64).exp()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = if m > 2 { m as i64 - 3 } else { m as i64 + 9 };
    let doy = (153 * m_adj + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_ts_ns_any(val: &JsonValue) -> Option<i64> {
    match val {
        JsonValue::Int(i) => Some(*i),
        JsonValue::Float(f) => Some(*f as i64),
        JsonValue::String(raw) => {
            let s = raw.trim();
            if s.is_empty() {
                return None;
            }
            if let Ok(i) = s.parse::<i64>() {
                return Some(i);
            }
            let s = s.strip_suffix('Z').or_else(|| s.strip_suffix("+00:00")).unwrap_or(s);
            let sep = s.find(['T', ' '])?;
            let date = &s[..sep];
            let time = &s[sep + 1..];
            let mut dp = date.split('-');
            let year: i64 = dp.next()?.parse().ok()?;
            let month: u32 = dp.next()?.parse().ok()?;
            let day: u32 = dp.next()?.parse().ok()?;
            let (hms, frac) = match time.split_once('.') {
                Some((h, f)) => (h, f),
                None => (time, ""),
            };
            let mut tp = hms.split(':');
            let hour: i64 = tp.next()?.parse().ok()?;
            let min: i64 = tp.next()?.parse().ok()?;
            let sec: i64 = tp.next()?.parse().ok()?;
            let mut ns_digits = [b'0'; 9];
            for (idx, b) in frac.bytes().take_while(|b| b.is_ascii_digit()).take(9).enumerate() {
                ns_digits[idx] = b;
            }
            let sub_ns: i64 = std::str::from_utf8(&ns_digits).ok()?.parse().ok()?;
            let total_secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
            Some(total_secs * 1_000_000_000 + sub_ns)
        }
        _ => None,
    }
}

fn json_to_i64(v: &JsonValue) -> Option<i64> {
    match v {
        JsonValue::Int(i) => Some(*i),
        JsonValue::Float(f) => Some(*f as i64),
        JsonValue::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn norm_group_part(v: &JsonValue) -> String {
    match v {
        JsonValue::Int(i) if i.abs() >= 1_000_000_000_000_000 => format!("ts:{i}"),
        JsonValue::String(s) => {
            if s.len() >= 19
                && s.as_bytes().get(4) == Some(&b'-')
                && s.as_bytes().get(7) == Some(&b'-')
                && let Some(ns) = parse_ts_ns_any(v)
            {
                return format!("ts:{ns}");
            }
            s.clone()
        }
        other => other.to_string(),
    }
}

/// How much of a query's answer `verify_row_against_oracle` was able to compare (TRA-70).
/// Only `Exact` may be reported as an exact oracle match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OracleCheck {
    /// Full answer compared: the count/join value, or the group_by key -> count map (and order).
    Exact,
    /// Row count plus the compared top-5 values: timestamp and service of the first 5 rows
    /// (top_k), or whichever of the first 5 timestamps, first 5 services and the last timestamp
    /// the oracle stores (recent). The oracle's top-5 `row_id` and BM25 values are not compared:
    /// the queries do not select them.
    Top5,
    /// The oracle stores only a row count (unordered `LIMIT` queries, Q76-Q83); rows not verified.
    RowCountOnly,
}

impl OracleCheck {
    fn label(self) -> &'static str {
        match self {
            OracleCheck::Exact => "EXACT_MATCH",
            OracleCheck::Top5 => "TOP5_MATCH",
            OracleCheck::RowCountOnly => "ROWCOUNT_ONLY",
        }
    }
}

fn verify_row_against_oracle(
    qid: &str,
    task: &str,
    rows: &[Vec<JsonValue>],
    oracle_ent: &JsonValue,
) -> std::result::Result<OracleCheck, String> {
    let check = match task {
        "count" | "join" => {
            let exp = oracle_ent
                .get("count")
                .and_then(json_to_i64)
                .ok_or_else(|| format!("{qid}: missing oracle count"))?;
            let got = rows
                .first()
                .and_then(|r| r.first())
                .and_then(json_to_i64)
                .ok_or_else(|| format!("{qid}: missing result count"))?;
            if got != exp {
                return Err(format!("{qid}: count mismatch got={got} expected={exp}"));
            }
            OracleCheck::Exact
        }
        "group_by" => {
            let exp_obj = oracle_ent
                .get("groups")
                .and_then(|g| g.as_object())
                .ok_or_else(|| format!("{qid}: missing oracle groups"))?;
            let mut exp_map: BTreeMap<String, i64> = BTreeMap::new();
            for (raw_k, raw_v) in exp_obj {
                let parts: Vec<String> = if raw_k.contains('|') {
                    raw_k
                        .split('|')
                        .map(|p| norm_group_part(&JsonValue::String(p.to_string())))
                        .collect()
                } else {
                    vec![norm_group_part(&JsonValue::String(raw_k.clone()))]
                };
                let cnt = json_to_i64(raw_v).ok_or_else(|| format!("{qid}: bad oracle count"))?;
                exp_map.insert(parts.join("|"), cnt);
            }
            let mut got_map: BTreeMap<String, i64> = BTreeMap::new();
            let mut got_seq: Vec<(String, i64)> = Vec::with_capacity(rows.len());
            for r in rows {
                if r.len() < 2 {
                    return Err(format!("{qid}: malformed group_by row"));
                }
                let nk = r[..r.len() - 1]
                    .iter()
                    .map(norm_group_part)
                    .collect::<Vec<_>>()
                    .join("|");
                let cnt = json_to_i64(r.last().unwrap())
                    .ok_or_else(|| format!("{qid}: non-integer group_by count"))?;
                if got_map.insert(nk.clone(), cnt).is_some() {
                    return Err(format!("{qid}: duplicate group key {nk}"));
                }
                got_seq.push((nk, cnt));
            }
            if got_map != exp_map {
                return Err(format!(
                    "{qid}: group map mismatch got={got_map:?} exp={exp_map:?}"
                ));
            }
            let desc = oracle_ent
                .get("description")
                .and_then(|d| match d {
                    JsonValue::String(s) => Some(s.as_str()),
                    _ => None,
                })
                .unwrap_or("");
            if !desc.to_ascii_lowercase().contains("no order by")
                && let Some(JsonValue::Array(ord)) = oracle_ent.get("ordered_rows")
            {
                let mut exp_seq: Vec<(String, i64)> = Vec::with_capacity(ord.len());
                for item in ord {
                    let keys = match item.get("keys") {
                        Some(JsonValue::Array(ks)) => ks
                            .iter()
                            .map(norm_group_part)
                            .collect::<Vec<_>>()
                            .join("|"),
                        _ => return Err(format!("{qid}: malformed ordered_rows entry")),
                    };
                    let cnt = item
                        .get("count")
                        .and_then(json_to_i64)
                        .ok_or_else(|| format!("{qid}: malformed ordered_rows count"))?;
                    exp_seq.push((keys, cnt));
                }
                if got_seq.iter().map(|x| x.1).collect::<Vec<_>>()
                    != exp_seq.iter().map(|x| x.1).collect::<Vec<_>>()
                {
                    return Err(format!("{qid}: ordered_rows count order mismatch"));
                }
                if got_seq != exp_seq {
                    // Check tie-groups
                    let mut idx = 0;
                    while idx < exp_seq.len() {
                        let mut j = idx + 1;
                        while j < exp_seq.len() && exp_seq[j].1 == exp_seq[idx].1 {
                            j += 1;
                        }
                        let mut gset: Vec<&str> =
                            got_seq[idx..j].iter().map(|x| x.0.as_str()).collect();
                        let mut eset: Vec<&str> =
                            exp_seq[idx..j].iter().map(|x| x.0.as_str()).collect();
                        gset.sort_unstable();
                        eset.sort_unstable();
                        if gset != eset {
                            return Err(format!("{qid}: ordered_rows key order mismatch"));
                        }
                        idx = j;
                    }
                }
            }
            OracleCheck::Exact
        }
        "top_k" => {
            let exp_rows = oracle_ent
                .get("rows")
                .and_then(json_to_i64)
                .ok_or_else(|| format!("{qid}: missing oracle rows"))?
                as usize;
            if rows.len() != exp_rows {
                return Err(format!("{qid}: got_rows={} expected={exp_rows}", rows.len()));
            }
            match oracle_ent.get("top5") {
                Some(JsonValue::Array(top5)) if !top5.is_empty() => {
                    if rows.len() < top5.len() {
                        return Err(format!("{qid}: fewer rows than top5"));
                    }
                    for (i, exp_item) in top5.iter().enumerate() {
                        let r = &rows[i];
                        if r.len() < 3 {
                            return Err(format!("{qid}: row {i} has <3 columns"));
                        }
                        let got_ns = parse_ts_ns_any(&r[0])
                            .ok_or_else(|| format!("{qid}: bad top5 ts at {i}"))?;
                        let exp_ns = exp_item
                            .get("timestamp_ns")
                            .and_then(json_to_i64)
                            .ok_or_else(|| format!("{qid}: missing exp timestamp_ns"))?;
                        let got_svc = match &r[1] {
                            JsonValue::String(s) => s.as_str(),
                            _ => "",
                        };
                        let exp_svc = match exp_item.get("service") {
                            Some(JsonValue::String(s)) => s.as_str(),
                            _ => "",
                        };
                        if got_ns != exp_ns || got_svc != exp_svc {
                            return Err(format!(
                                "{qid}: top5[{i}] mismatch got=({got_ns}, {got_svc}) exp=({exp_ns}, {exp_svc})"
                            ));
                        }
                    }
                    // Rows after the fifth are not in the oracle, and the oracle's top-5 row_id and
                    // BM25 values are not compared because the query returns only (Timestamp,
                    // ServiceName, Body): never "exact".
                    OracleCheck::Top5
                }
                _ => OracleCheck::RowCountOnly,
            }
        }
        "recent" => {
            let exp_rows = oracle_ent
                .get("rows")
                .and_then(json_to_i64)
                .ok_or_else(|| format!("{qid}: missing oracle rows"))?
                as usize;
            if rows.len() != exp_rows {
                return Err(format!("{qid}: got_rows={} expected={exp_rows}", rows.len()));
            }
            let mut compared_row_values = false;
            if let Some(JsonValue::Array(ts_arr)) = oracle_ent.get("top5_timestamps")
                && !ts_arr.is_empty()
            {
                compared_row_values = true;
                if rows.len() < ts_arr.len() {
                    return Err(format!("{qid}: fewer rows than top5_timestamps"));
                }
                let svc_arr = oracle_ent.get("top5_services").and_then(|v| match v {
                    JsonValue::Array(a) => Some(a),
                    _ => None,
                });
                for (i, exp_ts_v) in ts_arr.iter().enumerate() {
                    let r = &rows[i];
                    if r.len() < 2 {
                        return Err(format!("{qid}: recent row {i} has <2 columns"));
                    }
                    let got_ns = parse_ts_ns_any(&r[0])
                        .ok_or_else(|| format!("{qid}: bad recent ts at {i}"))?;
                    let exp_ns = parse_ts_ns_any(exp_ts_v)
                        .ok_or_else(|| format!("{qid}: bad exp ts at {i}"))?;
                    if got_ns / 1000 != exp_ns / 1000 {
                        return Err(format!(
                            "{qid}: recent top5_ts[{i}] mismatch got={} exp={}",
                            r[0], exp_ts_v
                        ));
                    }
                    if let Some(svcs) = svc_arr
                        && let Some(JsonValue::String(exp_svc)) = svcs.get(i)
                    {
                        let got_svc = match &r[1] {
                            JsonValue::String(s) => s.as_str(),
                            _ => "",
                        };
                        if got_svc != exp_svc.as_str() {
                            return Err(format!(
                                "{qid}: recent top5_svc[{i}] mismatch got={got_svc} exp={exp_svc}"
                            ));
                        }
                    }
                }
            }
            if let Some(exp_last_v) = oracle_ent.get("last_timestamp")
                && let Some(last_row) = rows.last()
            {
                compared_row_values = true;
                let got_last_v = last_row
                    .first()
                    .ok_or_else(|| format!("{qid}: empty last row"))?;
                let got_last = parse_ts_ns_any(got_last_v)
                    .ok_or_else(|| format!("{qid}: bad last_timestamp"))?;
                let exp_last = parse_ts_ns_any(exp_last_v)
                    .ok_or_else(|| format!("{qid}: bad exp last_timestamp"))?;
                if got_last / 1000 != exp_last / 1000 {
                    return Err(format!(
                        "{qid}: recent last_timestamp mismatch got={got_last_v} exp={exp_last_v}"
                    ));
                }
            }
            if compared_row_values {
                // Middle rows are not in the oracle: never "exact".
                OracleCheck::Top5
            } else {
                // Unordered `LIMIT` query with a row-count-only oracle (Q76-Q83).
                OracleCheck::RowCountOnly
            }
        }
        other => return Err(format!("{qid}: unknown task {other}")),
    };
    Ok(check)
}

#[test]
fn test_tra70_oracle_verifier_catches_mutations_and_handles_timestamps() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let oracle_path = manifest_dir.join("benchmarks/searchbench/oracle_1m.json");
    let raw = fs::read_to_string(&oracle_path).expect("read oracle_1m.json");
    let oracle_root = trajectdb::codec::json::parse(&raw).expect("parse oracle_1m.json");
    let queries = oracle_root.get("queries").expect("queries object");

    // Q54 group_by: exact match succeeds, key swap fails, order swap fails.
    let q54 = queries.get("Q54").unwrap();
    let ok_q54 = vec![
        vec![JsonValue::String("error".into()), JsonValue::Int(125916)],
        vec![JsonValue::String("info".into()), JsonValue::Int(10102)],
        vec![JsonValue::String("warn".into()), JsonValue::Int(1083)],
        vec![JsonValue::String("trace".into()), JsonValue::Int(15)],
    ];
    assert_eq!(
        verify_row_against_oracle("Q54", "group_by", &ok_q54, q54).unwrap(),
        OracleCheck::Exact
    );
    let bad_q54_swap = vec![
        vec![JsonValue::String("info".into()), JsonValue::Int(125916)],
        vec![JsonValue::String("error".into()), JsonValue::Int(10102)],
        vec![JsonValue::String("warn".into()), JsonValue::Int(1083)],
        vec![JsonValue::String("trace".into()), JsonValue::Int(15)],
    ];
    assert!(verify_row_against_oracle("Q54", "group_by", &bad_q54_swap, q54).is_err());

    // Q61 minute epoch ns matches ISO oracle minute.
    let q61 = queries.get("Q61").unwrap();
    assert_eq!(
        verify_row_against_oracle(
            "Q61",
            "group_by",
            &[vec![
                JsonValue::Int(1758585600000000000),
                JsonValue::Int(101481),
            ]],
            q61,
        )
        .unwrap(),
        OracleCheck::Exact
    );

    // Q33 top_k: exact top5 passes, wrong service in top5 fails even with 100 rows.
    let q33 = queries.get("Q33").unwrap();
    let mut rows_q33: Vec<Vec<JsonValue>> = match q33.get("top5") {
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .map(|e| {
                vec![
                    JsonValue::String(
                        e.get("timestamp_ns").unwrap().to_string(),
                    ),
                    e.get("service").unwrap().clone(),
                    JsonValue::String("Charge request received.".into()),
                ]
            })
            .collect(),
        _ => panic!("missing top5"),
    };
    while rows_q33.len() < 100 {
        rows_q33.push(vec![
            JsonValue::String("2025-09-23 00:00:00.001000000".into()),
            JsonValue::String("payment".into()),
            JsonValue::String("Charge request received.".into()),
        ]);
    }
    // TRA-70: the oracle stores only the top 5 rows, so a passing top_k check is Top5, never Exact.
    assert_eq!(
        verify_row_against_oracle("Q33", "top_k", &rows_q33, q33).unwrap(),
        OracleCheck::Top5
    );
    rows_q33[0][1] = JsonValue::String("wrong".into());
    assert!(verify_row_against_oracle("Q33", "top_k", &rows_q33, q33).is_err());

    // TRA-70: Q76-Q83 (unordered `LIMIT 100` recent queries) have a row-count-only oracle.
    // 100 arbitrary rows must grade RowCountOnly (never Exact), and a wrong count must fail.
    let arbitrary_row = || {
        vec![
            JsonValue::String("1".into()),
            JsonValue::String("x".into()),
            JsonValue::String("y".into()),
            JsonValue::String("z".into()),
        ]
    };
    let mut count_only_ids: Vec<&str> = Vec::new();
    let all_queries = queries.as_object().expect("oracle queries object");
    for (qid, ent) in all_queries {
        let task = match ent.get("task") {
            Some(JsonValue::String(s)) => s.as_str(),
            _ => continue,
        };
        if task != "top_k" && task != "recent" {
            continue;
        }
        let n = ent
            .get("rows")
            .and_then(json_to_i64)
            .unwrap_or_else(|| panic!("{qid}: missing oracle rows")) as usize;
        let rows_any: Vec<Vec<JsonValue>> = (0..n).map(|_| arbitrary_row()).collect();
        let graded = verify_row_against_oracle(qid, task, &rows_any, ent);
        assert_ne!(
            graded,
            Ok(OracleCheck::Exact),
            "{qid}: top_k/recent must never grade as an exact oracle match"
        );
        if graded == Ok(OracleCheck::RowCountOnly) {
            count_only_ids.push(qid.as_str());
            let short = &rows_any[..n.saturating_sub(1)];
            assert!(
                verify_row_against_oracle(qid, task, short, ent).is_err(),
                "{qid}: wrong row count must fail"
            );
        }
    }
    for qid in ["Q76", "Q77", "Q78", "Q79", "Q80", "Q81", "Q82", "Q83"] {
        assert!(
            count_only_ids.contains(&qid),
            "{qid} must grade RowCountOnly, got count-only set {count_only_ids:?}"
        );
    }
}

#[test]
fn test_tra70_python_oracle_self_test_passes() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let output = std::process::Command::new("python3")
        .arg("-I")
        .arg(manifest_dir.join("benchmarks/searchbench/run_searchbench.py"))
        .arg("--self-test-oracle")
        .current_dir(&manifest_dir)
        .output()
        .expect("run python3 benchmarks/searchbench/run_searchbench.py --self-test-oracle");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "SearchBench oracle self-test failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("SEARCHBENCH_ORACLE_SELF_TEST_OK"),
        "SearchBench oracle self-test did not report success:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // TRA-70: regression tests for compare_cold.py (the capture comparator that
    // compare_fixture.py builds on) and for the per-attempt checks in run_searchbench.py.
    // Discovery puts its start directory on sys.path, so isolated mode still finds the
    // sibling modules. The tests need only the standard library and oracle_1m.json; the
    // Parquet ingest test also uses PyArrow when it is installed and is skipped otherwise.
    let output = std::process::Command::new("python3")
        .args(["-I", "-B", "-m", "unittest", "discover", "-v"])
        .args(["-s", "benchmarks/searchbench", "-p", "test_searchbench_oracle.py"])
        .current_dir(&manifest_dir)
        .output()
        .expect("run python3 -m unittest on benchmarks/searchbench/test_searchbench_oracle.py");
    assert!(
        output.status.success(),
        "SearchBench oracle regression tests failed ({}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore]
fn bench_1m_92_queries_cold_object_store_io() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sb_dir = manifest_dir.join("benchmarks/searchbench");
    let data_dir = sb_dir.join("data/trajectdb_v2_diet_1m");
    let queries_path = sb_dir.join("queries_trajectdb.sql");
    let oracle_path = sb_dir.join("oracle_1m.json");
    let out_json_path = std::env::var_os("TRAJECTDB_SEARCHBENCH_REPORT")
        .map(PathBuf::from)
        .unwrap_or_else(|| sb_dir.join("v2_cold_object_store_io_1m.json"));

    assert!(
        data_dir.exists(),
        "missing {} — set up 1M SearchBench data before running bench_1m_92_queries_cold_object_store_io",
        data_dir.display()
    );
    assert!(
        oracle_path.exists(),
        "missing {} — required for 92/92 parity verification",
        oracle_path.display()
    );
    // Optional full result capture for compare_cold.py and compare_fixture.py. Serialization
    // stays outside the mount and query timers. `create_new` never overwrites an earlier capture.
    let mut result_file = std::env::var_os("TRAJECTDB_SEARCHBENCH_ROWS")
        .map(|path| fs::File::create_new(path).expect("create fresh result JSONL"));
    let oracle_raw = fs::read_to_string(&oracle_path).expect("read oracle_1m.json");
    let oracle_root = trajectdb::codec::json::parse(&oracle_raw).expect("parse oracle_1m.json");
    let oracle_queries = oracle_root.get("queries").expect("oracle queries map");

    let queries = parse_queries_sql(&queries_path);
    assert_eq!(queries.len(), 92, "expected 92 queries in queries_trajectdb.sql");

    // 1. Open local `trajectdb_v2_diet_1m` custom tables and publish `otel_logs` to a temporary
    //    `LocalFsObjectStore` wrapped in `CountingObjectStore`.
    let local_ct = CustomTableStore::open(&data_dir).expect("open trajectdb_v2_diet_1m");
    let disk_stats = local_ct
        .table_disk_stats("otel_logs")
        .expect("table_disk_stats otel_logs");
    let indexed_segs = local_ct
        .table_text_indexed_segments("otel_logs")
        .expect("table_text_indexed_segments");

    let tmp_obj = TempDirGuard::new("1m_obj_store");
    let tmp_reader = TempDirGuard::new("1m_cold_reader");
    let counting = Arc::new(CountingObjectStore::new(tmp_obj.path()).unwrap());
    let prefix = "searchbench_1m_v2";

    let t_pub = Instant::now();
    let manifest_key = local_ct
        .publish_to_object_store(counting.as_ref(), prefix, 1)
        .expect("publish otel_logs to LocalFsObjectStore");
    let pub_ms = t_pub.elapsed().as_secs_f64() * 1000.0;

    let mut published_ctseg_bytes = 0u64;
    let mut published_ctidx_bytes = 0u64;
    let mut published_other_bytes = 0u64;
    for k in counting.list(prefix).unwrap() {
        let sz = counting.head_size(&k).unwrap().unwrap_or(0);
        if k.ends_with(".ctseg") {
            published_ctseg_bytes += sz;
        } else if k.ends_with(".ctidx") {
            published_ctidx_bytes += sz;
        } else {
            published_other_bytes += sz;
        }
    }
    println!(
        "Published otel_logs ({} segs, {} ctidx) to LocalFsObjectStore in {:.1} ms (manifest={}): \
         ctseg={:.2} MiB, ctidx={:.2} MiB, other={:.2} KiB",
        disk_stats.segment_count,
        indexed_segs,
        pub_ms,
        manifest_key,
        published_ctseg_bytes as f64 / (1024.0 * 1024.0),
        published_ctidx_bytes as f64 / (1024.0 * 1024.0),
        published_other_bytes as f64 / 1024.0,
    );

    // 2. Execute ALL 92 queries, mounting a brand-new cold read-only `TrajectDb` from `ObjectStore`
    //    BEFORE EVERY SINGLE QUERY so block cache + Tier-1/doc_len caches start 100% cold.
    struct QueryTelemetry {
        id: String,
        task: String,
        filter: String,
        shared_57: bool,
        io: IoSnapshot,
        mount_io: IoSnapshot,
        mount_ms: f64,
        cold_ms: f64,
        returned_rows: usize,
        first_cell: Option<String>,
        oracle_check: OracleCheck,
    }

    let mut records: Vec<QueryTelemetry> = Vec::with_capacity(92);
    let mut mount_sum = IoSnapshot::default();
    let mut mount_ms_vals: Vec<f64> = Vec::with_capacity(92);

    for q in &queries {
        let (db, mount_io, mount_ms) =
            open_cold_remote_db(tmp_reader.path(), &counting, prefix).expect("cold remote mount");
        mount_sum.add(mount_io);
        mount_ms_vals.push(mount_ms);

        let t0 = Instant::now();
        let res = db
            .query(&q.sql)
            .unwrap_or_else(|e| panic!("{} failed on cold remote ObjectStore: {e}", q.id));
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let io = counting.snapshot();
        drop(db);

        let oracle_ent = oracle_queries
            .get(&q.id)
            .unwrap_or_else(|| panic!("missing oracle entry for {}", q.id));
        let oracle_check = verify_row_against_oracle(&q.id, &q.task, &res.rows, oracle_ent)
            .unwrap_or_else(|err| panic!("SearchBench 1M cold ObjectStore oracle failure: {err}"));

        let first_cell = res.rows.first().and_then(|r| r.first()).map(|v| match v {
            JsonValue::Int(i) => i.to_string(),
            JsonValue::Float(f) => format!("{f:.6}"),
            JsonValue::String(s) => s.clone(),
            other => format!("{other:?}"),
        });

        println!(
            "  {} [{:<8}] {:7.2} ms | ctseg: {:3} GETs / {:9} B | ctidx: {:3} GETs / {:9} B | total: {:3} GETs / {:9} B | rows={}",
            q.id,
            q.task,
            cold_ms,
            io.ctseg_gets,
            io.ctseg_bytes,
            io.ctidx_gets,
            io.ctidx_bytes,
            io.total_gets(),
            io.total_bytes(),
            res.rows.len(),
        );

        if let Some(file) = result_file.as_mut() {
            let rows = res.rows.iter().cloned().map(JsonValue::Array).collect();
            let record = JsonValue::Object(BTreeMap::from([
                ("id".to_string(), JsonValue::String(q.id.clone())),
                ("rows".to_string(), JsonValue::Array(rows)),
            ]));
            let line = record.to_canonical_string();
            writeln!(file, "{line}").expect("write result JSONL");
        }

        records.push(QueryTelemetry {
            id: q.id.clone(),
            task: q.task.clone(),
            filter: q.filter.clone(),
            shared_57: is_shared_57(&q.id),
            io,
            mount_io,
            mount_ms,
            cold_ms,
            returned_rows: res.rows.len(),
            first_cell,
            oracle_check,
        });
    }

    // TRA-70: report how much of each answer the oracle could compare. Only `Exact` counts as an
    // exact oracle match; top-5-only and row-count-only passes are listed separately.
    let n_exact = records
        .iter()
        .filter(|r| r.oracle_check == OracleCheck::Exact)
        .count();
    let n_top5 = records
        .iter()
        .filter(|r| r.oracle_check == OracleCheck::Top5)
        .count();
    let n_rowcount_only = records
        .iter()
        .filter(|r| r.oracle_check == OracleCheck::RowCountOnly)
        .count();
    assert_eq!(n_exact + n_top5 + n_rowcount_only, records.len());
    println!(
        "Oracle checks (92 queries, all passed): EXACT_MATCH={n_exact} (full answer), \
         TOP5_MATCH={n_top5} (row count + the stored top-5 timestamps/services and last timestamp), \
         ROWCOUNT_ONLY={n_rowcount_only} (row count only)"
    );

    // Hard architectural sanity checks on the real 1M dataset!
    let q01 = records.iter().find(|r| r.id == "Q01").unwrap();
    assert_eq!(q01.io.ctseg_gets, 0, "1M Q01 must hit 0 .ctseg GETs");
    assert_eq!(q01.io.ctidx_gets, 0, "1M Q01 must hit 0 .ctidx posting GETs");
    assert_eq!(q01.first_cell.as_deref(), Some("101481"));

    let q61 = records.iter().find(|r| r.id == "Q61").unwrap();
    assert_eq!(
        q61.io.ctseg_gets, 0,
        "1M Q61 must hit 0 .ctseg GETs (0 bytes of Timestamp & Body!)"
    );

    // 3. Aggregate totals for 57-shared, all-92, and per-group!
    let mut tot_57 = IoSnapshot::default();
    let mut tot_92 = IoSnapshot::default();
    let mut tot_57_with_mount = IoSnapshot::default();
    let mut tot_92_with_mount = IoSnapshot::default();
    let mut ms_57 = Vec::new();
    let mut ms_92 = Vec::new();
    let mut ms_57_incl_mount = Vec::new();
    let mut ms_92_incl_mount = Vec::new();
    let mut zero_ctseg_92 = 0usize;
    let mut zero_ctseg_57 = 0usize;
    let mut zero_total_92 = 0usize;
    let mut zero_total_57 = 0usize;

    for r in &records {
        tot_92.add(r.io);
        tot_92_with_mount.add(r.io);
        tot_92_with_mount.add(r.mount_io);
        ms_92.push(r.cold_ms);
        ms_92_incl_mount.push(r.cold_ms + r.mount_ms);
        if r.io.ctseg_gets == 0 {
            zero_ctseg_92 += 1;
        }
        if r.io.total_gets() == 0 {
            zero_total_92 += 1;
        }
        if r.shared_57 {
            tot_57.add(r.io);
            tot_57_with_mount.add(r.io);
            tot_57_with_mount.add(r.mount_io);
            ms_57.push(r.cold_ms);
            ms_57_incl_mount.push(r.cold_ms + r.mount_ms);
            if r.io.ctseg_gets == 0 {
                zero_ctseg_57 += 1;
            }
            if r.io.total_gets() == 0 {
                zero_total_57 += 1;
            }
        }
    }

    let first_mount = records[0].mount_io;
    let avg_mount_ms = mount_ms_vals.iter().sum::<f64>() / mount_ms_vals.len() as f64;
    let gm_57 = geomean(&ms_57);
    let gm_92 = geomean(&ms_92);
    let gm_57_incl_mount = geomean(&ms_57_incl_mount);
    let gm_92_incl_mount = geomean(&ms_92_incl_mount);

    println!("\n=== 1M COLD OBJECTSTORE I/O SUMMARY (LocalFsObjectStore + CountingObjectStore) ===");
    println!(
        "Per-mount metadata (Header/Footer/Tier-0/Minute-Runs): {} GETs / {:.2} KiB \
         (ctseg={} GETs / {:.2} KiB, ctidx={} GETs / {:.2} KiB, other={} GETs / {:.2} KiB, avg_mount={:.2} ms)",
        first_mount.total_gets(),
        first_mount.total_bytes() as f64 / 1024.0,
        first_mount.ctseg_gets,
        first_mount.ctseg_bytes as f64 / 1024.0,
        first_mount.ctidx_gets,
        first_mount.ctidx_bytes as f64 / 1024.0,
        first_mount.other_gets,
        first_mount.other_bytes as f64 / 1024.0,
        avg_mount_ms,
    );
    println!(
        "57-Shared Query Execution I/O (cold caches, excl. mount): {} GETs / {:.2} MiB \
         (ctseg={} GETs / {:.2} MiB, ctidx={} GETs / {:.2} MiB) | zero-.ctseg={}/57, zero-GET={}/57 | geomean={:.2} ms",
        tot_57.total_gets(),
        tot_57.total_bytes() as f64 / (1024.0 * 1024.0),
        tot_57.ctseg_gets,
        tot_57.ctseg_bytes as f64 / (1024.0 * 1024.0),
        tot_57.ctidx_gets,
        tot_57.ctidx_bytes as f64 / (1024.0 * 1024.0),
        zero_ctseg_57,
        zero_total_57,
        gm_57,
    );
    println!(
        "57-Shared Full Cold-Restart I/O (incl. per-query mount):  {} GETs / {:.2} MiB \
         (ctseg={} GETs / {:.2} MiB, ctidx={} GETs / {:.2} MiB, other={} GETs / {:.2} MiB)",
        tot_57_with_mount.total_gets(),
        tot_57_with_mount.total_bytes() as f64 / (1024.0 * 1024.0),
        tot_57_with_mount.ctseg_gets,
        tot_57_with_mount.ctseg_bytes as f64 / (1024.0 * 1024.0),
        tot_57_with_mount.ctidx_gets,
        tot_57_with_mount.ctidx_bytes as f64 / (1024.0 * 1024.0),
        tot_57_with_mount.other_gets,
        tot_57_with_mount.other_bytes as f64 / (1024.0 * 1024.0),
    );
    println!(
        "All-92 Query Execution I/O (cold caches, excl. mount):    {} GETs / {:.2} MiB \
         (ctseg={} GETs / {:.2} MiB, ctidx={} GETs / {:.2} MiB) | zero-.ctseg={}/92, zero-GET={}/92 | geomean={:.2} ms",
        tot_92.total_gets(),
        tot_92.total_bytes() as f64 / (1024.0 * 1024.0),
        tot_92.ctseg_gets,
        tot_92.ctseg_bytes as f64 / (1024.0 * 1024.0),
        tot_92.ctidx_gets,
        tot_92.ctidx_bytes as f64 / (1024.0 * 1024.0),
        zero_ctseg_92,
        zero_total_92,
        gm_92,
    );
    println!(
        "All-92 Full Cold-Restart I/O (incl. per-query mount):     {} GETs / {:.2} MiB \
         (ctseg={} GETs / {:.2} MiB, ctidx={} GETs / {:.2} MiB, other={} GETs / {:.2} MiB)",
        tot_92_with_mount.total_gets(),
        tot_92_with_mount.total_bytes() as f64 / (1024.0 * 1024.0),
        tot_92_with_mount.ctseg_gets,
        tot_92_with_mount.ctseg_bytes as f64 / (1024.0 * 1024.0),
        tot_92_with_mount.ctidx_gets,
        tot_92_with_mount.ctidx_bytes as f64 / (1024.0 * 1024.0),
        tot_92_with_mount.other_gets,
        tot_92_with_mount.other_bytes as f64 / (1024.0 * 1024.0),
    );

    // 4. Write exact structured JSON to `benchmarks/searchbench/v2_cold_object_store_io_1m.json`.
    let fmt_snap = |s: IoSnapshot| -> String {
        format!(
            "{{\"ctseg_gets\":{},\"ctseg_bytes\":{},\"ctidx_gets\":{},\"ctidx_bytes\":{},\"other_gets\":{},\"other_bytes\":{},\"total_gets\":{},\"total_bytes\":{},\"ctseg_mib\":{:.4},\"ctidx_mib\":{:.4},\"total_mib\":{:.4}}}",
            s.ctseg_gets,
            s.ctseg_bytes,
            s.ctidx_gets,
            s.ctidx_bytes,
            s.other_gets,
            s.other_bytes,
            s.total_gets(),
            s.total_bytes(),
            s.ctseg_bytes as f64 / (1024.0 * 1024.0),
            s.ctidx_bytes as f64 / (1024.0 * 1024.0),
            s.total_bytes() as f64 / (1024.0 * 1024.0),
        )
    };

    let mut json = String::with_capacity(64 * 1024);
    json.push_str("{\n");
    json.push_str("  \"dataset\": \"otel_logs_1m\",\n");
    json.push_str("  \"row_count\": 1000000,\n");
    json.push_str("  \"storage_backend\": \"LocalFsObjectStore (wrapped in CountingObjectStore)\",\n");
    json.push_str("  \"cold_protocol\": \"Fresh read-only TrajectDb mounted from ObjectStore before every single query (empty LruBlockCache, empty Tier-1/doc_len caches, query_cache disabled)\",\n");
    json.push_str(&format!(
        "  \"source_data_dir\": {},\n",
        json_escape(&data_dir.display().to_string())
    ));
    json.push_str(&format!("  \"num_segments\": {},\n", disk_stats.segment_count));
    json.push_str(&format!("  \"text_indexed_segments\": {},\n", indexed_segs));
    json.push_str(&format!(
        "  \"published_bytes\": {{\"ctseg_bytes\":{},\"ctidx_bytes\":{},\"other_bytes\":{},\"total_bytes\":{},\"ctseg_mib\":{:.2},\"ctidx_mib\":{:.2},\"total_mib\":{:.2}}},\n",
        published_ctseg_bytes,
        published_ctidx_bytes,
        published_other_bytes,
        published_ctseg_bytes + published_ctidx_bytes + published_other_bytes,
        published_ctseg_bytes as f64 / (1024.0 * 1024.0),
        published_ctidx_bytes as f64 / (1024.0 * 1024.0),
        (published_ctseg_bytes + published_ctidx_bytes + published_other_bytes) as f64 / (1024.0 * 1024.0),
    ));
    json.push_str(&format!(
        "  \"per_mount_metadata_io\": {{\"io\":{},\"avg_mount_ms\":{:.2}}},\n",
        fmt_snap(first_mount),
        avg_mount_ms,
    ));
    json.push_str(&format!(
        "  \"totals_57_shared\": {{\"query_io\":{},\"full_cold_with_mount_io\":{},\"zero_ctseg_queries\":{},\"zero_get_queries\":{},\"geomean_cold_ms\":{:.2},\"geomean_cold_incl_mount_ms\":{:.2}}},\n",
        fmt_snap(tot_57),
        fmt_snap(tot_57_with_mount),
        zero_ctseg_57,
        zero_total_57,
        gm_57,
        gm_57_incl_mount,
    ));
    json.push_str(&format!(
        "  \"totals_all_92\": {{\"query_io\":{},\"full_cold_with_mount_io\":{},\"zero_ctseg_queries\":{},\"zero_get_queries\":{},\"geomean_cold_ms\":{:.2},\"geomean_cold_incl_mount_ms\":{:.2}}},\n",
        fmt_snap(tot_92),
        fmt_snap(tot_92_with_mount),
        zero_ctseg_92,
        zero_total_92,
        gm_92,
        gm_92_incl_mount,
    ));
    json.push_str(&format!(
        "  \"oracle_checks\": {{\"EXACT_MATCH\":{n_exact},\"TOP5_MATCH\":{n_top5},\"ROWCOUNT_ONLY\":{n_rowcount_only}}},\n"
    ));
    json.push_str("  \"queries\": {\n");
    for (idx, r) in records.iter().enumerate() {
        let comma = if idx + 1 < records.len() { "," } else { "" };
        let fc = r
            .first_cell
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        json.push_str(&format!(
            "    {}: {{\"task\":{},\"filter\":{},\"shared_57\":{},\"ctseg_gets\":{},\"ctseg_bytes\":{},\"ctidx_gets\":{},\"ctidx_bytes\":{},\"other_gets\":{},\"other_bytes\":{},\"total_gets\":{},\"total_bytes\":{},\"mount_gets\":{},\"mount_bytes\":{},\"mount_ms\":{:.2},\"cold_ms\":{:.2},\"cold_incl_mount_ms\":{:.2},\"returned_rows\":{},\"first_cell\":{},\"oracle_check\":{}}}{}\n",
            json_escape(&r.id),
            json_escape(&r.task),
            json_escape(&r.filter),
            r.shared_57,
            r.io.ctseg_gets,
            r.io.ctseg_bytes,
            r.io.ctidx_gets,
            r.io.ctidx_bytes,
            r.io.other_gets,
            r.io.other_bytes,
            r.io.total_gets(),
            r.io.total_bytes(),
            r.mount_io.total_gets(),
            r.mount_io.total_bytes(),
            r.mount_ms,
            r.cold_ms,
            r.cold_ms + r.mount_ms,
            r.returned_rows,
            fc,
            json_escape(r.oracle_check.label()),
            comma,
        ));
    }
    json.push_str("  }\n}\n");
    fs::write(&out_json_path, &json).expect("write v2_cold_object_store_io_1m.json");
    println!("Wrote exact telemetry JSON to {}", out_json_path.display());
}
