//! Native ClickBench 100M Parquet Bulk Loader & 43-Query Benchmark Runner for TrajectDB.
//!
//! Zero extra crates — built strictly on `std`, workspace `arrow-array`/`arrow-schema`/`parquet`,
//! and `trajectdb`.
//!
//! Capabilities:
//! 1. **Parallel Native Parquet -> Typed Columnar Bulk Loader (`ingest_columnar_segment_no_wal`)**:
//!    - Dynamically inspects the 105-column Arrow schema of `hits_*.parquet` (ClickBench
//!      `athena_partitioned/hits_0..99.parquet` or monolithic `hits.parquet`).
//!    - Creates `CREATE TABLE hits (...) ENGINE = MergeTree ORDER BY (CounterID, EventDate, UserID, EventTime, WatchID)`.
//!    - Converts `EventDate` (days since 1970-01-01) -> `YYYY-MM-DD` via O(1) civil-from-days integer
//!      math + small cache, and `EventTime`/`ClientEventTime`/`LocalEventTime` -> Unix nanoseconds
//!      (`secs * 1_000_000_000`).
//!    - Streams Parquet files across `--workers` threads directly into 105 flat `BulkColumnInput`
//!      vectors, ingests sorted compressed `.ctseg` + `.pgm` segments bypassing WAL, and drops
//!      vectors immediately after each segment for bounded peak RSS.
//! 2. **Official 43-Query ClickBench Benchmark Runner (`Q00`–`Q42`)**:
//!    - Embeds all 43 official ClickBench queries verbatim (`clickhouse/queries.sql`).
//!    - Strictly disables the SQL query cache (`enable_query_cache = false`, `query_cache_capacity = 0`)
//!      and verifies `query_cache_hits == 0` in both stdout and `--out-json`.
//!    - Matches official ClickBench `benchmark-common.sh` protocol: by default clears TrajectDB's
//!      internal block cache before run 0 of each query (`--clear-cache-per-query`), then runs
//!      `--tries` (default `3`) consecutive tries without clearing cache between tries `0, 1, 2`.
//!    - Supports `--load-only` / `--skip-load` / `--drop-os-caches` / `--only-queries` so Linux
//!      runs can flush OS page cache (`echo 3 > /proc/sys/vm/drop_caches`) cleanly between load
//!      and cold query sweeps.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use arrow_array::{
    Array, BinaryArray, BinaryViewArray, BooleanArray, Date32Array, Date64Array,
    FixedSizeBinaryArray, Float16Array, Float32Array, Float64Array, Int8Array, Int16Array,
    Int32Array, Int64Array, LargeBinaryArray, LargeStringArray, RecordBatch, StringArray,
    StringViewArray, TimestampMicrosecondArray, TimestampMillisecondArray,
    TimestampNanosecondArray, TimestampSecondArray, UInt8Array, UInt16Array, UInt32Array,
    UInt64Array,
};
use arrow_schema::{DataType, Schema, TimeUnit};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use trajectdb::codec::compress::CompressionProfile;
use trajectdb::codec::json::JsonValue;
use trajectdb::error::{DbError, Result};
use trajectdb::storage::custom_tables::BulkColumnInput;
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, TrajectDb};

const TABLE_NAME: &str = "hits";
const PARQUET_READ_BATCH_ROWS: usize = 65_536;
const MONOLITHIC_FILE_SPLIT_THRESHOLD_ROWS: usize = 2_000_000;
const MONOLITHIC_TARGET_SEGMENT_ROWS: usize = 1_000_000;
const LARGE_TABLE_ROW_THRESHOLD: u64 = 10_000_000;
const DEFAULT_BLOCK_CACHE_LARGE_MB: usize = 16_384;
const DEFAULT_BLOCK_CACHE_SMALL_MB: usize = 512;
const DEFAULT_TIMEOUT_MS: u64 = 300_000;
const DEFAULT_MAX_QUERY_MEMORY_MB: usize = 16_384;

const SORT_KEY_COLS: [&str; 5] = ["CounterID", "EventDate", "UserID", "EventTime", "WatchID"];

/// All 43 official ClickBench queries (`Q00`..`Q42`), verbatim from `clickhouse/queries.sql`.
///
/// Note: `duckdb/queries.sql` is byte-for-byte identical except `Q27` and `Q28` spell
/// `length(...)` as `STRLEN(...)` (both are supported natively by TrajectDB).
const CLICKBENCH_QUERIES: [&str; 43] = [
    // Q00
    "SELECT COUNT(*) FROM hits;",
    // Q01
    "SELECT COUNT(*) FROM hits WHERE AdvEngineID <> 0;",
    // Q02
    "SELECT SUM(AdvEngineID), COUNT(*), AVG(ResolutionWidth) FROM hits;",
    // Q03
    "SELECT AVG(UserID) FROM hits;",
    // Q04
    "SELECT COUNT(DISTINCT UserID) FROM hits;",
    // Q05
    "SELECT COUNT(DISTINCT SearchPhrase) FROM hits;",
    // Q06
    "SELECT MIN(EventDate), MAX(EventDate) FROM hits;",
    // Q07
    "SELECT AdvEngineID, COUNT(*) FROM hits WHERE AdvEngineID <> 0 GROUP BY AdvEngineID ORDER BY COUNT(*) DESC;",
    // Q08
    "SELECT RegionID, COUNT(DISTINCT UserID) AS u FROM hits GROUP BY RegionID ORDER BY u DESC LIMIT 10;",
    // Q09
    "SELECT RegionID, SUM(AdvEngineID), COUNT(*) AS c, AVG(ResolutionWidth), COUNT(DISTINCT UserID) FROM hits GROUP BY RegionID ORDER BY c DESC LIMIT 10;",
    // Q10
    "SELECT MobilePhoneModel, COUNT(DISTINCT UserID) AS u FROM hits WHERE MobilePhoneModel <> '' GROUP BY MobilePhoneModel ORDER BY u DESC LIMIT 10;",
    // Q11
    "SELECT MobilePhone, MobilePhoneModel, COUNT(DISTINCT UserID) AS u FROM hits WHERE MobilePhoneModel <> '' GROUP BY MobilePhone, MobilePhoneModel ORDER BY u DESC LIMIT 10;",
    // Q12
    "SELECT SearchPhrase, COUNT(*) AS c FROM hits WHERE SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY c DESC LIMIT 10;",
    // Q13
    "SELECT SearchPhrase, COUNT(DISTINCT UserID) AS u FROM hits WHERE SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY u DESC LIMIT 10;",
    // Q14
    "SELECT SearchEngineID, SearchPhrase, COUNT(*) AS c FROM hits WHERE SearchPhrase <> '' GROUP BY SearchEngineID, SearchPhrase ORDER BY c DESC LIMIT 10;",
    // Q15
    "SELECT UserID, COUNT(*) FROM hits GROUP BY UserID ORDER BY COUNT(*) DESC LIMIT 10;",
    // Q16
    "SELECT UserID, SearchPhrase, COUNT(*) FROM hits GROUP BY UserID, SearchPhrase ORDER BY COUNT(*) DESC LIMIT 10;",
    // Q17
    "SELECT UserID, SearchPhrase, COUNT(*) FROM hits GROUP BY UserID, SearchPhrase LIMIT 10;",
    // Q18
    "SELECT UserID, extract(minute FROM EventTime) AS m, SearchPhrase, COUNT(*) FROM hits GROUP BY UserID, m, SearchPhrase ORDER BY COUNT(*) DESC LIMIT 10;",
    // Q19
    "SELECT UserID FROM hits WHERE UserID = 435090932899640449;",
    // Q20
    "SELECT COUNT(*) FROM hits WHERE URL LIKE '%google%';",
    // Q21
    "SELECT SearchPhrase, MIN(URL), COUNT(*) AS c FROM hits WHERE URL LIKE '%google%' AND SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY c DESC LIMIT 10;",
    // Q22
    "SELECT SearchPhrase, MIN(URL), MIN(Title), COUNT(*) AS c, COUNT(DISTINCT UserID) FROM hits WHERE Title LIKE '%Google%' AND URL NOT LIKE '%.google.%' AND SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY c DESC LIMIT 10;",
    // Q23
    "SELECT * FROM hits WHERE URL LIKE '%google%' ORDER BY EventTime LIMIT 10;",
    // Q24
    "SELECT SearchPhrase FROM hits WHERE SearchPhrase <> '' ORDER BY EventTime LIMIT 10;",
    // Q25
    "SELECT SearchPhrase FROM hits WHERE SearchPhrase <> '' ORDER BY SearchPhrase LIMIT 10;",
    // Q26
    "SELECT SearchPhrase FROM hits WHERE SearchPhrase <> '' ORDER BY EventTime, SearchPhrase LIMIT 10;",
    // Q27
    "SELECT CounterID, AVG(length(URL)) AS l, COUNT(*) AS c FROM hits WHERE URL <> '' GROUP BY CounterID HAVING COUNT(*) > 100000 ORDER BY l DESC LIMIT 25;",
    // Q28
    r#"SELECT REGEXP_REPLACE(Referer, '^https?://(?:www\.)?([^/]+)/.*$', '\1') AS k, AVG(length(Referer)) AS l, COUNT(*) AS c, MIN(Referer) FROM hits WHERE Referer <> '' GROUP BY k HAVING COUNT(*) > 100000 ORDER BY l DESC LIMIT 25;"#,
    // Q29
    "SELECT SUM(ResolutionWidth), SUM(ResolutionWidth + 1), SUM(ResolutionWidth + 2), SUM(ResolutionWidth + 3), SUM(ResolutionWidth + 4), SUM(ResolutionWidth + 5), SUM(ResolutionWidth + 6), SUM(ResolutionWidth + 7), SUM(ResolutionWidth + 8), SUM(ResolutionWidth + 9), SUM(ResolutionWidth + 10), SUM(ResolutionWidth + 11), SUM(ResolutionWidth + 12), SUM(ResolutionWidth + 13), SUM(ResolutionWidth + 14), SUM(ResolutionWidth + 15), SUM(ResolutionWidth + 16), SUM(ResolutionWidth + 17), SUM(ResolutionWidth + 18), SUM(ResolutionWidth + 19), SUM(ResolutionWidth + 20), SUM(ResolutionWidth + 21), SUM(ResolutionWidth + 22), SUM(ResolutionWidth + 23), SUM(ResolutionWidth + 24), SUM(ResolutionWidth + 25), SUM(ResolutionWidth + 26), SUM(ResolutionWidth + 27), SUM(ResolutionWidth + 28), SUM(ResolutionWidth + 29), SUM(ResolutionWidth + 30), SUM(ResolutionWidth + 31), SUM(ResolutionWidth + 32), SUM(ResolutionWidth + 33), SUM(ResolutionWidth + 34), SUM(ResolutionWidth + 35), SUM(ResolutionWidth + 36), SUM(ResolutionWidth + 37), SUM(ResolutionWidth + 38), SUM(ResolutionWidth + 39), SUM(ResolutionWidth + 40), SUM(ResolutionWidth + 41), SUM(ResolutionWidth + 42), SUM(ResolutionWidth + 43), SUM(ResolutionWidth + 44), SUM(ResolutionWidth + 45), SUM(ResolutionWidth + 46), SUM(ResolutionWidth + 47), SUM(ResolutionWidth + 48), SUM(ResolutionWidth + 49), SUM(ResolutionWidth + 50), SUM(ResolutionWidth + 51), SUM(ResolutionWidth + 52), SUM(ResolutionWidth + 53), SUM(ResolutionWidth + 54), SUM(ResolutionWidth + 55), SUM(ResolutionWidth + 56), SUM(ResolutionWidth + 57), SUM(ResolutionWidth + 58), SUM(ResolutionWidth + 59), SUM(ResolutionWidth + 60), SUM(ResolutionWidth + 61), SUM(ResolutionWidth + 62), SUM(ResolutionWidth + 63), SUM(ResolutionWidth + 64), SUM(ResolutionWidth + 65), SUM(ResolutionWidth + 66), SUM(ResolutionWidth + 67), SUM(ResolutionWidth + 68), SUM(ResolutionWidth + 69), SUM(ResolutionWidth + 70), SUM(ResolutionWidth + 71), SUM(ResolutionWidth + 72), SUM(ResolutionWidth + 73), SUM(ResolutionWidth + 74), SUM(ResolutionWidth + 75), SUM(ResolutionWidth + 76), SUM(ResolutionWidth + 77), SUM(ResolutionWidth + 78), SUM(ResolutionWidth + 79), SUM(ResolutionWidth + 80), SUM(ResolutionWidth + 81), SUM(ResolutionWidth + 82), SUM(ResolutionWidth + 83), SUM(ResolutionWidth + 84), SUM(ResolutionWidth + 85), SUM(ResolutionWidth + 86), SUM(ResolutionWidth + 87), SUM(ResolutionWidth + 88), SUM(ResolutionWidth + 89) FROM hits;",
    // Q30
    "SELECT SearchEngineID, ClientIP, COUNT(*) AS c, SUM(IsRefresh), AVG(ResolutionWidth) FROM hits WHERE SearchPhrase <> '' GROUP BY SearchEngineID, ClientIP ORDER BY c DESC LIMIT 10;",
    // Q31
    "SELECT WatchID, ClientIP, COUNT(*) AS c, SUM(IsRefresh), AVG(ResolutionWidth) FROM hits WHERE SearchPhrase <> '' GROUP BY WatchID, ClientIP ORDER BY c DESC LIMIT 10;",
    // Q32
    "SELECT WatchID, ClientIP, COUNT(*) AS c, SUM(IsRefresh), AVG(ResolutionWidth) FROM hits GROUP BY WatchID, ClientIP ORDER BY c DESC LIMIT 10;",
    // Q33
    "SELECT URL, COUNT(*) AS c FROM hits GROUP BY URL ORDER BY c DESC LIMIT 10;",
    // Q34
    "SELECT 1, URL, COUNT(*) AS c FROM hits GROUP BY 1, URL ORDER BY c DESC LIMIT 10;",
    // Q35
    "SELECT ClientIP, ClientIP - 1, ClientIP - 2, ClientIP - 3, COUNT(*) AS c FROM hits GROUP BY ClientIP, ClientIP - 1, ClientIP - 2, ClientIP - 3 ORDER BY c DESC LIMIT 10;",
    // Q36
    "SELECT URL, COUNT(*) AS PageViews FROM hits WHERE CounterID = 62 AND EventDate >= '2013-07-01' AND EventDate <= '2013-07-31' AND DontCountHits = 0 AND IsRefresh = 0 AND URL <> '' GROUP BY URL ORDER BY PageViews DESC LIMIT 10;",
    // Q37
    "SELECT Title, COUNT(*) AS PageViews FROM hits WHERE CounterID = 62 AND EventDate >= '2013-07-01' AND EventDate <= '2013-07-31' AND DontCountHits = 0 AND IsRefresh = 0 AND Title <> '' GROUP BY Title ORDER BY PageViews DESC LIMIT 10;",
    // Q38
    "SELECT URL, COUNT(*) AS PageViews FROM hits WHERE CounterID = 62 AND EventDate >= '2013-07-01' AND EventDate <= '2013-07-31' AND IsRefresh = 0 AND IsLink <> 0 AND IsDownload = 0 GROUP BY URL ORDER BY PageViews DESC LIMIT 10 OFFSET 1000;",
    // Q39
    "SELECT TraficSourceID, SearchEngineID, AdvEngineID, CASE WHEN (SearchEngineID = 0 AND AdvEngineID = 0) THEN Referer ELSE '' END AS Src, URL AS Dst, COUNT(*) AS PageViews FROM hits WHERE CounterID = 62 AND EventDate >= '2013-07-01' AND EventDate <= '2013-07-31' AND IsRefresh = 0 GROUP BY TraficSourceID, SearchEngineID, AdvEngineID, Src, Dst ORDER BY PageViews DESC LIMIT 10 OFFSET 1000;",
    // Q40
    "SELECT URLHash, EventDate, COUNT(*) AS PageViews FROM hits WHERE CounterID = 62 AND EventDate >= '2013-07-01' AND EventDate <= '2013-07-31' AND IsRefresh = 0 AND TraficSourceID IN (-1, 6) AND RefererHash = 3594120000172545465 GROUP BY URLHash, EventDate ORDER BY PageViews DESC LIMIT 10 OFFSET 100;",
    // Q41
    "SELECT WindowClientWidth, WindowClientHeight, COUNT(*) AS PageViews FROM hits WHERE CounterID = 62 AND EventDate >= '2013-07-01' AND EventDate <= '2013-07-31' AND IsRefresh = 0 AND DontCountHits = 0 AND URLHash = 2868770270353813622 GROUP BY WindowClientWidth, WindowClientHeight ORDER BY PageViews DESC LIMIT 10 OFFSET 10000;",
    // Q42
    "SELECT DATE_TRUNC('minute', EventTime) AS M, COUNT(*) AS PageViews FROM hits WHERE CounterID = 62 AND EventDate >= '2013-07-14' AND EventDate <= '2013-07-15' AND IsRefresh = 0 AND DontCountHits = 0 GROUP BY DATE_TRUNC('minute', EventTime) ORDER BY DATE_TRUNC('minute', EventTime) LIMIT 10 OFFSET 1000;",
];

// =============================================================================
// CLI Configuration & Parsing
// =============================================================================

#[derive(Debug, Clone)]
struct CliConfig {
    parquet_dir: Option<PathBuf>,
    data_dir: PathBuf,
    max_files: Option<usize>,
    workers: usize,
    compression: CompressionProfile,
    block_cache_mb: Option<usize>,
    skip_load: bool,
    load_only: bool,
    tries: usize,
    clear_cache_per_query: bool,
    drop_os_caches: bool,
    only_queries: Option<Vec<usize>>,
    out_json: Option<PathBuf>,
    timeout_ms: u64,
    max_query_memory_mb: usize,
    optimize_after_load: bool,
    verify_duckdb_parquet: Option<PathBuf>,
    bench_duckdb: bool,
    self_test_parity: bool,
}

fn default_workers() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4);
    (cpus / 2).clamp(1, 16)
}

fn compression_name(profile: CompressionProfile) -> &'static str {
    match profile {
        CompressionProfile::Fast => "fast",
        CompressionProfile::Balanced => "balanced",
        CompressionProfile::MaxRatio => "max_ratio",
    }
}

fn parse_compression(s: &str) -> Result<CompressionProfile> {
    match s.trim().to_ascii_lowercase().as_str() {
        "fast" => Ok(CompressionProfile::Fast),
        "balanced" => Ok(CompressionProfile::Balanced),
        "max_ratio" | "max-ratio" | "maxratio" => Ok(CompressionProfile::MaxRatio),
        other => Err(DbError::InvalidArgument(format!(
            "invalid --compression '{other}' (expected fast | balanced | max_ratio)"
        ))),
    }
}

fn parse_only_queries(raw: &str) -> Result<Vec<usize>> {
    let mut selected = Vec::new();
    for token in raw.split(',') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        fn strip_q(s: &str) -> &str {
            let trimmed = s.trim();
            trimmed
                .strip_prefix('Q')
                .or_else(|| trimmed.strip_prefix('q'))
                .unwrap_or(trimmed)
        }
        if let Some((lo_s, hi_s)) = t.split_once('-') {
            let lo = strip_q(lo_s).parse::<usize>().map_err(|e| {
                DbError::InvalidArgument(format!("invalid query range '{t}': {e}"))
            })?;
            let hi = strip_q(hi_s).parse::<usize>().map_err(|e| {
                DbError::InvalidArgument(format!("invalid query range '{t}': {e}"))
            })?;
            if lo > hi || hi >= CLICKBENCH_QUERIES.len() {
                return Err(DbError::InvalidArgument(format!(
                    "query range '{t}' out of bounds (valid 0..={})",
                    CLICKBENCH_QUERIES.len() - 1
                )));
            }
            for q in lo..=hi {
                selected.push(q);
            }
        } else {
            let q = strip_q(t).parse::<usize>().map_err(|e| {
                DbError::InvalidArgument(format!("invalid query index '{t}': {e}"))
            })?;
            if q >= CLICKBENCH_QUERIES.len() {
                return Err(DbError::InvalidArgument(format!(
                    "query index {q} out of bounds (valid 0..={})",
                    CLICKBENCH_QUERIES.len() - 1
                )));
            }
            selected.push(q);
        }
    }
    selected.sort_unstable();
    selected.dedup();
    if selected.is_empty() {
        return Err(DbError::InvalidArgument(
            "--only-queries must select at least one query (0..=42)".into(),
        ));
    }
    Ok(selected)
}

fn print_usage() {
    eprintln!(
        "Usage: clickbench_100m --data-dir <dir> [--parquet-dir <dir|file>] [options]\n\n\
         Native ClickBench 100M Parquet Bulk Loader & 43-Query Benchmark Runner (Q00..Q42)\n\n\
         Required:\n\
           --data-dir <path>              TrajectDB storage directory\n\
           --parquet-dir <path>           Directory of hits_*.parquet (or single .parquet file); required unless --skip-load\n\n\
         Load options:\n\
           --max-files <N>                Limit number of Parquet files loaded (e.g. 1 for 1M smoke test, 100 for full 100M)\n\
           --workers <W>                  Parallel Parquet loader threads (default: num_cpus/2 clamped 1..=16)\n\
           --compression <profile>        fast | balanced | max_ratio (default: balanced)\n\
           --load-only                    Ingest dataset, print stats (and write --out-json), then exit\n\
           --skip-load                    Reuse existing --data-dir without reloading\n\
           --optimize                     Run OPTIMIZE TABLE hits FINAL after bulk ingest (default: off)\n\n\
         Query benchmark options:\n\
           --tries <N>                    Consecutive runs per query (default: 3; run 0 = cold, runs 1..N = warm/hot)\n\
           --block-cache-mb <M>           Block cache budget in MiB for query runs (default: 16384 for >=10M rows, 512 otherwise; 0 disables)\n\
           --clear-cache-per-query        Clear TrajectDB block cache before run 0 of each query (default: on, matches official ClickBench)\n\
           --drop-block-cache-before-cold Alias for --clear-cache-per-query\n\
           --cold-first-run-only          Clear block cache only once before the first query (keep warmed blocks across queries)\n\
           --no-clear-cache-per-query     Alias for --cold-first-run-only\n\
           --drop-os-caches               Linux root only: sync + write 3 to /proc/sys/vm/drop_caches before run 0 of each query\n\
           --only-queries <list>          Comma-separated query indices or ranges (e.g. 0,1,39 or 0-10,27-29)\n\
           --timeout-ms <ms>              Per-query timeout in milliseconds (default: 300000; 0 = unlimited)\n\
           --max-query-memory-mb <M>      Per-query memory budget in MiB (default: 16384)\n\
           --verify-duckdb-parquet <path> Run each query on DuckDB over the same Parquet files and verify full result parity\n\
           --bench-duckdb                 With --verify-duckdb-parquet, also benchmark DuckDB cold/hot latencies on the same VM\n\
           --self-test-parity             Run built-in unit self-test for EXACT, TIE_BREAK_MATCH, UNORDERED_LIMIT_MATCH & MISMATCH\n\
           --out-json <path>              Write structured JSON telemetry report (updated incrementally per query)\n\
           -h, --help                     Show this help message\n\n\
         Example (1M smoke test):\n\
           clickbench_100m --parquet-dir ./data/hits_parquet --data-dir ./data/tdb_hits --max-files 1 --out-json ./results_1m.json\n\n\
         Example (100M Linux cold/hot with OS page-cache drop):\n\
           clickbench_100m --parquet-dir ./data/hits_parquet --data-dir ./data/tdb_hits --load-only\n\
           sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null\n\
           clickbench_100m --data-dir ./data/tdb_hits --skip-load --tries 3 --out-json ./results_100m.json"
    );
}

fn parse_cli(args: &[String]) -> Result<Option<CliConfig>> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(None);
    }

    let mut parquet_dir: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut max_files: Option<usize> = None;
    let mut workers: usize = default_workers();
    let mut compression = CompressionProfile::Balanced;
    let mut block_cache_mb: Option<usize> = None;
    let mut skip_load = false;
    let mut load_only = false;
    let mut tries: usize = 3;
    let mut clear_cache_per_query = true;
    let mut drop_os_caches = false;
    let mut only_queries: Option<Vec<usize>> = None;
    let mut out_json: Option<PathBuf> = None;
    let mut timeout_ms: u64 = DEFAULT_TIMEOUT_MS;
    let mut max_query_memory_mb: usize = DEFAULT_MAX_QUERY_MEMORY_MB;
    let mut optimize_after_load = false;
    let mut verify_duckdb_parquet: Option<PathBuf> = None;
    let mut bench_duckdb = false;
    let mut self_test_parity = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<&str> {
            *idx += 1;
            args.get(*idx)
                .map(String::as_str)
                .ok_or_else(|| DbError::InvalidArgument(format!("{name} requires a value")))
        };

        match flag {
            "--parquet-dir" => {
                parquet_dir = Some(PathBuf::from(next_val(&mut i, "--parquet-dir")?));
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(next_val(&mut i, "--data-dir")?));
            }
            "--max-files" => {
                let n = next_val(&mut i, "--max-files")?
                    .parse::<usize>()
                    .map_err(|e| DbError::InvalidArgument(format!("invalid --max-files: {e}")))?;
                if n == 0 {
                    return Err(DbError::InvalidArgument(
                        "--max-files must be >= 1".into(),
                    ));
                }
                max_files = Some(n);
            }
            "--workers" => {
                let w = next_val(&mut i, "--workers")?
                    .parse::<usize>()
                    .map_err(|e| DbError::InvalidArgument(format!("invalid --workers: {e}")))?;
                if w == 0 {
                    return Err(DbError::InvalidArgument("--workers must be >= 1".into()));
                }
                workers = w;
            }
            "--compression" => {
                compression = parse_compression(next_val(&mut i, "--compression")?)?;
            }
            "--block-cache-mb" => {
                let m = next_val(&mut i, "--block-cache-mb")?
                    .parse::<usize>()
                    .map_err(|e| {
                        DbError::InvalidArgument(format!("invalid --block-cache-mb: {e}"))
                    })?;
                block_cache_mb = Some(m);
            }
            "--skip-load" => skip_load = true,
            "--load-only" => load_only = true,
            "--optimize" => optimize_after_load = true,
            "--tries" => {
                let n = next_val(&mut i, "--tries")?
                    .parse::<usize>()
                    .map_err(|e| DbError::InvalidArgument(format!("invalid --tries: {e}")))?;
                if n == 0 {
                    return Err(DbError::InvalidArgument("--tries must be >= 1".into()));
                }
                tries = n;
            }
            "--clear-cache-per-query" | "--drop-block-cache-before-cold" => {
                clear_cache_per_query = true;
            }
            "--cold-first-run-only" | "--no-clear-cache-per-query" => {
                clear_cache_per_query = false;
            }
            "--drop-os-caches" => {
                drop_os_caches = true;
            }
            "--only-queries" => {
                only_queries = Some(parse_only_queries(next_val(&mut i, "--only-queries")?)?);
            }
            "--out-json" => {
                out_json = Some(PathBuf::from(next_val(&mut i, "--out-json")?));
            }
            "--timeout-ms" => {
                timeout_ms = next_val(&mut i, "--timeout-ms")?
                    .parse::<u64>()
                    .map_err(|e| DbError::InvalidArgument(format!("invalid --timeout-ms: {e}")))?;
            }
            "--max-query-memory-mb" => {
                max_query_memory_mb = next_val(&mut i, "--max-query-memory-mb")?
                    .parse::<usize>()
                    .map_err(|e| {
                        DbError::InvalidArgument(format!("invalid --max-query-memory-mb: {e}"))
                    })?
                    .max(64);
            }
            "--verify-duckdb-parquet" => {
                verify_duckdb_parquet =
                    Some(PathBuf::from(next_val(&mut i, "--verify-duckdb-parquet")?));
            }
            "--bench-duckdb" => {
                bench_duckdb = true;
            }
            "--self-test-parity" => {
                self_test_parity = true;
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "unknown flag '{other}' (run with --help for usage)"
                )));
            }
        }
        i += 1;
    }

    if self_test_parity {
        return Ok(Some(CliConfig {
            parquet_dir: None,
            data_dir: PathBuf::new(),
            max_files: None,
            workers,
            compression,
            block_cache_mb,
            skip_load: true,
            load_only: false,
            tries,
            clear_cache_per_query,
            drop_os_caches,
            only_queries,
            out_json,
            timeout_ms,
            max_query_memory_mb,
            optimize_after_load,
            verify_duckdb_parquet: None,
            bench_duckdb: false,
            self_test_parity: true,
        }));
    }

    let data_dir = data_dir
        .ok_or_else(|| DbError::InvalidArgument("--data-dir <path> is required".into()))?;
    if skip_load && load_only {
        return Err(DbError::InvalidArgument(
            "--skip-load and --load-only cannot be combined".into(),
        ));
    }
    if !skip_load && parquet_dir.is_none() {
        return Err(DbError::InvalidArgument(
            "--parquet-dir <path> is required unless --skip-load is set".into(),
        ));
    }

    Ok(Some(CliConfig {
        parquet_dir,
        data_dir,
        max_files,
        workers,
        compression,
        block_cache_mb,
        skip_load,
        load_only,
        tries,
        clear_cache_per_query,
        drop_os_caches,
        only_queries,
        out_json,
        timeout_ms,
        max_query_memory_mb,
        optimize_after_load,
        verify_duckdb_parquet,
        bench_duckdb,
        self_test_parity: false,
    }))
}

// =============================================================================
// Parquet Discovery, Schema Planning & Typed Columnar Conversion
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetColKind {
    DateStr,
    DateTimeNs,
    Int64,
    Float64,
    Bool,
    Str,
}

#[derive(Debug, Clone)]
struct ColPlan {
    name: String,
    kind: TargetColKind,
}

#[derive(Debug, Clone)]
struct LoadTask {
    task_idx: usize,
    path: PathBuf,
    row_groups: Vec<usize>,
    expected_rows: usize,
}

fn extract_parquet_numeric_key(path: &Path) -> (u8, u64, String) {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let digits = stem
        .rsplit('_')
        .next()
        .filter(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .or_else(|| {
            let tail = stem.trim_start_matches(|c: char| !c.is_ascii_digit());
            (!tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())).then_some(tail)
        });
    if let Some(d) = digits
        && let Ok(idx) = d.parse::<u64>()
    {
        return (0, idx, file_name);
    }
    (1, u64::MAX, file_name)
}

fn discover_parquet_files(path: &Path, max_files: Option<usize>) -> Result<Vec<PathBuf>> {
    let mut files = if path.is_file() {
        vec![path.to_path_buf()]
    } else if path.is_dir() {
        let mut found = Vec::new();
        for ent in fs::read_dir(path)? {
            let ent = ent?;
            let p = ent.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("parquet"))
            {
                found.push(p);
            }
        }
        found.sort_by_key(|p| extract_parquet_numeric_key(p));
        found
    } else {
        return Err(DbError::InvalidArgument(format!(
            "--parquet-dir '{}' does not exist",
            path.display()
        )));
    };

    if files.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "no .parquet files found in '{}'",
            path.display()
        )));
    }
    if let Some(limit) = max_files {
        files.truncate(limit);
    }
    Ok(files)
}

fn plan_schema_from_arrow(schema: &Schema) -> Result<(Vec<ColPlan>, String)> {
    let mut plans = Vec::with_capacity(schema.fields().len());
    let mut col_defs = Vec::with_capacity(schema.fields().len());

    for field in schema.fields() {
        let name = field.name().clone();
        let (ddl_type, kind) = if name == "EventDate" {
            ("Date", TargetColKind::DateStr)
        } else if matches!(
            name.as_str(),
            "EventTime" | "ClientEventTime" | "LocalEventTime"
        ) {
            ("DateTime", TargetColKind::DateTimeNs)
        } else {
            match field.data_type() {
                DataType::Int8 => ("Int8", TargetColKind::Int64),
                DataType::Int16 => ("Int16", TargetColKind::Int64),
                DataType::Int32 => ("Int32", TargetColKind::Int64),
                DataType::Int64 => ("Int64", TargetColKind::Int64),
                DataType::UInt8 => ("UInt8", TargetColKind::Int64),
                DataType::UInt16 => ("UInt16", TargetColKind::Int64),
                DataType::UInt32 => ("UInt32", TargetColKind::Int64),
                DataType::UInt64 => ("UInt64", TargetColKind::Int64),
                DataType::Float16 | DataType::Float32 | DataType::Float64 => {
                    ("Float64", TargetColKind::Float64)
                }
                DataType::Boolean => ("Bool", TargetColKind::Bool),
                DataType::Date32 | DataType::Date64 => ("Date", TargetColKind::DateStr),
                DataType::Timestamp(_, _) => ("DateTime", TargetColKind::DateTimeNs),
                DataType::Utf8
                | DataType::LargeUtf8
                | DataType::Utf8View
                | DataType::Binary
                | DataType::LargeBinary
                | DataType::BinaryView
                | DataType::FixedSizeBinary(_) => ("String", TargetColKind::Str),
                _ => ("String", TargetColKind::Str),
            }
        };
        col_defs.push(format!("    {name} {ddl_type} NOT NULL"));
        plans.push(ColPlan { name, kind });
    }

    for &key_col in &SORT_KEY_COLS {
        if !plans.iter().any(|c| c.name == key_col) {
            return Err(DbError::InvalidArgument(format!(
                "Parquet schema is missing required ClickBench ORDER BY column '{key_col}'"
            )));
        }
    }

    let ddl = format!(
        "CREATE TABLE {TABLE_NAME} (\n{}\n)\nENGINE = MergeTree\nORDER BY ({})",
        col_defs.join(",\n"),
        SORT_KEY_COLS.join(", ")
    );
    Ok((plans, ddl))
}

fn build_load_tasks(files: &[PathBuf]) -> Result<Vec<LoadTask>> {
    let mut tasks = Vec::with_capacity(files.len());
    for path in files {
        let f = File::open(path)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(f).map_err(|e| {
            DbError::Storage(format!("open parquet '{}': {e}", path.display()))
        })?;
        let meta = builder.metadata();
        let num_rgs = meta.num_row_groups();
        let mut rg_rows = Vec::with_capacity(num_rgs);
        let mut total_file_rows: usize = 0;
        for rg_idx in 0..num_rgs {
            let n = meta.row_group(rg_idx).num_rows().max(0) as usize;
            rg_rows.push(n);
            total_file_rows = total_file_rows.saturating_add(n);
        }
        if total_file_rows == 0 {
            continue;
        }

        if total_file_rows <= MONOLITHIC_FILE_SPLIT_THRESHOLD_ROWS {
            let task_idx = tasks.len();
            tasks.push(LoadTask {
                task_idx,
                path: path.clone(),
                row_groups: (0..num_rgs).collect(),
                expected_rows: total_file_rows,
            });
        } else {
            // Split large single-file Parquet (e.g. monolithic hits.parquet) into ~1M-row
            // row-group chunks so peak worker RSS stays bounded.
            let mut cur_rgs = Vec::new();
            let mut cur_rows: usize = 0;
            for (rg_idx, &n) in rg_rows.iter().enumerate() {
                if !cur_rgs.is_empty() && cur_rows.saturating_add(n) > MONOLITHIC_TARGET_SEGMENT_ROWS
                {
                    let task_idx = tasks.len();
                    tasks.push(LoadTask {
                        task_idx,
                        path: path.clone(),
                        row_groups: std::mem::take(&mut cur_rgs),
                        expected_rows: cur_rows,
                    });
                    cur_rows = 0;
                }
                cur_rgs.push(rg_idx);
                cur_rows = cur_rows.saturating_add(n);
            }
            if !cur_rgs.is_empty() {
                let task_idx = tasks.len();
                tasks.push(LoadTask {
                    task_idx,
                    path: path.clone(),
                    row_groups: cur_rgs,
                    expected_rows: cur_rows,
                });
            }
        }
    }
    if tasks.is_empty() {
        return Err(DbError::InvalidArgument(
            "selected Parquet files contain 0 rows".into(),
        ));
    }
    Ok(tasks)
}

/// O(1) civil-from-days conversion (Howard Hinnant's algorithm) formatting days since
/// `1970-01-01` into `YYYY-MM-DD` with zero external date crates.
#[inline]
fn format_days_since_epoch(days: i64) -> String {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y0 = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yy = y0 + i64::from(mo <= 2);
    format!("{yy:04}-{mo:02}-{dd:02}")
}

#[inline]
fn format_days_cached(days: i64, cache: &mut HashMap<i64, String>) -> String {
    if let Some(s) = cache.get(&days) {
        return s.clone();
    }
    if cache.len() > 8_192 {
        cache.clear();
    }
    let formatted = format_days_since_epoch(days);
    cache.insert(days, formatted.clone());
    formatted
}

/// Convert raw integer timestamps (seconds, ms, us, or ns) into TrajectDB native Unix nanoseconds.
#[inline]
fn raw_ts_int_to_unix_ns(v: i64) -> i64 {
    let abs = v.unsigned_abs();
    if abs <= 9_000_000_000 {
        v.saturating_mul(1_000_000_000)
    } else if abs <= 9_000_000_000_000 {
        v.saturating_mul(1_000_000)
    } else if abs <= 9_000_000_000_000_000 {
        v.saturating_mul(1_000)
    } else {
        v
    }
}

enum ColAccumulator {
    Int64 {
        values: Vec<i64>,
        null_bm: Option<Vec<u8>>,
    },
    Float64 {
        values: Vec<f64>,
        null_bm: Option<Vec<u8>>,
    },
    Bool {
        values: Vec<bool>,
        null_bm: Option<Vec<u8>>,
    },
    Str {
        values: Vec<String>,
        null_bm: Option<Vec<u8>>,
    },
}

impl ColAccumulator {
    fn with_capacity(kind: TargetColKind, cap: usize) -> Self {
        match kind {
            TargetColKind::Int64 | TargetColKind::DateTimeNs => Self::Int64 {
                values: Vec::with_capacity(cap),
                null_bm: None,
            },
            TargetColKind::Float64 => Self::Float64 {
                values: Vec::with_capacity(cap),
                null_bm: None,
            },
            TargetColKind::Bool => Self::Bool {
                values: Vec::with_capacity(cap),
                null_bm: None,
            },
            TargetColKind::DateStr | TargetColKind::Str => Self::Str {
                values: Vec::with_capacity(cap),
                null_bm: None,
            },
        }
    }

    fn into_bulk_input(self) -> BulkColumnInput {
        match self {
            Self::Int64 { values, null_bm } => BulkColumnInput::Int64 { values, null_bm },
            Self::Float64 { values, null_bm } => BulkColumnInput::Float64 { values, null_bm },
            Self::Bool { values, null_bm } => BulkColumnInput::Bool { values, null_bm },
            Self::Str { values, null_bm } => BulkColumnInput::Str { values, null_bm },
        }
    }
}

/// Update TrajectDB null bitmap (`bit 1 = NULL`) lazily only when nulls are actually present.
fn mark_nulls(null_bm: &mut Option<Vec<u8>>, base_row: usize, arr: &dyn Array) {
    let n = arr.len();
    let needed = (base_row + n).div_ceil(8);
    if arr.null_count() == 0 {
        if let Some(bm) = null_bm.as_mut()
            && bm.len() < needed
        {
            bm.resize(needed, 0);
        }
        return;
    }
    let bm = null_bm.get_or_insert_with(|| vec![0u8; needed]);
    if bm.len() < needed {
        bm.resize(needed, 0);
    }
    for i in 0..n {
        if arr.is_null(i) {
            let row = base_row + i;
            bm[row >> 3] |= 1u8 << (row & 7);
        }
    }
}

fn zero_null_i64_slots(values: &mut [i64], base_row: usize, arr: &dyn Array) {
    if arr.null_count() == 0 {
        return;
    }
    for i in 0..arr.len() {
        if arr.is_null(i) {
            values[base_row + i] = 0;
        }
    }
}

fn zero_null_f64_slots(values: &mut [f64], base_row: usize, arr: &dyn Array) {
    if arr.null_count() == 0 {
        return;
    }
    for i in 0..arr.len() {
        if arr.is_null(i) {
            values[base_row + i] = 0.0;
        }
    }
}

fn append_date_days<I>(
    values: &mut Vec<String>,
    null_bm: &mut Option<Vec<u8>>,
    base_row: usize,
    arr: &dyn Array,
    iter: I,
    date_cache: &mut HashMap<i64, String>,
) where
    I: Iterator<Item = i64>,
{
    mark_nulls(null_bm, base_row, arr);
    if arr.null_count() == 0 {
        for days in iter {
            values.push(format_days_cached(days, date_cache));
        }
    } else {
        for (i, days) in iter.enumerate() {
            if arr.is_null(i) {
                values.push(String::new());
            } else {
                values.push(format_days_cached(days, date_cache));
            }
        }
    }
}

fn append_arrow_str_or_bin(
    values: &mut Vec<String>,
    null_bm: &mut Option<Vec<u8>>,
    base_row: usize,
    col_name: &str,
    arr: &dyn Array,
) -> Result<()> {
    mark_nulls(null_bm, base_row, arr);
    let n = arr.len();
    let has_nulls = arr.null_count() > 0;
    match arr.data_type() {
        DataType::Utf8 => {
            let a = arr
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' StringArray downcast")))?;
            if !has_nulls {
                for i in 0..n {
                    values.push(a.value(i).to_owned());
                }
            } else {
                for i in 0..n {
                    values.push(if a.is_null(i) {
                        String::new()
                    } else {
                        a.value(i).to_owned()
                    });
                }
            }
        }
        DataType::LargeUtf8 => {
            let a = arr
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or_else(|| {
                    DbError::Codec(format!("'{col_name}' LargeStringArray downcast"))
                })?;
            if !has_nulls {
                for i in 0..n {
                    values.push(a.value(i).to_owned());
                }
            } else {
                for i in 0..n {
                    values.push(if a.is_null(i) {
                        String::new()
                    } else {
                        a.value(i).to_owned()
                    });
                }
            }
        }
        DataType::Utf8View => {
            let a = arr
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' StringViewArray downcast")))?;
            if !has_nulls {
                for i in 0..n {
                    values.push(a.value(i).to_owned());
                }
            } else {
                for i in 0..n {
                    values.push(if a.is_null(i) {
                        String::new()
                    } else {
                        a.value(i).to_owned()
                    });
                }
            }
        }
        DataType::Binary => {
            let a = arr
                .as_any()
                .downcast_ref::<BinaryArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' BinaryArray downcast")))?;
            if !has_nulls {
                for i in 0..n {
                    values.push(String::from_utf8_lossy(a.value(i)).into_owned());
                }
            } else {
                for i in 0..n {
                    values.push(if a.is_null(i) {
                        String::new()
                    } else {
                        String::from_utf8_lossy(a.value(i)).into_owned()
                    });
                }
            }
        }
        DataType::LargeBinary => {
            let a = arr
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .ok_or_else(|| {
                    DbError::Codec(format!("'{col_name}' LargeBinaryArray downcast"))
                })?;
            if !has_nulls {
                for i in 0..n {
                    values.push(String::from_utf8_lossy(a.value(i)).into_owned());
                }
            } else {
                for i in 0..n {
                    values.push(if a.is_null(i) {
                        String::new()
                    } else {
                        String::from_utf8_lossy(a.value(i)).into_owned()
                    });
                }
            }
        }
        DataType::BinaryView => {
            let a = arr
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' BinaryViewArray downcast")))?;
            if !has_nulls {
                for i in 0..n {
                    values.push(String::from_utf8_lossy(a.value(i)).into_owned());
                }
            } else {
                for i in 0..n {
                    values.push(if a.is_null(i) {
                        String::new()
                    } else {
                        String::from_utf8_lossy(a.value(i)).into_owned()
                    });
                }
            }
        }
        DataType::FixedSizeBinary(_) => {
            let a = arr
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or_else(|| {
                    DbError::Codec(format!("'{col_name}' FixedSizeBinaryArray downcast"))
                })?;
            if !has_nulls {
                for i in 0..n {
                    values.push(String::from_utf8_lossy(a.value(i)).into_owned());
                }
            } else {
                for i in 0..n {
                    values.push(if a.is_null(i) {
                        String::new()
                    } else {
                        String::from_utf8_lossy(a.value(i)).into_owned()
                    });
                }
            }
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported Arrow type {other:?} for string column '{col_name}'"
            )));
        }
    }
    Ok(())
}

fn append_column_batch(
    plan: &ColPlan,
    acc: &mut ColAccumulator,
    arr: &dyn Array,
    base_row: usize,
    date_cache: &mut HashMap<i64, String>,
) -> Result<()> {
    let col_name = plan.name.as_str();
    match (plan.kind, acc) {
        (TargetColKind::DateStr, ColAccumulator::Str { values, null_bm }) => match arr.data_type() {
            DataType::UInt16 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<UInt16Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt16Array downcast")))?;
                append_date_days(
                    values,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                );
            }
            DataType::Int16 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Int16Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int16Array downcast")))?;
                append_date_days(
                    values,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                );
            }
            DataType::Int32 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Int32Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                append_date_days(
                    values,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                );
            }
            DataType::Int64 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Int64Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                append_date_days(
                    values,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().copied(),
                    date_cache,
                );
            }
            DataType::Date32 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Date32Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Date32Array downcast")))?;
                append_date_days(
                    values,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&d| d as i64),
                    date_cache,
                );
            }
            DataType::Date64 => {
                let a = arr
                    .as_any()
                    .downcast_ref::<Date64Array>()
                    .ok_or_else(|| DbError::Codec(format!("'{col_name}' Date64Array downcast")))?;
                append_date_days(
                    values,
                    null_bm,
                    base_row,
                    arr,
                    a.values().iter().map(|&ms| ms.div_euclid(86_400_000)),
                    date_cache,
                );
            }
            DataType::Utf8
            | DataType::LargeUtf8
            | DataType::Utf8View
            | DataType::Binary
            | DataType::LargeBinary
            | DataType::BinaryView
            | DataType::FixedSizeBinary(_) => {
                append_arrow_str_or_bin(values, null_bm, base_row, col_name, arr)?;
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported Arrow type {other:?} for Date column '{col_name}'"
                )));
            }
        },
        (TargetColKind::DateTimeNs, ColAccumulator::Int64 { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            match arr.data_type() {
                DataType::Timestamp(TimeUnit::Second, _) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<TimestampSecondArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' TimestampSecondArray downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&s| s.saturating_mul(1_000_000_000)));
                }
                DataType::Timestamp(TimeUnit::Millisecond, _) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<TimestampMillisecondArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!(
                                "'{col_name}' TimestampMillisecondArray downcast"
                            ))
                        })?;
                    values.extend(a.values().iter().map(|&ms| ms.saturating_mul(1_000_000)));
                }
                DataType::Timestamp(TimeUnit::Microsecond, _) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<TimestampMicrosecondArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!(
                                "'{col_name}' TimestampMicrosecondArray downcast"
                            ))
                        })?;
                    values.extend(a.values().iter().map(|&us| us.saturating_mul(1_000)));
                }
                DataType::Timestamp(TimeUnit::Nanosecond, _) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<TimestampNanosecondArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!(
                                "'{col_name}' TimestampNanosecondArray downcast"
                            ))
                        })?;
                    values.extend_from_slice(a.values());
                }
                DataType::Int64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| raw_ts_int_to_unix_ns(v)));
                }
                DataType::Int32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                    values.extend(
                        a.values()
                            .iter()
                            .map(|&s| (s as i64).saturating_mul(1_000_000_000)),
                    );
                }
                DataType::UInt32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' UInt32Array downcast"))
                        })?;
                    values.extend(
                        a.values()
                            .iter()
                            .map(|&s| (s as i64).saturating_mul(1_000_000_000)),
                    );
                }
                DataType::UInt64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' UInt64Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| raw_ts_int_to_unix_ns(v as i64)));
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for DateTime column '{col_name}'"
                    )));
                }
            }
            zero_null_i64_slots(values, base_row, arr);
        }
        (TargetColKind::Int64, ColAccumulator::Int64 { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            match arr.data_type() {
                DataType::Int8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int8Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int8Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                DataType::Int16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int16Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int16Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                DataType::Int32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                DataType::Int64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                    values.extend_from_slice(a.values());
                }
                DataType::UInt8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt8Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt8Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                DataType::UInt16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt16Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' UInt16Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                DataType::UInt32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' UInt32Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                DataType::UInt64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' UInt64Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for integer column '{col_name}'"
                    )));
                }
            }
            zero_null_i64_slots(values, base_row, arr);
        }
        (TargetColKind::Float64, ColAccumulator::Float64 { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            match arr.data_type() {
                DataType::Float16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float16Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float16Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| v.to_f64()));
                }
                DataType::Float32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float32Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                DataType::Float64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float64Array downcast"))
                        })?;
                    values.extend_from_slice(a.values());
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for float column '{col_name}'"
                    )));
                }
            }
            zero_null_f64_slots(values, base_row, arr);
        }
        (TargetColKind::Bool, ColAccumulator::Bool { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            let a = arr
                .as_any()
                .downcast_ref::<BooleanArray>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' BooleanArray downcast")))?;
            if a.null_count() == 0 {
                for i in 0..a.len() {
                    values.push(a.value(i));
                }
            } else {
                for i in 0..a.len() {
                    values.push(!a.is_null(i) && a.value(i));
                }
            }
        }
        (TargetColKind::Str, ColAccumulator::Str { values, null_bm }) => {
            append_arrow_str_or_bin(values, null_bm, base_row, col_name, arr)?;
        }
        _ => {
            return Err(DbError::Storage(format!(
                "internal accumulator mismatch for column '{col_name}'"
            )));
        }
    }
    Ok(())
}

fn read_task_to_columns(
    task: &LoadTask,
    plans: &[ColPlan],
) -> Result<(usize, Vec<(String, BulkColumnInput)>)> {
    let file = File::open(&task.path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| {
        DbError::Storage(format!("open parquet '{}': {e}", task.path.display()))
    })?;
    let arrow_schema = builder.schema();
    let mut col_indices = Vec::with_capacity(plans.len());
    for plan in plans {
        let idx = arrow_schema.index_of(&plan.name).map_err(|e| {
            DbError::InvalidArgument(format!(
                "parquet '{}' missing column '{}': {e}",
                task.path.display(),
                plan.name
            ))
        })?;
        col_indices.push(idx);
    }

    let reader = builder
        .with_row_groups(task.row_groups.clone())
        .with_batch_size(PARQUET_READ_BATCH_ROWS)
        .build()
        .map_err(|e| {
            DbError::Storage(format!(
                "build parquet reader '{}': {e}",
                task.path.display()
            ))
        })?;

    let mut accs: Vec<ColAccumulator> = plans
        .iter()
        .map(|p| ColAccumulator::with_capacity(p.kind, task.expected_rows))
        .collect();
    let mut date_cache: HashMap<i64, String> = HashMap::with_capacity(64);
    let mut row_count: usize = 0;

    for batch_res in reader {
        let batch: RecordBatch = batch_res.map_err(|e| {
            DbError::Storage(format!("read parquet batch '{}': {e}", task.path.display()))
        })?;
        let n = batch.num_rows();
        if n == 0 {
            continue;
        }
        for ((&col_idx, plan), acc) in col_indices.iter().zip(plans.iter()).zip(accs.iter_mut()) {
            let arr = batch.column(col_idx).as_ref();
            append_column_batch(plan, acc, arr, row_count, &mut date_cache)?;
        }
        row_count += n;
    }

    let columns: Vec<(String, BulkColumnInput)> = plans
        .iter()
        .zip(accs)
        .map(|(p, acc)| (p.name.clone(), acc.into_bulk_input()))
        .collect();
    Ok((row_count, columns))
}

// =============================================================================
// Storage Accounting & OS Cache Helpers
// =============================================================================

#[derive(Debug, Default, Clone)]
struct DiskBreakdown {
    disk_bytes: u64,
    ctseg_bytes: u64,
    ctseg_count: usize,
    pgm_bytes: u64,
    ctidx_bytes: u64,
    by_ext: BTreeMap<String, u64>,
}

fn scan_dir_recursive(dir: &Path, out: &mut DiskBreakdown) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let p = ent.path();
        let meta = ent.metadata()?;
        if meta.is_dir() {
            scan_dir_recursive(&p, out)?;
        } else if meta.is_file() {
            let sz = meta.len();
            out.disk_bytes = out.disk_bytes.saturating_add(sz);
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| format!(".{}", e.to_ascii_lowercase()))
                .unwrap_or_else(|| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("other")
                        .to_string()
                });
            match ext.as_str() {
                ".ctseg" => {
                    out.ctseg_bytes = out.ctseg_bytes.saturating_add(sz);
                    out.ctseg_count += 1;
                }
                ".pgm" => {
                    out.pgm_bytes = out.pgm_bytes.saturating_add(sz);
                }
                ".ctidx" => {
                    out.ctidx_bytes = out.ctidx_bytes.saturating_add(sz);
                }
                _ => {}
            }
            *out.by_ext.entry(ext).or_insert(0) += sz;
        }
    }
    Ok(())
}

fn measure_disk_breakdown(data_dir: &Path) -> Result<DiskBreakdown> {
    let mut bd = DiskBreakdown::default();
    scan_dir_recursive(data_dir, &mut bd)?;
    Ok(bd)
}

fn drop_linux_os_page_cache() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let status = std::process::Command::new("sync")
            .status()
            .map_err(|e| DbError::Storage(format!("sync failed before drop_caches: {e}")))?;
        if !status.success() {
            return Err(DbError::Storage(format!(
                "sync exited with status {status}"
            )));
        }
        fs::write("/proc/sys/vm/drop_caches", b"3\n").map_err(|e| {
            DbError::Storage(format!(
                "failed to write /proc/sys/vm/drop_caches (requires root on Linux): {e}"
            ))
        })?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DbError::InvalidArgument(
            "--drop-os-caches is only supported on Linux (requires root access to /proc/sys/vm/drop_caches)"
                .into(),
        ))
    }
}

// =============================================================================
// Load Phase
// =============================================================================

#[derive(Debug, Clone)]
struct LoadSummary {
    load_secs: f64,
    optimize_secs: Option<f64>,
    total_rows: u64,
    files_loaded: usize,
    segments_ingested: usize,
    schema_columns: usize,
}

fn run_load_phase(cli: &CliConfig) -> Result<LoadSummary> {
    let parquet_root = cli
        .parquet_dir
        .as_deref()
        .ok_or_else(|| DbError::InvalidArgument("--parquet-dir is required for loading".into()))?;
    let files = discover_parquet_files(parquet_root, cli.max_files)?;

    // Inspect schema of the first Parquet file dynamically.
    let (plans, ddl) = {
        let f = File::open(&files[0])?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(f).map_err(|e| {
            DbError::Storage(format!("open first parquet '{}': {e}", files[0].display()))
        })?;
        plan_schema_from_arrow(builder.schema().as_ref())?
    };

    let tasks = build_load_tasks(&files)?;
    let planned_rows: usize = tasks.iter().map(|t| t.expected_rows).sum();
    let effective_workers = cli.workers.clamp(1, tasks.len());

    // Prepare a clean storage directory (guarded against deleting filesystem root).
    if cli.data_dir.parent().is_none() || cli.data_dir.as_os_str().is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "refusing to wipe unsafe --data-dir '{}'",
            cli.data_dir.display()
        )));
    }
    if cli.data_dir.exists() {
        fs::remove_dir_all(&cli.data_dir)?;
    }
    fs::create_dir_all(&cli.data_dir)?;

    println!("=== TrajectDB ClickBench Native Parquet Bulk Loader ===");
    println!(
        "  parquet_files={} | load_tasks={} | planned_rows={} | columns={} | workers={} | compression={}",
        files.len(),
        tasks.len(),
        format_u64_commas(planned_rows as u64),
        plans.len(),
        effective_workers,
        compression_name(cli.compression)
    );

    let mut cfg = DbConfig::new(&cli.data_dir);
    cfg.enable_query_cache = false;
    cfg.query_cache_capacity = 0;
    cfg.compression_profile = cli.compression;
    cfg.wal_sync_mode = SyncMode::Buffered;
    cfg.block_cache_bytes = 0;
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = cli.max_query_memory_mb.saturating_mul(1024 * 1024);

    let db = TrajectDb::open(cfg)?;
    db.custom_tables().set_block_cache_bytes(0);
    db.query(&ddl)?;

    let t_load = Instant::now();
    let next_task = AtomicUsize::new(0);
    let completed_tasks = AtomicUsize::new(0);
    let loaded_rows = AtomicU64::new(0);
    let failed = AtomicBool::new(false);
    let first_error: Mutex<Option<DbError>> = Mutex::new(None);
    let print_lock: Mutex<()> = Mutex::new(());
    let total_tasks = tasks.len();

    std::thread::scope(|scope| {
        for _ in 0..effective_workers {
            scope.spawn(|| loop {
                if failed.load(Ordering::Acquire) {
                    break;
                }
                let idx = next_task.fetch_add(1, Ordering::Relaxed);
                if idx >= total_tasks {
                    break;
                }
                let task = &tasks[idx];
                let t_read = Instant::now();
                let read_res = read_task_to_columns(task, &plans);
                let read_secs = t_read.elapsed().as_secs_f64();

                match read_res {
                    Ok((row_count, cols)) => {
                        let t_ing = Instant::now();
                        let ing_res = db
                            .custom_tables()
                            .ingest_columnar_segment_no_wal(TABLE_NAME, row_count, cols);
                        let ing_secs = t_ing.elapsed().as_secs_f64();
                        // `cols` was moved into `ingest_columnar_segment_no_wal` and dropped on return.

                        match ing_res {
                            Ok(seg_id) => {
                                let done = completed_tasks.fetch_add(1, Ordering::Relaxed) + 1;
                                let tot = loaded_rows
                                    .fetch_add(row_count as u64, Ordering::Relaxed)
                                    + row_count as u64;
                                let elapsed = t_load.elapsed().as_secs_f64().max(1e-6);
                                let rate_m = (tot as f64 / elapsed) / 1_000_000.0;
                                if let Ok(_g) = print_lock.lock() {
                                    println!(
                                        "  [load {:>3}/{:<3}] task={:<3} seg_id={:<4} +{} rows ({} total) | read={:.2}s ingest={:.2}s | {:.2}M rows/s",
                                        done,
                                        total_tasks,
                                        task.task_idx,
                                        seg_id,
                                        format_u64_commas(row_count as u64),
                                        format_u64_commas(tot),
                                        read_secs,
                                        ing_secs,
                                        rate_m
                                    );
                                }
                            }
                            Err(e) => {
                                failed.store(true, Ordering::Release);
                                if let Ok(mut guard) = first_error.lock()
                                    && guard.is_none()
                                {
                                    *guard = Some(DbError::Storage(format!(
                                        "ingest failed for '{}' (task {}): {e}",
                                        task.path.display(),
                                        task.task_idx
                                    )));
                                }
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        failed.store(true, Ordering::Release);
                        if let Ok(mut guard) = first_error.lock()
                            && guard.is_none()
                        {
                            *guard = Some(e);
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_error
        .into_inner()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?
    {
        return Err(err);
    }

    let optimize_secs = if cli.optimize_after_load {
        println!("  Running OPTIMIZE TABLE {TABLE_NAME} FINAL ...");
        let t_opt = Instant::now();
        db.query(&format!("OPTIMIZE TABLE {TABLE_NAME} FINAL"))?;
        let secs = t_opt.elapsed().as_secs_f64();
        println!("  OPTIMIZE TABLE {TABLE_NAME} FINAL completed in {secs:.2}s");
        Some(secs)
    } else {
        None
    };

    db.custom_tables().flush_table(TABLE_NAME)?;
    let disk_stats = db.custom_tables().table_disk_stats(TABLE_NAME)?;
    let total_rows = loaded_rows.load(Ordering::Acquire);
    let load_secs = t_load.elapsed().as_secs_f64();
    let segments_ingested = disk_stats.segment_count;

    // Close DB cleanly before measuring final on-disk size or starting cold query phase.
    drop(db);

    let bd = measure_disk_breakdown(&cli.data_dir)?;
    let rate_m = (total_rows as f64 / load_secs.max(1e-6)) / 1_000_000.0;
    println!(
        "\n=== Load Complete ===\n  rows={} | segments={} | load_time={:.2}s ({:.2}M rows/s)\n  disk={} | ctseg={} ({} files) | pgm={}",
        format_u64_commas(total_rows),
        segments_ingested,
        load_secs,
        rate_m,
        format_bytes_human(bd.disk_bytes),
        format_bytes_human(bd.ctseg_bytes),
        bd.ctseg_count,
        format_bytes_human(bd.pgm_bytes),
    );

    Ok(LoadSummary {
        load_secs,
        optimize_secs,
        total_rows,
        files_loaded: files.len(),
        segments_ingested,
        schema_columns: plans.len(),
    })
}

// =============================================================================
// Query Benchmark Phase & Reporting
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParityVerdict {
    Exact,
    TieBreakMatch,
    UnorderedLimitMatch,
    Mismatch,
    Error,
    Unverified,
}

impl ParityVerdict {
    fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "EXACT",
            Self::TieBreakMatch => "TIE_BREAK_MATCH",
            Self::UnorderedLimitMatch => "UNORDERED_LIMIT_MATCH",
            Self::Mismatch => "MISMATCH",
            Self::Error => "ERROR",
            Self::Unverified => "UNVERIFIED",
        }
    }

    fn is_pass(self) -> bool {
        matches!(
            self,
            Self::Exact | Self::TieBreakMatch | Self::UnorderedLimitMatch
        )
    }
}

fn json_as_f64(v: &JsonValue) -> Option<f64> {
    match v {
        JsonValue::Int(i) => Some(*i as f64),
        JsonValue::Float(f) => Some(*f),
        _ => None,
    }
}

fn cells_equal(a: &JsonValue, b: &JsonValue) -> bool {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x == y,
        (JsonValue::String(x), JsonValue::String(y)) => x == y,
        (JsonValue::Int(x), JsonValue::Int(y)) => x == y,
        _ => {
            if let (Some(fa), Some(fb)) = (json_as_f64(a), json_as_f64(b)) {
                // Infinities match only themselves; NaN matches NaN. Finite values may differ
                // by 1e-6 absolute (|x| <= 1) or 1e-6 relative, the same bound the DuckDB
                // boundary pool uses for float cells.
                if !fa.is_finite() || !fb.is_finite() {
                    return fa == fb || (fa.is_nan() && fb.is_nan());
                }
                let diff = (fa - fb).abs();
                let scale = fa.abs().max(fb.abs());
                diff <= 1e-6 * scale.max(1.0)
            } else {
                a.to_canonical_string() == b.to_canonical_string()
            }
        }
    }
}

fn rows_equal(a: &[JsonValue], b: &[JsonValue]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| cells_equal(x, y))
}

fn row_canonical_key(row: &[JsonValue]) -> String {
    let parts: Vec<String> = row
        .iter()
        .map(|c| match c {
            JsonValue::Float(f) => format!("{f:.6}"),
            JsonValue::Int(i) => format!("{i}"),
            other => other.to_canonical_string(),
        })
        .collect();
    parts.join("\x1f")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TieBreakSpec {
    /// Output must match DuckDB row-for-row, cell-for-cell.
    ExactOnly,
    /// Q17 (`GROUP BY UserID, SearchPhrase LIMIT 10`, no ORDER BY): unique keys + exact DuckDB counts.
    UnorderedQ17,
    /// `ORDER BY <metric_cols>` with optional `LIMIT` and `OFFSET`.
    OrderedMetric {
        metric_cols: Vec<usize>,
        has_limit: bool,
        has_offset: bool,
    },
    /// Q24 (`SELECT SearchPhrase ... ORDER BY EventTime LIMIT 10`): `EventTime` is not projected.
    Q24HiddenEventTime,
}

/// Exact official ClickBench sort-metric & tie-break specification for `Q00`..`Q42`,
/// verified directly against `CLICKBENCH_QUERIES[0..43]`.
fn clickbench_tiebreak_spec(q_idx: usize, columns: &[String]) -> TieBreakSpec {
    match q_idx {
        // Scalar / single-row / deterministic exact queries
        0..=6 | 19 | 20 | 25 | 26 | 29 | 42 => TieBreakSpec::ExactOnly,
        // Q07: SELECT AdvEngineID (0), COUNT(*) (1) ... ORDER BY COUNT(*) DESC (no LIMIT)
        7 => TieBreakSpec::OrderedMetric {
            metric_cols: vec![1],
            has_limit: false,
            has_offset: false,
        },
        // Q08, Q10, Q12, Q13, Q15, Q27, Q28, Q33, Q36, Q37: ORDER BY col 1 DESC LIMIT k
        8 | 10 | 12 | 13 | 15 | 27 | 28 | 33 | 36 | 37 => TieBreakSpec::OrderedMetric {
            metric_cols: vec![1],
            has_limit: true,
            has_offset: false,
        },
        // Q09, Q11, Q14, Q16, Q21, Q30, Q31, Q32, Q34: ORDER BY col 2 DESC LIMIT 10
        9 | 11 | 14 | 16 | 21 | 30 | 31 | 32 | 34 => TieBreakSpec::OrderedMetric {
            metric_cols: vec![2],
            has_limit: true,
            has_offset: false,
        },
        // Q17: GROUP BY UserID, SearchPhrase LIMIT 10 (no ORDER BY)
        17 => TieBreakSpec::UnorderedQ17,
        // Q18 (UserID, m, SearchPhrase, COUNT(*)) & Q22 (SearchPhrase, MIN(URL), MIN(Title), c, ...)
        18 | 22 => TieBreakSpec::OrderedMetric {
            metric_cols: vec![3],
            has_limit: true,
            has_offset: false,
        },
        // Q23: SELECT * ... ORDER BY EventTime LIMIT 10 (pin EventTime by column name!)
        23 => match columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case("EventTime"))
        {
            Some(et_idx) => TieBreakSpec::OrderedMetric {
                metric_cols: vec![et_idx],
                has_limit: true,
                has_offset: false,
            },
            None => TieBreakSpec::ExactOnly,
        },
        // Q24: SELECT SearchPhrase ... ORDER BY EventTime LIMIT 10 (EventTime not projected)
        24 => TieBreakSpec::Q24HiddenEventTime,
        // Q35: SELECT ClientIP, ClientIP-1, ClientIP-2, ClientIP-3, COUNT(*) AS c ... ORDER BY c DESC LIMIT 10
        35 => TieBreakSpec::OrderedMetric {
            metric_cols: vec![4],
            has_limit: true,
            has_offset: false,
        },
        // Q38: SELECT URL, COUNT(*) AS PageViews ... ORDER BY PageViews DESC LIMIT 10 OFFSET 1000
        38 => TieBreakSpec::OrderedMetric {
            metric_cols: vec![1],
            has_limit: true,
            has_offset: true,
        },
        // Q39: SELECT TraficSourceID, SearchEngineID, AdvEngineID, Src, Dst, COUNT(*) AS PageViews ... OFFSET 1000
        39 => TieBreakSpec::OrderedMetric {
            metric_cols: vec![5],
            has_limit: true,
            has_offset: true,
        },
        // Q40 (URLHash, EventDate, PageViews) & Q41 (WindowClientWidth, WindowClientHeight, PageViews) ... OFFSET
        40 | 41 => TieBreakSpec::OrderedMetric {
            metric_cols: vec![2],
            has_limit: true,
            has_offset: true,
        },
        _ => TieBreakSpec::ExactOnly,
    }
}

fn metric_tuple_equal(a: &[JsonValue], b: &[JsonValue], cols: &[usize]) -> bool {
    !cols.is_empty()
        && cols.iter().all(|&c| {
            matches!((a.get(c), b.get(c)), (Some(va), Some(vb)) if cells_equal(va, vb))
        })
}

fn row_multiset(rows: &[Vec<JsonValue>]) -> HashMap<String, usize> {
    let mut m: HashMap<String, usize> = HashMap::with_capacity(rows.len());
    for r in rows {
        *m.entry(row_canonical_key(r)).or_insert(0) += 1;
    }
    m
}

fn is_valid_submultiset(subset: &[Vec<JsonValue>], pool: &[Vec<JsonValue>]) -> bool {
    let mut pool_counts = row_multiset(pool);
    for r in subset {
        let key = row_canonical_key(r);
        match pool_counts.get_mut(&key) {
            Some(cnt) if *cnt > 0 => *cnt -= 1,
            _ => return false,
        }
    }
    true
}

/// Deterministic ClickBench result-set comparator against DuckDB reference rows.
///
/// Rules:
///   1. `EXACT`: same row count, order and cells. Floating-point comparisons
///      use 1e-6 absolute or relative tolerance. Integer pairs compare exactly.
///   2. `TIE_BREAK_MATCH`: for queries with `ORDER BY <metric> [LIMIT k] [OFFSET o]` lacking a
///      total secondary tie-breaker:
///      - Row counts match and ordered sort-metric values match element-for-element.
///      - Every strictly interior tie group matches DuckDB as an exact full-row multiset.
///      - Every boundary tie group (last row's metric group when `has_limit`, and first row's
///        metric group when `has_offset`) either matches DuckDB's slice as a full-row multiset
///        OR is verified (ALL non-metric columns + multiplicity!) as a valid sub-multiset of
///        DuckDB's full tie pool at that metric value via `boundary_pool_checker`.
///      - Q24 (`SELECT SearchPhrase ... ORDER BY EventTime LIMIT 10`) verifies against DuckDB's
///        `(SearchPhrase, EventTime)` pool via `q24_boundary_checker`.
///   3. `UNORDERED_LIMIT_MATCH`: Q17 (`GROUP BY UserID, SearchPhrase LIMIT 10`, no `ORDER BY`),
///      verifying unique `(UserID, SearchPhrase)` keys AND exact `COUNT(*)` via `q17_exact_checker`.
///   4. `MISMATCH` / `ERROR`: fail closed on any other divergence or verification error.
fn classify_clickbench_parity<FQ17, FPool, FQ24>(
    q_idx: usize,
    columns: &[String],
    tdb_rows: &[Vec<JsonValue>],
    duck_rows: &[Vec<JsonValue>],
    mut q17_exact_checker: FQ17,
    mut boundary_pool_checker: FPool,
    mut q24_boundary_checker: FQ24,
) -> (ParityVerdict, Option<String>)
where
    FQ17: FnMut(&[Vec<JsonValue>]) -> Result<bool>,
    FPool: FnMut(&[JsonValue], &[usize], &[Vec<JsonValue>]) -> Result<Vec<Vec<JsonValue>>>,
    FQ24: FnMut(&[Vec<JsonValue>]) -> Result<bool>,
{
    if tdb_rows.len() != duck_rows.len() {
        return (
            ParityVerdict::Mismatch,
            Some(format!(
                "row count mismatch: trajectdb={} duckdb={}",
                tdb_rows.len(),
                duck_rows.len()
            )),
        );
    }
    if tdb_rows
        .iter()
        .zip(duck_rows.iter())
        .all(|(tr, dr)| rows_equal(tr, dr))
    {
        return (ParityVerdict::Exact, None);
    }

    match clickbench_tiebreak_spec(q_idx, columns) {
        TieBreakSpec::ExactOnly => {}
        TieBreakSpec::UnorderedQ17 => {
            // Enforce unique (UserID, SearchPhrase) keys even before consulting DuckDB.
            let mut seen_keys: std::collections::HashSet<(String, String)> =
                std::collections::HashSet::with_capacity(tdb_rows.len());
            for row in tdb_rows {
                if row.len() < 3 {
                    return (
                        ParityVerdict::Mismatch,
                        Some("Q17 returned row with fewer than 3 columns".into()),
                    );
                }
                let k = (row[0].to_canonical_string(), row[1].to_canonical_string());
                if !seen_keys.insert(k) {
                    return (
                        ParityVerdict::Mismatch,
                        Some("Q17 returned duplicate (UserID, SearchPhrase) group row".into()),
                    );
                }
            }
            match q17_exact_checker(tdb_rows) {
                Ok(true) => return (ParityVerdict::UnorderedLimitMatch, None),
                Ok(false) => {
                    return (
                        ParityVerdict::Mismatch,
                        Some(
                            "Q17 returned (UserID, SearchPhrase, COUNT(*)) does not match DuckDB exact counts"
                                .into(),
                        ),
                    );
                }
                Err(e) => {
                    return (
                        ParityVerdict::Error,
                        Some(format!("Q17 DuckDB verification error: {e}")),
                    );
                }
            }
        }
        TieBreakSpec::Q24HiddenEventTime => match q24_boundary_checker(tdb_rows) {
            Ok(true) => return (ParityVerdict::TieBreakMatch, None),
            Ok(false) => {
                return (
                    ParityVerdict::Mismatch,
                    Some("Q24 returned SearchPhrase rows do not match DuckDB ORDER BY EventTime tie pool".into()),
                );
            }
            Err(e) => {
                return (
                    ParityVerdict::Error,
                    Some(format!("Q24 DuckDB verification error: {e}")),
                );
            }
        },
        TieBreakSpec::OrderedMetric {
            metric_cols,
            has_limit,
            has_offset,
        } => {
            let metrics_match = tdb_rows
                .iter()
                .zip(duck_rows.iter())
                .all(|(tr, dr)| metric_tuple_equal(tr, dr, &metric_cols));
            if metrics_match {
                let n = tdb_rows.len();
                let first_row = duck_rows.first();
                let last_row = duck_rows.last();
                let mut all_groups_ok = true;
                let mut idx = 0usize;
                while idx < n {
                    let mut end = idx + 1;
                    while end < n
                        && metric_tuple_equal(&duck_rows[idx], &duck_rows[end], &metric_cols)
                    {
                        end += 1;
                    }
                    let touches_start = has_offset
                        && first_row
                            .is_some_and(|f| metric_tuple_equal(&duck_rows[idx], f, &metric_cols));
                    let touches_end = has_limit
                        && last_row
                            .is_some_and(|l| metric_tuple_equal(&duck_rows[idx], l, &metric_cols));
                    let is_boundary = touches_start || touches_end;

                    if row_multiset(&tdb_rows[idx..end]) == row_multiset(&duck_rows[idx..end]) {
                        // Exact full-row multiset match for this tie group (interior OR boundary).
                    } else if !is_boundary {
                        all_groups_ok = false;
                        break;
                    } else {
                        // Boundary tie group differs from DuckDB's slice: MUST verify ALL columns
                        // (including every non-metric cell and multiplicity) against DuckDB's full
                        // tie pool for this metric value! Never skip boundary cells.
                        match boundary_pool_checker(&duck_rows[idx], &metric_cols, &tdb_rows[idx..end]) {
                            Ok(pool) => {
                                if !is_valid_submultiset(&tdb_rows[idx..end], &pool) {
                                    all_groups_ok = false;
                                    break;
                                }
                            }
                            Err(e) => {
                                return (
                                    ParityVerdict::Error,
                                    Some(format!(
                                        "boundary tie-group DuckDB verification error at rows {idx}..{end}: {e}"
                                    )),
                                );
                            }
                        }
                    }
                    idx = end;
                }
                if all_groups_ok {
                    return (ParityVerdict::TieBreakMatch, None);
                }
            }
        }
    }

    for (r_idx, (tr, dr)) in tdb_rows.iter().zip(duck_rows.iter()).enumerate() {
        if !rows_equal(tr, dr) {
            return (
                ParityVerdict::Mismatch,
                Some(format!(
                    "first diff at row {r_idx}: tdb={} duckdb={}",
                    format_sample_row_short(std::slice::from_ref(tr)),
                    format_sample_row_short(std::slice::from_ref(dr)),
                )),
            );
        }
    }
    (ParityVerdict::Exact, None)
}

fn duckdb_parquet_glob(path: &Path) -> String {
    if path.is_dir() {
        format!("{}/hits_*.parquet", path.display())
    } else {
        path.display().to_string()
    }
}

/// Shared Python preamble that opens DuckDB over ClickBench Parquet with the exact same
/// `EventDate` (days -> DATE), `EventTime`/`ClientEventTime`/`LocalEventTime` (int -> UTC
/// TIMESTAMP), and `Binary` (`binary_as_string=true` + lossy UTF-8 fallback) conversions as
/// TrajectDB's native loader (`plan_schema_from_arrow` / `append_column_batch`).
const DUCKDB_VIEW_PREAMBLE_PY: &str = r#"
import datetime, decimal, duckdb, json, sys

INT_TYPES = {
    "TINYINT", "SMALLINT", "INTEGER", "BIGINT", "HUGEINT",
    "UTINYINT", "USMALLINT", "UINTEGER", "UBIGINT", "UHUGEINT",
}

def open_hits_con(glob_path):
    con = duckdb.connect(":memory:")
    con.execute("SET enable_progress_bar = false;")
    esc = glob_path.replace("'", "''")
    src = f"read_parquet('{esc}', binary_as_string=true)"
    desc = con.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()
    select_exprs = []
    for row in desc:
        col = row[0]
        ctype = str(row[1]).upper()
        qcol = '"' + col.replace('"', '""') + '"'
        if col == "EventDate" and ctype in INT_TYPES:
            select_exprs.append(
                f"CAST(DATE '1970-01-01' + CAST({qcol} AS BIGINT) * INTERVAL 1 DAY AS DATE) AS {qcol}"
            )
        elif col in ("EventTime", "ClientEventTime", "LocalEventTime") and ctype in INT_TYPES:
            # Mirror raw_ts_int_to_unix_ns thresholds in UTC TIMESTAMP (microseconds):
            # <= 9e9: seconds; <= 9e12: ms; <= 9e15: us; > 9e15: ns.
            select_exprs.append(
                f"(CASE "
                f"WHEN ABS(CAST({qcol} AS BIGINT)) <= 9000000000 THEN make_timestamp(CAST({qcol} AS BIGINT) * 1000000) "
                f"WHEN ABS(CAST({qcol} AS BIGINT)) <= 9000000000000 THEN make_timestamp(CAST({qcol} AS BIGINT) * 1000) "
                f"WHEN ABS(CAST({qcol} AS BIGINT)) <= 9000000000000000 THEN make_timestamp(CAST({qcol} AS BIGINT)) "
                f"ELSE make_timestamp(CAST({qcol} AS BIGINT) // 1000) "
                f"END) AS {qcol}"
            )
        elif ctype in ("BLOB", "BYTEA", "BINARY", "VARBINARY"):
            select_exprs.append(f"CAST({qcol} AS VARCHAR) AS {qcol}")
        else:
            select_exprs.append(qcol)
    con.execute(f"CREATE VIEW hits AS SELECT {', '.join(select_exprs)} FROM {src}")
    return con

EPOCH_UTC_NAIVE = datetime.datetime(1970, 1, 1)
EPOCH_UTC_AWARE = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)

def norm(v):
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, datetime.datetime):
        if v.tzinfo is None:
            delta = v - EPOCH_UTC_NAIVE
        else:
            delta = v.astimezone(datetime.timezone.utc) - EPOCH_UTC_AWARE
        us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
        return int(us) * 1000
    if isinstance(v, datetime.date):
        return v.isoformat()
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v).decode("utf-8", errors="replace")
    return str(v)
"#;

struct DuckDbQueryOutput {
    duckdb_version: String,
    columns: Vec<String>,
    rows: Vec<Vec<JsonValue>>,
}

fn parse_last_json_line(stdout: &[u8]) -> Result<JsonValue> {
    let text = String::from_utf8_lossy(stdout);
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with('{'))
        .unwrap_or_else(|| text.trim());
    trajectdb::codec::json::parse(line)
        .map_err(|e| DbError::QueryExec(format!("duckdb JSON error: {e}")))
}

/// Translate ClickBench ClickHouse-dialect `length(col)` (UTF-8 byte length, matching TrajectDB)
/// to DuckDB's official ClickBench equivalent `strlen(col)` (DuckDB `length()` counts codepoints).
fn duckdb_clickbench_sql(sql: &str) -> String {
    sql.replace("length(URL)", "strlen(URL)")
        .replace("length(Referer)", "strlen(Referer)")
}

fn run_duckdb_query_rows(parquet_path: &Path, sql: &str) -> Result<DuckDbQueryOutput> {
    let duck_sql = duckdb_clickbench_sql(sql);
    let glob = duckdb_parquet_glob(parquet_path);
    let py_body = r#"
glob_path, sql = sys.argv[1], sys.argv[2]
con = open_hits_con(glob_path)
cur = con.execute(sql)
cols = [d[0] for d in (cur.description or [])]
rows = cur.fetchall()
print(json.dumps({'duckdb_version': duckdb.__version__, 'columns': cols, 'rows': [[norm(c) for c in r] for r in rows]}))
"#;
    let py_script = format!("{DUCKDB_VIEW_PREAMBLE_PY}\n{py_body}");
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .arg(&glob)
        .arg(&duck_sql)
        .output()
        .map_err(|e| DbError::QueryExec(format!("failed to invoke python3+duckdb: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(DbError::QueryExec(format!(
            "duckdb verification failed: {}",
            stderr.trim()
        )));
    }
    let parsed = parse_last_json_line(&out.stdout)?;
    let duckdb_version = parsed
        .get("duckdb_version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let columns = parsed
        .get("columns")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::QueryExec("duckdb output missing columns array".into()))?
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect();
    let arr = parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::QueryExec("duckdb output missing rows array".into()))?;
    let mut rows = Vec::with_capacity(arr.len());
    for item in arr {
        match item {
            JsonValue::Array(cols) => rows.push(cols.clone()),
            _ => {
                return Err(DbError::QueryExec(
                    "duckdb row was not a JSON array".into(),
                ));
            }
        }
    }
    Ok(DuckDbQueryOutput {
        duckdb_version,
        columns,
        rows,
    })
}

/// Strip a trailing `LIMIT ... [OFFSET ...]` clause (and semicolon) from an official ClickBench SQL.
fn strip_trailing_limit_offset(sql: &str) -> String {
    let s = sql.trim().trim_end_matches(';').trim();
    let upper = s.to_ascii_uppercase();
    if let Some(pos) = upper.rfind(" LIMIT ") {
        s[..pos].trim().to_string()
    } else {
        s.to_string()
    }
}

/// Fetch DuckDB's full tie pool for a boundary metric value (preserving ALL projected columns)
/// so boundary tie-group non-metric cells & multiplicities are verified with zero false passes.
///
/// Inspects each metric column's actual DuckDB schema type via `DESCRIBE` before emitting
/// `epoch_us(c) * 1000 = val` (for `TIMESTAMP*`) vs `CAST(c AS BIGINT) = val` (for integers),
/// avoiding DuckDB static bind errors from mixing `epoch_us` and `CAST(... AS BIGINT)` inside
/// a single SQL `CASE` expression.
fn encode_cell_spec(c_idx: usize, val: &JsonValue) -> Result<Option<JsonValue>> {
    let mut obj: BTreeMap<String, JsonValue> = BTreeMap::new();
    obj.insert("col".into(), JsonValue::Int(c_idx as i64));
    match val {
        JsonValue::Int(i) => {
            obj.insert("kind".into(), JsonValue::String("int".into()));
            obj.insert("val".into(), JsonValue::Int(*i));
        }
        JsonValue::Float(f) => {
            obj.insert("kind".into(), JsonValue::String("float".into()));
            obj.insert("val".into(), JsonValue::Float(*f));
        }
        JsonValue::String(s) => {
            obj.insert("kind".into(), JsonValue::String("str".into()));
            obj.insert("val".into(), JsonValue::String(s.clone()));
        }
        JsonValue::Null => {
            obj.insert("kind".into(), JsonValue::String("null".into()));
        }
        JsonValue::Bool(b) => {
            obj.insert("kind".into(), JsonValue::String("bool".into()));
            obj.insert("val".into(), JsonValue::Bool(*b));
        }
        _ => return Ok(None),
    }
    Ok(Some(JsonValue::Object(obj)))
}

/// DuckDB boundary pool body, run after `DUCKDB_VIEW_PREAMBLE_PY`; shared with the syntax test.
const DUCKDB_BOUNDARY_POOL_PY: &str = r#"
glob_path, base_sql, alias_list, specs_raw, cands_raw = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
specs = json.loads(specs_raw)
cands = json.loads(cands_raw)
con = open_hits_con(glob_path)
desc = con.execute(f'DESCRIBE SELECT * FROM ({base_sql}) AS _tdb_pool({alias_list})').fetchall()
col_types = {row[0]: str(row[1]).upper() for row in desc}
def build_pred(sp):
    idx = int(sp['col'])
    cname = f'c{idx}'
    ctype = col_types.get(cname, '')
    kind = sp['kind']
    if kind == 'int':
        ival = int(sp['val'])
        if ctype.startswith('TIMESTAMP'):
            return f'epoch_us({cname}) * 1000 = {ival}'
        return f'CAST({cname} AS BIGINT) = {ival}'
    elif kind == 'float':
        fval = float(sp['val'])
        tol = 1e-6 * max(abs(fval), 1.0)
        return f'ABS(CAST({cname} AS DOUBLE) - ({fval:.17e})) <= {tol:.17e}'
    elif kind == 'str':
        esc = str(sp['val']).replace("'", "''")
        return f"CAST({cname} AS VARCHAR) = '{esc}'"
    elif kind == 'bool':
        return f'CAST({cname} AS BOOLEAN) = {"TRUE" if sp["val"] else "FALSE"}'
    elif kind == 'null':
        return f'{cname} IS NULL'
    return None
preds = [p for p in (build_pred(sp) for sp in specs) if p]
if cands:
    cand_clauses = []
    for row_specs in cands:
        rp = [p for p in (build_pred(sp) for sp in row_specs) if p]
        if rp:
            cand_clauses.append('(' + ' AND '.join(rp) + ')')
    if cand_clauses:
        preds.append('(' + ' OR '.join(cand_clauses) + ')')
pool_sql = f'SELECT * FROM ({base_sql}) AS _tdb_pool({alias_list}) WHERE ' + ' AND '.join(preds)
cur = con.execute(pool_sql)
rows = cur.fetchall()
print(json.dumps({'rows': [[norm(c) for c in r] for r in rows]}))
"#;

fn fetch_duckdb_boundary_pool(
    parquet_path: &Path,
    sql: &str,
    col_count: usize,
    boundary_row: &[JsonValue],
    metric_cols: &[usize],
    candidate_rows: &[Vec<JsonValue>],
) -> Result<Vec<Vec<JsonValue>>> {
    let base_sql = duckdb_clickbench_sql(&strip_trailing_limit_offset(sql));
    let aliases: Vec<String> = (0..col_count).map(|i| format!("c{i}")).collect();
    let mut specs_json: Vec<JsonValue> = Vec::with_capacity(metric_cols.len());
    for &c_idx in metric_cols {
        let Some(val) = boundary_row.get(c_idx) else {
            return Err(DbError::QueryExec(format!(
                "boundary metric col {c_idx} out of range (row len {})",
                boundary_row.len()
            )));
        };
        let Some(spec) = encode_cell_spec(c_idx, val)? else {
            return Err(DbError::QueryExec(format!(
                "unsupported boundary metric type for col {c_idx}: {val:?}"
            )));
        };
        specs_json.push(spec);
    }
    // Filter DuckDB's boundary pool to rows matching any candidate's exact (non-float) columns so
    // high-cardinality ties like Q32 (c=1 across ~100M WatchIDs) return <=k rows instead of 100M,
    // while preserving exact sub-multiset and float-tolerance checks in Rust.
    let mut cand_json: Vec<JsonValue> = Vec::with_capacity(candidate_rows.len());
    for row in candidate_rows {
        let mut cell_specs: Vec<JsonValue> = Vec::new();
        for (c_idx, val) in row.iter().enumerate() {
            if matches!(val, JsonValue::Float(_)) {
                continue;
            }
            if let Some(spec) = encode_cell_spec(c_idx, val)? {
                cell_specs.push(spec);
            }
        }
        if !cell_specs.is_empty() {
            cand_json.push(JsonValue::Array(cell_specs));
        }
    }
    let specs_arg = JsonValue::Array(specs_json).to_canonical_string();
    let cands_arg = JsonValue::Array(cand_json).to_canonical_string();
    let alias_list = aliases.join(", ");
    let glob = duckdb_parquet_glob(parquet_path);
    let py_script = format!("{DUCKDB_VIEW_PREAMBLE_PY}\n{DUCKDB_BOUNDARY_POOL_PY}");
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .arg(&glob)
        .arg(&base_sql)
        .arg(&alias_list)
        .arg(&specs_arg)
        .arg(&cands_arg)
        .output()
        .map_err(|e| DbError::QueryExec(format!("failed to invoke python3+duckdb pool: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(DbError::QueryExec(format!(
            "duckdb boundary pool failed: {}",
            stderr.trim()
        )));
    }
    let parsed = parse_last_json_line(&out.stdout)?;
    let arr = parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::QueryExec("duckdb pool output missing rows array".into()))?;
    let mut rows = Vec::with_capacity(arr.len());
    for item in arr {
        match item {
            JsonValue::Array(cols) => rows.push(cols.clone()),
            _ => {
                return Err(DbError::QueryExec(
                    "duckdb pool row was not a JSON array".into(),
                ));
            }
        }
    }
    Ok(rows)
}

fn verify_q17_rows_against_duckdb(parquet_path: &Path, tdb_rows: &[Vec<JsonValue>]) -> Result<bool> {
    let mut seen: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::with_capacity(tdb_rows.len());
    for row in tdb_rows {
        if row.len() < 3 {
            return Ok(false);
        }
        let uid = match &row[0] {
            JsonValue::Int(i) => i.to_string(),
            JsonValue::Float(f) => format!("{:.0}", f),
            JsonValue::String(s) => s.clone(),
            _ => return Ok(false),
        };
        let raw_phrase = match &row[1] {
            JsonValue::String(s) => s.clone(),
            _ => return Ok(false),
        };
        // Reject duplicate (UserID, SearchPhrase) rows!
        if !seen.insert((uid.clone(), raw_phrase.clone())) {
            return Ok(false);
        }
        let phrase = raw_phrase.replace('\'', "''");
        let tdb_cnt = match &row[2] {
            JsonValue::Int(i) if *i > 0 => *i,
            _ => return Ok(false),
        };
        let check_sql = format!(
            "SELECT COUNT(*) FROM hits WHERE UserID = {uid} AND SearchPhrase = '{phrase}'"
        );
        let duck_out = run_duckdb_query_rows(parquet_path, &check_sql)?;
        let Some(JsonValue::Int(duck_cnt)) = duck_out.rows.first().and_then(|r| r.first()) else {
            return Ok(false);
        };
        if *duck_cnt != tdb_cnt {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Verify Q24 (`SELECT SearchPhrase FROM hits WHERE SearchPhrase <> '' ORDER BY EventTime LIMIT 10`)
/// when `tdb_rows` and `duck_rows` differ only due to tied `EventTime` values at the LIMIT 10 cut.
fn verify_q24_rows_against_duckdb(
    parquet_path: &Path,
    tdb_rows: &[Vec<JsonValue>],
) -> Result<bool> {
    let top_with_ts = run_duckdb_query_rows(
        parquet_path,
        "SELECT SearchPhrase, EventTime FROM hits WHERE SearchPhrase <> '' ORDER BY EventTime LIMIT 10",
    )?;
    if top_with_ts.rows.len() != tdb_rows.len() {
        return Ok(false);
    }
    let Some(JsonValue::Int(boundary_ts_ns)) = top_with_ts.rows.last().and_then(|r| r.get(1))
    else {
        return Ok(false);
    };
    let boundary_start = top_with_ts
        .rows
        .iter()
        .position(|r| r.get(1) == Some(&JsonValue::Int(*boundary_ts_ns)))
        .unwrap_or(top_with_ts.rows.len());

    // Strictly interior EventTime groups must match as exact SearchPhrase multisets.
    let mut idx = 0usize;
    while idx < boundary_start {
        let mut end = idx + 1;
        while end < boundary_start && top_with_ts.rows[idx][1] == top_with_ts.rows[end][1] {
            end += 1;
        }
        let duck_slice: Vec<Vec<JsonValue>> = top_with_ts.rows[idx..end]
            .iter()
            .map(|r| vec![r[0].clone()])
            .collect();
        if row_multiset(&tdb_rows[idx..end]) != row_multiset(&duck_slice) {
            return Ok(false);
        }
        idx = end;
    }

    // Boundary EventTime group must be a valid sub-multiset of all SearchPhrases at boundary_ts_ns.
    let pool = run_duckdb_query_rows(
        parquet_path,
        &format!(
            "SELECT SearchPhrase FROM hits WHERE SearchPhrase <> '' AND epoch_us(EventTime) * 1000 = {boundary_ts_ns}"
        ),
    )?;
    Ok(is_valid_submultiset(&tdb_rows[boundary_start..], &pool.rows))
}

fn run_parity_self_test() -> Result<()> {
    let no_cols: Vec<String> = Vec::new();
    let fail_q17 = |_: &[Vec<JsonValue>]| Ok(false);
    let fail_pool = |_: &[JsonValue], _: &[usize], _: &[Vec<JsonValue>]| Ok(Vec::new());
    let fail_q24 = |_: &[Vec<JsonValue>]| Ok(false);

    // 1. EXACT
    let r1 = vec![vec![JsonValue::Int(42), JsonValue::Float(12.3456)]];
    let r2 = vec![vec![JsonValue::Int(42), JsonValue::Float(12.34561)]];
    assert_eq!(
        classify_clickbench_parity(0, &no_cols, &r1, &r2, fail_q17, fail_pool, fail_q24).0,
        ParityVerdict::Exact
    );

    // 2. Verify exact ORDER BY column mappings for ALL 43 official ClickBench queries (Q00..Q42)
    let mut checked = [false; 43];
    let q23_cols = vec!["WatchID".into(), "JavaEnable".into(), "EventTime".into()];
    for q in [0, 1, 2, 3, 4, 5, 6, 19, 20, 25, 26, 29, 42] {
        assert_eq!(clickbench_tiebreak_spec(q, &no_cols), TieBreakSpec::ExactOnly, "Q{q:02}");
        checked[q] = true;
    }
    assert_eq!(
        clickbench_tiebreak_spec(7, &no_cols),
        TieBreakSpec::OrderedMetric { metric_cols: vec![1], has_limit: false, has_offset: false }
    );
    checked[7] = true;
    for q in [8, 10, 12, 13, 15, 27, 28, 33, 36, 37] {
        assert_eq!(
            clickbench_tiebreak_spec(q, &no_cols),
            TieBreakSpec::OrderedMetric { metric_cols: vec![1], has_limit: true, has_offset: false },
            "Q{q:02} metric col mismatch"
        );
        checked[q] = true;
    }
    for q in [9, 11, 14, 16, 21, 30, 31, 32, 34] {
        assert_eq!(
            clickbench_tiebreak_spec(q, &no_cols),
            TieBreakSpec::OrderedMetric { metric_cols: vec![2], has_limit: true, has_offset: false },
            "Q{q:02} metric col mismatch"
        );
        checked[q] = true;
    }
    assert_eq!(clickbench_tiebreak_spec(17, &no_cols), TieBreakSpec::UnorderedQ17);
    checked[17] = true;
    for q in [18, 22] {
        assert_eq!(
            clickbench_tiebreak_spec(q, &no_cols),
            TieBreakSpec::OrderedMetric { metric_cols: vec![3], has_limit: true, has_offset: false },
            "Q{q:02} metric col mismatch"
        );
        checked[q] = true;
    }
    // Q23 pins EventTime by column name (and fails closed to ExactOnly if column name absent)!
    assert_eq!(
        clickbench_tiebreak_spec(23, &q23_cols),
        TieBreakSpec::OrderedMetric { metric_cols: vec![2], has_limit: true, has_offset: false }
    );
    assert_eq!(clickbench_tiebreak_spec(23, &no_cols), TieBreakSpec::ExactOnly);
    checked[23] = true;
    assert_eq!(clickbench_tiebreak_spec(24, &no_cols), TieBreakSpec::Q24HiddenEventTime);
    checked[24] = true;
    assert_eq!(
        clickbench_tiebreak_spec(35, &no_cols),
        TieBreakSpec::OrderedMetric { metric_cols: vec![4], has_limit: true, has_offset: false }
    );
    checked[35] = true;
    assert_eq!(
        clickbench_tiebreak_spec(38, &no_cols),
        TieBreakSpec::OrderedMetric { metric_cols: vec![1], has_limit: true, has_offset: true }
    );
    checked[38] = true;
    assert_eq!(
        clickbench_tiebreak_spec(39, &no_cols),
        TieBreakSpec::OrderedMetric { metric_cols: vec![5], has_limit: true, has_offset: true }
    );
    checked[39] = true;
    for q in [40, 41] {
        assert_eq!(
            clickbench_tiebreak_spec(q, &no_cols),
            TieBreakSpec::OrderedMetric { metric_cols: vec![2], has_limit: true, has_offset: true },
            "Q{q:02}"
        );
        checked[q] = true;
    }
    assert!(
        checked.iter().all(|&b| b),
        "all 43 ClickBench query specs (Q00..Q42) must be asserted"
    );

    // 3. POSITIVE boundary tie-break: Q14 (SearchEngineID, SearchPhrase, c) with valid tie pool
    let tdb_q14_ok = vec![
        vec![JsonValue::Int(1), JsonValue::String("a".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(2), JsonValue::String("b".into()), JsonValue::Int(5)],
        vec![JsonValue::Int(3), JsonValue::String("c".into()), JsonValue::Int(5)],
    ];
    let duck_q14 = vec![
        vec![JsonValue::Int(1), JsonValue::String("a".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(2), JsonValue::String("b".into()), JsonValue::Int(5)],
        vec![JsonValue::Int(4), JsonValue::String("d".into()), JsonValue::Int(5)],
    ];
    let q14_pool = vec![
        vec![JsonValue::Int(2), JsonValue::String("b".into()), JsonValue::Int(5)],
        vec![JsonValue::Int(3), JsonValue::String("c".into()), JsonValue::Int(5)],
        vec![JsonValue::Int(4), JsonValue::String("d".into()), JsonValue::Int(5)],
    ];
    assert_eq!(
        classify_clickbench_parity(
            14,
            &no_cols,
            &tdb_q14_ok,
            &duck_q14,
            fail_q17,
            |_, _, _| Ok(q14_pool.clone()),
            fail_q24,
        )
        .0,
        ParityVerdict::TieBreakMatch
    );

    // 4. NEGATIVE tie-break #1 (false-pass repro): Q14 wrong count `c` in last row MUST FAIL!
    let tdb_q14_bad_metric = vec![
        vec![JsonValue::Int(1), JsonValue::String("a".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(2), JsonValue::String("b".into()), JsonValue::Int(5)],
        vec![JsonValue::Int(4), JsonValue::String("d".into()), JsonValue::Int(999)],
    ];
    assert_eq!(
        classify_clickbench_parity(
            14,
            &no_cols,
            &tdb_q14_bad_metric,
            &duck_q14,
            fail_q17,
            |_, _, _| Ok(q14_pool.clone()),
            fail_q24,
        )
        .0,
        ParityVerdict::Mismatch,
        "wrong sort metric c in last row must be MISMATCH"
    );

    // 5. NEGATIVE tie-break #2: corrupted NON-METRIC cell in boundary tie group MUST FAIL!
    let tdb_q14_bad_nonmetric = vec![
        vec![JsonValue::Int(1), JsonValue::String("a".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(2), JsonValue::String("b".into()), JsonValue::Int(5)],
        vec![JsonValue::Int(99), JsonValue::String("BOGUS".into()), JsonValue::Int(5)],
    ];
    assert_eq!(
        classify_clickbench_parity(
            14,
            &no_cols,
            &tdb_q14_bad_nonmetric,
            &duck_q14,
            fail_q17,
            |_, _, _| Ok(q14_pool.clone()),
            fail_q24,
        )
        .0,
        ParityVerdict::Mismatch,
        "corrupted non-metric cell in boundary tie group must be MISMATCH"
    );

    // 6. NEGATIVE tie-break #3: duplicate row in boundary tie group exceeding pool multiplicity MUST FAIL!
    let tdb_q14_dup_boundary = vec![
        vec![JsonValue::Int(1), JsonValue::String("a".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(2), JsonValue::String("b".into()), JsonValue::Int(5)],
        vec![JsonValue::Int(2), JsonValue::String("b".into()), JsonValue::Int(5)],
    ];
    assert_eq!(
        classify_clickbench_parity(
            14,
            &no_cols,
            &tdb_q14_dup_boundary,
            &duck_q14,
            fail_q17,
            |_, _, _| Ok(q14_pool.clone()),
            fail_q24,
        )
        .0,
        ParityVerdict::Mismatch,
        "duplicate row in boundary tie group must be MISMATCH"
    );

    // 7. NEGATIVE tie-break #4: corrupted interior tie group MUST FAIL!
    let tdb_interior_bad = vec![
        vec![JsonValue::Int(1), JsonValue::String("x".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(9), JsonValue::String("WRONG".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(4), JsonValue::String("d".into()), JsonValue::Int(5)],
    ];
    let duck_interior = vec![
        vec![JsonValue::Int(1), JsonValue::String("x".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(2), JsonValue::String("y".into()), JsonValue::Int(10)],
        vec![JsonValue::Int(4), JsonValue::String("d".into()), JsonValue::Int(5)],
    ];
    assert_eq!(
        classify_clickbench_parity(
            14,
            &no_cols,
            &tdb_interior_bad,
            &duck_interior,
            fail_q17,
            |_, _, _| Ok(q14_pool.clone()),
            fail_q24,
        )
        .0,
        ParityVerdict::Mismatch,
        "corrupted interior tie group must be MISMATCH"
    );

    // 8. POSITIVE & NEGATIVE Q17 (unordered GROUP BY LIMIT 10)
    let tdb_q17_ok = vec![
        vec![JsonValue::Int(100), JsonValue::String("alpha".into()), JsonValue::Int(7)],
        vec![JsonValue::Int(101), JsonValue::String("delta".into()), JsonValue::Int(4)],
    ];
    let tdb_q17_dup = vec![
        vec![JsonValue::Int(100), JsonValue::String("alpha".into()), JsonValue::Int(7)],
        vec![JsonValue::Int(100), JsonValue::String("alpha".into()), JsonValue::Int(7)],
    ];
    let duck_q17_two = vec![
        vec![JsonValue::Int(200), JsonValue::String("beta".into()), JsonValue::Int(3)],
        vec![JsonValue::Int(300), JsonValue::String("gamma".into()), JsonValue::Int(2)],
    ];
    assert_eq!(
        classify_clickbench_parity(
            17,
            &no_cols,
            &tdb_q17_ok,
            &duck_q17_two,
            |_| Ok(true),
            fail_pool,
            fail_q24,
        )
        .0,
        ParityVerdict::UnorderedLimitMatch,
        "Q17 distinct valid rows verified by DuckDB checker must be UNORDERED_LIMIT_MATCH"
    );
    assert_eq!(
        classify_clickbench_parity(
            17,
            &no_cols,
            &tdb_q17_ok,
            &duck_q17_two,
            |_| Ok(false),
            fail_pool,
            fail_q24,
        )
        .0,
        ParityVerdict::Mismatch,
        "Q17 rows rejected by DuckDB checker must be MISMATCH"
    );
    assert_eq!(
        classify_clickbench_parity(
            17,
            &no_cols,
            &tdb_q17_dup,
            &duck_q17_two,
            |_| Ok(true),
            fail_pool,
            fail_q24,
        )
        .0,
        ParityVerdict::Mismatch,
        "Q17 duplicate (UserID, SearchPhrase) rows must be rejected"
    );

    // 8b. POSITIVE & NEGATIVE Q24 (hidden ORDER BY EventTime LIMIT 10)
    let tdb_q24_tie = vec![
        vec![JsonValue::String("p1".into())],
        vec![JsonValue::String("p2_alt".into())],
    ];
    let duck_q24 = vec![
        vec![JsonValue::String("p1".into())],
        vec![JsonValue::String("p2".into())],
    ];
    assert_eq!(
        classify_clickbench_parity(
            24,
            &no_cols,
            &tdb_q24_tie,
            &duck_q24,
            fail_q17,
            fail_pool,
            |_| Ok(true),
        )
        .0,
        ParityVerdict::TieBreakMatch,
        "Q24 valid hidden-EventTime tie group must be TIE_BREAK_MATCH"
    );
    assert_eq!(
        classify_clickbench_parity(
            24,
            &no_cols,
            &tdb_q24_tie,
            &duck_q24,
            fail_q17,
            fail_pool,
            |_| Ok(false),
        )
        .0,
        ParityVerdict::Mismatch,
        "Q24 invalid hidden-EventTime row must be MISMATCH"
    );

    // 9. NEGATIVE Q42 (ExactOnly — GROUP BY M ORDER BY M): differing PageViews MUST FAIL!
    let tdb_q42_bad = vec![vec![JsonValue::Int(1_373_760_000_000_000_000), JsonValue::Int(99)]];
    let duck_q42 = vec![vec![JsonValue::Int(1_373_760_000_000_000_000), JsonValue::Int(100)]];
    assert_eq!(
        classify_clickbench_parity(42, &no_cols, &tdb_q42_bad, &duck_q42, fail_q17, fail_pool, fail_q24).0,
        ParityVerdict::Mismatch,
        "Q42 must never accept a different PageViews count"
    );

    // 10. OFFSET query (Q38) start-boundary tie group verified against pool (valid passes, bogus fails)
    let tdb_q38_ok = vec![
        vec![JsonValue::String("u_b".into()), JsonValue::Int(50)],
        vec![JsonValue::String("u_mid".into()), JsonValue::Int(40)],
    ];
    let tdb_q38_bad = vec![
        vec![JsonValue::String("u_BOGUS".into()), JsonValue::Int(50)],
        vec![JsonValue::String("u_mid".into()), JsonValue::Int(40)],
    ];
    let duck_q38 = vec![
        vec![JsonValue::String("u_a".into()), JsonValue::Int(50)],
        vec![JsonValue::String("u_mid".into()), JsonValue::Int(40)],
    ];
    let q38_pool_50 = vec![
        vec![JsonValue::String("u_a".into()), JsonValue::Int(50)],
        vec![JsonValue::String("u_b".into()), JsonValue::Int(50)],
    ];
    assert_eq!(
        classify_clickbench_parity(
            38,
            &no_cols,
            &tdb_q38_ok,
            &duck_q38,
            fail_q17,
            |_, _, _| Ok(q38_pool_50.clone()),
            fail_q24,
        )
        .0,
        ParityVerdict::TieBreakMatch
    );
    assert_eq!(
        classify_clickbench_parity(
            38,
            &no_cols,
            &tdb_q38_bad,
            &duck_q38,
            fail_q17,
            |_, _, _| Ok(q38_pool_50.clone()),
            fail_q24,
        )
        .0,
        ParityVerdict::Mismatch,
        "Q38 OFFSET start-boundary bogus row must be MISMATCH"
    );

    // 11. Subset runs (total < 43) MUST NEVER mark parity.verified = true!
    assert!(!is_full_suite_parity_verified(9, 0, 0));
    assert!(!is_full_suite_parity_verified(43, 1, 0));
    assert!(!is_full_suite_parity_verified(43, 0, 1));
    assert!(is_full_suite_parity_verified(43, 0, 0));

    println!("CLICKBENCH_PARITY_SELF_TEST_PASSED (EXACT, 43Q_SPECS, BOUNDARY_POOL_POS_AND_NEG, Q17_POS_AND_DEDUP, Q23_NAME_PIN, Q24_POS_AND_NEG, Q38_OFFSET, Q42_EXACT, FULL_43Q_VERIFIED_GATE)");
    Ok(())
}

fn is_full_suite_parity_verified(total: usize, failed: usize, unverified: usize) -> bool {
    total == CLICKBENCH_QUERIES.len() && failed == 0 && unverified == 0
}

#[derive(Debug, Clone)]
struct QueryBenchRecord {
    index: usize,
    id: String,
    sql: String,
    runs_ms: Vec<f64>,
    cold_ms: Option<f64>,
    hot_min_ms: Option<f64>,
    warm_median_ms: Option<f64>,
    min_ms: Option<f64>,
    row_count: usize,
    sample_rows: Vec<Vec<JsonValue>>,
    parity: ParityVerdict,
    parity_detail: Option<String>,
    error: Option<String>,
    duckdb_runs_ms: Option<Vec<f64>>,
    duckdb_cold_ms: Option<f64>,
    duckdb_hot_min_ms: Option<f64>,
}

struct DuckDbBenchSummary {
    load_secs: f64,
    disk_bytes: u64,
    db_path: PathBuf,
}

fn load_duckdb_bench_db(parquet_path: &Path, db_path: &Path) -> Result<DuckDbBenchSummary> {
    if db_path.exists() {
        let _ = fs::remove_file(db_path);
    }
    let glob = duckdb_parquet_glob(parquet_path);
    let py_body = r#"
import time
glob_path, db_path = sys.argv[1], sys.argv[2]
t0 = time.perf_counter()
vcon = open_hits_con(glob_path)
dcon = duckdb.connect(db_path)
dcon.execute("SET enable_progress_bar = false;")
esc = glob_path.replace("'", "''")
src = f"read_parquet('{esc}', binary_as_string=true)"
desc = vcon.execute(f"DESCRIBE SELECT * FROM {src}").fetchall()
select_exprs = []
for row in desc:
    col = row[0]
    ctype = str(row[1]).upper()
    qcol = '"' + col.replace('"', '""') + '"'
    if col == "EventDate" and ctype in INT_TYPES:
        select_exprs.append(f"CAST(DATE '1970-01-01' + CAST({qcol} AS BIGINT) * INTERVAL 1 DAY AS DATE) AS {qcol}")
    elif col in ("EventTime", "ClientEventTime", "LocalEventTime") and ctype in INT_TYPES:
        select_exprs.append(
            f"(CASE "
            f"WHEN ABS(CAST({qcol} AS BIGINT)) <= 9000000000 THEN make_timestamp(CAST({qcol} AS BIGINT) * 1000000) "
            f"WHEN ABS(CAST({qcol} AS BIGINT)) <= 9000000000000 THEN make_timestamp(CAST({qcol} AS BIGINT) * 1000) "
            f"WHEN ABS(CAST({qcol} AS BIGINT)) <= 9000000000000000 THEN make_timestamp(CAST({qcol} AS BIGINT)) "
            f"ELSE make_timestamp(CAST({qcol} AS BIGINT) // 1000) "
            f"END) AS {qcol}"
        )
    elif ctype in ("BLOB", "BYTEA", "BINARY", "VARBINARY"):
        select_exprs.append(f"CAST({qcol} AS VARCHAR) AS {qcol}")
    else:
        select_exprs.append(qcol)
dcon.execute(f"CREATE TABLE hits AS SELECT {', '.join(select_exprs)} FROM {src}")
dcon.execute("CHECKPOINT")
dcon.close()
vcon.close()
elapsed = time.perf_counter() - t0
print(json.dumps({'load_secs': elapsed}))
"#;
    let py_script = format!("{DUCKDB_VIEW_PREAMBLE_PY}\n{py_body}");
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .arg(&glob)
        .arg(db_path)
        .output()
        .map_err(|e| DbError::QueryExec(format!("failed to invoke python3+duckdb load: {e}")))?;
    if !out.status.success() {
        return Err(DbError::QueryExec(format!(
            "duckdb load failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let parsed = parse_last_json_line(&out.stdout)?;
    let load_secs = parsed.get("load_secs").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let disk_bytes = fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    Ok(DuckDbBenchSummary {
        load_secs,
        disk_bytes,
        db_path: db_path.to_path_buf(),
    })
}

fn bench_duckdb_query_runs(db_path: &Path, sql: &str, tries: usize) -> Result<Vec<f64>> {
    let duck_sql = duckdb_clickbench_sql(sql);
    let py_script = r#"
import duckdb, json, sys, time
db_path, sql, tries = sys.argv[1], sys.argv[2], int(sys.argv[3])
con = duckdb.connect(db_path, read_only=True)
con.execute("SET enable_progress_bar = false;")
runs = []
for _ in range(tries):
    t0 = time.perf_counter()
    con.execute(sql).fetchall()
    runs.append((time.perf_counter() - t0) * 1000.0)
con.close()
print(json.dumps({'runs_ms': runs}))
"#;
    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(db_path)
        .arg(&duck_sql)
        .arg(tries.to_string())
        .output()
        .map_err(|e| DbError::QueryExec(format!("failed to invoke python3+duckdb bench: {e}")))?;
    if !out.status.success() {
        return Err(DbError::QueryExec(format!(
            "duckdb bench failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let parsed = parse_last_json_line(&out.stdout)?;
    let arr = parsed
        .get("runs_ms")
        .and_then(|v| v.as_array())
        .ok_or_else(|| DbError::QueryExec("duckdb bench output missing runs_ms".into()))?;
    Ok(arr.iter().filter_map(|v| v.as_f64()).collect())
}

struct ReportContext<'a> {
    cli: &'a CliConfig,
    load: Option<&'a LoadSummary>,
    disk: &'a DiskBreakdown,
    table_rows: u64,
    segment_count: usize,
    open_ms: Option<f64>,
    effective_block_cache_mb: usize,
    query_cache_hits: u64,
    block_cache_stats: Option<(u64, u64, usize, usize)>,
    queries: &'a [QueryBenchRecord],
    duckdb_version: Option<&'a str>,
    duckdb_bench: Option<&'a DuckDbBenchSummary>,
    completed: bool,
}

fn round3(v: f64) -> f64 {
    (v * 1_000.0).round() / 1_000.0
}

fn geomean_f64(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let sum_ln: f64 = vals.iter().map(|&v| v.max(0.001).ln()).sum();
    Some((sum_ln / vals.len() as f64).exp())
}

fn median_f64(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() & 1 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) * 0.5)
    }
}

fn format_u64_commas(n: u64) -> String {
    let s = n.to_string();
    let parts: Vec<&str> = s
        .as_bytes()
        .rchunks(3)
        .rev()
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect();
    parts.join(",")
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB ({:.2} MB)", b / GIB, b / 1_000_000.0)
    } else if b >= MIB {
        format!("{:.2} MiB ({:.2} MB)", b / MIB, b / 1_000_000.0)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

fn format_cell_short(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "NULL".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format!("{f:.4}"),
        JsonValue::String(s) => format!("'{}'", truncate_utf8(s, 24)),
        other => truncate_utf8(&other.to_canonical_string(), 28),
    }
}

fn format_sample_row_short(rows: &[Vec<JsonValue>]) -> String {
    let Some(first) = rows.first() else {
        return "[]".to_string();
    };
    let mut parts: Vec<String> = first.iter().take(4).map(format_cell_short).collect();
    if first.len() > 4 {
        parts.push(format!("...(+{} cols)", first.len() - 4));
    }
    format!("[{}]", parts.join(", "))
}

fn format_opt_ms(v: Option<f64>) -> String {
    match v {
        Some(ms) => format!("{ms:>9.2}"),
        None => "        -".to_string(),
    }
}

fn write_json_report(path: &Path, ctx: &ReportContext<'_>) -> Result<()> {
    let mut root: BTreeMap<String, JsonValue> = BTreeMap::new();
    root.insert("completed".into(), JsonValue::Bool(ctx.completed));
    root.insert("total_rows".into(), JsonValue::Int(ctx.table_rows as i64));
    root.insert(
        "segment_count".into(),
        JsonValue::Int(ctx.segment_count as i64),
    );
    root.insert(
        "disk_bytes".into(),
        JsonValue::Int(ctx.disk.disk_bytes as i64),
    );
    root.insert(
        "ctseg_bytes".into(),
        JsonValue::Int(ctx.disk.ctseg_bytes as i64),
    );
    root.insert(
        "ctseg_count".into(),
        JsonValue::Int(ctx.disk.ctseg_count as i64),
    );
    root.insert("pgm_bytes".into(), JsonValue::Int(ctx.disk.pgm_bytes as i64));
    root.insert(
        "ctidx_bytes".into(),
        JsonValue::Int(ctx.disk.ctidx_bytes as i64),
    );

    let by_ext_obj: BTreeMap<String, JsonValue> = ctx
        .disk
        .by_ext
        .iter()
        .map(|(k, &v)| (k.clone(), JsonValue::Int(v as i64)))
        .collect();
    root.insert(
        "by_extension_bytes".into(),
        JsonValue::Object(by_ext_obj),
    );

    if let Some(load) = ctx.load {
        root.insert("load_secs".into(), JsonValue::Float(round3(load.load_secs)));
        root.insert(
            "load_rows_per_sec".into(),
            JsonValue::Float(round3(load.total_rows as f64 / load.load_secs.max(1e-6))),
        );
        root.insert(
            "files_loaded".into(),
            JsonValue::Int(load.files_loaded as i64),
        );
        root.insert(
            "schema_columns".into(),
            JsonValue::Int(load.schema_columns as i64),
        );
        root.insert(
            "optimize_secs".into(),
            load.optimize_secs
                .map_or(JsonValue::Null, |s| JsonValue::Float(round3(s))),
        );
    } else {
        root.insert("load_secs".into(), JsonValue::Null);
    }

    root.insert(
        "open_ms".into(),
        ctx.open_ms
            .map_or(JsonValue::Null, |ms| JsonValue::Float(round3(ms))),
    );
    root.insert(
        "query_cache_hits".into(),
        JsonValue::Int(ctx.query_cache_hits as i64),
    );
    root.insert(
        "query_cache_hits_zero".into(),
        JsonValue::Bool(ctx.query_cache_hits == 0),
    );

    let mut cfg_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
    cfg_obj.insert(
        "compression".into(),
        JsonValue::String(compression_name(ctx.cli.compression).to_string()),
    );
    cfg_obj.insert("workers".into(), JsonValue::Int(ctx.cli.workers as i64));
    cfg_obj.insert(
        "block_cache_mb".into(),
        JsonValue::Int(ctx.effective_block_cache_mb as i64),
    );
    cfg_obj.insert("tries".into(), JsonValue::Int(ctx.cli.tries as i64));
    cfg_obj.insert(
        "cache_clear_mode".into(),
        JsonValue::String(
            if ctx.cli.clear_cache_per_query {
                "per_query"
            } else {
                "first_run_only"
            }
            .to_string(),
        ),
    );
    cfg_obj.insert(
        "drop_os_caches".into(),
        JsonValue::Bool(ctx.cli.drop_os_caches),
    );
    cfg_obj.insert(
        "timeout_ms".into(),
        JsonValue::Int(ctx.cli.timeout_ms as i64),
    );
    cfg_obj.insert(
        "max_query_memory_mb".into(),
        JsonValue::Int(ctx.cli.max_query_memory_mb as i64),
    );
    cfg_obj.insert("enable_query_cache".into(), JsonValue::Bool(false));
    cfg_obj.insert(
        "verify_duckdb_parquet".into(),
        ctx.cli
            .verify_duckdb_parquet
            .as_ref()
            .map_or(JsonValue::Null, |p| JsonValue::String(p.display().to_string())),
    );
    cfg_obj.insert(
        "only_queries".into(),
        ctx.cli.only_queries.as_ref().map_or(JsonValue::Null, |qs| {
            JsonValue::Array(qs.iter().map(|&q| JsonValue::Int(q as i64)).collect())
        }),
    );
    root.insert("config".into(), JsonValue::Object(cfg_obj));

    if let Some((hits, misses, used_bytes, entries)) = ctx.block_cache_stats {
        let mut bc_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
        bc_obj.insert("hits".into(), JsonValue::Int(hits as i64));
        bc_obj.insert("misses".into(), JsonValue::Int(misses as i64));
        bc_obj.insert("used_bytes".into(), JsonValue::Int(used_bytes as i64));
        bc_obj.insert("entries".into(), JsonValue::Int(entries as i64));
        root.insert("block_cache_stats".into(), JsonValue::Object(bc_obj));
    }

    let mut ok_count: usize = 0;
    let mut err_count: usize = 0;
    let mut cold_vals: Vec<f64> = Vec::with_capacity(ctx.queries.len());
    let mut hot_min_vals: Vec<f64> = Vec::with_capacity(ctx.queries.len());
    let mut query_arr: Vec<JsonValue> = Vec::with_capacity(ctx.queries.len());

    for q in ctx.queries {
        if q.error.is_none() {
            ok_count += 1;
        } else {
            err_count += 1;
        }
        if let Some(c) = q.cold_ms {
            cold_vals.push(c);
        }
        if let Some(h) = q.hot_min_ms {
            hot_min_vals.push(h);
        }

        let mut qm: BTreeMap<String, JsonValue> = BTreeMap::new();
        qm.insert("index".into(), JsonValue::Int(q.index as i64));
        qm.insert("id".into(), JsonValue::String(q.id.clone()));
        qm.insert("sql".into(), JsonValue::String(q.sql.clone()));
        qm.insert(
            "status".into(),
            JsonValue::String(if q.error.is_none() { "OK" } else { "ERROR" }.to_string()),
        );
        if let Some(ref err) = q.error {
            qm.insert("error".into(), JsonValue::String(err.clone()));
        }
        qm.insert(
            "runs_ms".into(),
            JsonValue::Array(q.runs_ms.iter().map(|&v| JsonValue::Float(round3(v))).collect()),
        );
        qm.insert(
            "cold_ms".into(),
            q.cold_ms
                .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        qm.insert(
            "hot_min_ms".into(),
            q.hot_min_ms
                .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        qm.insert(
            "warm_median_ms".into(),
            q.warm_median_ms
                .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        qm.insert(
            "min_ms".into(),
            q.min_ms
                .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        qm.insert("row_count".into(), JsonValue::Int(q.row_count as i64));
        qm.insert("parity".into(), JsonValue::String(q.parity.as_str().to_string()));
        if let Some(ref detail) = q.parity_detail {
            qm.insert("parity_detail".into(), JsonValue::String(detail.clone()));
        }
        if let Some(ref d_runs) = q.duckdb_runs_ms {
            let mut dm: BTreeMap<String, JsonValue> = BTreeMap::new();
            dm.insert(
                "runs_ms".into(),
                JsonValue::Array(d_runs.iter().map(|&v| JsonValue::Float(round3(v))).collect()),
            );
            dm.insert(
                "cold_ms".into(),
                q.duckdb_cold_ms
                    .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
            );
            dm.insert(
                "hot_min_ms".into(),
                q.duckdb_hot_min_ms
                    .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
            );
            qm.insert("duckdb_2_0_1_same_vm".into(), JsonValue::Object(dm));
        }
        qm.insert(
            "sample_rows".into(),
            JsonValue::Array(
                q.sample_rows
                    .iter()
                    .map(|r| JsonValue::Array(r.clone()))
                    .collect(),
            ),
        );
        query_arr.push(JsonValue::Object(qm));
    }

    let mut p_exact = 0usize;
    let mut p_tie = 0usize;
    let mut p_unordered = 0usize;
    let mut p_mismatch = 0usize;
    let mut p_error = 0usize;
    let mut p_unverified = 0usize;
    for q in ctx.queries {
        match q.parity {
            ParityVerdict::Exact => p_exact += 1,
            ParityVerdict::TieBreakMatch => p_tie += 1,
            ParityVerdict::UnorderedLimitMatch => p_unordered += 1,
            ParityVerdict::Mismatch => p_mismatch += 1,
            ParityVerdict::Error => p_error += 1,
            ParityVerdict::Unverified => p_unverified += 1,
        }
    }
    let p_passed = p_exact + p_tie + p_unordered;
    let p_failed = p_mismatch + p_error;
    let mut p_break: BTreeMap<String, JsonValue> = BTreeMap::new();
    p_break.insert("EXACT".into(), JsonValue::Int(p_exact as i64));
    p_break.insert("TIE_BREAK_MATCH".into(), JsonValue::Int(p_tie as i64));
    p_break.insert("UNORDERED_LIMIT_MATCH".into(), JsonValue::Int(p_unordered as i64));
    p_break.insert("MISMATCH".into(), JsonValue::Int(p_mismatch as i64));
    p_break.insert("ERROR".into(), JsonValue::Int(p_error as i64));
    p_break.insert("UNVERIFIED".into(), JsonValue::Int(p_unverified as i64));
    let mut parity_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
    let full_suite = ctx.queries.len() == CLICKBENCH_QUERIES.len();
    parity_obj.insert(
        "verified".into(),
        JsonValue::Bool(is_full_suite_parity_verified(
            ctx.queries.len(),
            p_failed,
            p_unverified,
        )),
    );
    if ctx.cli.verify_duckdb_parquet.is_some() {
        parity_obj.insert(
            "comparison_scope".into(),
            JsonValue::String(
                "all distinct trial results, float tolerance 1e-6 absolute or relative".into(),
            ),
        );
    }
    parity_obj.insert("full_suite".into(), JsonValue::Bool(full_suite));
    parity_obj.insert(
        "all_checked".into(),
        JsonValue::Bool(p_unverified == 0 && !ctx.queries.is_empty()),
    );
    parity_obj.insert("passed".into(), JsonValue::Int(p_passed as i64));
    parity_obj.insert("failed".into(), JsonValue::Int(p_failed as i64));
    parity_obj.insert("unverified".into(), JsonValue::Int(p_unverified as i64));
    parity_obj.insert("total".into(), JsonValue::Int(ctx.queries.len() as i64));
    if let Some(ref p) = ctx.cli.verify_duckdb_parquet {
        parity_obj.insert(
            "duckdb_parquet_path".into(),
            JsonValue::String(p.display().to_string()),
        );
    }
    if let Some(ref qs) = ctx.cli.only_queries {
        parity_obj.insert(
            "query_subset".into(),
            JsonValue::Array(qs.iter().map(|&q| JsonValue::Int(q as i64)).collect()),
        );
    }
    if let Some(ver) = ctx.duckdb_version {
        parity_obj.insert("duckdb_version".into(), JsonValue::String(ver.to_string()));
    }
    parity_obj.insert("breakdown".into(), JsonValue::Object(p_break));

    let cold_sum_ms: f64 = cold_vals.iter().sum();
    let hot_min_sum_ms: f64 = hot_min_vals.iter().sum();
    let mut summary_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
    summary_obj.insert("queries_run".into(), JsonValue::Int(ctx.queries.len() as i64));
    summary_obj.insert("queries_ok".into(), JsonValue::Int(ok_count as i64));
    summary_obj.insert("queries_err".into(), JsonValue::Int(err_count as i64));
    summary_obj.insert("parity".into(), JsonValue::Object(parity_obj));
    summary_obj.insert(
        "cold_sum_ms".into(),
        JsonValue::Float(round3(cold_sum_ms)),
    );
    summary_obj.insert(
        "hot_min_sum_ms".into(),
        JsonValue::Float(round3(hot_min_sum_ms)),
    );
    summary_obj.insert(
        "cold_sum_secs".into(),
        JsonValue::Float(round3(cold_sum_ms / 1_000.0)),
    );
    summary_obj.insert(
        "hot_min_sum_secs".into(),
        JsonValue::Float(round3(hot_min_sum_ms / 1_000.0)),
    );
    summary_obj.insert(
        "cold_geomean_ms".into(),
        geomean_f64(&cold_vals)
            .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
    );
    summary_obj.insert(
        "hot_min_geomean_ms".into(),
        geomean_f64(&hot_min_vals)
            .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
    );
    let d_cold_vals: Vec<f64> = ctx.queries.iter().filter_map(|q| q.duckdb_cold_ms).collect();
    let d_hot_vals: Vec<f64> = ctx
        .queries
        .iter()
        .filter_map(|q| q.duckdb_hot_min_ms)
        .collect();
    if !d_cold_vals.is_empty() {
        let mut d_sum: BTreeMap<String, JsonValue> = BTreeMap::new();
        if let Some(db) = ctx.duckdb_bench {
            d_sum.insert("load_secs".into(), JsonValue::Float(round3(db.load_secs)));
            d_sum.insert("disk_bytes".into(), JsonValue::Int(db.disk_bytes as i64));
        }
        let d_cold_sum: f64 = d_cold_vals.iter().sum();
        let d_hot_sum: f64 = d_hot_vals.iter().sum();
        let cold_wins = ctx
            .queries
            .iter()
            .filter(|q| matches!((q.cold_ms, q.duckdb_cold_ms), (Some(t), Some(d)) if t < d))
            .count();
        let hot_wins = ctx
            .queries
            .iter()
            .filter(|q| matches!((q.hot_min_ms, q.duckdb_hot_min_ms), (Some(t), Some(d)) if t < d))
            .count();
        d_sum.insert("cold_sum_ms".into(), JsonValue::Float(round3(d_cold_sum)));
        d_sum.insert("hot_min_sum_ms".into(), JsonValue::Float(round3(d_hot_sum)));
        d_sum.insert(
            "cold_geomean_ms".into(),
            geomean_f64(&d_cold_vals).map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        d_sum.insert(
            "hot_min_geomean_ms".into(),
            geomean_f64(&d_hot_vals).map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        d_sum.insert("cold_wins_vs_duckdb".into(), JsonValue::Int(cold_wins as i64));
        d_sum.insert("hot_wins_vs_duckdb".into(), JsonValue::Int(hot_wins as i64));
        summary_obj.insert("duckdb_2_0_1_same_vm".into(), JsonValue::Object(d_sum));
    }
    root.insert("summary".into(), JsonValue::Object(summary_obj));
    root.insert("queries".into(), JsonValue::Array(query_arr));

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let text = JsonValue::Object(root).to_pretty_string();
    fs::write(&tmp, text.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn run_query_phase(cli: &CliConfig, load_summary: Option<&LoadSummary>) -> Result<()> {
    if !cli.data_dir.exists() {
        return Err(DbError::InvalidArgument(format!(
            "--data-dir '{}' does not exist",
            cli.data_dir.display()
        )));
    }

    let disk = measure_disk_breakdown(&cli.data_dir)?;

    let mut cfg = DbConfig::new(&cli.data_dir);
    cfg.enable_query_cache = false;
    cfg.query_cache_capacity = 0;
    cfg.compression_profile = cli.compression;
    cfg.max_query_ms = if cli.timeout_ms == 0 {
        None
    } else {
        Some(cli.timeout_ms)
    };
    cfg.max_query_memory_bytes = cli.max_query_memory_mb.saturating_mul(1024 * 1024);

    let t_open = Instant::now();
    let db = TrajectDb::open(cfg)?;
    let open_ms = t_open.elapsed().as_secs_f64() * 1_000.0;

    let table_stats = db.custom_tables().table_disk_stats(TABLE_NAME)?;
    let table_rows = table_stats
        .disk_rows
        .saturating_add(table_stats.memtable_rows as u64);
    let segment_count = table_stats.segment_count;

    let effective_block_cache_mb = cli.block_cache_mb.unwrap_or(
        if table_rows >= LARGE_TABLE_ROW_THRESHOLD {
            DEFAULT_BLOCK_CACHE_LARGE_MB
        } else {
            DEFAULT_BLOCK_CACHE_SMALL_MB
        },
    );
    db.custom_tables()
        .set_block_cache_bytes(effective_block_cache_mb.saturating_mul(1024 * 1024));
    db.custom_tables().clear_block_cache();

    let hits_before = db.stats()?.query_cache_hits;
    if hits_before != 0 {
        return Err(DbError::Storage(format!(
            "expected query_cache_hits == 0 before benchmark, got {hits_before}"
        )));
    }

    let selected: Vec<usize> = cli
        .only_queries
        .clone()
        .unwrap_or_else(|| (0..CLICKBENCH_QUERIES.len()).collect());

    println!("\n=== TrajectDB ClickBench 43-Query Benchmark ===");
    println!(
        "  rows={} | segments={} | open={:.2}ms | disk={} (ctseg={}, pgm={})",
        format_u64_commas(table_rows),
        segment_count,
        open_ms,
        format_bytes_human(disk.disk_bytes),
        format_bytes_human(disk.ctseg_bytes),
        format_bytes_human(disk.pgm_bytes),
    );
    println!(
        "  queries={} | tries={} | block_cache={} MiB | cache_clear={} | drop_os_caches={} | query_cache=OFF",
        selected.len(),
        cli.tries,
        effective_block_cache_mb,
        if cli.clear_cache_per_query {
            "per_query"
        } else {
            "first_run_only"
        },
        cli.drop_os_caches,
    );
    println!(
        "\n{:<5} | {:>9} | {:>9} | {:>9} | {:>10} | {:>6} | {:<6} | Sample",
        "Query", "Cold(ms)", "Run1(ms)", "Run2(ms)", "HotMin(ms)", "Rows", "Status"
    );
    println!("{}", "-".repeat(104));

    let mut records: Vec<QueryBenchRecord> = Vec::with_capacity(selected.len());
    let mut duckdb_version: Option<String> = None;
    let duckdb_bench: Option<DuckDbBenchSummary> = if cli.bench_duckdb {
        let Some(ref duck_pq) = cli.verify_duckdb_parquet else {
            return Err(DbError::InvalidArgument(
                "--bench-duckdb requires --verify-duckdb-parquet <path>".into(),
            ));
        };
        let d_path = std::env::temp_dir().join(format!(
            "trajectdb_clickbench_duckdb_{}.duckdb",
            std::process::id()
        ));
        if cli.drop_os_caches {
            drop_linux_os_page_cache()?;
        }
        Some(load_duckdb_bench_db(duck_pq, &d_path)?)
    } else {
        None
    };

    for &q_idx in &selected {
        let qid = format!("Q{q_idx:02}");
        let sql = CLICKBENCH_QUERIES[q_idx];

        if cli.clear_cache_per_query {
            db.custom_tables().clear_block_cache();
        }
        if cli.drop_os_caches {
            drop_linux_os_page_cache()?;
        }

        let mut runs_ms: Vec<f64> = Vec::with_capacity(cli.tries);
        let mut row_count: usize = 0;
        // Verify every distinct complete result outside the timed loop. A cold result that
        // matches DuckDB says nothing about the warm trials, so each distinct one is compared.
        let mut result_sets: Vec<Vec<Vec<JsonValue>>> = Vec::new();
        let mut result_cols: Vec<String> = Vec::new();
        let mut sample_rows: Vec<Vec<JsonValue>> = Vec::new();
        let mut err_msg: Option<String> = None;

        for _ in 0..cli.tries {
            let t0 = Instant::now();
            match db.query(sql) {
                Ok(res) => {
                    let ms = t0.elapsed().as_secs_f64() * 1_000.0;
                    runs_ms.push(ms);
                    row_count = res.rows.len();
                    if runs_ms.len() == 1 {
                        sample_rows = res.rows.iter().take(3).cloned().collect();
                        result_cols = res.columns;
                    } else if res.columns != result_cols {
                        err_msg = Some("query columns changed between trials".into());
                        break;
                    }
                    if cli.verify_duckdb_parquet.is_some() && !result_sets.contains(&res.rows) {
                        result_sets.push(res.rows);
                    }
                }
                Err(e) => {
                    err_msg = Some(e.to_string());
                    break;
                }
            }
        }

        let (parity, parity_detail) = if err_msg.is_some() {
            (ParityVerdict::Error, err_msg.clone())
        } else if let Some(ref duck_pq) = cli.verify_duckdb_parquet {
            match run_duckdb_query_rows(duck_pq, sql) {
                Ok(duck_out) => {
                    if duckdb_version.is_none() {
                        duckdb_version = Some(duck_out.duckdb_version.clone());
                    }
                    let cols_for_spec = if !duck_out.columns.is_empty() {
                        &duck_out.columns
                    } else {
                        &result_cols
                    };
                    let col_count = cols_for_spec
                        .len()
                        .max(duck_out.rows.first().map_or(0, Vec::len));
                    // The first failing trial result decides the verdict. Otherwise any non-EXACT
                    // pass is reported, so EXACT means every distinct result was exact.
                    let mut overall = if result_sets.is_empty() {
                        (
                            ParityVerdict::Error,
                            Some("no complete TrajectDB result to compare".to_string()),
                        )
                    } else {
                        (ParityVerdict::Exact, None)
                    };
                    for trial_rows in &result_sets {
                        let verdict = classify_clickbench_parity(
                            q_idx,
                            cols_for_spec,
                            trial_rows,
                            &duck_out.rows,
                            |rows| verify_q17_rows_against_duckdb(duck_pq, rows),
                            |boundary_row, metric_cols, cand_rows| {
                                fetch_duckdb_boundary_pool(
                                    duck_pq,
                                    sql,
                                    col_count,
                                    boundary_row,
                                    metric_cols,
                                    cand_rows,
                                )
                            },
                            |rows| verify_q24_rows_against_duckdb(duck_pq, rows),
                        );
                        if !verdict.0.is_pass() {
                            overall = verdict;
                            break;
                        }
                        if verdict.0 != ParityVerdict::Exact {
                            overall = verdict;
                        }
                    }
                    overall
                }
                Err(e) => (ParityVerdict::Error, Some(e.to_string())),
            }
        } else {
            (ParityVerdict::Unverified, None)
        };

        let mut duckdb_runs_ms: Option<Vec<f64>> = None;
        let mut duckdb_cold_ms: Option<f64> = None;
        let mut duckdb_hot_min_ms: Option<f64> = None;
        if let Some(ref db_sum) = duckdb_bench
            && err_msg.is_none()
        {
            if cli.drop_os_caches {
                drop_linux_os_page_cache()?;
            }
            match bench_duckdb_query_runs(&db_sum.db_path, sql, cli.tries) {
                Ok(d_runs) => {
                    duckdb_cold_ms = d_runs.first().copied();
                    duckdb_hot_min_ms = if d_runs.len() >= 2 {
                        d_runs[1..].iter().copied().reduce(f64::min)
                    } else {
                        duckdb_cold_ms
                    };
                    duckdb_runs_ms = Some(d_runs);
                }
                Err(e) => {
                    err_msg = Some(format!("duckdb bench error: {e}"));
                }
            }
        }

        let cold_ms = runs_ms.first().copied();
        let run1_ms = runs_ms.get(1).copied();
        let run2_ms = runs_ms.get(2).copied();
        let hot_min_ms = if runs_ms.len() >= 2 {
            runs_ms[1..].iter().copied().reduce(f64::min)
        } else {
            cold_ms
        };
        let warm_median_ms = if runs_ms.len() >= 2 {
            median_f64(&runs_ms[1..])
        } else {
            cold_ms
        };
        let min_ms = runs_ms.iter().copied().reduce(f64::min);

        if let Some(ref e) = err_msg {
            println!(
                "{:<5} | {} | {} | {} | {:>10} | {:>6} | {:<6} | {}",
                qid,
                format_opt_ms(cold_ms),
                format_opt_ms(run1_ms),
                format_opt_ms(run2_ms),
                "-",
                row_count,
                "ERROR",
                truncate_utf8(e, 72)
            );
        } else {
            let hot_col =
                hot_min_ms.map_or_else(|| "         -".to_string(), |v| format!("{v:>10.2}"));
            println!(
                "{:<5} | {} | {} | {} | {} | {:>6} | {:<6} | {}",
                qid,
                format_opt_ms(cold_ms),
                format_opt_ms(run1_ms),
                format_opt_ms(run2_ms),
                hot_col,
                row_count,
                "OK",
                format_sample_row_short(&sample_rows)
            );
        }

        records.push(QueryBenchRecord {
            index: q_idx,
            id: qid,
            sql: sql.to_string(),
            runs_ms,
            cold_ms,
            hot_min_ms,
            warm_median_ms,
            min_ms,
            row_count,
            sample_rows,
            parity,
            parity_detail,
            error: err_msg,
            duckdb_runs_ms,
            duckdb_cold_ms,
            duckdb_hot_min_ms,
        });

        if let Some(ref out_path) = cli.out_json {
            let qch = db.stats()?.query_cache_hits;
            let bc = db.custom_tables().block_cache_stats();
            let report_ctx = ReportContext {
                cli,
                load: load_summary,
                disk: &disk,
                table_rows,
                segment_count,
                open_ms: Some(open_ms),
                effective_block_cache_mb,
                query_cache_hits: qch,
                block_cache_stats: Some(bc),
                queries: &records,
                duckdb_version: duckdb_version.as_deref(),
                duckdb_bench: duckdb_bench.as_ref(),
                completed: false,
            };
            write_json_report(out_path, &report_ctx)?;
        }
    }

    let query_cache_hits = db.stats()?.query_cache_hits;
    let bc_stats = db.custom_tables().block_cache_stats();

    let ok_count = records.iter().filter(|r| r.error.is_none()).count();
    let err_count = records.len() - ok_count;
    let cold_vals: Vec<f64> = records.iter().filter_map(|r| r.cold_ms).collect();
    let hot_vals: Vec<f64> = records.iter().filter_map(|r| r.hot_min_ms).collect();
    let cold_sum_ms: f64 = cold_vals.iter().sum();
    let hot_sum_ms: f64 = hot_vals.iter().sum();

    println!("{}", "-".repeat(104));
    println!("=== ClickBench Summary ===");
    println!("  Queries Passed : {ok_count}/{} (errors: {err_count})", records.len());
    println!(
        "  Cold Sum       : {:.2} ms ({:.3} s) | Geomean: {:.2} ms",
        cold_sum_ms,
        cold_sum_ms / 1_000.0,
        geomean_f64(&cold_vals).unwrap_or(0.0)
    );
    println!(
        "  Hot Min Sum    : {:.2} ms ({:.3} s) | Geomean: {:.2} ms",
        hot_sum_ms,
        hot_sum_ms / 1_000.0,
        geomean_f64(&hot_vals).unwrap_or(0.0)
    );
    if let Some(load) = load_summary {
        println!(
            "  Load Time      : {:.2} s ({} rows, {:.2}M rows/s)",
            load.load_secs,
            format_u64_commas(load.total_rows),
            (load.total_rows as f64 / load.load_secs.max(1e-6)) / 1_000_000.0
        );
    }
    println!(
        "  Storage Size   : {} total (ctseg={}, pgm={}, segments={})",
        format_bytes_human(disk.disk_bytes),
        format_bytes_human(disk.ctseg_bytes),
        format_bytes_human(disk.pgm_bytes),
        segment_count
    );
    println!(
        "  Block Cache    : hits={} misses={} used={} entries={}",
        bc_stats.0,
        bc_stats.1,
        format_bytes_human(bc_stats.2 as u64),
        bc_stats.3
    );
    println!(
        "  Query Cache    : query_cache_hits={} ({})",
        query_cache_hits,
        if query_cache_hits == 0 {
            "verified == 0"
        } else {
            "FAILED: must be 0"
        }
    );

    let failed_parity = if cli.verify_duckdb_parquet.is_some() {
        records.iter().filter(|r| !r.parity.is_pass()).count()
    } else {
        0
    };
    let all_ok = query_cache_hits == 0 && err_count == 0 && failed_parity == 0;

    if let Some(ref out_path) = cli.out_json {
            let report_ctx = ReportContext {
                cli,
                load: load_summary,
                disk: &disk,
                table_rows,
                segment_count,
                open_ms: Some(open_ms),
                effective_block_cache_mb,
                query_cache_hits,
                block_cache_stats: Some(bc_stats),
                queries: &records,
                duckdb_version: duckdb_version.as_deref(),
                duckdb_bench: duckdb_bench.as_ref(),
                completed: all_ok,
            };
            write_json_report(out_path, &report_ctx)?;
            println!("  JSON Report    : {}", out_path.display());
        }
        if let Some(ref db_sum) = duckdb_bench {
            let _ = fs::remove_file(&db_sum.db_path);
        }

    if query_cache_hits != 0 {
        return Err(DbError::Storage(format!(
            "benchmark integrity failure: query_cache_hits={query_cache_hits} (must be 0)"
        )));
    }
    if err_count > 0 {
        return Err(DbError::QueryExec(format!(
            "ClickBench finished with {err_count}/{} failed queries",
            records.len()
        )));
    }
    if failed_parity > 0 {
        return Err(DbError::QueryExec(format!(
            "ClickBench DuckDB parity verification failed on {failed_parity}/{} queries",
            records.len()
        )));
    }
    Ok(())
}

fn run(args: &[String]) -> Result<()> {
    let Some(cli) = parse_cli(args)? else {
        return Ok(());
    };
    if cli.self_test_parity {
        return run_parity_self_test();
    }

    let load_summary = if cli.skip_load {
        None
    } else {
        Some(run_load_phase(&cli)?)
    };

    if cli.load_only {
        if let Some(ref out_path) = cli.out_json
            && let Some(ref load) = load_summary
        {
            let disk = measure_disk_breakdown(&cli.data_dir)?;
            let effective_block_cache_mb = cli.block_cache_mb.unwrap_or(
                if load.total_rows >= LARGE_TABLE_ROW_THRESHOLD {
                    DEFAULT_BLOCK_CACHE_LARGE_MB
                } else {
                    DEFAULT_BLOCK_CACHE_SMALL_MB
                },
            );
            let report_ctx = ReportContext {
                cli: &cli,
                load: Some(load),
                disk: &disk,
                table_rows: load.total_rows,
                segment_count: load.segments_ingested,
                open_ms: None,
                effective_block_cache_mb,
                query_cache_hits: 0,
                block_cache_stats: None,
                queries: &[],
                duckdb_version: None,
                duckdb_bench: None,
                completed: true,
            };
            write_json_report(out_path, &report_ctx)?;
            println!("  JSON Report    : {}", out_path.display());
        }
        return Ok(());
    }

    run_query_phase(&cli, load_summary.as_ref())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow_schema::Field;
    use parquet::arrow::ArrowWriter;
    use std::sync::Arc;

    #[test]
    fn tra3_clickbench_parity_self_test() {
        run_parity_self_test().expect("clickbench parity self-test must pass");
    }

    #[test]
    fn tra3_cells_equal_allows_one_part_per_million_and_rejects_infinities() {
        // 1e-6 absolute up to magnitude 1, then 1e-6 relative.
        assert!(cells_equal(&JsonValue::Float(0.5), &JsonValue::Float(0.500_000_5)));
        assert!(cells_equal(&JsonValue::Float(1_000_000.0), &JsonValue::Float(1_000_000.5)));
        assert!(!cells_equal(&JsonValue::Float(1.0), &JsonValue::Float(1.000_05)));
        assert!(!cells_equal(&JsonValue::Float(1_000_000.0), &JsonValue::Float(1_000_002.0)));
        // Integer pairs compare exactly; an integer and a float use the float rule.
        assert!(!cells_equal(
            &JsonValue::Int(9_007_199_254_740_993),
            &JsonValue::Int(9_007_199_254_740_992)
        ));
        assert!(cells_equal(&JsonValue::Int(3), &JsonValue::Float(3.0)));
        // Infinities match only themselves; NaN matches NaN.
        assert!(!cells_equal(&JsonValue::Float(f64::INFINITY), &JsonValue::Float(1.0)));
        assert!(!cells_equal(
            &JsonValue::Float(f64::INFINITY),
            &JsonValue::Float(f64::NEG_INFINITY)
        ));
        assert!(cells_equal(&JsonValue::Float(f64::INFINITY), &JsonValue::Float(f64::INFINITY)));
        assert!(cells_equal(&JsonValue::Float(f64::NAN), &JsonValue::Float(f64::NAN)));
        assert!(!cells_equal(&JsonValue::Float(f64::NAN), &JsonValue::Float(1.0)));
    }

    /// Writes 12 rows that all tie on `SearchEngineID` and `EventTime`, each with its own
    /// `(UserID, SearchPhrase)`, so every `LIMIT 10` query below cuts inside one tie group.
    fn write_all_tied_hits_parquet(path: &Path) {
        let schema = Arc::new(Schema::new(vec![
            Field::new("UserID", DataType::Int64, false),
            Field::new("SearchPhrase", DataType::Utf8, false),
            Field::new("SearchEngineID", DataType::Int64, false),
            Field::new("EventTime", DataType::Int64, false),
            Field::new("URL", DataType::Utf8, false),
        ]));
        let phrases: Vec<String> = (0..12).map(|i| format!("p{i}")).collect();
        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from((0..12).collect::<Vec<i64>>())),
                Arc::new(StringArray::from(phrases)),
                Arc::new(Int64Array::from(vec![1_i64; 12])),
                Arc::new(Int64Array::from(vec![1_373_846_400_i64; 12])),
                Arc::new(StringArray::from(vec!["google"; 12])),
            ],
        )
        .unwrap();
        let file = File::create(path).unwrap();
        let mut writer = ArrowWriter::try_new(file, schema, None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    }

    #[test]
    fn tra3_real_duckdb_alternative_tie_slices_and_unordered_limit() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let has_duckdb = std::process::Command::new("python3")
            .args(["-c", "import duckdb"])
            .status()
            .is_ok_and(|s| s.success());
        if !has_duckdb {
            assert!(
                std::env::var("TDB_REQUIRE_DUCKDB").as_deref() != Ok("1"),
                "TDB_REQUIRE_DUCKDB=1 set but python3 duckdb module is missing"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "tra3_tied_pq_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let _cleanup = Cleanup(dir.clone());
        write_all_tied_hits_parquet(&dir.join("hits_0.parquet"));

        // Either engine may return any 10 of the 12 tied rows. Build an alternative legal slice
        // from DuckDB's own boundary pool, so TIE_BREAK_MATCH is exercised against real DuckDB
        // even when both engines happen to choose the same rows. Q14 ties on a COUNT(*) column,
        // Q23 on the TIMESTAMP column of SELECT *.
        for (qid, metric_col) in [(14_usize, 2_usize), (23, 3)] {
            let sql = CLICKBENCH_QUERIES[qid];
            let duck = run_duckdb_query_rows(&dir, sql).unwrap();
            assert_eq!(duck.rows.len(), 10, "Q{qid:02} rows");
            let width = duck.columns.len();
            let pool =
                fetch_duckdb_boundary_pool(&dir, sql, width, &duck.rows[0], &[metric_col], &[])
                    .unwrap();
            assert_eq!(pool.len(), 12, "Q{qid:02} boundary pool");
            let check = |rows: &[Vec<JsonValue>]| {
                classify_clickbench_parity(
                    qid,
                    &duck.columns,
                    rows,
                    &duck.rows,
                    |_| unreachable!("Q{qid:02} has no Q17 check"),
                    |row, cols, candidates| {
                        fetch_duckdb_boundary_pool(&dir, sql, width, row, cols, candidates)
                    },
                    |_| unreachable!("Q{qid:02} has no Q24 check"),
                )
                .0
            };
            let mut alternative = duck.rows.clone();
            alternative[0] = pool
                .iter()
                .find(|row| !duck.rows.contains(row))
                .unwrap()
                .clone();
            assert_eq!(
                check(&alternative),
                ParityVerdict::TieBreakMatch,
                "Q{qid:02} alternative tied slice"
            );
            // A repeated tied row exceeds its multiplicity in DuckDB's pool.
            alternative[1] = alternative[0].clone();
            assert_eq!(
                check(&alternative),
                ParityVerdict::Mismatch,
                "Q{qid:02} repeated tied row"
            );
        }

        // Q17 has no ORDER BY: every group must exist in DuckDB with the same count.
        let mut groups = run_duckdb_query_rows(&dir, CLICKBENCH_QUERIES[17])
            .unwrap()
            .rows;
        assert!(verify_q17_rows_against_duckdb(&dir, &groups).unwrap());
        groups[0][2] = JsonValue::Int(9);
        assert!(!verify_q17_rows_against_duckdb(&dir, &groups).unwrap());

        // Q24 orders by an EventTime it does not project, so any order of tied phrases is valid.
        let mut phrases = run_duckdb_query_rows(&dir, CLICKBENCH_QUERIES[24])
            .unwrap()
            .rows;
        phrases.reverse();
        assert!(verify_q24_rows_against_duckdb(&dir, &phrases).unwrap());
        phrases[0][0] = JsonValue::String("not present".into());
        assert!(!verify_q24_rows_against_duckdb(&dir, &phrases).unwrap());
    }

    #[test]
    fn tra3_clickbench_boundary_pool_script_syntax_and_real_duckdb_parquet() {
        // 1. Always verify Python syntax of the DuckDB boundary pool and query scripts
        //    so a Rust string-literal whitespace bug (e.g. IndentationError) fails CI immediately.
        let check_body = r#"
import ast, sys
ast.parse(sys.argv[1])
"#;
        let pool_py = format!("{DUCKDB_VIEW_PREAMBLE_PY}\n{DUCKDB_BOUNDARY_POOL_PY}");
        let syntax_out = std::process::Command::new("python3")
            .arg("-c")
            .arg(check_body)
            .arg(&pool_py)
            .output()
            .expect("python3 must exist to verify pool syntax");
        assert!(
            syntax_out.status.success(),
            "pool python script failed AST parse: {}",
            String::from_utf8_lossy(&syntax_out.stderr)
        );

        // 2. Build a tiny Parquet file with ties for Q14/Q24 and rows for Q17.
        let has_duckdb = std::process::Command::new("python3")
            .args(["-c", "import duckdb"])
            .status()
            .is_ok_and(|s| s.success());
        let require_duckdb = std::env::var("TDB_REQUIRE_DUCKDB").as_deref() == Ok("1");
        if !has_duckdb {
            assert!(
                !require_duckdb,
                "TDB_REQUIRE_DUCKDB=1 set but python3 duckdb module is missing"
            );
            return;
        }

        let dir = std::env::temp_dir().join(format!(
            "tra3_tiny_pq_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pq_path = dir.join("hits_0.parquet");

        let schema = Arc::new(Schema::new(vec![
            Field::new("UserID", DataType::Int64, false),
            Field::new("SearchEngineID", DataType::Int64, false),
            Field::new("SearchPhrase", DataType::Utf8, false),
            Field::new("EventDate", DataType::Int32, false),
            Field::new("EventTime", DataType::Int64, false),
        ]));
        // 12 rows: Q24 ties at EventTime=2000 for boundary; Q14 ties at count=2 for b/c/d.
        let user_ids = Int64Array::from(vec![1, 1, 2, 2, 3, 3, 4, 5, 6, 7, 8, 9]);
        let eng_ids = Int64Array::from(vec![1, 1, 2, 2, 3, 3, 4, 5, 6, 7, 8, 9]);
        let phrases = StringArray::from(vec![
            "alpha", "alpha", "beta", "beta", "gamma", "gamma", "delta", "eps", "zeta", "eta",
            "theta", "iota",
        ]);
        let dates = Date32Array::from(vec![15887; 12]);
        let times = Int64Array::from(vec![
            1000, 1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 2000, 2000, 2000,
        ]);
        // Store EventDate as Int32 (days since epoch) to exercise open_hits_con Date conversion.
        let date_i32 = Int32Array::from(dates.values().to_vec());
        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(user_ids),
                Arc::new(eng_ids),
                Arc::new(phrases),
                Arc::new(date_i32),
                Arc::new(times),
            ],
        )
        .unwrap();
        let file = File::create(&pq_path).unwrap();
        let mut writer = ArrowWriter::try_new(file, schema, None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();

        // Exercise real DuckDB query + real boundary pool for Q14!
        let q14_sql = CLICKBENCH_QUERIES[14];
        let q14_duck = run_duckdb_query_rows(&dir, q14_sql).unwrap();
        assert_eq!(q14_duck.rows.len(), 9);
        let pool_rows = fetch_duckdb_boundary_pool(
            &dir,
            q14_sql,
            3,
            q14_duck.rows.last().unwrap(),
            &[2],
            &[],
        )
        .unwrap();
        assert!(
            pool_rows.len() >= 6,
            "expected >=6 boundary pool rows at count=1, got {}",
            pool_rows.len()
        );
        // Also verify candidate-filtered boundary pool returns only matching candidates
        // (prevents 100M-row materialization on high-cardinality ties like Q32).
        let filtered_pool = fetch_duckdb_boundary_pool(
            &dir,
            q14_sql,
            3,
            q14_duck.rows.last().unwrap(),
            &[2],
            &pool_rows[..2],
        )
        .unwrap();
        assert_eq!(filtered_pool.len(), 2);

        // Exercise real Q17 verifier (positive + duplicate negative)!
        let q17_valid = vec![
            vec![JsonValue::Int(1), JsonValue::String("alpha".into()), JsonValue::Int(2)],
            vec![JsonValue::Int(2), JsonValue::String("beta".into()), JsonValue::Int(2)],
        ];
        assert!(verify_q17_rows_against_duckdb(&dir, &q17_valid).unwrap());
        let q17_dup = vec![
            vec![JsonValue::Int(1), JsonValue::String("alpha".into()), JsonValue::Int(2)],
            vec![JsonValue::Int(1), JsonValue::String("alpha".into()), JsonValue::Int(2)],
        ];
        assert!(!verify_q17_rows_against_duckdb(&dir, &q17_dup).unwrap());

        // Exercise real Q24 verifier (valid tied boundary vs bogus phrase)!
        let q24_duck = run_duckdb_query_rows(&dir, CLICKBENCH_QUERIES[24]).unwrap();
        let mut q24_alt = q24_duck.rows.clone();
        // Swap the 10th row to another tied EventTime=2000 SearchPhrase ("iota").
        q24_alt[9] = vec![JsonValue::String("iota".into())];
        assert!(verify_q24_rows_against_duckdb(&dir, &q24_alt).unwrap());
        let mut q24_bad = q24_duck.rows.clone();
        q24_bad[9] = vec![JsonValue::String("not_in_pool".into())];
        assert!(!verify_q24_rows_against_duckdb(&dir, &q24_bad).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
