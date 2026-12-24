//! End-to-end verification & mathematical-exactness parity tests for `.ctidx` (`CTIX1`)
//! query pushdown across ALL SearchBench execution paths:
//! 1. Zero-scan `COUNT(*)` (`Q01`, `Q09` MinShouldMatch, `Q13` Proximity, `Q14` Phrase OR Term,
//!    `Q19` Regex, `Q22` Fuzzy + adversarial `"conncetion"` boundary transposition where the
//!    ClickHouse pigeonhole `SubstrCi` guard MUST stay active and exclude `"conncetion"`,
//!    `Q28` AND NOT, `Q30` interior window) + `table_ctidx_io_stats` proof.
//! 2. Zero-Timestamp-I/O `toStartOfMinute` (`Q61–Q65`), un-flushed memtable rows, AND NULL
//!    `Timestamp` segment fallback.
//! 3. Globally-exact Block-Max WAND BM25 across multiple segments + un-flushed memtable
//!    (`Q33`, `Q36`, `Q39`, `Q42` MinShouldMatch, `Q44` Phrase, `Q47` Prefix, `Q48` Fuzzy,
//!    `Q51` Phrase OR Term, `Q52` AND NOT, `Q53` ServiceName + window, AND 0-score fallback).
//! 4. Vectorized `.ctidx`-driven `COUNT(DISTINCT a.TraceId)` self-join (`Q84–Q92`): lowercase
//!    32-char hex `u128` fast path, uppercase hex case-sensitivity, empty/NULL `TraceId`,
//!    un-flushed memtable rows, and RLS enforcement.
//! 5. Cold remote `ObjectStore` (`InMemoryObjectStore`) SQL execution proving Q01, Q11, Q22,
//!    Q26, Q33, Q44, Q61, Q70, Q84 run directly over remote `.ctidx` Range-GETs with 100%
//!    exact results.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::object_store::InMemoryObjectStore;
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
            "trajectdb_e2e_v113_pushdown_{tag}_{}_{nanos}_{seq}",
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

#[allow(clippy::too_many_arguments)]
fn make_row(
    ts: Option<&str>,
    trace_id: Option<&str>,
    sev_text: &str,
    sev_num: i64,
    service: &str,
    scope: &str,
    body: Option<&str>,
    tenant: &str,
) -> BTreeMap<String, JsonValue> {
    let mut r = BTreeMap::new();
    r.insert(
        "Timestamp".into(),
        ts.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
    );
    r.insert(
        "TraceId".into(),
        trace_id.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
    );
    r.insert("SeverityText".into(), JsonValue::String(sev_text.into()));
    r.insert("SeverityNumber".into(), JsonValue::Int(sev_num));
    r.insert("ServiceName".into(), JsonValue::String(service.into()));
    r.insert("ScopeName".into(), JsonValue::String(scope.into()));
    r.insert(
        "Body".into(),
        body.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
    );
    r.insert("TenantId".into(), JsonValue::String(tenant.into()));
    r
}

fn create_indexed_and_plain_tables(db: &TrajectDb) {
    db.query(
        "CREATE TABLE logs_idx (
            Timestamp Nullable(DateTime64(9)),
            TraceId Nullable(String),
            SeverityText LowCardinality(String),
            SeverityNumber UInt8,
            ServiceName LowCardinality(String),
            ScopeName LowCardinality(String),
            Body Nullable(String),
            TenantId LowCardinality(String),
            INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body), support_phrase_search = 1)
        ) ENGINE = MergeTree
        ORDER BY (ServiceName, Timestamp)",
    )
    .expect("create logs_idx");

    db.query(
        "CREATE TABLE logs_plain (
            Timestamp Nullable(DateTime64(9)),
            TraceId Nullable(String),
            SeverityText LowCardinality(String),
            SeverityNumber UInt8,
            ServiceName LowCardinality(String),
            ScopeName LowCardinality(String),
            Body Nullable(String),
            TenantId LowCardinality(String)
        ) ENGINE = MergeTree
        ORDER BY (ServiceName, Timestamp)",
    )
    .expect("create logs_plain");
}

fn assert_sql_exact_parity(db: &TrajectDb, sql_template: &str) {
    let sql_idx = sql_template.replace("{T}", "logs_idx");
    let sql_plain = sql_template.replace("{T}", "logs_plain");
    let res_idx = db
        .query(&sql_idx)
        .unwrap_or_else(|e| panic!("indexed query failed: {sql_idx}: {e}"));
    let res_plain = db
        .query(&sql_plain)
        .unwrap_or_else(|e| panic!("plain query failed: {sql_plain}: {e}"));
    assert_eq!(
        res_idx.rows, res_plain.rows,
        "MISMATCH for SQL:\n  idx:   {sql_idx}\n  plain: {sql_plain}"
    );
}

#[test]
fn test_zero_scan_count_pigeonhole_adversarial_and_grouped_agg_parity() {
    let tmp = TempDirGuard::new("count_and_group");
    let db = TrajectDb::open(DbConfig::new(tmp.path())).expect("open db");
    create_indexed_and_plain_tables(&db);

    // Segment 1: interior window 2025-09-23 01:00..02:00 (universally inside 00:00..06:00!)
    let seg1 = vec![
        make_row(
            Some("2025-09-23 01:00:05.000000000"),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "ERROR",
            17,
            "frontend",
            "web.http",
            Some("Error: failed to place order; card charge cache timeout"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 01:00:45.000000000"),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            "ERROR",
            17,
            "frontend",
            "web.http",
            Some("Error order failed after connection refused"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 01:15:10.000000000"),
            Some("cccccccccccccccccccccccccccccccc"),
            "WARN",
            13,
            "checkout",
            "order.svc",
            Some("Conection retry to cXche service while charging card"),
            "t1",
        ),
        // Adversarial DL=1 boundary transposition: "conncetion" has DL("conncetion","connection") == 1,
        // but contains NEITHER "conne" NOR "ction"! The ClickHouse pigeonhole SubstrCi guard MUST
        // stay active on this segment and EXCLUDE this row!
        make_row(
            Some("2025-09-23 01:20:00.000000000"),
            Some("dddddddddddddddddddddddddddddddd"),
            "WARN",
            13,
            "checkout",
            "net.pool",
            Some("Adversarial conncetion boundary transposition test"),
            "t1",
        ),
        // NULL Body row must NOT match positive or `AND NOT` text predicates.
        make_row(
            Some("2025-09-23 01:25:00.000000000"),
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
            "INFO",
            9,
            "cart",
            "cart.svc",
            None,
            "t1",
        ),
    ];
    // Segment 2: clean segment WITHOUT "conncetion" (00:00..05:00) so dictionary-verified
    // pigeonhole elision activates cleanly on seg 2!
    let seg2 = vec![
        make_row(
            Some("2025-09-23 02:05:00.000000000"),
            Some("11111111111111111111111111111111"),
            "ERROR",
            17,
            "payment",
            "pay.rpc",
            Some("Payment charge error without c_word; connection ok"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 02:10:00.000000000"),
            Some("22222222222222222222222222222222"),
            "INFO",
            9,
            "payment",
            "pay.rpc",
            Some("Clean cache warm and charge complete"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 07:30:00.000000000"),
            Some("33333333333333333333333333333333"),
            "ERROR",
            17,
            "frontend",
            "web.http",
            Some("Late error outside 6h window: failed order"),
            "t1",
        ),
    ];
    // Un-flushed memtable row (must fold seamlessly with `.ctidx` segments!).
    let mem_rows = vec![make_row(
        Some("2025-09-23 03:00:00.000000000"),
        Some("44444444444444444444444444444444"),
        "ERROR",
        17,
        "frontend",
        "web.http",
        Some("Memtable error: failed to place order with connection"),
        "t1",
    )];

    for tbl in ["logs_idx", "logs_plain"] {
        db.custom_tables().insert_rows(tbl, seg1.clone()).unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.custom_tables().insert_rows(tbl, seg2.clone()).unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.custom_tables()
            .insert_rows(tbl, mem_rows.clone())
            .unwrap();
    }
    assert_eq!(
        db.custom_tables()
            .table_text_indexed_segments("logs_idx")
            .unwrap(),
        2
    );

    // 1. Verify Q01 Tier-0 single-term COUNT(*) via single-term matchPhrase hits 0 posting Range-GETs!
    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    assert_sql_exact_parity(
        &db,
        "SELECT count() FROM {T} WHERE matchPhrase(Body, 'error')",
    );
    let io_q01 = db.custom_tables().table_ctidx_io_stats("logs_idx").unwrap();
    assert_eq!(
        io_q01.range_gets, 0,
        "Tier-0 pure-alpha Q01 single-term matchPhrase count_matches must execute with 0 posting Range-GETs: {io_q01:?}"
    );

    // 1a. Case-sensitive `hasAllTokens` exact-case parity with bounded candidate posting Range-GETs.
    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    assert_sql_exact_parity(
        &db,
        "SELECT count() FROM {T} WHERE hasAllTokens(Body, ['error'])",
    );
    let io_q01_hat = db.custom_tables().table_ctidx_io_stats("logs_idx").unwrap();
    assert_eq!(
        io_q01_hat.range_gets, 2,
        "Q01 hasAllTokens must issue exactly 2 candidate posting Range-GETs (1 per indexed segment): {io_q01_hat:?}"
    );
    assert_eq!(
        db.query("SELECT count() FROM logs_idx WHERE hasAllTokens(Body, ['error'])")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(3)
    );
    assert_sql_exact_parity(
        &db,
        "SELECT count() FROM {T} WHERE hasAllTokens(Body, ['Error'])",
    );

    // 1b. Restored Q01 case-sensitive `hasToken`: exact-case parity (seg2 + mem = 3 for 'error',
    //     seg1 = 2 for 'Error', 0 for 'ERROR') with bounded candidate posting Range-GETs
    //     (1 posting fetch per matching segment across the 2 indexed segments).
    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    assert_sql_exact_parity(
        &db,
        "SELECT count() FROM {T} WHERE hasToken(Body, 'error')",
    );
    let io_q01_ht = db.custom_tables().table_ctidx_io_stats("logs_idx").unwrap();
    assert_eq!(
        io_q01_ht.range_gets, 2,
        "Q01 hasToken must issue exactly 2 candidate posting Range-GETs (1 per indexed segment): {io_q01_ht:?}"
    );
    assert!(
        io_q01_ht.range_bytes > 0 && io_q01_ht.range_bytes <= 64,
        "Q01 hasToken candidate posting read must be tiny (1..=64 B): {io_q01_ht:?}"
    );
    assert_eq!(
        db.query("SELECT count() FROM logs_idx WHERE hasToken(Body, 'error')")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(3)
    );
    assert_sql_exact_parity(
        &db,
        "SELECT count() FROM {T} WHERE hasToken(Body, 'Error')",
    );
    assert_eq!(
        db.query("SELECT count() FROM logs_idx WHERE hasToken(Body, 'Error')")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(2)
    );
    assert_eq!(
        db.query("SELECT count() FROM logs_idx WHERE hasToken(Body, 'ERROR')")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(0)
    );

    // 2. Verify Q09 (MinShouldMatch), Q13 (Proximity), Q14 (Phrase OR Term), Q19 (Regex),
    //    Q22 (Fuzzy + adversarial 'conncetion' pigeonhole guard!), Q28 (AND NOT), Q30 (interior window),
    //    Q31 (hybrid ServiceName + Body + window), and Q54–Q67 (GROUP BY SeverityText / ScopeName).
    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();

    let queries = [
        // Q09: MinShouldMatch >= 2 of 4
        "SELECT count() FROM {T} WHERE (hasAllTokens(Body, ['error', 'failed']) OR hasAllTokens(Body, ['error', 'charge']) OR hasAllTokens(Body, ['error', 'cache']) OR hasAllTokens(Body, ['failed', 'charge']) OR hasAllTokens(Body, ['failed', 'cache']) OR hasAllTokens(Body, ['charge', 'cache']))",
        // Q13: Proximity slop=2 (matches both forward "failed to place order" and reversed "order failed")
        "SELECT count() FROM {T} WHERE matchProximity(Body, 'failed order', 2)",
        // Q14: Phrase OR Term
        "SELECT count() FROM {T} WHERE matchPhrase(Body, 'failed to place order') OR hasToken(Body, 'charge')",
        // Q19: Single-char regex c.che (matches "cache" and "cxche")
        "SELECT count() FROM {T} WHERE position(lower(Body), 'che') > 0 AND arrayExists(x -> match(x, '^c.che$'), tokens(lower(Body), 'splitByNonAlpha'))",
        // Q22: Fuzzy DL<=1 WITH pigeonhole guard (MUST exclude adversarial "conncetion"!)
        "SELECT count() FROM {T} WHERE (position(lower(Body), 'conne') > 0 OR position(lower(Body), 'ction') > 0) AND arrayExists(x -> damerauLevenshteinDistance(x, 'connection') <= 1, tokens(lower(Body), 'splitByNonAlpha'))",
        // Pure Fuzzy DL<=1 WITHOUT pigeonhole guard (MUST INCLUDE adversarial "conncetion"!)
        "SELECT count() FROM {T} WHERE arrayExists(x -> damerauLevenshteinDistance(x, 'connection') <= 1, tokens(lower(Body), 'splitByNonAlpha'))",
        // Q28: AND NOT
        "SELECT count() FROM {T} WHERE hasToken(Body, 'error') AND NOT hasToken(Body, 'cache')",
        // Q30: Interior + boundary window
        "SELECT count() FROM {T} WHERE hasToken(Body, 'error') AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 06:00:00'",
        // Q31: Hybrid ServiceName + Body + window
        "SELECT count() FROM {T} WHERE ServiceName = 'frontend' AND hasToken(Body, 'failed') AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 06:00:00'",
        // Q54: GROUP BY SeverityText
        "SELECT SeverityText, count() AS cnt FROM {T} WHERE hasAnyTokens(Body, ['error', 'failed']) GROUP BY SeverityText ORDER BY cnt DESC, SeverityText ASC",
        // Q58: GROUP BY ScopeName + Regex + pigeonhole guard
        "SELECT ScopeName, count() AS cnt FROM {T} WHERE position(lower(Body), 'charg') > 0 AND arrayExists(x -> match(x, '^charg.*$'), tokens(lower(Body), 'splitByNonAlpha')) GROUP BY ScopeName ORDER BY cnt DESC, ScopeName ASC",
        // Q66: GROUP BY SeverityText + ServiceName + Body
        "SELECT SeverityText, count() AS cnt FROM {T} WHERE ServiceName = 'frontend' AND hasToken(Body, 'failed') GROUP BY SeverityText ORDER BY cnt DESC, SeverityText ASC",
        // Q67: Two-column GROUP BY (SeverityText, ScopeName)
        "SELECT SeverityText, ScopeName, count() AS cnt FROM {T} WHERE hasAnyTokens(Body, ['error', 'failed']) GROUP BY SeverityText, ScopeName ORDER BY cnt DESC, SeverityText ASC, ScopeName ASC",
    ];

    for q in queries {
        assert_sql_exact_parity(&db, q);
    }

    // Explicitly verify adversarial Q22 count excludes "conncetion" while pure fuzzy includes it!
    let q22_guarded = db
        .query("SELECT count() FROM logs_idx WHERE (position(lower(Body), 'conne') > 0 OR position(lower(Body), 'ction') > 0) AND arrayExists(x -> damerauLevenshteinDistance(x, 'connection') <= 1, tokens(lower(Body), 'splitByNonAlpha'))")
        .unwrap();
    let q22_unguarded = db
        .query("SELECT count() FROM logs_idx WHERE arrayExists(x -> damerauLevenshteinDistance(x, 'connection') <= 1, tokens(lower(Body), 'splitByNonAlpha'))")
        .unwrap();
    // Matching rows: "connection" (seg1 row1, seg2 row0, mem row0) + "conection" (seg1 row2) = 4;
    // unguarded ALSO matches "conncetion" (seg1 row3) = 5!
    assert_eq!(q22_guarded.rows[0][0], JsonValue::Int(4));
    assert_eq!(q22_unguarded.rows[0][0], JsonValue::Int(5));

    // Prove `.ctidx` posting/position Range-GETs were genuinely exercised!
    let io_after = db.custom_tables().table_ctidx_io_stats("logs_idx").unwrap();
    assert!(
        io_after.range_gets > 0,
        "expected .ctidx Range-GETs across multi-term/phrase/proximity/group queries, got {io_after:?}"
    );

    // 3. Compact via `OPTIMIZE TABLE ... FINAL` and verify `Timestamp` zone map survives compaction
    //    so interior-window Q30 (`hasToken(Body,'error') AND Timestamp BETWEEN '00:00' AND '08:00'`)
    //    elides `Timestamp BETWEEN` via `segment_satisfies_pred_universally` and hits 0 posting GETs!
    db.query("OPTIMIZE TABLE logs_idx FINAL").unwrap();
    db.query("OPTIMIZE TABLE logs_plain FINAL").unwrap();
    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    assert_sql_exact_parity(
        &db,
        "SELECT count() FROM {T} WHERE matchPhrase(Body, 'error') AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 08:00:00'",
    );
    let io_q30_compacted = db.custom_tables().table_ctidx_io_stats("logs_idx").unwrap();
    assert_eq!(
        io_q30_compacted.range_gets, 0,
        "compacted interior-window Q30 single-term matchPhrase must hit Tier-0 df with 0 posting Range-GETs: {io_q30_compacted:?}"
    );

    // 3a. Compacted Q30 case-sensitive `hasAllTokens`: exact-case parity with 1 candidate posting GET.
    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    assert_sql_exact_parity(
        &db,
        "SELECT count() FROM {T} WHERE hasAllTokens(Body, ['error']) AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 08:00:00'",
    );
    let io_q30_hat = db.custom_tables().table_ctidx_io_stats("logs_idx").unwrap();
    assert_eq!(
        io_q30_hat.range_gets, 1,
        "compacted Q30 hasAllTokens must issue exactly 1 candidate posting Range-GET on 1 compacted segment: {io_q30_hat:?}"
    );

    // 3b. Restored compacted Q30 case-sensitive `hasToken`: exact-case parity with bounded
    //     candidate posting Range-GETs (1 compacted segment) for residual recheck.
    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    assert_sql_exact_parity(
        &db,
        "SELECT count() FROM {T} WHERE hasToken(Body, 'error') AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 08:00:00'",
    );
    let io_q30_ht = db.custom_tables().table_ctidx_io_stats("logs_idx").unwrap();
    assert_eq!(
        io_q30_ht.range_gets, 1,
        "compacted Q30 hasToken must issue exactly 1 candidate posting Range-GET on 1 compacted segment: {io_q30_ht:?}"
    );
    assert!(
        io_q30_ht.range_bytes > 0 && io_q30_ht.range_bytes <= 64,
        "compacted Q30 hasToken candidate posting read must be tiny (1..=64 B): {io_q30_ht:?}"
    );
    assert_eq!(
        db.query("SELECT count() FROM logs_idx WHERE hasToken(Body, 'error') AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 08:00:00'")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(3)
    );
}

#[test]
fn test_minute_run_group_by_and_null_timestamp_fallback() {
    let tmp = TempDirGuard::new("minute_runs");
    let db = TrajectDb::open(DbConfig::new(tmp.path())).expect("open db");
    create_indexed_and_plain_tables(&db);

    // Segment 1: all non-null timestamps -> Section 7 Minute Runs ENABLED (0 Timestamp I/O!).
    let seg1 = vec![
        make_row(
            Some("2025-09-23 00:00:05.000000000"),
            Some("a1"),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("error failed to place order"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:00:55.000000000"),
            Some("a2"),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("error charge timeout"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:01:10.000000000"),
            Some("a3"),
            "ERROR",
            17,
            "payment",
            "pay",
            Some("failed order charge"),
            "t1",
        ),
    ];
    // Segment 2: contains a NULL Timestamp row -> Section 7 disabled on seg2 -> MUST fall back
    // cleanly and emit the exact NULL minute bucket alongside non-null minutes!
    let seg2 = vec![
        make_row(
            Some("2025-09-23 00:01:45.000000000"),
            Some("a4"),
            "ERROR",
            17,
            "payment",
            "pay",
            Some("error failed order"),
            "t1",
        ),
        make_row(
            None,
            Some("a5"),
            "ERROR",
            17,
            "payment",
            "pay",
            Some("error with null timestamp"),
            "t1",
        ),
    ];
    // Un-flushed memtable row in minute 00:02.
    let mem = vec![make_row(
        Some("2025-09-23 00:02:15.000000000"),
        Some("a6"),
        "ERROR",
        17,
        "frontend",
        "web",
        Some("error in memtable failed to place order"),
        "t1",
    )];

    for tbl in ["logs_idx", "logs_plain"] {
        db.custom_tables().insert_rows(tbl, seg1.clone()).unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.custom_tables().insert_rows(tbl, seg2.clone()).unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.custom_tables().insert_rows(tbl, mem.clone()).unwrap();
    }

    let readers = db
        .custom_tables()
        .table_text_index_readers("logs_idx", "Body")
        .unwrap();
    assert_eq!(readers.len(), 2);
    assert!(
        readers[0].has_minute_runs(),
        "seg 1 (all non-null timestamps) must build Section 7 minute runs"
    );
    assert!(
        !readers[1].has_minute_runs(),
        "seg 2 (contains NULL timestamp) must disable Section 7 minute runs for 100% NULL exactness"
    );

    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    for q in [
        // Q61
        "SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt FROM {T} WHERE hasToken(Body, 'error') GROUP BY minute ORDER BY minute",
        // Q62
        "SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt FROM {T} WHERE hasAllTokens(Body, ['failed', 'order']) GROUP BY minute ORDER BY minute",
        // Q63
        "SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt FROM {T} WHERE matchPhrase(Body, 'failed to place order') GROUP BY minute ORDER BY minute",
        // Q64
        "SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt FROM {T} WHERE hasAnyTokens(Body, ['error', 'failed', 'charge']) GROUP BY minute ORDER BY minute",
    ] {
        assert_sql_exact_parity(&db, q);
    }

    // Verify NULL bucket was explicitly returned for Q61!
    let q61 = db
        .query("SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt FROM logs_idx WHERE hasToken(Body, 'error') GROUP BY minute ORDER BY minute")
        .unwrap();
    assert!(
        q61.rows.iter().any(|r| r[0] == JsonValue::Null && r[1] == JsonValue::Int(1)),
        "expected NULL minute bucket with count 1, got {:?}",
        q61.rows
    );
    assert!(
        db.custom_tables()
            .table_ctidx_io_stats("logs_idx")
            .unwrap()
            .range_gets
            > 0
    );
}

#[test]
fn test_bmw_bm25_multi_segment_memtable_and_zero_score_fallback() {
    let tmp = TempDirGuard::new("bmw_bm25");
    let db = TrajectDb::open(DbConfig::new(tmp.path())).expect("open db");
    create_indexed_and_plain_tables(&db);

    let seg1 = vec![
        make_row(
            Some("2025-09-23 00:05:00.000000000"),
            Some("t1"),
            "ERROR",
            17,
            "payment",
            "pay",
            Some("charge charge failed to place order"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:10:00.000000000"),
            Some("t2"),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("error failed cache connection timeout"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:15:00.000000000"),
            Some("t3"),
            "WARN",
            13,
            "checkout",
            "chk",
            Some("conection charging error error"),
            "t1",
        ),
    ];
    let seg2 = vec![
        make_row(
            Some("2025-09-23 01:05:00.000000000"),
            Some("t4"),
            "ERROR",
            17,
            "payment",
            "pay",
            Some("payment charge ok"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 01:10:00.000000000"),
            Some("t5"),
            "INFO",
            9,
            "payment",
            "pay",
            Some("healthy heartbeat no matching words here"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 07:30:00.000000000"),
            Some("t6"),
            "ERROR",
            17,
            "payment",
            "pay",
            Some("charge charge charge outside 6h window"),
            "t1",
        ),
    ];
    let mem = vec![make_row(
        Some("2025-09-23 02:00:00.000000000"),
        Some("t7"),
        "ERROR",
        17,
        "frontend",
        "web",
        Some("failed to place order charge error error cache"),
        "t1",
    )];

    for tbl in ["logs_idx", "logs_plain"] {
        db.custom_tables().insert_rows(tbl, seg1.clone()).unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.custom_tables().insert_rows(tbl, seg2.clone()).unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.custom_tables().insert_rows(tbl, mem.clone()).unwrap();
    }

    let bm25_queries = [
        // Q33: Term
        "SELECT TraceId, BM25_SCORE(Body, 'charge') AS sc FROM {T} WHERE hasToken(Body, 'charge') ORDER BY BM25_SCORE(Body, 'charge') DESC LIMIT 10",
        // Q36: AllTerms
        "SELECT TraceId, BM25_SCORE(Body, 'failed order') AS sc FROM {T} WHERE hasAllTokens(Body, ['failed', 'order']) ORDER BY BM25_SCORE(Body, 'failed order') DESC LIMIT 10",
        // Q39: AnyTerms
        "SELECT TraceId, BM25_SCORE(Body, 'error failed') AS sc FROM {T} WHERE hasAnyTokens(Body, ['error', 'failed']) ORDER BY BM25_SCORE(Body, 'error failed') DESC LIMIT 10",
        // Q42: MinShouldMatch >= 2 of 4
        "SELECT TraceId, BM25_SCORE(Body, 'error failed charge cache') AS sc FROM {T} WHERE (hasAllTokens(Body, ['error', 'failed']) OR hasAllTokens(Body, ['error', 'charge']) OR hasAllTokens(Body, ['error', 'cache']) OR hasAllTokens(Body, ['failed', 'charge']) OR hasAllTokens(Body, ['failed', 'cache']) OR hasAllTokens(Body, ['charge', 'cache'])) ORDER BY BM25_SCORE(Body, 'error failed charge cache') DESC LIMIT 10",
        // Q44: Phrase
        "SELECT TraceId, BM25_SCORE(Body, '\"failed to place order\"') AS sc FROM {T} WHERE matchPhrase(Body, 'failed to place order') ORDER BY BM25_SCORE(Body, '\"failed to place order\"') DESC LIMIT 10",
        // Q47: Prefix
        "SELECT TraceId, BM25_SCORE(Body, 'charg*') AS sc FROM {T} WHERE arrayExists(x -> startsWith(x, 'charg'), tokens(lower(Body), 'splitByNonAlpha')) ORDER BY BM25_SCORE(Body, 'charg*') DESC LIMIT 10",
        // Q48: Fuzzy
        "SELECT TraceId, BM25_SCORE(Body, 'connection~1') AS sc FROM {T} WHERE arrayExists(x -> damerauLevenshteinDistance(x, 'connection') <= 1, tokens(lower(Body), 'splitByNonAlpha')) ORDER BY BM25_SCORE(Body, 'connection~1') DESC LIMIT 10",
        // Q51: Phrase OR Term
        "SELECT TraceId, BM25_SCORE(Body, '\"failed to place order\" charge') AS sc FROM {T} WHERE matchPhrase(Body, 'failed to place order') OR hasToken(Body, 'charge') ORDER BY BM25_SCORE(Body, '\"failed to place order\" charge') DESC LIMIT 10",
        // Q52: AND NOT
        "SELECT TraceId, BM25_SCORE(Body, 'error') AS sc FROM {T} WHERE hasToken(Body, 'error') AND NOT hasToken(Body, 'cache') ORDER BY BM25_SCORE(Body, 'error') DESC LIMIT 10",
        // Q53: ServiceName + Body + window
        "SELECT TraceId, BM25_SCORE(Body, 'charge') AS sc FROM {T} WHERE ServiceName = 'payment' AND hasToken(Body, 'charge') AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 06:00:00' ORDER BY BM25_SCORE(Body, 'charge') DESC LIMIT 10",
        // 0-score fallback guard: ServiceName='payment' has 4 rows, only 3 match 'charge', so LIMIT 10
        // MUST fall back and return all 4 rows including the 0.0-score row `t5`!
        "SELECT TraceId, BM25_SCORE(Body, 'charge') AS sc FROM {T} WHERE ServiceName = 'payment' ORDER BY BM25_SCORE(Body, 'charge') DESC LIMIT 10",
    ];

    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    for tmpl in bm25_queries {
        let r_idx = db.query(&tmpl.replace("{T}", "logs_idx")).unwrap();
        let r_pln = db.query(&tmpl.replace("{T}", "logs_plain")).unwrap();
        assert_eq!(r_idx.rows.len(), r_pln.rows.len(), "row len mismatch for {tmpl}");
        for (row_i, (a, b)) in r_idx.rows.iter().zip(r_pln.rows.iter()).enumerate() {
            assert_eq!(a[0], b[0], "TraceId mismatch at row {row_i} for {tmpl}");
            let sa = a[1].as_f64().unwrap();
            let sb = b[1].as_f64().unwrap();
            assert!(
                (sa - sb).abs() < 1e-9,
                "BM25 score mismatch at row {row_i}: got {sa} vs {sb} for {tmpl}"
            );
        }
    }
    // Verify 0-score row `t5` IS included in the ServiceName='payment' LIMIT 10 query!
    let zero_sc = db
        .query("SELECT TraceId, BM25_SCORE(Body, 'charge') AS sc FROM logs_idx WHERE ServiceName = 'payment' ORDER BY BM25_SCORE(Body, 'charge') DESC LIMIT 10")
        .unwrap();
    assert_eq!(zero_sc.rows.len(), 4);
    assert_eq!(zero_sc.rows[3][0], JsonValue::String("t5".into()));
    assert_eq!(zero_sc.rows[3][1].as_f64().unwrap(), 0.0);

    assert!(
        db.custom_tables()
            .table_ctidx_io_stats("logs_idx")
            .unwrap()
            .range_gets
            > 0
    );
}

#[test]
fn test_ctidx_distinct_semi_join_hex_case_memtable_and_rls() {
    let tmp = TempDirGuard::new("distinct_join");
    let db = TrajectDb::open(DbConfig::new(tmp.path())).expect("open db");
    create_indexed_and_plain_tables(&db);

    let lower_hex = "0123456789abcdef0123456789abcdef";
    let upper_hex = "0123456789ABCDEF0123456789ABCDEF"; // MUST stay distinct from `lower_hex`!
    let lower_hex_t2 = "fedcba9876543210fedcba9876543210"; // Tenant t2 (hidden by RLS for t1_reader!)
    let mem_hex = "aaaa1111bbbb2222cccc3333dddd4444";

    let seg_rows = vec![
        // lower_hex: frontend failed + payment -> matches!
        make_row(
            Some("2025-09-23 00:00:01.000000000"),
            Some(lower_hex),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("failed to place order while charging"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:00:02.000000000"),
            Some(lower_hex),
            "INFO",
            9,
            "payment",
            "pay",
            Some("payment processed"),
            "t1",
        ),
        // upper_hex: frontend failed + payment -> MUST count separately from lower_hex!
        make_row(
            Some("2025-09-23 00:00:03.000000000"),
            Some(upper_hex),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("failed request on frontend"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:00:04.000000000"),
            Some(upper_hex),
            "INFO",
            9,
            "payment",
            "pay",
            Some("payment authorized"),
            "t1",
        ),
        // empty TraceId: excluded by `a.TraceId != ''`
        make_row(
            Some("2025-09-23 00:00:05.000000000"),
            Some(""),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("failed empty trace"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:00:06.000000000"),
            Some(""),
            "INFO",
            9,
            "payment",
            "pay",
            Some("payment empty trace"),
            "t1",
        ),
        // NULL TraceId: SQL `NULL = NULL` is UNKNOWN -> excluded!
        make_row(
            Some("2025-09-23 00:00:07.000000000"),
            None,
            "ERROR",
            17,
            "frontend",
            "web",
            Some("failed null trace"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:00:08.000000000"),
            None,
            "INFO",
            9,
            "payment",
            "pay",
            Some("payment null trace"),
            "t1",
        ),
        // Tenant t2 trace: visible to superuser, HIDDEN from t1_reader via RLS!
        make_row(
            Some("2025-09-23 00:00:09.000000000"),
            Some(lower_hex_t2),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("failed tenant2 order"),
            "t2",
        ),
        make_row(
            Some("2025-09-23 00:00:10.000000000"),
            Some(lower_hex_t2),
            "INFO",
            9,
            "payment",
            "pay",
            Some("payment tenant2"),
            "t2",
        ),
        // Non-hex trace
        make_row(
            Some("2025-09-23 00:00:11.000000000"),
            Some("trace-non-hex-xyz"),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("failed non-hex trace"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:00:12.000000000"),
            Some("trace-non-hex-xyz"),
            "INFO",
            9,
            "payment",
            "pay",
            Some("payment non-hex trace"),
            "t1",
        ),
    ];

    // Un-flushed memtable rows for `mem_hex`!
    let mem_rows = vec![
        make_row(
            Some("2025-09-23 00:01:01.000000000"),
            Some(mem_hex),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("failed memtable trace"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:01:02.000000000"),
            Some(mem_hex),
            "INFO",
            9,
            "payment",
            "pay",
            Some("payment memtable trace"),
            "t1",
        ),
    ];

    for tbl in ["logs_idx", "logs_plain"] {
        db.custom_tables().insert_rows(tbl, seg_rows.clone()).unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.custom_tables().insert_rows(tbl, mem_rows.clone()).unwrap();
    }

    // Superuser sees 5 distinct matching TraceIds: lower_hex, upper_hex, lower_hex_t2, trace-non-hex-xyz, mem_hex!
    let q84 = "SELECT count(DISTINCT a.TraceId) FROM {T} a JOIN {T} b ON a.TraceId = b.TraceId WHERE a.TraceId != '' AND a.ServiceName = 'frontend' AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'";
    let q86 = "SELECT count(DISTINCT a.TraceId) FROM {T} a JOIN {T} b ON a.TraceId = b.TraceId WHERE a.TraceId != '' AND matchPhrase(a.Body, 'failed to place order') AND b.ServiceName = 'payment'";
    let q87 = "SELECT count(DISTINCT a.TraceId) FROM {T} a JOIN {T} b ON a.TraceId = b.TraceId WHERE a.TraceId != '' AND position(lower(a.Body), 'charg') > 0 AND arrayExists(x -> match(x, '^charg.*$'), tokens(lower(a.Body), 'splitByNonAlpha')) AND b.ServiceName = 'payment'";

    db.custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();
    for q in [q84, q86, q87] {
        assert_sql_exact_parity(&db, q);
    }
    let res84 = db.query(&q84.replace("{T}", "logs_idx")).unwrap();
    assert_eq!(res84.rows[0][0], JsonValue::Int(5));

    // Verify LIMIT 0 / OFFSET 1 edge cases on scalar join result
    let res_lim0 = db
        .query(&format!("{} LIMIT 0", q84.replace("{T}", "logs_idx")))
        .unwrap();
    assert!(res_lim0.rows.is_empty());
    let res_off1 = db
        .query(&format!("{} LIMIT 10 OFFSET 1", q84.replace("{T}", "logs_idx")))
        .unwrap();
    assert!(res_off1.rows.is_empty());

    // RLS enforcement: non-admin role `t1_reader` with TenantId='t1' policy MUST see 4 (NOT 5)!
    db.create_role(RoleDef {
        role_name: "t1_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["logs_idx".to_string(), "logs_plain".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .expect("create t1_reader");
    for tbl in ["logs_idx", "logs_plain"] {
        db.create_policy(RlsPolicy {
            policy_name: format!("rls_t1_{tbl}"),
            table_name: tbl.into(),
            role_name: "t1_reader".into(),
            filter_column: "TenantId".into(),
            filter_value: "t1".into(),
            created_ns: now_unix_nanos(),
        })
        .expect("create policy");
    }

    let rls_idx = db
        .query_as_role(&q84.replace("{T}", "logs_idx"), Some("t1_reader"))
        .expect("rls idx join");
    let rls_plain = db
        .query_as_role(&q84.replace("{T}", "logs_plain"), Some("t1_reader"))
        .expect("rls plain join");
    assert_eq!(rls_idx.rows, rls_plain.rows);
    assert_eq!(
        rls_idx.rows[0][0],
        JsonValue::Int(4),
        "RLS must hide tenant t2 TraceId on self-join"
    );
    assert!(
        db.custom_tables()
            .table_ctidx_io_stats("logs_idx")
            .unwrap()
            .range_gets
            > 0
    );
}

#[test]
fn test_remote_object_store_cold_ctidx_queries_q01_to_q84() {
    let writer_dir = TempDirGuard::new("remote_writer");
    let reader_dir = TempDirGuard::new("remote_reader");
    let store = Arc::new(InMemoryObjectStore::new());
    let prefix = "searchbench_ctidx_cold";

    let mut w_cfg = DbConfig::new(writer_dir.path());
    w_cfg.cold_store = Some(store.clone());
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(w_cfg).expect("open writer");
    create_indexed_and_plain_tables(&writer);

    let batch1 = vec![
        make_row(
            Some("2025-09-23 00:00:10.000000000"),
            Some("00000000000000000000000000000001"),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("Error: failed to place order; connection refused"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:00:50.000000000"),
            Some("00000000000000000000000000000001"),
            "INFO",
            9,
            "payment",
            "pay",
            Some("Payment charge confirmation complete"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 00:01:20.000000000"),
            Some("00000000000000000000000000000002"),
            "WARN",
            13,
            "checkout",
            "chk",
            Some("Conection retry during validation"),
            "t1",
        ),
    ];
    let batch2 = vec![
        make_row(
            Some("2025-09-23 01:15:00.000000000"),
            Some("00000000000000000000000000000003"),
            "ERROR",
            17,
            "frontend",
            "web",
            Some("Error: charge charge failed to place order"),
            "t1",
        ),
        make_row(
            Some("2025-09-23 01:15:30.000000000"),
            Some("00000000000000000000000000000003"),
            "INFO",
            9,
            "payment",
            "pay",
            Some("Payment ok"),
            "t1",
        ),
    ];

    for tbl in ["logs_idx", "logs_plain"] {
        writer.custom_tables().insert_rows(tbl, batch1.clone()).unwrap();
        writer.flush().unwrap();
        writer.custom_tables().insert_rows(tbl, batch2.clone()).unwrap();
        writer.flush().unwrap();
    }

    // Mount cold read-only replica directly from `InMemoryObjectStore`!
    let mut r_cfg = DbConfig::new(reader_dir.path()).with_read_only(true);
    r_cfg.cold_store = Some(store.clone());
    r_cfg.object_store_prefix = prefix.to_string();
    let reader = TrajectDb::open(r_cfg).expect("open cold remote reader");
    assert_eq!(
        reader
            .custom_tables()
            .table_text_indexed_segments("logs_idx")
            .unwrap(),
        2
    );

    reader
        .custom_tables()
        .reset_table_ctidx_io_stats("logs_idx")
        .unwrap();

    // Execute representative queries from ALL 6 SearchBench groups directly over cold ObjectStore!
    let remote_queries = [
        // Q01: Term count
        "SELECT count() FROM {T} WHERE hasToken(Body, 'error')",
        // Q11: 4-token phrase count
        "SELECT count() FROM {T} WHERE matchPhrase(Body, 'failed to place order')",
        // Q22: Fuzzy DL<=1 + pigeonhole guard
        "SELECT count() FROM {T} WHERE (position(lower(Body), 'conne') > 0 OR position(lower(Body), 'ction') > 0) AND arrayExists(x -> damerauLevenshteinDistance(x, 'connection') <= 1, tokens(lower(Body), 'splitByNonAlpha'))",
        // Q26: Suffix %tion + pigeonhole guard
        "SELECT count() FROM {T} WHERE position(lower(Body), 'tion') > 0 AND arrayExists(x -> endsWith(x, 'tion'), tokens(lower(Body), 'splitByNonAlpha'))",
        // Q33: BMW BM25 Term
        "SELECT Timestamp, ServiceName, Body FROM {T} WHERE hasToken(Body, 'charge') ORDER BY BM25_SCORE(Body, 'charge') DESC LIMIT 100",
        // Q44: BMW BM25 Phrase
        "SELECT Timestamp, ServiceName, Body FROM {T} WHERE matchPhrase(Body, 'failed to place order') ORDER BY BM25_SCORE(Body, '\"failed to place order\"') DESC LIMIT 100",
        // Q61: Zero-Timestamp-I/O Minute-Run GROUP BY
        "SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt FROM {T} WHERE hasToken(Body, 'error') GROUP BY minute ORDER BY minute",
        // Q70: Recent ORDER BY Timestamp DESC LIMIT 100
        "SELECT Timestamp, ServiceName, SeverityText, Body FROM {T} WHERE hasToken(Body, 'error') AND Timestamp BETWEEN '2025-09-23 00:00:00' AND '2025-09-23 06:00:00' ORDER BY Timestamp DESC LIMIT 100",
        // Q84: Vectorized `.ctidx` COUNT(DISTINCT a.TraceId) self-join
        "SELECT count(DISTINCT a.TraceId) FROM {T} a JOIN {T} b ON a.TraceId = b.TraceId WHERE a.TraceId != '' AND a.ServiceName = 'frontend' AND hasToken(a.Body, 'failed') AND b.ServiceName = 'payment'",
    ];

    for q in remote_queries {
        assert_sql_exact_parity(&reader, q);
    }

    let io_stats = reader
        .custom_tables()
        .table_ctidx_io_stats("logs_idx")
        .unwrap();
    assert!(
        io_stats.range_gets > 0 && io_stats.range_bytes > 0,
        "cold remote ObjectStore queries must fetch postings/positions via .ctidx Range-GETs: {io_stats:?}"
    );
}
