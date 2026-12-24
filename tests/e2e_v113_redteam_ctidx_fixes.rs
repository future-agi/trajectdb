//! Comprehensive Red-Team P0 / P1 / P2 regression tests for `.ctidx` (`CTIX1`/`CTIE`),
//! temporal zone maps, BM25 exact scoring, `COL_ENC_MAP_SHREDDED` hardening, DDL lifecycle,
//! and sparse per-tile remote `ObjectStore` Range-GETs.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use trajectdb::codec::bp128::encode_bp128_u64;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{KeyRing, derive_key_from_secret};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::Result;
use trajectdb::storage::custom_tables::{
    CtColPred, CtTextPred, CustomColDef, CustomColType, CustomIndexDef, CustomRow,
    CustomTableEngine, CustomTableSchema, CustomTableStore, WRITE_SEQ_COL_ID,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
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
            "trajectdb_e2e_v113_redteam_{tag}_{}_{nanos}_{seq}",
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

fn open_db(dir: &Path) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.enable_query_cache = false;
    TrajectDb::open(cfg).unwrap()
}

fn list_ctidx_files(table_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(table_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.ends_with(".ctidx"))
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

// =============================================================================
// 1. P0-1: Exact `doc_len` BM25 Top-K ordering for long documents (dl = 260, 300, 490)
// =============================================================================

#[test]
fn test_p0_1_bm25_exact_doc_len_above_250() {
    let tmp = TempDirGuard::new("p0_1_bm25_dl");
    let db = open_db(tmp.path());

    db.query(
        "CREATE TABLE docs_dl (
            id Int64,
            Body String,
            INDEX idx_body(Body) TYPE text(tokenizer = 'splitByNonAlpha')
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();

    let make_doc = |total_len: usize| -> String {
        let mut s = String::from("needle");
        for i in 1..total_len {
            s.push_str(&format!(" filler{}", i % 29));
        }
        s
    };

    let rows: Vec<CustomRow> = [(1i64, 490usize), (2, 260), (3, 300), (4, 10)]
        .into_iter()
        .map(|(id, dl)| {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert(
                "Body".into(),
                JsonValue::String(if id == 4 {
                    "unrelated filler words only".to_string()
                } else {
                    make_doc(dl)
                }),
            );
            r
        })
        .collect();
    db.custom_tables().insert_rows("docs_dl", rows).unwrap();
    db.custom_tables().flush_table("docs_dl").unwrap();
    assert_eq!(
        db.custom_tables()
            .table_text_indexed_segments("docs_dl")
            .unwrap(),
        1
    );

    let res = db
        .query(
            "SELECT id, BM25_SCORE(Body, 'needle') AS sc \
             FROM docs_dl \
             WHERE hasToken(Body, 'needle') \
             ORDER BY BM25_SCORE(Body, 'needle') DESC \
             LIMIT 3",
        )
        .unwrap();
    assert_eq!(res.rows.len(), 3);
    // Exact ordering must be shorter doc first: id=2 (dl=260), id=3 (dl=300), id=1 (dl=490)!
    let ids: Vec<i64> = res.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert_eq!(ids, vec![2, 3, 1], "BM25 order mismatch: {:?}", res.rows);
    let scores: Vec<f64> = res.rows.iter().map(|r| r[1].as_f64().unwrap()).collect();
    assert!(
        scores[0] > scores[1] && scores[1] > scores[2] && scores[2] > 0.0,
        "projected BM25_SCORE values must be strictly decreasing for dl=260,300,490: {scores:?}"
    );
}

// =============================================================================
// 2. P0-2: Case-sensitive anchored prefix regex `match(x, '^ERROR.*$')` returns 0
// =============================================================================

#[test]
fn test_p0_2_uppercase_anchored_prefix_regex_returns_zero() {
    let tmp = TempDirGuard::new("p0_2_regex_case");
    let db = open_db(tmp.path());

    db.query(
        "CREATE TABLE rx_logs (
            id Int64,
            Body String,
            INDEX idx_body(Body) TYPE text(tokenizer = 'splitByNonAlpha')
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();

    let mut flushed = Vec::new();
    for (id, body) in [
        (1, "ERROR timeout on checkout"),
        (2, "error500 downstream failure"),
        (3, "Error handling complete"),
    ] {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert("Body".into(), JsonValue::String(body.into()));
        flushed.push(r);
    }
    db.custom_tables().insert_rows("rx_logs", flushed).unwrap();
    db.custom_tables().flush_table("rx_logs").unwrap();

    // Also add an un-flushed memtable row to test scalar fast path parity!
    let mut mr = BTreeMap::new();
    mr.insert("id".into(), JsonValue::Int(4));
    mr.insert("Body".into(), JsonValue::String("ERROR in memtable".into()));
    db.custom_tables().insert_rows("rx_logs", vec![mr]).unwrap();

    let upper_cnt = db
        .query(
            "SELECT count() FROM rx_logs \
             WHERE arrayExists(x -> match(x, '^ERROR.*$'), tokens(lower(Body), 'splitByNonAlpha'))",
        )
        .unwrap();
    assert_eq!(
        upper_cnt.rows[0][0].as_i64(),
        Some(0),
        "case-sensitive ^ERROR.*$ must NEVER match lowercased tokens"
    );

    let lower_cnt = db
        .query(
            "SELECT count() FROM rx_logs \
             WHERE arrayExists(x -> match(x, '^error.*$'), tokens(lower(Body), 'splitByNonAlpha'))",
        )
        .unwrap();
    assert_eq!(lower_cnt.rows[0][0].as_i64(), Some(4));
}

// =============================================================================
// 3. P0-3: Chronological vs lexicographic temporal zone maps (mixed `' '`/'T' & `+05:00`/`-05:00`)
// =============================================================================

#[test]
fn test_p0_3_temporal_mixed_formats_and_tz_offsets_sound() {
    let tmp = TempDirGuard::new("p0_3_temporal_zm");
    let db = open_db(tmp.path());

    db.query(
        "CREATE TABLE tz_events (
            id Int64,
            Timestamp DateTime64(9),
            Body String,
            INDEX idx_body(Body) TYPE text(tokenizer = 'splitByNonAlpha')
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();

    // Segment 1: mixed `+05:00` (earlier UTC, larger lex!) and `-05:00` (later UTC, smaller lex!)
    let seg1 = vec![
        // 2025-09-22 20:00:00 UTC (earliest chronologically!)
        (1i64, "2025-09-23T01:00:00+05:00", "event alpha"),
        // 2025-09-23 04:00:00 UTC (latest chronologically!)
        (2, "2025-09-22T23:00:00-05:00", "event beta"),
    ];
    let to_rows = |items: &[(i64, &str, &str)]| -> Vec<CustomRow> {
        items
            .iter()
            .map(|&(id, ts, body)| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("Timestamp".into(), JsonValue::String(ts.into()));
                r.insert("Body".into(), JsonValue::String(body.into()));
                r
            })
            .collect()
    };
    db.custom_tables()
        .insert_rows("tz_events", to_rows(&seg1))
        .unwrap();
    db.custom_tables().flush_table("tz_events").unwrap();

    // Segment 2: space-separated UTC timestamp in the middle (2025-09-23 00:00:00 UTC)
    let seg2 = vec![(3i64, "2025-09-23 00:00:00", "event gamma")];
    db.custom_tables()
        .insert_rows("tz_events", to_rows(&seg2))
        .unwrap();
    db.custom_tables().flush_table("tz_events").unwrap();

    // Query strictly before 2025-09-22 21:00:00 UTC -> MUST return id=1!
    let r_early = db
        .query(
            "SELECT id FROM tz_events WHERE Timestamp < '2025-09-22 21:00:00' ORDER BY id",
        )
        .unwrap();
    assert_eq!(
        r_early
            .rows
            .iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect::<Vec<_>>(),
        vec![1]
    );

    // Query strictly after 2025-09-23 02:00:00 UTC -> MUST return id=2!
    let r_late = db
        .query(
            "SELECT id FROM tz_events WHERE Timestamp > '2025-09-23 02:00:00' ORDER BY id",
        )
        .unwrap();
    assert_eq!(
        r_late
            .rows
            .iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect::<Vec<_>>(),
        vec![2]
    );

    // Query middle window -> MUST return ONLY id=3 (and NOT drop id=3 or falsely include id=1/2)!
    let r_mid = db
        .query(
            "SELECT id FROM tz_events \
             WHERE Timestamp BETWEEN '2025-09-22 23:00:00' AND '2025-09-23 01:00:00' \
             ORDER BY id",
        )
        .unwrap();
    assert_eq!(
        r_mid
            .rows
            .iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect::<Vec<_>>(),
        vec![3]
    );

    // Top-K DESC / ASC must return exact chronological extrema!
    let top_desc = db
        .query("SELECT id FROM tz_events ORDER BY Timestamp DESC LIMIT 1")
        .unwrap();
    assert_eq!(top_desc.rows[0][0].as_i64(), Some(2));
    let top_asc = db
        .query("SELECT id FROM tz_events ORDER BY Timestamp ASC LIMIT 1")
        .unwrap();
    assert_eq!(top_asc.rows[0][0].as_i64(), Some(1));

    // Compact segments and re-verify compaction emits true chronological zone maps!
    db.custom_tables().compact_table("tz_events").unwrap();
    let r_early_after = db
        .query("SELECT id FROM tz_events WHERE Timestamp < '2025-09-22 21:00:00'")
        .unwrap();
    assert_eq!(r_early_after.rows.len(), 1);
    assert_eq!(r_early_after.rows[0][0].as_i64(), Some(1));
    let top_desc_after = db
        .query("SELECT id FROM tz_events ORDER BY Timestamp DESC LIMIT 1")
        .unwrap();
    assert_eq!(top_desc_after.rows[0][0].as_i64(), Some(2));
}

// =============================================================================
// 4. P0-4: `minute_ts_col_id` persisted in `.ctidx` header + cleared on `DROP COLUMN` & reopen
// =============================================================================

#[test]
fn test_p0_4_minute_ts_col_id_survives_drop_column_reopen_and_rename() {
    let tmp = TempDirGuard::new("p0_4_minute_ts_col");

    {
        let db = open_db(tmp.path());
        db.query(
            "CREATE TABLE dual_ts (
                id Int64,
                ts1 DateTime64(9),
                ts2 DateTime64(9),
                Body String,
                INDEX idx_body(Body) TYPE text(tokenizer = 'splitByNonAlpha')
            ) ENGINE = MergeTree ORDER BY (id)",
        )
        .unwrap();

        let rows: Vec<CustomRow> = (1i64..=5)
            .map(|id| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert(
                    "ts1".into(),
                    JsonValue::String("2025-09-23 00:01:15.000000000".into()),
                );
                r.insert(
                    "ts2".into(),
                    JsonValue::String("2025-09-23 05:55:42.000000000".into()),
                );
                r.insert("Body".into(), JsonValue::String("needle alert event".into()));
                r
            })
            .collect();
        db.custom_tables().insert_rows("dual_ts", rows).unwrap();
        db.custom_tables().flush_table("dual_ts").unwrap();

        const TS1_MIN_NS: i64 = 1_758_585_660_000_000_000; // 2025-09-23 00:01:00 UTC
        const TS2_MIN_NS: i64 = 1_758_606_900_000_000_000; // 2025-09-23 05:55:00 UTC

        let r1 = db
            .query(
                "SELECT toStartOfMinute(ts1), count() FROM dual_ts \
                 WHERE hasToken(Body, 'needle') GROUP BY toStartOfMinute(ts1)",
            )
            .unwrap();
        assert_eq!(r1.rows.len(), 1);
        assert_eq!(r1.rows[0][0].as_i64(), Some(TS1_MIN_NS));
        assert_eq!(r1.rows[0][1].as_i64(), Some(5));

        let r2 = db
            .query(
                "SELECT toStartOfMinute(ts2), count() FROM dual_ts \
                 WHERE hasToken(Body, 'needle') GROUP BY toStartOfMinute(ts2)",
            )
            .unwrap();
        assert_eq!(r2.rows.len(), 1);
        assert_eq!(r2.rows[0][0].as_i64(), Some(TS2_MIN_NS));
        assert_eq!(r2.rows[0][1].as_i64(), Some(5));

        // DROP COLUMN ts1: in-memory minute_ts_col_id must be invalidated immediately!
        db.query("ALTER TABLE dual_ts DROP COLUMN ts1").unwrap();

        let r2_after_drop = db
            .query(
                "SELECT toStartOfMinute(ts2), count() FROM dual_ts \
                 WHERE hasToken(Body, 'needle') GROUP BY toStartOfMinute(ts2)",
            )
            .unwrap();
        assert_eq!(r2_after_drop.rows.len(), 1);
        assert_eq!(
            r2_after_drop.rows[0][0].as_i64(),
            Some(TS2_MIN_NS),
            "must NOT return dropped ts1 minute bucket for ts2"
        );
        assert_eq!(r2_after_drop.rows[0][1].as_i64(), Some(5));
    }

    // Reopen from disk and RENAME TABLE: persisted `minute_ts_col_id` in `.ctidx` header still
    // points to dropped `ts1`, so reopen MUST NOT mis-attribute `ts1`'s minute runs to `ts2`!
    {
        const TS2_MIN_NS: i64 = 1_758_606_900_000_000_000; // 2025-09-23 05:55:00 UTC
        let db = open_db(tmp.path());
        let r2_reopen = db
            .query(
                "SELECT toStartOfMinute(ts2), count() FROM dual_ts \
                 WHERE hasToken(Body, 'needle') GROUP BY toStartOfMinute(ts2)",
            )
            .unwrap();
        assert_eq!(r2_reopen.rows.len(), 1);
        assert_eq!(
            r2_reopen.rows[0][0].as_i64(),
            Some(TS2_MIN_NS),
            "reopen must NOT re-infer ts2 as minute_ts_col_id"
        );
        assert_eq!(r2_reopen.rows[0][1].as_i64(), Some(5));

        db.query("RENAME TABLE dual_ts TO dual_ts_renamed")
            .unwrap();
        let r2_renamed = db
            .query(
                "SELECT toStartOfMinute(ts2), count() FROM dual_ts_renamed \
                 WHERE hasToken(Body, 'needle') GROUP BY toStartOfMinute(ts2)",
            )
            .unwrap();
        assert_eq!(r2_renamed.rows.len(), 1);
        assert_eq!(r2_renamed.rows[0][0].as_i64(), Some(TS2_MIN_NS));
        assert_eq!(r2_renamed.rows[0][1].as_i64(), Some(5));
    }
}

// =============================================================================
// 5. P0-5: Unicode `"café"` / `"Kelvin"` BM25 fuzzy & term parity (flushed + memtable)
// =============================================================================

#[test]
fn test_p0_5_unicode_cafe_and_kelvin_parity() {
    let tmp = TempDirGuard::new("p0_5_unicode_bm25");
    let db = open_db(tmp.path());

    db.query(
        "CREATE TABLE uni_idx (
            id Int64,
            Body String,
            INDEX idx_body(Body) TYPE text(tokenizer = 'splitByNonAlpha')
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();
    db.query(
        "CREATE TABLE uni_plain (
            id Int64,
            Body String
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();

    let make_rows = |items: &[(i64, &str)]| -> Vec<CustomRow> {
        items
            .iter()
            .map(|&(id, body)| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("Body".into(), JsonValue::String(body.into()));
                r
            })
            .collect()
    };

    let seg_rows = make_rows(&[
        (1, "\u{212A}elvin scale measurement"),
        (2, "kelvin temperature reading"),
        (3, "café espresso roast"),
        (4, "cafe latte drink"),
    ]);
    let mem_rows = make_rows(&[
        (5, "\u{212A}elvin sensor in memtable"),
        (6, "café mocha in memtable"),
    ]);

    for t in ["uni_idx", "uni_plain"] {
        db.custom_tables().insert_rows(t, seg_rows.clone()).unwrap();
        db.custom_tables().flush_table(t).unwrap();
        db.custom_tables().insert_rows(t, mem_rows.clone()).unwrap();
    }

    for q in [
        "SELECT count() FROM {T} WHERE hasAllTokens(Body, ['\u{212A}elvin'])",
        "SELECT count() FROM {T} WHERE hasAllTokens(Body, ['kelvin'])",
        "SELECT count() FROM {T} WHERE hasToken(Body, '\u{212A}elvin')",
        "SELECT count() FROM {T} WHERE hasToken(Body, 'kelvin')",
        "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, '\u{212A}elvin')",
        "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, 'kelvin')",
        "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, 'caf')",
        "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, 'café')",
        "SELECT id, BM25_SCORE(Body, '\u{212A}elvin') AS sc FROM {T} ORDER BY sc DESC, id ASC LIMIT 5",
        "SELECT id, BM25_SCORE(Body, '\u{212A}elvin~1') AS sc FROM {T} ORDER BY sc DESC, id ASC LIMIT 5",
        "SELECT id, BM25_SCORE(Body, 'café~1') AS sc FROM {T} ORDER BY sc DESC, id ASC LIMIT 5",
    ] {
        let r_idx = db.query(&q.replace("{T}", "uni_idx")).unwrap();
        let r_plain = db.query(&q.replace("{T}", "uni_plain")).unwrap();
        assert_eq!(r_idx.rows.len(), r_plain.rows.len(), "row count mismatch for {q}");
        for (ri, rp) in r_idx.rows.iter().zip(r_plain.rows.iter()) {
            assert_eq!(ri[0], rp[0], "id/count mismatch for {q}: idx={ri:?} plain={rp:?}");
            if let (Some(a), Some(b)) = (ri.get(1).and_then(JsonValue::as_f64), rp.get(1).and_then(JsonValue::as_f64)) {
                assert!(
                    (a - b).abs() < 1e-9,
                    "BM25 score mismatch for {q}: idx={a} plain={b}"
                );
            }
        }
    }

    // Verify Unicode-folded `matchPhrase` matches all 3 rows (ids 1, 2, 5: flushed `Kelvin`,
    // flushed `kelvin`, memtable `Kelvin`), while ClickHouse `hasToken` / `hasAllTokens` /
    // `hasTokenCaseInsensitive` / `hasAllTokensCaseInsensitive` treat non-ASCII bytes as token
    // bytes and fold ASCII only!
    let k_cnt = db
        .query("SELECT count() FROM uni_idx WHERE matchPhrase(Body, '\u{212A}elvin')")
        .unwrap();
    assert_eq!(k_cnt.rows[0][0].as_i64(), Some(3));
    assert_eq!(
        db.query("SELECT count() FROM uni_idx WHERE hasAllTokens(Body, ['\u{212A}elvin'])")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    assert_eq!(
        db.query("SELECT count() FROM uni_idx WHERE hasAllTokensCaseInsensitive(Body, ['\u{212A}elvin'])")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    assert_eq!(
        db.query("SELECT count() FROM uni_idx WHERE hasToken(Body, '\u{212A}elvin')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    assert_eq!(
        db.query("SELECT count() FROM uni_idx WHERE hasTokenCaseInsensitive(Body, '\u{212A}elvin')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    assert_eq!(
        db.query("SELECT count() FROM uni_idx WHERE hasTokenCaseInsensitive(Body, 'kelvin')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT count() FROM uni_idx WHERE hasTokenCaseInsensitive(Body, 'caf')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0)
    );
    assert_eq!(
        db.query("SELECT count() FROM uni_idx WHERE hasTokenCaseInsensitive(Body, 'café')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
}

// =============================================================================
// 6. P0-6: 3 crafted `COL_ENC_MAP_SHREDDED` corrupt payloads return Err without OOM/panic
// =============================================================================

#[allow(clippy::too_many_arguments)]
fn append_ctseg_dir_entry(
    dir: &mut Vec<u8>,
    col_id: u32,
    col_name: &str,
    type_str: &str,
    non_null_count: u32,
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
    block_crc32c: u32,
) {
    dir.extend_from_slice(&col_id.to_le_bytes());
    dir.extend_from_slice(&(col_name.len() as u16).to_le_bytes());
    dir.extend_from_slice(col_name.as_bytes());
    dir.extend_from_slice(&(type_str.len() as u16).to_le_bytes());
    dir.extend_from_slice(type_str.as_bytes());
    dir.extend_from_slice(&non_null_count.to_le_bytes());
    dir.extend_from_slice(&offset.to_le_bytes());
    dir.extend_from_slice(&compressed_len.to_le_bytes());
    dir.extend_from_slice(&uncompressed_len.to_le_bytes());
    dir.extend_from_slice(&block_crc32c.to_le_bytes());
    dir.push(0u8); // ZoneMapRange::None
}

fn build_synthetic_ctseg_v2_with_map_block(
    seg_id: u64,
    row_count: u64,
    map_raw_block: &[u8],
) -> Vec<u8> {
    let mut seq_raw = Vec::with_capacity(1 + row_count as usize * 8);
    seq_raw.push(4u8); // COL_ENC_U64_SEQ
    for i in 0..row_count {
        seq_raw.extend_from_slice(&(i + 1).to_le_bytes());
    }
    let mut seq_comp = Vec::with_capacity(1 + seq_raw.len());
    seq_comp.push(2u8); // CTSEG_CODEC_RAW
    seq_comp.extend_from_slice(&seq_raw);

    let bm_len = (row_count as usize).div_ceil(8);
    let mut id_raw = Vec::with_capacity(1 + bm_len + row_count as usize * 8);
    id_raw.push(0u8); // COL_ENC_INT64
    id_raw.resize(1 + bm_len, 0u8);
    for i in 0..row_count {
        id_raw.extend_from_slice(&(i as i64).to_le_bytes());
    }
    let mut id_comp = Vec::with_capacity(1 + id_raw.len());
    id_comp.push(2u8);
    id_comp.extend_from_slice(&id_raw);

    let mut map_comp = Vec::with_capacity(1 + map_raw_block.len());
    map_comp.push(2u8); // CTSEG_CODEC_RAW
    map_comp.extend_from_slice(map_raw_block);

    let build_dir = |off_seq: u64, off_id: u64, off_map: u64| -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&3u32.to_le_bytes());
        append_ctseg_dir_entry(
            &mut d,
            WRITE_SEQ_COL_ID,
            "__write_seq",
            "UInt64",
            row_count as u32,
            off_seq,
            seq_comp.len() as u32,
            seq_raw.len() as u32,
            crc32c(&seq_comp),
        );
        append_ctseg_dir_entry(
            &mut d,
            1,
            "id",
            "Int64",
            row_count as u32,
            off_id,
            id_comp.len() as u32,
            id_raw.len() as u32,
            crc32c(&id_comp),
        );
        append_ctseg_dir_entry(
            &mut d,
            2,
            "attrs",
            "Map(String, String)",
            row_count as u32,
            off_map,
            map_comp.len() as u32,
            map_raw_block.len() as u32,
            crc32c(&map_comp),
        );
        d
    };
    let dir_len = build_dir(0, 0, 0).len();
    let off_seq = (64 + dir_len) as u64;
    let off_id = off_seq + seq_comp.len() as u64;
    let off_map = off_id + id_comp.len() as u64;
    let dir_bytes = build_dir(off_seq, off_id, off_map);

    let mut hdr = Vec::with_capacity(60);
    hdr.extend_from_slice(b"CTSG");
    hdr.extend_from_slice(&2u32.to_le_bytes());
    hdr.extend_from_slice(&seg_id.to_le_bytes());
    hdr.extend_from_slice(&row_count.to_le_bytes());
    hdr.extend_from_slice(&1u64.to_le_bytes());
    hdr.extend_from_slice(&1u64.to_le_bytes());
    hdr.extend_from_slice(&row_count.to_le_bytes());
    hdr.extend_from_slice(&(row_count + 1).to_le_bytes());
    hdr.extend_from_slice(&(dir_len as u32).to_le_bytes());

    let mut crc_in = Vec::with_capacity(60 + dir_len);
    crc_in.extend_from_slice(&hdr);
    crc_in.extend_from_slice(&dir_bytes);
    let dir_crc = crc32c(&crc_in);

    let mut file = Vec::new();
    file.extend_from_slice(&hdr);
    file.extend_from_slice(&dir_crc.to_le_bytes());
    file.extend_from_slice(&dir_bytes);
    file.extend_from_slice(&seq_comp);
    file.extend_from_slice(&id_comp);
    file.extend_from_slice(&map_comp);
    let file_crc = crc32c(&file);
    file.extend_from_slice(&file_crc.to_le_bytes());
    file.extend_from_slice(b"CTSG");
    file
}

fn run_crafted_map_shredded_case(tag: &str, rows: u64, map_raw_block: &[u8]) {
    let tmp = TempDirGuard::new(tag);
    {
        let store = CustomTableStore::open(tmp.path()).unwrap();
        store
            .create_table(
                CustomTableSchema::new(
                    "m",
                    vec![
                        CustomColDef::new("id", CustomColType::Int64),
                        CustomColDef::new(
                            "attrs",
                            CustomColType::Map(
                                Box::new(CustomColType::String),
                                Box::new(CustomColType::String),
                            ),
                        ),
                    ],
                    CustomTableEngine::MergeTree,
                    vec!["id".into()],
                ),
                false,
            )
            .unwrap();
        let mut init_rows = Vec::new();
        for i in 0..rows {
            let mut r = CustomRow::new();
            r.insert("id".into(), JsonValue::Int(i as i64));
            r.insert("attrs".into(), JsonValue::Object(BTreeMap::new()));
            init_rows.push(r);
        }
        store.insert_rows("m", init_rows).unwrap();
        store.flush_table("m").unwrap();
    }
    let seg_path = tmp.path().join("custom_tables/m/seg_000001.ctseg");
    assert!(seg_path.exists());
    let crafted = build_synthetic_ctseg_v2_with_map_block(1, rows, map_raw_block);
    fs::write(&seg_path, crafted).unwrap();

    let store = CustomTableStore::open(tmp.path()).unwrap();
    let res = store.scan_rows("m", false);
    assert!(
        res.is_err(),
        "{tag}: crafted COL_ENC_MAP_SHREDDED payload must return Err(Corruption), got Ok"
    );
}

#[test]
fn test_p0_6_map_shredded_corrupt_payloads_rejected_without_oom_or_panic() {
    // Craft 1: Huge `dict_count = u32::MAX` (previously triggered multi-GiB `Vec::with_capacity` OOM!)
    {
        let dict_raw = vec![0u8; 4];
        let dict_comp = zstd::bulk::compress(&dict_raw, 1).unwrap();
        let tile_comp = zstd::bulk::compress(&[0u8], 1).unwrap();
        let mut block = Vec::new();
        block.push(14u8); // COL_ENC_MAP_SHREDDED
        block.push(0x06u8); // all_values_str | v2_tiles
        block.extend_from_slice(&4u32.to_le_bytes()); // tile_rows
        block.extend_from_slice(&1u32.to_le_bytes()); // num_tiles
        block.extend_from_slice(&u32::MAX.to_le_bytes()); // crafted dict_count!
        block.extend_from_slice(&(dict_comp.len() as u32).to_le_bytes());
        block.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
        block.extend_from_slice(&(tile_comp.len() as u32).to_le_bytes());
        block.extend_from_slice(&1u32.to_le_bytes());
        block.extend_from_slice(&dict_comp);
        block.extend_from_slice(&tile_comp);
        run_crafted_map_shredded_case("p0_6_dict_oom", 4, &block);
    }

    // Craft 2: `tile_mode == 0` counts sum wrapping `usize::MAX` (`expected_entries` overflow!)
    {
        let mut dict_raw = Vec::new();
        dict_raw.extend_from_slice(&1u32.to_le_bytes());
        dict_raw.push(b'k');
        let dict_comp = zstd::bulk::compress(&dict_raw, 1).unwrap();

        let counts_bp = encode_bp128_u64(&[u64::MAX, 1, 0, 0]);
        let kids_bp = encode_bp128_u64(&[]);
        let mut tile_raw = Vec::new();
        tile_raw.push(0u8); // tile_mode = 0
        tile_raw.extend_from_slice(&(counts_bp.len() as u32).to_le_bytes());
        tile_raw.extend_from_slice(&counts_bp);
        tile_raw.extend_from_slice(&(kids_bp.len() as u32).to_le_bytes());
        tile_raw.extend_from_slice(&kids_bp);
        let tile_comp = zstd::bulk::compress(&tile_raw, 1).unwrap();

        let mut block = Vec::new();
        block.push(14u8);
        block.push(0x06u8);
        block.extend_from_slice(&4u32.to_le_bytes());
        block.extend_from_slice(&1u32.to_le_bytes());
        block.extend_from_slice(&1u32.to_le_bytes()); // dict_count = 1
        block.extend_from_slice(&(dict_comp.len() as u32).to_le_bytes());
        block.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
        block.extend_from_slice(&(tile_comp.len() as u32).to_le_bytes());
        block.extend_from_slice(&(tile_raw.len() as u32).to_le_bytes());
        block.extend_from_slice(&dict_comp);
        block.extend_from_slice(&tile_comp);
        run_crafted_map_shredded_case("p0_6_counts_overflow", 4, &block);
    }

    // Craft 3: `tile_mode == 1` (`KeySets`) duplicate `kid` within a single keyset + truncated `val_mode == 0`
    {
        let mut dict_raw = Vec::new();
        dict_raw.extend_from_slice(&1u32.to_le_bytes());
        dict_raw.push(b'k');
        let dict_comp = zstd::bulk::compress(&dict_raw, 1).unwrap();

        let ks_bp = encode_bp128_u64(&[0, 0, 0, 0]);
        let mut tile_raw = Vec::new();
        tile_raw.push(1u8); // tile_mode = 1 (KeySets)
        tile_raw.extend_from_slice(&1u32.to_le_bytes()); // num_keysets = 1
        tile_raw.extend_from_slice(&2u32.to_le_bytes()); // klen = 2 (exceeds dict_len=1 & dup kid 0!)
        tile_raw.extend_from_slice(&0u32.to_le_bytes()); // kid 0
        tile_raw.extend_from_slice(&0u32.to_le_bytes()); // duplicate kid 0!
        tile_raw.extend_from_slice(&(ks_bp.len() as u32).to_le_bytes());
        tile_raw.extend_from_slice(&ks_bp);
        tile_raw.push(0u8); // val_mode = 0 with 0 remaining bytes!
        let tile_comp = zstd::bulk::compress(&tile_raw, 1).unwrap();

        let mut block = Vec::new();
        block.push(14u8);
        block.push(0x06u8);
        block.extend_from_slice(&4u32.to_le_bytes());
        block.extend_from_slice(&1u32.to_le_bytes());
        block.extend_from_slice(&1u32.to_le_bytes());
        block.extend_from_slice(&(dict_comp.len() as u32).to_le_bytes());
        block.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
        block.extend_from_slice(&(tile_comp.len() as u32).to_le_bytes());
        block.extend_from_slice(&(tile_raw.len() as u32).to_le_bytes());
        block.extend_from_slice(&dict_comp);
        block.extend_from_slice(&tile_comp);
        run_crafted_map_shredded_case("p0_6_keyset_dup_and_oom", 4, &block);
    }
}

// =============================================================================
// 7. P0-8: 2nd `BM25_SCORE` in `SELECT` + `NOT arrayExists` on `Nullable(String)` with NULLs
// =============================================================================

#[test]
fn test_p0_8_second_bm25_in_select_and_not_array_exists_nullable_parity() {
    let tmp = TempDirGuard::new("p0_8_bm25_and_null");
    let db = open_db(tmp.path());

    db.query(
        "CREATE TABLE logs_p08_idx (
            id Int64,
            Body Nullable(String),
            INDEX idx_body(Body) TYPE text(tokenizer = 'splitByNonAlpha')
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();
    db.query(
        "CREATE TABLE logs_p08_plain (
            id Int64,
            Body Nullable(String)
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();

    let rows: Vec<CustomRow> = [
        (1i64, Some("error timeout retry failed")),
        (2, Some("error connection refused")),
        (3, Some("timeout waiting for backend")),
        (4, Some("healthy status ok")),
        (5, None),
        (6, None),
    ]
    .into_iter()
    .map(|(id, body)| {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert(
            "Body".into(),
            body.map_or(JsonValue::Null, |s| JsonValue::String(s.into())),
        );
        r
    })
    .collect();

    for t in ["logs_p08_idx", "logs_p08_plain"] {
        db.custom_tables().insert_rows(t, rows.clone()).unwrap();
        db.custom_tables().flush_table(t).unwrap();
    }

    // Part A: 2 distinct BM25_SCORE calls in SELECT with ORDER BY first BM25_SCORE DESC LIMIT 3!
    let q_bm25 = "SELECT id, BM25_SCORE(Body, 'error') AS s1, BM25_SCORE(Body, 'timeout') AS s2 \
                  FROM {T} \
                  ORDER BY BM25_SCORE(Body, 'error') DESC \
                  LIMIT 3";
    let r_idx = db
        .query(&q_bm25.replace("{T}", "logs_p08_idx"))
        .unwrap();
    let r_plain = db
        .query(&q_bm25.replace("{T}", "logs_p08_plain"))
        .unwrap();
    assert_eq!(r_idx.rows.len(), r_plain.rows.len());
    for (ri, rp) in r_idx.rows.iter().zip(r_plain.rows.iter()) {
        assert_eq!(ri[0], rp[0]);
        assert!((ri[1].as_f64().unwrap() - rp[1].as_f64().unwrap()).abs() < 1e-9);
        assert!(
            (ri[2].as_f64().unwrap() - rp[2].as_f64().unwrap()).abs() < 1e-9,
            "2nd BM25_SCORE in SELECT mismatch: idx={ri:?} plain={rp:?}"
        );
    }
    // Row id=1 has both 'error' and 'timeout', so s2 must be strictly > 0!
    let row1 = r_idx
        .rows
        .iter()
        .find(|r| r[0].as_i64() == Some(1))
        .expect("id=1 must be in top 3");
    assert!(row1[2].as_f64().unwrap() > 0.0);

    // Part B: `NOT arrayExists(..., tokens(lower(Body)))` on `Nullable(String)` with NULL rows!
    let q_not = "SELECT count() FROM {T} \
                 WHERE NOT arrayExists(x -> startsWith(x, 'err'), tokens(lower(Body), 'splitByNonAlpha'))";
    let n_idx = db
        .query(&q_not.replace("{T}", "logs_p08_idx"))
        .unwrap();
    let n_plain = db
        .query(&q_not.replace("{T}", "logs_p08_plain"))
        .unwrap();
    assert_eq!(
        n_idx.rows[0][0], n_plain.rows[0][0],
        "NOT arrayExists on Nullable(String) must match scalar path (including NULLs)"
    );
    // Rows 3, 4, 5 (NULL), 6 (NULL) => 4 rows!
    assert_eq!(n_idx.rows[0][0].as_i64(), Some(4));
}

// =============================================================================
// 8. P0-10: `CTIE` cross-table sidecar swap rejected under Whole-DB TDE
// =============================================================================

#[test]
fn test_p0_10_ctie_cross_table_sidecar_swap_rejected_under_tde() {
    let tmp = TempDirGuard::new("p0_10_ctie_swap");
    let kr = KeyRing::new(1, derive_key_from_secret("p0-10-cross-table-tde-secret"));

    let make_schema = |name: &str| {
        CustomTableSchema::new(
            name,
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("Body", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        )
        .with_indexes(vec![CustomIndexDef::new(
            "idx_body",
            "Body",
            "text(tokenizer = 'splitByNonAlpha')",
            1,
        )])
    };

    {
        let store = CustomTableStore::open_with_keyring(tmp.path(), Some(kr.clone())).unwrap();
        store.create_table(make_schema("table_a"), false).unwrap();
        store.create_table(make_schema("table_b"), false).unwrap();

        let make_row = |id: i64, body: &str| {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("Body".into(), JsonValue::String(body.into()));
            r
        };
        store
            .insert_rows("table_a", vec![make_row(1, "secret alpha from table a")])
            .unwrap();
        store
            .insert_rows("table_b", vec![make_row(1, "secret beta from table b")])
            .unwrap();
        store.flush_table("table_a").unwrap();
        store.flush_table("table_b").unwrap();

        let dir_a = tmp.path().join("custom_tables/table_a");
        let dir_b = tmp.path().join("custom_tables/table_b");
        let idx_a = list_ctidx_files(&dir_a);
        let idx_b = list_ctidx_files(&dir_b);
        assert_eq!(idx_a.len(), 1);
        assert_eq!(idx_b.len(), 1);

        // Swap table_b's validly encrypted `.ctidx` sidecar into table_a!
        // Both have identical `seg_id=1`, `col_id=2`, `row_count=1`, and the SAME KMS key!
        // Only the scoped `table_uuid` AAD distinguishes them!
        fs::copy(&idx_b[0], &idx_a[0]).unwrap();

        // Live `CHECK TABLE` must reject the swapped sidecar!
        let report = store.check_table("table_a").unwrap();
        assert!(
            report.iter().any(|p| !p.passed),
            "check_table must reject cross-table swapped CTIE sidecar: {report:?}"
        );
    }

    // Reopening the store under Whole-DB TDE must ALSO reject the cross-table swapped sidecar!
    let reopen = CustomTableStore::open_with_keyring(tmp.path(), Some(kr));
    assert!(
        reopen.is_err(),
        "open_with_keyring must reject cross-table swapped CTIE sidecar!"
    );
}

// =============================================================================
// 9. P1-2: Malformed timestamp after valid cached prefix returns NULL + pre-1970 support
// =============================================================================

#[test]
fn test_p1_2_malformed_timestamp_after_valid_prefix_and_pre_1970() {
    let tmp = TempDirGuard::new("p1_2_ts_cache");
    let db = open_db(tmp.path());

    db.query(
        "CREATE TABLE ts_check (
            id Int64,
            ts String
        ) ENGINE = MergeTree ORDER BY (id)",
    )
    .unwrap();

    let rows: Vec<CustomRow> = [
        (1i64, "2026-01-01 12:34:00Z"),
        (2, "2026-01-01 12:34:99Z"), // invalid seconds sharing same 16-byte prefix!
        (3, "1969-12-31 23:59:30Z"), // pre-1970 UTC timestamp!
    ]
    .into_iter()
    .map(|(id, ts)| {
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert("ts".into(), JsonValue::String(ts.into()));
        r
    })
    .collect();
    db.custom_tables().insert_rows("ts_check", rows).unwrap();
    db.custom_tables().flush_table("ts_check").unwrap();

    const VALID_MIN_NS: i64 = 1_767_270_840_000_000_000; // 2026-01-01 12:34:00 UTC
    const PRE1970_MIN_NS: i64 = -60_000_000_000; // 1969-12-31 23:59:00 UTC

    // Per-row projection check
    let proj = db
        .query("SELECT id, toStartOfMinute(ts) FROM ts_check ORDER BY id")
        .unwrap();
    assert_eq!(proj.rows.len(), 3);
    assert_eq!(proj.rows[0][1].as_i64(), Some(VALID_MIN_NS));
    assert_eq!(
        proj.rows[1][1],
        JsonValue::Null,
        "malformed 12:34:99Z must return NULL, got {:?}",
        proj.rows[1][1]
    );
    assert_eq!(proj.rows[2][1].as_i64(), Some(PRE1970_MIN_NS));

    // Columnar `GROUP BY toStartOfMinute(ts)` check (exercises `timestamp_bytes_to_minute_ns` prefix cache!)
    let grp = db
        .query(
            "SELECT toStartOfMinute(ts) AS m, count() FROM ts_check \
             GROUP BY toStartOfMinute(ts) ORDER BY m",
        )
        .unwrap();
    let mut got_map: BTreeMap<Option<i64>, i64> = BTreeMap::new();
    for r in &grp.rows {
        let k = match &r[0] {
            JsonValue::Null => None,
            other => Some(other.as_i64().expect("expected i64 minute_ns")),
        };
        got_map.insert(k, r[1].as_i64().unwrap());
    }
    assert_eq!(
        got_map.get(&Some(VALID_MIN_NS)),
        Some(&1),
        "malformed row must NOT be grouped into 2026-01-01 12:34:00! got={got_map:?}"
    );
    assert_eq!(
        got_map.get(&None),
        Some(&1),
        "malformed row must group under NULL! got={got_map:?}"
    );
    assert_eq!(
        got_map.get(&Some(PRE1970_MIN_NS)),
        Some(&1),
        "pre-1970 row must group under 1969-12-31 23:59:00! got={got_map:?}"
    );
}

// =============================================================================
// 10. P1-3: `rename_column` preserves `.ctidx` across reopen; `modify_column` cleans up old `.ctidx`
// =============================================================================

#[test]
fn test_p1_3_rename_column_preserves_ctidx_and_modify_column_cleans_up() {
    let tmp = TempDirGuard::new("p1_3_ddl_ctidx");

    {
        let db = open_db(tmp.path());
        db.query(
            "CREATE TABLE ddl_logs (
                id Int64,
                Body String,
                INDEX idx_body(lower(Body)) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body))
            ) ENGINE = MergeTree ORDER BY (id)",
        )
        .unwrap();
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(1));
        r.insert("Body".into(), JsonValue::String("critical needle payload".into()));
        db.custom_tables().insert_rows("ddl_logs", vec![r]).unwrap();
        db.custom_tables().flush_table("ddl_logs").unwrap();
        assert_eq!(
            db.custom_tables()
                .table_text_indexed_segments("ddl_logs")
                .unwrap(),
            1
        );

        // Rename `Body` -> `Message`
        db.custom_tables()
            .rename_column("ddl_logs", "Body", "Message", false, None, true, None)
            .unwrap();
        let sch = db.custom_tables().describe_table("ddl_logs").unwrap();
        assert_eq!(sch.indexes[0].expr, "lower(Message)");
        assert!(sch.indexes[0].index_type.contains("lower(Message)"));
        assert_eq!(
            db.custom_tables()
                .table_text_indexed_segments("ddl_logs")
                .unwrap(),
            1
        );
    }

    // Reopen and verify `.ctidx` stays active under the renamed column!
    {
        let db = open_db(tmp.path());
        assert_eq!(
            db.custom_tables()
                .table_text_indexed_segments("ddl_logs")
                .unwrap(),
            1,
            ".ctidx must remain active across reopen after rename_column"
        );
        let cnt = db
            .query("SELECT count() FROM ddl_logs WHERE hasToken(Message, 'needle')")
            .unwrap();
        assert_eq!(cnt.rows[0][0].as_i64(), Some(1));

        // Now modify `Message` from String -> Int64: old `.ctidx` must be removed!
        db.custom_tables()
            .modify_column(
                "ddl_logs",
                "Message",
                CustomColType::Int64,
                None,
                None,
                false,
                None,
                true,
                None,
            )
            .unwrap();
        assert_eq!(
            db.custom_tables()
                .table_text_indexed_segments("ddl_logs")
                .unwrap(),
            0
        );
        let tdir = tmp.path().join("custom_tables/ddl_logs");
        assert!(
            list_ctidx_files(&tdir).is_empty(),
            "modify_column must delete obsolete .ctidx sidecar from disk"
        );
    }
}

// =============================================================================
// 11. P1-4: Orphan `*.ctidx.tmp.*` swept on startup
// =============================================================================

#[test]
fn test_p1_4_orphan_ctidx_tmp_swept_on_startup() {
    let tmp = TempDirGuard::new("p1_4_orphan_tmp");
    {
        let store = CustomTableStore::open(tmp.path()).unwrap();
        store
            .create_table(
                CustomTableSchema::new(
                    "gc_logs",
                    vec![
                        CustomColDef::new("id", CustomColType::Int64),
                        CustomColDef::new("Body", CustomColType::String),
                    ],
                    CustomTableEngine::MergeTree,
                    vec!["id".into()],
                ),
                false,
            )
            .unwrap();
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(1));
        r.insert("Body".into(), JsonValue::String("hello".into()));
        store.insert_rows("gc_logs", vec![r]).unwrap();
        store.flush_table("gc_logs").unwrap();
    }

    let tdir = tmp.path().join("custom_tables/gc_logs");
    let orphan = tdir.join("seg_000001.c2.ctidx.tmp.99999.0");
    fs::write(&orphan, b"partial crash bytes").unwrap();
    assert!(orphan.exists());

    let _reopened = CustomTableStore::open(tmp.path()).unwrap();
    assert!(
        !orphan.exists(),
        "startup load_table_segments must sweep orphan *.ctidx.tmp.* files"
    );
}

// =============================================================================
// 12. P2-2 #2: Remote `ObjectStore` sparse 10-row `Body` read fetches `< 20%` of `Body`'s `compressed_len`
// =============================================================================

struct CountingObjectStore {
    inner: InMemoryObjectStore,
    ctseg_range_bytes: AtomicU64,
    ctseg_range_gets: AtomicU64,
    per_key_bytes: Mutex<BTreeMap<String, u64>>,
}

impl CountingObjectStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            ctseg_range_bytes: AtomicU64::new(0),
            ctseg_range_gets: AtomicU64::new(0),
            per_key_bytes: Mutex::new(BTreeMap::new()),
        }
    }

    fn reset_counts(&self) {
        self.ctseg_range_bytes.store(0, Ordering::SeqCst);
        self.ctseg_range_gets.store(0, Ordering::SeqCst);
        self.per_key_bytes.lock().unwrap().clear();
    }

    fn ctseg_bytes(&self) -> u64 {
        self.ctseg_range_bytes.load(Ordering::SeqCst)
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
        if key.ends_with(".ctseg") {
            self.ctseg_range_bytes
                .fetch_add(out.len() as u64, Ordering::SeqCst);
            self.ctseg_range_gets.fetch_add(1, Ordering::SeqCst);
        }
        Ok(out)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let out = self.inner.get_range(key, start, end_inclusive)?;
        let n = out.len() as u64;
        if key.ends_with(".ctseg") {
            self.ctseg_range_bytes.fetch_add(n, Ordering::SeqCst);
            self.ctseg_range_gets.fetch_add(1, Ordering::SeqCst);
        }
        *self
            .per_key_bytes
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_insert(0) += n;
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

#[test]
fn test_p2_2_remote_sparse_tiled_string_range_gets_under_20pct() {
    let tmp = TempDirGuard::new("p2_2_sparse_s3");
    let store = CustomTableStore::open(tmp.path()).unwrap().with_memtable_max_rows(300_000);
    let schema = CustomTableSchema::new(
        "sparse_s3_logs",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("ServiceName", CustomColType::String),
            CustomColDef::new("Body", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    )
    .with_indexes(vec![CustomIndexDef::new(
        "idx_body",
        "Body",
        "text(tokenizer = 'splitByNonAlpha')",
        1,
    )]);
    store.create_table(schema, false).unwrap();

    // 8 full tiles (`8 * 32_768 = 262_144` rows) with high-entropy per-row Body payloads so
    // Body's `COL_ENC_STRING_TILED_ZSTD`/`ZDF3` compressed block is multi-MiB, while the rare
    // token `"sparse99needle"` appears ONLY in 10 rows inside Tile 0!
    let total_rows = 8usize * 32_768;
    let mut rows = Vec::with_capacity(total_rows);
    let mut rng_state = 0x9E37_79B9_7F4A_7C15u64;
    for i in 0..total_rows {
        rng_state = rng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let h1 = rng_state;
        rng_state = rng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let h2 = rng_state;
        let body = if i < 10 {
            format!("sparse99needle row={i} payload={h1:016x}-{h2:016x} extra_context_alpha")
        } else {
            format!("normal_log row={i} payload={h1:016x}-{h2:016x} extra_context_beta")
        };
        let mut r = BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(i as i64));
        r.insert("ServiceName".into(), JsonValue::String("checkout".into()));
        r.insert("Body".into(), JsonValue::String(body));
        rows.push(r);
    }
    store.insert_rows("sparse_s3_logs", rows).unwrap();
    store.flush_table("sparse_s3_logs").unwrap();

    let obj = Arc::new(CountingObjectStore::new());
    let prefix = "ct_sparse_test";
    store
        .publish_to_object_store(obj.as_ref(), prefix, 1)
        .unwrap();

    // Discover the `.ctseg` object total size on ObjectStore (mostly `Body`'s compressed block).
    let keys = obj.list(prefix).unwrap();
    let ctseg_key = keys
        .iter()
        .find(|k| k.ends_with(".ctseg"))
        .expect("published .ctseg object");
    let ctseg_total_bytes = obj.head_size(ctseg_key).unwrap().unwrap();
    assert!(
        ctseg_total_bytes > 500_000,
        "expected multi-tile .ctseg > 500 KiB, got {ctseg_total_bytes}"
    );

    let obj_dyn: Arc<dyn ObjectStore> = Arc::clone(&obj) as Arc<dyn ObjectStore>;
    let mounted = CustomTableStore::mount_from_object_store(obj_dyn, prefix, None).unwrap();
    obj.reset_counts();

    let preds = vec![CtColPred::Text {
        col: "Body".into(),
        pred: CtTextPred::Term("sparse99needle".into()),
        negated: false,
    }];
    let needed = vec!["Body".to_string()];
    let hits = mounted
        .read_rows_filtered("sparse_s3_logs", &preds, Some(&needed), Some(10))
        .unwrap();
    assert_eq!(hits.len(), 10);
    for (idx, row) in hits.iter().enumerate() {
        let b = row.get("Body").and_then(JsonValue::as_str).unwrap();
        assert!(
            b.starts_with(&format!("sparse99needle row={idx} ")),
            "unexpected materialized row {idx}: {b}"
        );
    }

    let bytes_read = obj.ctseg_bytes();
    let gets = obj.ctseg_range_gets.load(Ordering::SeqCst);
    let tidx_segs = mounted
        .table_text_indexed_segments("sparse_s3_logs")
        .unwrap();
    let pct = (bytes_read as f64) * 100.0 / (ctseg_total_bytes as f64);
    assert!(
        bytes_read * 5 < ctseg_total_bytes,
        "sparse 10-row Body read over 8 tiles must fetch < 20% of .ctseg ({ctseg_total_bytes} B), fetched {bytes_read} B ({pct:.1}%, gets={gets}, tidx_segs={tidx_segs}, keys={:?})",
        *obj.per_key_bytes.lock().unwrap()
    );
}
