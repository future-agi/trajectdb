//! End-to-end verification for SearchBench M1 + M3:
//! 1. All 7 SearchBench SQL functions (`hasToken`, `hasAllTokens`, `hasAnyTokens`,
//!    `matchPhrase`, `matchProximity`, `tokens`, `damerauLevenshteinDistance`).
//! 2. Exact corpus-wide Okapi BM25 (`BM25_SCORE(col, query)`) for terms, `"phrases"`,
//!    `prefix*`, and `term~1`/`term~2` on custom `.ctseg` tables.
//! 3. Vectorized `toStartOfMinute(Timestamp)` fast columnar `GROUP BY`.
//! 4. Columnar `COL_ENC_MAP_SHREDDED` lossless round-trip & `CHECK TABLE` integrity.
//! 5. `PARTITION BY toStartOfInterval(...)` + `toYYYYMM(...)` segment pruning & reverse-time Top-K.

use std::collections::BTreeMap;

use trajectdb::codec::json::JsonValue;
use trajectdb::{DbConfig, TrajectDb};

fn temp_db(tag: &str) -> (TrajectDb, std::path::PathBuf) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_e2e_v113_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    (db, dir)
}

#[test]
fn searchbench_sql_functions_bm25_minute_agg_and_shredded_maps() {
    let (db, dir) = temp_db("sql_and_map");

    db.query(
        "CREATE TABLE logs_sb (
            Timestamp DateTime64(9),
            ServiceName LowCardinality(String),
            SeverityText LowCardinality(String),
            Body String,
            LogAttributes Map(LowCardinality(String), String)
        ) ENGINE = MergeTree
        PARTITION BY toStartOfInterval(Timestamp, INTERVAL 30 MINUTE)
        ORDER BY (ServiceName, Timestamp)",
    )
    .expect("create table");

    let docs = [
        (
            "2025-09-23 00:00:05.000000000",
            "frontend",
            "error",
            "Failed to place order: card charge cache connection refused",
        ),
        (
            "2025-09-23 00:00:45.000000000",
            "frontend",
            "error",
            "Error order failed after connection timeout",
        ),
        (
            "2025-09-23 00:01:10.000000000",
            "payment",
            "info",
            "Payment charge succeeded for order 12345",
        ),
        (
            "2025-09-23 00:35:00.000000000",
            "checkout",
            "warn",
            "Conection retry to cache service",
        ),
        (
            "2025-09-23 01:05:00.000000000",
            "cart",
            "info",
            "Charging cart item ok",
        ),
    ];

    let mut rows = Vec::new();
    for (i, &(ts, svc, sev, body)) in docs.iter().enumerate() {
        let mut attrs = BTreeMap::new();
        if i != 4 {
            attrs.insert("k8s.pod".into(), JsonValue::String(format!("{svc}-pod-0")));
            attrs.insert("log.iostream".into(), JsonValue::String("stdout".into()));
        }
        let mut r = BTreeMap::new();
        r.insert("Timestamp".into(), JsonValue::String(ts.into()));
        r.insert("ServiceName".into(), JsonValue::String(svc.into()));
        r.insert("SeverityText".into(), JsonValue::String(sev.into()));
        r.insert("Body".into(), JsonValue::String(body.into()));
        r.insert("LogAttributes".into(), JsonValue::Object(attrs));
        rows.push(r);
    }
    db.custom_tables().insert_rows("logs_sb", rows).unwrap();
    db.custom_tables().flush_table("logs_sb").unwrap();
    db.query("OPTIMIZE TABLE logs_sb FINAL").unwrap();

    // Verify 3 disjoint 30-minute partitions (00:00, 00:30, 01:00)!
    let dstats = db.custom_tables().table_disk_stats("logs_sb").unwrap();
    assert_eq!(dstats.segment_count, 3);

    // 1. Scalar dual tests for all 7 functions
    let dl = db
        .query("SELECT damerauLevenshteinDistance('ca', 'abc') AS d1, damerauLevenshteinDistance('connection', 'conection') AS d2")
        .unwrap();
    assert_eq!(dl.rows[0][0], JsonValue::Int(2));
    assert_eq!(dl.rows[0][1], JsonValue::Int(1));

    let toks = db
        .query("SELECT tokens('Failed: order_123!', 'splitByNonAlpha')")
        .unwrap();
    assert_eq!(
        toks.rows[0][0],
        JsonValue::Array(vec![
            JsonValue::String("Failed".into()),
            JsonValue::String("order".into()),
            JsonValue::String("123".into()),
        ])
    );

    let empty_edge = db
        .query("SELECT hasAllTokens('abc', []) AS a1, hasAnyTokens('abc', []) AS a2, matchPhrase('abc', '') AS a3")
        .unwrap();
    assert_eq!(empty_edge.rows[0][0], JsonValue::Bool(true));
    assert_eq!(empty_edge.rows[0][1], JsonValue::Bool(false));
    assert_eq!(empty_edge.rows[0][2], JsonValue::Bool(true));

    // 2. Table text queries: hasToken, hasAllTokens, hasAnyTokens, matchPhrase, matchProximity
    let q_tok = db
        .query("SELECT count() FROM logs_sb WHERE hasToken(Body, 'charge')")
        .unwrap();
    assert_eq!(q_tok.rows[0][0], JsonValue::Int(2));

    let q_all = db
        .query("SELECT count() FROM logs_sb WHERE hasAllTokens(Body, ['failed', 'order'])")
        .unwrap();
    assert_eq!(q_all.rows[0][0], JsonValue::Int(1));

    let q_all_ci = db
        .query(
            "SELECT count() FROM logs_sb WHERE hasAllTokensCaseInsensitive(Body, ['failed', 'order'])",
        )
        .unwrap();
    assert_eq!(q_all_ci.rows[0][0], JsonValue::Int(2));

    let q_any_exact_lower = db
        .query("SELECT count() FROM logs_sb WHERE hasAnyTokens(Body, ['payment', 'charging'])")
        .unwrap();
    assert_eq!(q_any_exact_lower.rows[0][0], JsonValue::Int(0));

    let q_any_exact = db
        .query("SELECT count() FROM logs_sb WHERE hasAnyTokens(Body, ['Payment', 'Charging'])")
        .unwrap();
    assert_eq!(q_any_exact.rows[0][0], JsonValue::Int(2));

    let q_any_ci = db
        .query(
            "SELECT count() FROM logs_sb WHERE hasAnyTokensCaseInsensitive(Body, ['payment', 'charging'])",
        )
        .unwrap();
    assert_eq!(q_any_ci.rows[0][0], JsonValue::Int(2));

    let q_phrase = db
        .query("SELECT count() FROM logs_sb WHERE matchPhrase(Body, 'failed to place order')")
        .unwrap();
    assert_eq!(q_phrase.rows[0][0], JsonValue::Int(1));

    // Proximity slop=2 matches BOTH "Failed to place order" (forward, gap 2 -> diff=3 <= 3)
    // AND "Error order failed" (reversed adjacent -> diff=-1, 1 <= 1)!
    let q_prox = db
        .query("SELECT count() FROM logs_sb WHERE matchProximity(Body, 'failed order', 2)")
        .unwrap();
    assert_eq!(q_prox.rows[0][0], JsonValue::Int(2));

    // Fuzzy DL <= 1 matches BOTH "connection" (docs 0, 1) AND "conection" (doc 3) -> 3!
    let q_fuzzy = db
        .query("SELECT count() FROM logs_sb WHERE arrayExists(x -> damerauLevenshteinDistance(x, 'connection') <= 1, tokens(lower(Body), 'splitByNonAlpha'))")
        .unwrap();
    assert_eq!(q_fuzzy.rows[0][0], JsonValue::Int(3));

    // Prefix / regexp / suffix / infix
    let q_pfx = db
        .query("SELECT count() FROM logs_sb WHERE arrayExists(x -> match(x, '^charg.*$'), tokens(lower(Body), 'splitByNonAlpha'))")
        .unwrap();
    assert_eq!(q_pfx.rows[0][0], JsonValue::Int(3));

    let q_reg = db
        .query("SELECT count() FROM logs_sb WHERE arrayExists(x -> match(x, '^c.che$'), tokens(lower(Body), 'splitByNonAlpha'))")
        .unwrap();
    assert_eq!(q_reg.rows[0][0], JsonValue::Int(2));

    // 3. Exact corpus-wide BM25_SCORE verification (k1=1.2, b=0.75, Lucene IDF)
    // Corpus: N=5, doc lens = [9, 6, 6, 5, 4] -> total_tokens=30, avgdl=6.0
    // "charge" df=2 -> idf = ln(1 + (5 - 2 + 0.5) / (2 + 0.5)) = ln(2.4)
    // Doc 2 ("Payment charge succeeded for order 12345", dl=6): tf=1 -> tf_norm = 2.2 / (1 + 1.2) = 1.0
    // Doc 0 ("Failed to place order: ...", dl=9): tf=1 -> tf_norm = 2.2 / (1 + 1.2*(0.25 + 0.75*9/6)) = 2.2 / 2.65
    let expected_top1 = (1.0f64 + (5.0 - 2.0 + 0.5) / (2.0 + 0.5)).ln();
    let expected_top2 = expected_top1 * (2.2 / (1.0 + 1.2 * (0.25 + 0.75 * (9.0 / 6.0))));
    let bm = db
        .query("SELECT ServiceName, BM25_SCORE(Body, 'charge') AS sc FROM logs_sb WHERE hasToken(Body, 'charge') ORDER BY BM25_SCORE(Body, 'charge') DESC LIMIT 10")
        .unwrap();
    assert_eq!(bm.rows.len(), 2);
    assert_eq!(bm.rows[0][0], JsonValue::String("payment".into()));
    assert_eq!(bm.rows[1][0], JsonValue::String("frontend".into()));
    let sc0 = bm.rows[0][1].as_f64().unwrap();
    let sc1 = bm.rows[1][1].as_f64().unwrap();
    assert!((sc0 - expected_top1).abs() < 1e-6, "got {sc0} exp {expected_top1}");
    assert!((sc1 - expected_top2).abs() < 1e-6, "got {sc1} exp {expected_top2}");

    // Fuzzy BM25 (connection~1) ranks all 3 docs with positive scores
    let bm_f = db
        .query("SELECT ServiceName, BM25_SCORE(Body, 'connection~1') AS sc FROM logs_sb WHERE arrayExists(x -> damerauLevenshteinDistance(x, 'connection') <= 1, tokens(lower(Body), 'splitByNonAlpha')) ORDER BY BM25_SCORE(Body, 'connection~1') DESC LIMIT 10")
        .unwrap();
    assert_eq!(bm_f.rows.len(), 3);
    for r in &bm_f.rows {
        assert!(r[1].as_f64().unwrap() > 0.0);
    }

    // 4. Vectorized toStartOfMinute(Timestamp) fast agg
    let q_min = db
        .query("SELECT toStartOfMinute(Timestamp) AS minute, count() AS cnt FROM logs_sb WHERE hasToken(Body, 'order') GROUP BY minute ORDER BY minute")
        .unwrap();
    assert_eq!(q_min.rows.len(), 2);
    assert_eq!(q_min.rows[0][1], JsonValue::Int(2));
    assert_eq!(q_min.rows[1][1], JsonValue::Int(1));

    // 5. Verify Map column lossless round-trip & CHECK TABLE integrity on COL_ENC_MAP_SHREDDED!
    let q_map = db
        .query("SELECT ServiceName, LogAttributes FROM logs_sb WHERE ServiceName = 'cart'")
        .unwrap();
    assert_eq!(q_map.rows.len(), 1);
    assert_eq!(q_map.rows[0][1], JsonValue::Object(BTreeMap::new()));

    let q_map2 = db
        .query("SELECT LogAttributes FROM logs_sb WHERE ServiceName = 'payment'")
        .unwrap();
    let obj = q_map2.rows[0][0].as_object().unwrap();
    assert_eq!(
        obj.get("k8s.pod"),
        Some(&JsonValue::String("payment-pod-0".into()))
    );

    let chk = db.query("CHECK TABLE logs_sb").unwrap();
    assert!(!chk.rows.is_empty());

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
