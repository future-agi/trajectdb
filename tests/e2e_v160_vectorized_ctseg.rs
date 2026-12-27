//! End-to-end tests for TrajectDB v1.6.0 vectorized `.ctseg` predicates,
//! multi-column `GROUP BY`, exact `COUNT(DISTINCT)`, arithmetic expression
//! aggregates, multi-table JOIN semi-join pushdown, and parallel columnar
//! `JSONEachRow` bulk ingest + compaction.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::lz4;
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::error::DbError;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::custom_tables::{
    AddColumnPosition, CustomColDef, CustomColType, CustomRow, CustomTableEngine,
    CustomTableSchema,
};
use trajectdb::{DbConfig, TrajectDb};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v160_vec_ctseg_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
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

fn json_as_str(v: &JsonValue) -> &str {
    match v {
        JsonValue::String(s) => s.as_str(),
        other => panic!("expected string JsonValue, got {other:?}"),
    }
}

#[test]
fn test_clickbench_vectorized_predicates_multigroup_and_distinct_parity() {
    let dir = temp_test_dir("clickbench_vec");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE hits (
            WatchID Int64,
            UserID Int64,
            CounterID Int64,
            EventDate String,
            AdvEngineID Int64,
            RegionID Int64,
            ResolutionWidth Int64,
            SearchEngineID Int64,
            SearchPhrase String,
            URL String,
            MobilePhoneModel String,
            OS Int64,
            UserAgent Int64
        ) ENGINE = MergeTree() ORDER BY (CounterID, EventDate, UserID)",
    )
    .unwrap();

    let phrases = [
        "",
        "",
        "",
        "rust database",
        "google cloud",
        "vector search",
        "clickhouse parity",
        "flight status",
    ];
    let phones = ["", "", "iPhone 16", "Pixel 9", "Galaxy S25"];
    let domains = [
        "https://example.org/docs",
        "https://search.google.com/query",
        "https://cloud.google.com/storage",
        "https://dev.example.io/repo",
    ];

    let total_rows = 4_000usize;
    let mut ndjson = String::with_capacity(total_rows * 180);
    for i in 0..total_rows {
        let user_id = 1000 + ((i * 73) % 350) as i64;
        let counter_id = 100 + (i % 17) as i64;
        let event_date = format!("2013-07-{:02}", 1 + (i % 31));
        let adv = if i % 6 == 0 { (1 + (i % 5)) as i64 } else { 0 };
        let region = (1 + (i % 20)) as i64;
        let width = [768i64, 1280, 1920, 2560][i % 4];
        let se = if i % 4 == 0 { 0 } else { (1 + (i % 4)) as i64 };
        let sp = phrases[i % phrases.len()];
        let url = format!("{}/p{}?u={}", domains[i % domains.len()], i % 1500, i % 97);
        let phone = phones[i % phones.len()];
        let os = (1 + (i % 6)) as i64;
        let ua = (1 + ((i * 5) % 8)) as i64;
        ndjson.push_str(&format!(
            "{{\"WatchID\":{i},\"UserID\":{user_id},\"CounterID\":{counter_id},\
             \"EventDate\":\"{event_date}\",\"AdvEngineID\":{adv},\"RegionID\":{region},\
             \"ResolutionWidth\":{width},\"SearchEngineID\":{se},\"SearchPhrase\":\"{sp}\",\
             \"URL\":\"{url}\",\"MobilePhoneModel\":\"{phone}\",\"OS\":{os},\"UserAgent\":{ua}}}\n"
        ));
    }

    let inserted = db
        .custom_tables()
        .insert_json_each_row_columnar("hits", ndjson.as_bytes())
        .unwrap();
    assert_eq!(inserted, Some(total_rows));
    db.query("OPTIMIZE TABLE hits FINAL").unwrap();

    // Load ground-truth rows via raw full scan to verify 100% SQL parity.
    let raw_rows = db.custom_tables().scan_rows("hits", false).unwrap();
    assert_eq!(raw_rows.len(), total_rows);

    // 1. Numeric `<>` filter + COUNT(*)
    let expected_adv_cnt = raw_rows
        .iter()
        .filter(|r| r.get("AdvEngineID").and_then(JsonValue::as_i64) != Some(0))
        .count() as i64;
    let res = db
        .query("SELECT COUNT(*) AS cnt FROM hits WHERE AdvEngineID <> 0")
        .unwrap();
    assert_eq!(json_as_i64(&res.rows[0][0]), expected_adv_cnt);

    // 2. High-cardinality `ChunkedStr` LIKE / ILIKE / NOT LIKE
    let expected_google_cnt = raw_rows
        .iter()
        .filter(|r| {
            r.get("URL")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("google"))
        })
        .count() as i64;
    let res_like = db
        .query("SELECT COUNT(*) AS cnt FROM hits WHERE URL LIKE '%google%'")
        .unwrap();
    assert_eq!(json_as_i64(&res_like.rows[0][0]), expected_google_cnt);

    let res_ilike = db
        .query("SELECT COUNT(*) AS cnt FROM hits WHERE URL ILIKE '%GOOGLE%'")
        .unwrap();
    assert_eq!(json_as_i64(&res_ilike.rows[0][0]), expected_google_cnt);

    let res_not_like = db
        .query("SELECT COUNT(*) AS cnt FROM hits WHERE URL NOT LIKE '%google%'")
        .unwrap();
    assert_eq!(
        json_as_i64(&res_not_like.rows[0][0]),
        total_rows as i64 - expected_google_cnt
    );

    // 3. Dict-encoded `SearchPhrase` LIKE + NOT IN
    let expected_sp_like = raw_rows
        .iter()
        .filter(|r| {
            r.get("SearchPhrase")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.starts_with("rust"))
        })
        .count() as i64;
    let res_sp_like = db
        .query("SELECT COUNT(*) AS cnt FROM hits WHERE SearchPhrase LIKE 'rust%'")
        .unwrap();
    assert_eq!(json_as_i64(&res_sp_like.rows[0][0]), expected_sp_like);

    let expected_not_in = raw_rows
        .iter()
        .filter(|r| {
            r.get("AdvEngineID")
                .and_then(JsonValue::as_i64)
                .is_some_and(|v| v != 0 && v != 1 && v != 2)
        })
        .count() as i64;
    let res_not_in = db
        .query("SELECT COUNT(*) AS cnt FROM hits WHERE AdvEngineID NOT IN (0, 1, 2)")
        .unwrap();
    assert_eq!(json_as_i64(&res_not_in.rows[0][0]), expected_not_in);

    // 4. Ungrouped COUNT(DISTINCT Int64 / DictStr / ChunkedStr) + MIN/MAX String
    let uniq_users: HashSet<i64> = raw_rows
        .iter()
        .filter_map(|r| r.get("UserID").and_then(JsonValue::as_i64))
        .collect();
    let uniq_phrases: HashSet<&str> = raw_rows
        .iter()
        .filter_map(|r| r.get("SearchPhrase").and_then(JsonValue::as_str))
        .collect();
    let uniq_urls: HashSet<&str> = raw_rows
        .iter()
        .filter_map(|r| r.get("URL").and_then(JsonValue::as_str))
        .collect();
    let min_date = raw_rows
        .iter()
        .filter_map(|r| r.get("EventDate").and_then(JsonValue::as_str))
        .min()
        .unwrap();
    let max_date = raw_rows
        .iter()
        .filter_map(|r| r.get("EventDate").and_then(JsonValue::as_str))
        .max()
        .unwrap();

    let res_dist = db
        .query(
            "SELECT COUNT(DISTINCT UserID), COUNT(DISTINCT SearchPhrase), COUNT(DISTINCT URL), \
             MIN(EventDate), MAX(EventDate) FROM hits",
        )
        .unwrap();
    assert_eq!(json_as_i64(&res_dist.rows[0][0]), uniq_users.len() as i64);
    assert_eq!(json_as_i64(&res_dist.rows[0][1]), uniq_phrases.len() as i64);
    assert_eq!(json_as_i64(&res_dist.rows[0][2]), uniq_urls.len() as i64);
    assert_eq!(json_as_str(&res_dist.rows[0][3]), min_date);
    assert_eq!(json_as_str(&res_dist.rows[0][4]), max_date);

    // 5. 2-column GROUP BY (flat DictStr x Int64): (SearchEngineID, SearchPhrase)
    let mut ref_q13: HashMap<(i64, String), i64> = HashMap::new();
    for r in &raw_rows {
        let sp = r.get("SearchPhrase").and_then(JsonValue::as_str).unwrap();
        if !sp.is_empty() {
            let se = r.get("SearchEngineID").and_then(JsonValue::as_i64).unwrap();
            *ref_q13.entry((se, sp.to_string())).or_insert(0) += 1;
        }
    }
    let res_q13 = db
        .query(
            "SELECT SearchEngineID, SearchPhrase, COUNT(*) AS c \
             FROM hits WHERE SearchPhrase <> '' \
             GROUP BY SearchEngineID, SearchPhrase \
             ORDER BY c DESC, SearchEngineID ASC, SearchPhrase ASC",
        )
        .unwrap();
    assert_eq!(res_q13.rows.len(), ref_q13.len());
    for row in &res_q13.rows {
        let k = (json_as_i64(&row[0]), json_as_str(&row[1]).to_string());
        assert_eq!(json_as_i64(&row[2]), ref_q13[&k]);
    }

    // 6. 2-column GROUP BY with COUNT(DISTINCT UserID): (OS, UserAgent)
    let mut ref_q19: HashMap<(i64, i64), (i64, HashSet<i64>)> = HashMap::new();
    for r in &raw_rows {
        let os = r.get("OS").and_then(JsonValue::as_i64).unwrap();
        let ua = r.get("UserAgent").and_then(JsonValue::as_i64).unwrap();
        let uid = r.get("UserID").and_then(JsonValue::as_i64).unwrap();
        let e = ref_q19.entry((os, ua)).or_insert_with(|| (0, HashSet::new()));
        e.0 += 1;
        e.1.insert(uid);
    }
    let res_q19 = db
        .query(
            "SELECT OS, UserAgent, COUNT(*) AS c, COUNT(DISTINCT UserID) AS u \
             FROM hits GROUP BY OS, UserAgent \
             ORDER BY c DESC, OS ASC, UserAgent ASC LIMIT 10",
        )
        .unwrap();
    assert_eq!(res_q19.rows.len(), 10);
    for row in &res_q19.rows {
        let k = (json_as_i64(&row[0]), json_as_i64(&row[1]));
        let (exp_c, exp_u) = &ref_q19[&k];
        assert_eq!(json_as_i64(&row[2]), *exp_c);
        assert_eq!(json_as_i64(&row[3]), exp_u.len() as i64);
    }

    // 7. 2-column hash GROUP BY (UserID, SearchPhrase) + 3-column general GROUP BY
    let mut ref_q15: HashMap<(i64, String), i64> = HashMap::new();
    for r in &raw_rows {
        let sp = r.get("SearchPhrase").and_then(JsonValue::as_str).unwrap();
        if !sp.is_empty() {
            let uid = r.get("UserID").and_then(JsonValue::as_i64).unwrap();
            *ref_q15.entry((uid, sp.to_string())).or_insert(0) += 1;
        }
    }
    let res_q15 = db
        .query(
            "SELECT UserID, SearchPhrase, COUNT(*) AS c \
             FROM hits WHERE SearchPhrase <> '' \
             GROUP BY UserID, SearchPhrase \
             ORDER BY c DESC, UserID ASC, SearchPhrase ASC LIMIT 15",
        )
        .unwrap();
    assert_eq!(res_q15.rows.len(), 15);
    for row in &res_q15.rows {
        let k = (json_as_i64(&row[0]), json_as_str(&row[1]).to_string());
        assert_eq!(json_as_i64(&row[2]), ref_q15[&k]);
    }

    let mut ref_3col: HashMap<(i64, i64, String), i64> = HashMap::new();
    for r in &raw_rows {
        let url = r.get("URL").and_then(JsonValue::as_str).unwrap();
        let sp = r.get("SearchPhrase").and_then(JsonValue::as_str).unwrap();
        if url.contains("google") && !sp.is_empty() {
            let os = r.get("OS").and_then(JsonValue::as_i64).unwrap();
            let ua = r.get("UserAgent").and_then(JsonValue::as_i64).unwrap();
            *ref_3col.entry((os, ua, sp.to_string())).or_insert(0) += 1;
        }
    }
    let res_3col = db
        .query(
            "SELECT OS, UserAgent, SearchPhrase, COUNT(*) AS c \
             FROM hits WHERE URL LIKE '%google%' AND SearchPhrase <> '' \
             GROUP BY OS, UserAgent, SearchPhrase \
             ORDER BY c DESC, OS ASC, UserAgent ASC, SearchPhrase ASC",
        )
        .unwrap();
    assert_eq!(res_3col.rows.len(), ref_3col.len());
    for row in &res_3col.rows {
        let k = (
            json_as_i64(&row[0]),
            json_as_i64(&row[1]),
            json_as_str(&row[2]).to_string(),
        );
        assert_eq!(json_as_i64(&row[3]), ref_3col[&k]);
    }

    // 8. Combined LIKE + `<>` + MIN(ChunkedStr) + GROUP BY DictStr (ClickBench Q17)
    let mut ref_q17: HashMap<String, (String, i64)> = HashMap::new();
    for r in &raw_rows {
        let url = r.get("URL").and_then(JsonValue::as_str).unwrap();
        let sp = r.get("SearchPhrase").and_then(JsonValue::as_str).unwrap();
        if url.contains("google") && !sp.is_empty() {
            ref_q17
                .entry(sp.to_string())
                .and_modify(|(mn, cnt)| {
                    if url < mn.as_str() {
                        *mn = url.to_string();
                    }
                    *cnt += 1;
                })
                .or_insert_with(|| (url.to_string(), 1));
        }
    }
    let res_q17 = db
        .query(
            "SELECT SearchPhrase, MIN(URL) AS min_url, COUNT(*) AS c \
             FROM hits WHERE URL LIKE '%google%' AND SearchPhrase <> '' \
             GROUP BY SearchPhrase ORDER BY c DESC, SearchPhrase ASC",
        )
        .unwrap();
    assert_eq!(res_q17.rows.len(), ref_q17.len());
    for row in &res_q17.rows {
        let sp = json_as_str(&row[0]);
        let (exp_min, exp_c) = &ref_q17[sp];
        assert_eq!(json_as_str(&row[1]), exp_min.as_str());
        assert_eq!(json_as_i64(&row[2]), *exp_c);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_sql_3vl_null_semantics_exactness() {
    let dir = temp_test_dir("null_3vl");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE null_t (
            id Int64,
            a Nullable(Int64),
            b Nullable(Int64),
            x Nullable(Float64),
            y Nullable(Float64),
            s Nullable(String)
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();

    // Batch 1 (flushed to `.ctseg`): mix of values & NULLs
    let batch1 = concat!(
        "{\"id\":1,\"a\":0,\"b\":10,\"x\":100.0,\"y\":0.1,\"s\":\"\"}\n",
        "{\"id\":2,\"a\":1,\"b\":null,\"x\":200.0,\"y\":0.2,\"s\":\"alpha\"}\n",
        "{\"id\":3,\"a\":null,\"b\":2,\"x\":300.0,\"y\":null,\"s\":null}\n",
        "{\"id\":4,\"a\":null,\"b\":null,\"x\":null,\"y\":0.5,\"s\":\"beta\"}\n",
        "{\"id\":5,\"a\":2,\"b\":2,\"x\":50.0,\"y\":0.0,\"s\":\"alpha\"}\n",
    );
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("null_t", batch1.as_bytes())
            .unwrap(),
        Some(5)
    );
    db.query("OPTIMIZE TABLE null_t FINAL").unwrap();

    // Batch 2 (stays in memtable so segment + memtable merge is also verified!)
    let batch2 = concat!(
        "{\"id\":6,\"a\":3,\"b\":10,\"x\":40.0,\"y\":0.25,\"s\":\"gamma\"}\n",
        "{\"id\":7,\"a\":null,\"b\":10,\"x\":80.0,\"y\":0.5,\"s\":null}\n",
    );
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("null_t", batch2.as_bytes())
            .unwrap(),
        Some(2)
    );

    // `NULL <> 0` MUST evaluate to UNKNOWN (false in WHERE): only ids 2 (a=1), 5 (a=2), 6 (a=3) match!
    let r = db
        .query("SELECT COUNT(*) FROM null_t WHERE a <> 0")
        .unwrap();
    assert_eq!(json_as_i64(&r.rows[0][0]), 3);

    // `NULL <> ''` MUST exclude NULL strings: ids 2 ('alpha'), 4 ('beta'), 5 ('alpha'), 6 ('gamma') -> 4
    let r = db
        .query("SELECT COUNT(*) FROM null_t WHERE s <> ''")
        .unwrap();
    assert_eq!(json_as_i64(&r.rows[0][0]), 4);

    // `NULL LIKE '%'` and `NULL NOT LIKE '%alpha%'` MUST both exclude NULLs!
    let r = db
        .query("SELECT COUNT(*) FROM null_t WHERE s LIKE '%'")
        .unwrap();
    assert_eq!(json_as_i64(&r.rows[0][0]), 5); // '', 'alpha', 'beta', 'alpha', 'gamma'
    let r = db
        .query("SELECT COUNT(*) FROM null_t WHERE s NOT LIKE '%alpha%'")
        .unwrap();
    assert_eq!(json_as_i64(&r.rows[0][0]), 3); // '', 'beta', 'gamma'

    // `a NOT IN (1, 2)` MUST exclude NULLs -> ids 1 (a=0) and 6 (a=3) => 2
    let r = db
        .query("SELECT COUNT(*) FROM null_t WHERE a NOT IN (1, 2)")
        .unwrap();
    assert_eq!(json_as_i64(&r.rows[0][0]), 2);

    // SQL 3VL: `a NOT IN (1, NULL)` is ALWAYS FALSE or UNKNOWN -> 0 rows!
    let r = db
        .query("SELECT COUNT(*) FROM null_t WHERE a NOT IN (1, NULL)")
        .unwrap();
    assert_eq!(json_as_i64(&r.rows[0][0]), 0);

    // SQL 3VL OR: `a = 1 OR b = 2` -> id=2 (TRUE OR NULL => TRUE), id=3 (NULL OR TRUE => TRUE),
    // id=5 (FALSE OR TRUE => TRUE); id=4 (NULL OR NULL => UNKNOWN) excluded! => 3 rows.
    let r = db
        .query("SELECT COUNT(*) FROM null_t WHERE a = 1 OR b = 2")
        .unwrap();
    assert_eq!(json_as_i64(&r.rows[0][0]), 3);

    // Arithmetic expression aggregate ignores rows where either operand is NULL:
    // id=1: 100*(1-0.1)=90, id=2: 200*(1-0.2)=160, id=3: y is NULL (skip),
    // id=4: x is NULL (skip), id=5: 50*(1-0)=50, id=6: 40*(1-0.25)=30, id=7: 80*(1-0.5)=40
    // Total = 90 + 160 + 50 + 30 + 40 = 370.0
    let r = db
        .query(
            "SELECT COUNT(*), COUNT(a), COUNT(DISTINCT s), SUM(x * (1.0 - y)) FROM null_t",
        )
        .unwrap();
    assert_eq!(json_as_i64(&r.rows[0][0]), 7);
    assert_eq!(json_as_i64(&r.rows[0][1]), 4); // a non-null: 0, 1, 2, 3
    assert_eq!(json_as_i64(&r.rows[0][2]), 4); // s non-null distinct: '', 'alpha', 'beta', 'gamma'
    assert_f64_close(json_as_f64(&r.rows[0][3]), 370.0, "SUM(x * (1-y)) with NULLs");

    // GROUP BY nullable column preserves NULL group cleanly
    let r = db
        .query("SELECT s, COUNT(*) AS c FROM null_t GROUP BY s ORDER BY c DESC")
        .unwrap();
    assert_eq!(r.rows.len(), 5); // '', 'alpha' (2), 'beta' (1), 'gamma' (1), NULL (2)
    let null_group_cnt = r
        .rows
        .iter()
        .find(|row| matches!(row[0], JsonValue::Null))
        .map(|row| json_as_i64(&row[1]));
    assert_eq!(null_group_cnt, Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replacing_mergetree_final_and_schema_evolution_safety() {
    let dir = temp_test_dir("rmt_and_schema_evo");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Part A: ReplacingMergeTree FINAL safety with uncompacted + compacted segments
    let rmt_schema = CustomTableSchema::new(
        "rmt_events",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("cat", CustomColType::String),
            CustomColDef::new("val", CustomColType::Int64),
            CustomColDef::new("ver", CustomColType::Int64),
            CustomColDef::new("is_deleted", CustomColType::UInt8),
        ],
        CustomTableEngine::ReplacingMergeTree {
            version_col: Some("ver".into()),
            is_deleted_col: Some("is_deleted".into()),
        },
        vec!["id".into()],
    );
    db.custom_tables().create_table(rmt_schema, false).unwrap();

    let mut batch1 = Vec::new();
    for id in 1..=100i64 {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert(
            "cat".into(),
            JsonValue::String(if id % 2 == 0 { "even" } else { "odd" }.into()),
        );
        r.insert("val".into(), JsonValue::Int(10));
        r.insert("ver".into(), JsonValue::Int(1));
        r.insert("is_deleted".into(), JsonValue::Int(0));
        batch1.push(r);
    }
    db.custom_tables().insert_rows("rmt_events", batch1).unwrap();
    db.custom_tables().flush_table("rmt_events").unwrap();

    // Update ids 1..=20 to cat="updated", val=99; tombstone ids 21..=30
    let mut batch2 = Vec::new();
    for id in 1..=20i64 {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert("cat".into(), JsonValue::String("updated".into()));
        r.insert("val".into(), JsonValue::Int(99));
        r.insert("ver".into(), JsonValue::Int(2));
        r.insert("is_deleted".into(), JsonValue::Int(0));
        batch2.push(r);
    }
    for id in 21..=30i64 {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(id));
        r.insert("cat".into(), JsonValue::String("deleted".into()));
        r.insert("val".into(), JsonValue::Int(0));
        r.insert("ver".into(), JsonValue::Int(2));
        r.insert("is_deleted".into(), JsonValue::Int(1));
        batch2.push(r);
    }
    db.custom_tables().insert_rows("rmt_events", batch2).unwrap();

    // Uncompacted: MUST NOT resurrect tombstones or double-count old versions!
    let check_rmt_queries = |phase: &str| {
        let res = db
            .query(
                "SELECT cat, COUNT(*) AS c, SUM(val) AS s FROM rmt_events FINAL \
                 WHERE cat <> 'deleted' GROUP BY cat ORDER BY cat ASC",
            )
            .unwrap();
        assert_eq!(res.rows.len(), 3, "{phase}: expected 3 live categories");
        assert_eq!(json_as_str(&res.rows[0][0]), "even");
        assert_eq!(json_as_i64(&res.rows[0][1]), 35, "{phase}: live even count");
        assert_eq!(json_as_i64(&res.rows[0][2]), 350, "{phase}: live even sum");
        assert_eq!(json_as_str(&res.rows[1][0]), "odd");
        assert_eq!(json_as_i64(&res.rows[1][1]), 35, "{phase}: live odd count");
        assert_eq!(json_as_i64(&res.rows[1][2]), 350, "{phase}: live odd sum");
        assert_eq!(json_as_str(&res.rows[2][0]), "updated");
        assert_eq!(json_as_i64(&res.rows[2][1]), 20, "{phase}: updated count");
        assert_eq!(json_as_i64(&res.rows[2][2]), 1980, "{phase}: updated sum");
    };
    check_rmt_queries("uncompacted");

    // Compacted (`OPTIMIZE TABLE rmt_events FINAL`): MUST stay 100% identical on vectorized path!
    db.query("OPTIMIZE TABLE rmt_events FINAL").unwrap();
    check_rmt_queries("compacted");

    // Part B: Schema Evolution (`ADD`, `RENAME`, `DROP`, `CLEAR`) under rich vectorized filters
    db.query(
        "CREATE TABLE evo_t (
            id Int64,
            tag String,
            score Int64
        ) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    let evo_b1 = "{\"id\":1,\"tag\":\"foo_1\",\"score\":10}\n\
                  {\"id\":2,\"tag\":\"bar_2\",\"score\":20}\n\
                  {\"id\":3,\"tag\":\"foo_3\",\"score\":30}\n";
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("evo_t", evo_b1.as_bytes())
            .unwrap(),
        Some(3)
    );
    db.custom_tables().flush_table("evo_t").unwrap();

    // ADD COLUMN with default, RENAME tag -> label, ADD temp col + DROP it
    db.custom_tables()
        .add_column(
            "evo_t",
            CustomColDef::new("region", CustomColType::String)
                .with_default(JsonValue::String("us".into())),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    db.custom_tables()
        .rename_column("evo_t", "tag", "label", false, None, true, None)
        .unwrap();
    db.custom_tables()
        .add_column(
            "evo_t",
            CustomColDef::new("ephemeral", CustomColType::Int64),
            AddColumnPosition::Last,
            false,
            None,
            true,
            None,
        )
        .unwrap();
    db.custom_tables()
        .drop_column("evo_t", "ephemeral", false, None, true, None)
        .unwrap();

    let evo_b2 = "{\"id\":4,\"label\":\"foo_4\",\"score\":40,\"region\":\"eu\"}\n\
                  {\"id\":5,\"label\":\"baz_5\",\"score\":50,\"region\":\"eu\"}\n";
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("evo_t", evo_b2.as_bytes())
            .unwrap(),
        Some(2)
    );
    db.custom_tables().flush_table("evo_t").unwrap();

    // Query across pre-evolution + post-evolution segments using renamed col + added default col + LIKE + multi-col GROUP BY!
    let res = db
        .query(
            "SELECT region, COUNT(*) AS c, SUM(score) AS s \
             FROM evo_t WHERE label LIKE 'foo%' \
             GROUP BY region ORDER BY region ASC",
        )
        .unwrap();
    assert_eq!(res.rows.len(), 2);
    assert_eq!(json_as_str(&res.rows[0][0]), "eu");
    assert_eq!(json_as_i64(&res.rows[0][1]), 1);
    assert_eq!(json_as_i64(&res.rows[0][2]), 40);
    assert_eq!(json_as_str(&res.rows[1][0]), "us");
    assert_eq!(json_as_i64(&res.rows[1][1]), 2);
    assert_eq!(json_as_i64(&res.rows[1][2]), 40);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tpch_expr_aggregates_dnf_or_and_multitable_semijoin_parity() {
    let dir = temp_test_dir("tpch_parity");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Create mini TPC-H schema
    for ddl in [
        "CREATE TABLE region (r_regionkey Int64, r_name String) ENGINE = MergeTree() ORDER BY r_regionkey",
        "CREATE TABLE nation (n_nationkey Int64, n_name String, n_regionkey Int64) ENGINE = MergeTree() ORDER BY n_nationkey",
        "CREATE TABLE supplier (s_suppkey Int64, s_name String, s_nationkey Int64) ENGINE = MergeTree() ORDER BY s_suppkey",
        "CREATE TABLE part (p_partkey Int64, p_brand String, p_type String, p_size Int64, p_container String) ENGINE = MergeTree() ORDER BY p_partkey",
        "CREATE TABLE customer (c_custkey Int64, c_name String, c_nationkey Int64, c_mktsegment String) ENGINE = MergeTree() ORDER BY c_custkey",
        "CREATE TABLE orders (o_orderkey Int64, o_custkey Int64, o_orderdate String, o_orderpriority String, o_shippriority Int64) ENGINE = MergeTree() ORDER BY o_orderkey",
        "CREATE TABLE lineitem (l_orderkey Int64, l_partkey Int64, l_suppkey Int64, l_linenumber Int64, l_quantity Int64, l_extendedprice Float64, l_discount Float64, l_returnflag String, l_linestatus String, l_shipdate String, l_commitdate String, l_receiptdate String, l_shipmode String) ENGINE = MergeTree() ORDER BY (l_shipdate, l_orderkey)",
    ] {
        db.query(ddl).unwrap();
    }

    let regions_json = concat!(
        "{\"r_regionkey\":0,\"r_name\":\"AFRICA\"}\n",
        "{\"r_regionkey\":1,\"r_name\":\"AMERICA\"}\n",
        "{\"r_regionkey\":2,\"r_name\":\"ASIA\"}\n",
        "{\"r_regionkey\":3,\"r_name\":\"EUROPE\"}\n",
    );
    db.custom_tables()
        .insert_json_each_row_columnar("region", regions_json.as_bytes())
        .unwrap();

    let mut nations_nd = String::new();
    for nk in 0..12i64 {
        nations_nd.push_str(&format!(
            "{{\"n_nationkey\":{nk},\"n_name\":\"NATION_{nk:02}\",\"n_regionkey\":{}}}\n",
            nk % 4
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("nation", nations_nd.as_bytes())
        .unwrap();

    let mut supp_nd = String::new();
    for sk in 1..=40i64 {
        supp_nd.push_str(&format!(
            "{{\"s_suppkey\":{sk},\"s_name\":\"Supp#{sk}\",\"s_nationkey\":{}}}\n",
            sk % 12
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("supplier", supp_nd.as_bytes())
        .unwrap();

    let brands = ["Brand#12", "Brand#23", "Brand#34", "Brand#45"];
    let ptypes = [
        "PROMO BURNISHED TIN",
        "STANDARD POLISHED STEEL",
        "PROMO ANODIZED BRASS",
        "SMALL PLATED COPPER",
    ];
    let mut part_nd = String::new();
    for pk in 1..=200i64 {
        part_nd.push_str(&format!(
            "{{\"p_partkey\":{pk},\"p_brand\":\"{}\",\"p_type\":\"{}\",\"p_size\":{},\"p_container\":\"SM CASE\"}}\n",
            brands[(pk as usize) % brands.len()],
            ptypes[(pk as usize) % ptypes.len()],
            1 + (pk % 20)
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("part", part_nd.as_bytes())
        .unwrap();

    let segs = ["BUILDING", "AUTOMOBILE", "MACHINERY", "HOUSEHOLD"];
    let mut cust_nd = String::new();
    for ck in 1..=120i64 {
        cust_nd.push_str(&format!(
            "{{\"c_custkey\":{ck},\"c_name\":\"Cust#{ck:04}\",\"c_nationkey\":{},\"c_mktsegment\":\"{}\"}}\n",
            ck % 12,
            segs[(ck as usize) % segs.len()]
        ));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("customer", cust_nd.as_bytes())
        .unwrap();

    let prios = ["1-URGENT", "2-HIGH", "3-MEDIUM", "4-NOT SPECIFIED", "5-LOW"];
    let shipmodes = ["MAIL", "SHIP", "AIR", "REG AIR", "TRUCK", "RAIL"];
    let fmt_d = |day: i64| -> String {
        let y = 1993 + (day / 360);
        let rem = day % 360;
        let m = 1 + (rem / 30);
        let d = 1 + (rem % 28);
        format!("{y:04}-{m:02}-{d:02}")
    };

    let mut ord_nd = String::new();
    let mut li_nd = String::new();
    for ok in 1..=600i64 {
        let ck = 1 + ((ok * 13) % 120);
        let oday = (ok * 17) % 1100;
        let odate = fmt_d(oday);
        let prio = prios[(ok as usize) % prios.len()];
        ord_nd.push_str(&format!(
            "{{\"o_orderkey\":{ok},\"o_custkey\":{ck},\"o_orderdate\":\"{odate}\",\
             \"o_orderpriority\":\"{prio}\",\"o_shippriority\":0}}\n"
        ));
        let n_lines = 1 + (ok % 5);
        for ln in 1..=n_lines {
            let pk = 1 + ((ok * 7 + ln * 11) % 200);
            let sk = 1 + ((ok * 3 + ln * 5) % 40);
            let qty = 1 + ((ok + ln * 7) % 30);
            let price = ((qty as f64) * (100.0 + ((pk % 50) as f64))).round();
            let disc = (((ok + ln) % 10) as f64) / 100.0;
            let sday = oday + 5 + ((ok + ln) % 40);
            let cday = oday + 20 + ((ok * 3) % 35);
            let rday = sday + 10 + ((ln * 7) % 30);
            let rf = ["R", "A", "N"][((ok + ln) as usize) % 3];
            let ls = if sday < 600 { "F" } else { "O" };
            let sm = shipmodes[((ok + ln) as usize) % shipmodes.len()];
            li_nd.push_str(&format!(
                "{{\"l_orderkey\":{ok},\"l_partkey\":{pk},\"l_suppkey\":{sk},\"l_linenumber\":{ln},\
                 \"l_quantity\":{qty},\"l_extendedprice\":{price:.2},\"l_discount\":{disc:.2},\
                 \"l_returnflag\":\"{rf}\",\"l_linestatus\":\"{ls}\",\
                 \"l_shipdate\":\"{}\",\"l_commitdate\":\"{}\",\"l_receiptdate\":\"{}\",\
                 \"l_shipmode\":\"{sm}\"}}\n",
                fmt_d(sday),
                fmt_d(cday),
                fmt_d(rday)
            ));
        }
    }
    db.custom_tables()
        .insert_json_each_row_columnar("orders", ord_nd.as_bytes())
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("lineitem", li_nd.as_bytes())
        .unwrap();
    for tbl in ["region", "nation", "supplier", "part", "customer", "orders", "lineitem"] {
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL"))
            .unwrap();
    }

    // Load all tables into memory for brute-force reference verification.
    let regions = db.custom_tables().scan_rows("region", false).unwrap();
    let nations = db.custom_tables().scan_rows("nation", false).unwrap();
    let suppliers = db.custom_tables().scan_rows("supplier", false).unwrap();
    let parts = db.custom_tables().scan_rows("part", false).unwrap();
    let customers = db.custom_tables().scan_rows("customer", false).unwrap();
    let orders = db.custom_tables().scan_rows("orders", false).unwrap();
    let lineitems = db.custom_tables().scan_rows("lineitem", false).unwrap();

    // Q01: 2-col GROUP BY + SUM(l_extendedprice * (1.0 - l_discount))
    let mut ref_q01: BTreeMap<(String, String), (f64, f64, i64)> = BTreeMap::new();
    for l in &lineitems {
        let sd = l.get("l_shipdate").and_then(JsonValue::as_str).unwrap();
        if sd <= "1998-09-02" {
            let rf = l.get("l_returnflag").and_then(JsonValue::as_str).unwrap().to_string();
            let ls = l.get("l_linestatus").and_then(JsonValue::as_str).unwrap().to_string();
            let ep = json_as_f64(l.get("l_extendedprice").unwrap());
            let disc = json_as_f64(l.get("l_discount").unwrap());
            let e = ref_q01.entry((rf, ls)).or_insert((0.0, 0.0, 0));
            e.0 += ep;
            e.1 += ep * (1.0 - disc);
            e.2 += 1;
        }
    }
    let res_q01 = db
        .query(
            "SELECT l_returnflag, l_linestatus, SUM(l_extendedprice), \
             SUM(l_extendedprice * (1.0 - l_discount)), COUNT(*) \
             FROM lineitem WHERE l_shipdate <= '1998-09-02' \
             GROUP BY l_returnflag, l_linestatus \
             ORDER BY l_returnflag ASC, l_linestatus ASC",
        )
        .unwrap();
    assert_eq!(res_q01.rows.len(), ref_q01.len());
    for (row, ((rf, ls), (exp_ep, exp_disc_p, exp_cnt))) in res_q01.rows.iter().zip(ref_q01.iter())
    {
        assert_eq!(json_as_str(&row[0]), rf.as_str());
        assert_eq!(json_as_str(&row[1]), ls.as_str());
        assert_f64_close(json_as_f64(&row[2]), *exp_ep, "Q01 sum_ep");
        assert_f64_close(json_as_f64(&row[3]), *exp_disc_p, "Q01 sum_disc_price");
        assert_eq!(json_as_i64(&row[4]), *exp_cnt);
    }

    // Q06: SUM(l_extendedprice * l_discount)
    let exp_q06: f64 = lineitems
        .iter()
        .filter(|l| {
            let sd = l.get("l_shipdate").and_then(JsonValue::as_str).unwrap();
            let disc = json_as_f64(l.get("l_discount").unwrap());
            let qty = json_as_i64(l.get("l_quantity").unwrap());
            ("1994-01-01".."1995-01-01").contains(&sd) && (0.05..=0.07).contains(&disc) && qty < 24
        })
        .map(|l| {
            json_as_f64(l.get("l_extendedprice").unwrap())
                * json_as_f64(l.get("l_discount").unwrap())
        })
        .sum();
    let res_q06 = db
        .query(
            "SELECT SUM(l_extendedprice * l_discount) AS revenue FROM lineitem \
             WHERE l_shipdate >= '1994-01-01' AND l_shipdate < '1995-01-01' \
             AND l_discount >= 0.05 AND l_discount <= 0.07 AND l_quantity < 24",
        )
        .unwrap();
    assert_f64_close(json_as_f64(&res_q06.rows[0][0]), exp_q06, "Q06 revenue");

    // Q05: 6-way INNER JOIN (exercises root-flip to `region` + WHERE `c.c_nationkey = s.s_nationkey` promotion + multi-key semi-join!)
    let region_by_key: HashMap<i64, &str> = regions
        .iter()
        .map(|r| (json_as_i64(&r["r_regionkey"]), json_as_str(&r["r_name"])))
        .collect();
    let nation_by_key: HashMap<i64, (&str, i64)> = nations
        .iter()
        .map(|n| {
            (
                json_as_i64(&n["n_nationkey"]),
                (json_as_str(&n["n_name"]), json_as_i64(&n["n_regionkey"])),
            )
        })
        .collect();
    let supp_by_key: HashMap<i64, i64> = suppliers
        .iter()
        .map(|s| (json_as_i64(&s["s_suppkey"]), json_as_i64(&s["s_nationkey"])))
        .collect();
    let cust_by_key: HashMap<i64, i64> = customers
        .iter()
        .map(|c| (json_as_i64(&c["c_custkey"]), json_as_i64(&c["c_nationkey"])))
        .collect();
    let ord_by_key: HashMap<i64, (i64, &str, &str)> = orders
        .iter()
        .map(|o| {
            (
                json_as_i64(&o["o_orderkey"]),
                (
                    json_as_i64(&o["o_custkey"]),
                    json_as_str(&o["o_orderdate"]),
                    json_as_str(&o["o_orderpriority"]),
                ),
            )
        })
        .collect();
    let part_by_key: HashMap<i64, (&str, &str, i64)> = parts
        .iter()
        .map(|p| {
            (
                json_as_i64(&p["p_partkey"]),
                (
                    json_as_str(&p["p_brand"]),
                    json_as_str(&p["p_type"]),
                    json_as_i64(&p["p_size"]),
                ),
            )
        })
        .collect();

    let mut ref_q05: HashMap<String, f64> = HashMap::new();
    for l in &lineitems {
        let ok = json_as_i64(&l["l_orderkey"]);
        let sk = json_as_i64(&l["l_suppkey"]);
        let (ck, odate, _) = ord_by_key[&ok];
        if !("1994-01-01".."1995-01-01").contains(&odate) {
            continue;
        }
        let cn = cust_by_key[&ck];
        let sn = supp_by_key[&sk];
        if cn != sn {
            continue;
        }
        let (nname, rk) = nation_by_key[&sn];
        if region_by_key[&rk] != "ASIA" {
            continue;
        }
        let rev = json_as_f64(&l["l_extendedprice"]) * (1.0 - json_as_f64(&l["l_discount"]));
        *ref_q05.entry(nname.to_string()).or_insert(0.0) += rev;
    }
    let res_q05 = db
        .query(
            "SELECT n.n_name AS nation, SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue \
             FROM customer AS c \
             JOIN orders AS o ON c.c_custkey = o.o_custkey \
             JOIN lineitem AS l ON l.l_orderkey = o.o_orderkey \
             JOIN supplier AS s ON l.l_suppkey = s.s_suppkey \
             JOIN nation AS n ON s.s_nationkey = n.n_nationkey \
             JOIN region AS r ON n.n_regionkey = r.r_regionkey \
             WHERE c.c_nationkey = s.s_nationkey \
               AND r.r_name = 'ASIA' \
               AND o.o_orderdate >= '1994-01-01' \
               AND o.o_orderdate < '1995-01-01' \
             GROUP BY n.n_name ORDER BY revenue DESC, n.n_name ASC",
        )
        .unwrap();
    assert_eq!(res_q05.rows.len(), ref_q05.len());
    for row in &res_q05.rows {
        let n = json_as_str(&row[0]);
        assert_f64_close(json_as_f64(&row[1]), ref_q05[n], "Q05 revenue");
    }

    // Q12: 2-way JOIN + ColCmp (`l_commitdate < l_receiptdate` & `l_shipdate < l_commitdate`) + OR
    let mut ref_q12: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for l in &lineitems {
        let sm = json_as_str(&l["l_shipmode"]);
        let cd = json_as_str(&l["l_commitdate"]);
        let rd = json_as_str(&l["l_receiptdate"]);
        let sd = json_as_str(&l["l_shipdate"]);
        if (sm == "MAIL" || sm == "SHIP")
            && cd < rd
            && sd < cd
            && ("1994-01-01".."1995-01-01").contains(&rd)
        {
            let (_, _, prio) = ord_by_key[&json_as_i64(&l["l_orderkey"])];
            let e = ref_q12.entry(sm.to_string()).or_insert((0, 0));
            if prio == "1-URGENT" || prio == "2-HIGH" {
                e.0 += 1;
            } else {
                e.1 += 1;
            }
        }
    }
    let res_q12 = db
        .query(
            "SELECT l.l_shipmode AS shipmode, \
             SUM(CASE WHEN o.o_orderpriority = '1-URGENT' OR o.o_orderpriority = '2-HIGH' THEN 1 ELSE 0 END) AS hi, \
             SUM(CASE WHEN o.o_orderpriority <> '1-URGENT' AND o.o_orderpriority <> '2-HIGH' THEN 1 ELSE 0 END) AS lo \
             FROM orders AS o JOIN lineitem AS l ON o.o_orderkey = l.l_orderkey \
             WHERE (l.l_shipmode = 'MAIL' OR l.l_shipmode = 'SHIP') \
               AND l.l_commitdate < l.l_receiptdate \
               AND l.l_shipdate < l.l_commitdate \
               AND l.l_receiptdate >= '1994-01-01' \
               AND l.l_receiptdate < '1995-01-01' \
             GROUP BY l.l_shipmode ORDER BY l.l_shipmode ASC",
        )
        .unwrap();
    assert_eq!(res_q12.rows.len(), ref_q12.len());
    for (row, (sm, (exp_hi, exp_lo))) in res_q12.rows.iter().zip(ref_q12.iter()) {
        assert_eq!(json_as_str(&row[0]), sm.as_str());
        assert_eq!(json_as_i64(&row[1]), *exp_hi);
        assert_eq!(json_as_i64(&row[2]), *exp_lo);
    }

    // Q19: 2-way JOIN + cross-table DNF OR (exercises root flip to `part` + disjunctive pushdown + semi-join!)
    let exp_q19: f64 = lineitems
        .iter()
        .filter(|l| {
            let (brand, _, size) = part_by_key[&json_as_i64(&l["l_partkey"])];
            let qty = json_as_i64(&l["l_quantity"]);
            let sm = json_as_str(&l["l_shipmode"]);
            let sm_ok = sm == "AIR" || sm == "REG AIR";
            let b1 = brand == "Brand#12" && (1..=11).contains(&qty) && (1..=5).contains(&size) && sm_ok;
            let b2 = brand == "Brand#23" && (10..=20).contains(&qty) && (1..=10).contains(&size) && sm_ok;
            b1 || b2
        })
        .map(|l| json_as_f64(&l["l_extendedprice"]) * (1.0 - json_as_f64(&l["l_discount"])))
        .sum();
    let res_q19 = db
        .query(
            "SELECT SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue \
             FROM lineitem AS l JOIN part AS p ON p.p_partkey = l.l_partkey \
             WHERE (p.p_brand = 'Brand#12' AND l.l_quantity >= 1 AND l.l_quantity <= 11 \
                    AND p.p_size >= 1 AND p.p_size <= 5 AND (l.l_shipmode = 'AIR' OR l.l_shipmode = 'REG AIR')) \
                OR (p.p_brand = 'Brand#23' AND l.l_quantity >= 10 AND l.l_quantity <= 20 \
                    AND p.p_size >= 1 AND p.p_size <= 10 AND (l.l_shipmode = 'AIR' OR l.l_shipmode = 'REG AIR'))",
        )
        .unwrap();
    assert_f64_close(json_as_f64(&res_q19.rows[0][0]), exp_q19, "Q19 revenue");

    // LEFT JOIN NULL-padding safety (unmatched left rows MUST survive!)
    let res_left = db
        .query(
            "SELECT r.r_regionkey, n.n_name FROM region AS r \
             LEFT JOIN nation AS n ON r.r_regionkey = n.n_regionkey AND n.n_nationkey = 9999 \
             ORDER BY r.r_regionkey ASC",
        )
        .unwrap();
    assert_eq!(res_left.rows.len(), 4);
    for row in &res_left.rows {
        assert!(matches!(row[1], JsonValue::Null));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_insert_json_each_row_columnar_parity_and_validation() {
    let dir = temp_test_dir("bulk_ndjson");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let make_schema = |name: &str| {
        CustomTableSchema::new(
            name,
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("small_i", CustomColType::Int8),
                CustomColDef::new("u_val", CustomColType::UInt16),
                CustomColDef::new("score", CustomColType::Float64),
                CustomColDef::new("flag", CustomColType::Bool),
                CustomColDef::new("name", CustomColType::Nullable(Box::new(CustomColType::String))),
                CustomColDef::new("def_col", CustomColType::String)
                    .with_default(JsonValue::String("fallback_def".into())),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        )
        .with_allow_extra_columns(false)
    };
    db.custom_tables()
        .create_table(make_schema("t_col"), false)
        .unwrap();
    db.custom_tables()
        .create_table(make_schema("t_ref"), false)
        .unwrap();

    // 1. Edge-case small batch: escapes, Unicode + UTF-16 surrogate emoji, out-of-order keys,
    // duplicate keys (last wins), unknown extra keys (ignored), explicit null, omitted defaults,
    // i64::MIN / i64::MAX, Int8 clamping, empty object `{}`.
    let edge_ndjson = concat!(
        "{\"name\":\"hi \\\"world\\\" \\\\ / \\n\\t\\r\\b\\f \\u0041\\u00e9 \\uD83D\\uDE80\",\"flag\":true,\"score\":3.25,\"u_val\":65535,\"small_i\":200,\"id\":-9223372036854775808,\"unknown_nested\":{\"a\":[1,true,null]}}\n",
        "{\"id\":1,\"id\":2,\"small_i\":-200,\"u_val\":-5,\"score\":-0.5,\"flag\":false,\"name\":\"first\",\"name\":\"second\",\"def_col\":\"custom\"}\n",
        "{\"id\":9223372036854775807,\"small_i\":0,\"u_val\":0,\"score\":0,\"flag\":true,\"name\":null}\n",
        "{}\n",
    );

    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("t_col", edge_ndjson.as_bytes())
            .unwrap(),
        Some(4)
    );
    let ref_rows: Vec<CustomRow> = edge_ndjson
        .lines()
        .map(|l| match json::parse(l).unwrap() {
            JsonValue::Object(m) => m,
            _ => panic!("expected object"),
        })
        .collect();
    db.custom_tables().insert_rows("t_ref", ref_rows).unwrap();

    // Verify bit-for-bit parity BEFORE and AFTER flush!
    assert_eq!(
        db.custom_tables().scan_rows("t_col", false).unwrap(),
        db.custom_tables().scan_rows("t_ref", false).unwrap(),
        "small-batch columnar JSONEachRow must match insert_rows bit-for-bit"
    );
    // Verify emoji surrogate pair decoded properly
    let first_name = db.custom_tables().scan_rows("t_col", false).unwrap()[0]
        .get("name")
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    assert!(first_name.contains("Aé 🚀"), "got {first_name:?}");

    // 2. Large >= 10,000-row direct `.ctseg` batch (x2) + columnar `OPTIMIZE TABLE FINAL`
    let make_bulk = |start_id: usize, n: usize| -> String {
        let mut s = String::with_capacity(n * 110);
        for i in start_id..(start_id + n) {
            let nm = if i % 10 == 0 {
                "null".to_string()
            } else {
                format!("\"row_{}\"", i % 25)
            };
            s.push_str(&format!(
                "{{\"id\":{i},\"small_i\":{},\"u_val\":{},\"score\":{:.3},\"flag\":{},\"name\":{nm}}}\n",
                (i as i64 % 250) - 125,
                i % 5000,
                (i as f64) * 0.125,
                i % 2 == 0
            ));
        }
        s
    };
    let bulk1 = make_bulk(100, 10_500);
    let bulk2 = make_bulk(10_600, 10_500);
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("t_col", bulk1.as_bytes())
            .unwrap(),
        Some(10_500)
    );
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("t_col", bulk2.as_bytes())
            .unwrap(),
        Some(10_500)
    );
    for b in [&bulk1, &bulk2] {
        let rr: Vec<CustomRow> = b
            .lines()
            .map(|l| match json::parse(l).unwrap() {
                JsonValue::Object(m) => m,
                _ => panic!("expected object"),
            })
            .collect();
        db.custom_tables().insert_rows("t_ref", rr).unwrap();
    }

    // Compact both via `OPTIMIZE TABLE ... FINAL` (exercises parallel columnar compaction!)
    let rep = db.custom_tables().compact_table("t_col").unwrap();
    assert_eq!(rep.rows_before, 21_004);
    assert_eq!(rep.rows_after, 21_004);
    db.custom_tables().compact_table("t_ref").unwrap();

    let rows_col = db.custom_tables().scan_rows("t_col", false).unwrap();
    let rows_ref = db.custom_tables().scan_rows("t_ref", false).unwrap();
    assert_eq!(rows_col.len(), rows_ref.len());
    assert_eq!(
        rows_col, rows_ref,
        "large direct-.ctseg columnar ingest + columnar compaction must match insert_rows bit-for-bit"
    );

    // 3. Malformed JSON & non-object line rejections
    for (bad, expect_line) in [
        ("[1, 2, 3]\n", "line 1"),
        ("\"just a string\"\n", "line 1"),
        ("{\"id\": 1}\n{\"id\": 01}\n", "line 2"),
        ("{\"id\": 1,}\n", "line 1"),
        ("{\"id\": 1} trailing\n", "line 1"),
        ("{\"name\": \"unterminated}\n", "line 1"),
        ("{\"name\": \"\\uD800\"}\n", "line 1"),
        ("{\"name\": \"bad\\xescape\"}\n", "line 1"),
    ] {
        let err = db
            .custom_tables()
            .insert_json_each_row_columnar("t_col", bad.as_bytes())
            .expect_err(&format!("expected syntax error for {bad:?}"));
        match err {
            DbError::InvalidArgument(msg) => {
                assert!(
                    msg.contains(expect_line),
                    "expected error mentioning {expect_line}, got: {msg}"
                );
            }
            other => panic!("expected InvalidArgument, got {other:?}"),
        }
    }

    // 4. Mixed-type coercion falls back cleanly (`Ok(None)`) without mutating table
    let mixed = "{\"id\":\"42\",\"small_i\":1,\"u_val\":2,\"score\":1.0,\"flag\":true,\"name\":\"ok\"}\n";
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("t_col", mixed.as_bytes())
            .unwrap(),
        None
    );

    // 5. `allow_extra_columns = true` table: declared-only rows take columnar fast path;
    // rows carrying an extra key cleanly return `Ok(None)` fallback so EXTRA_COL_ID preserves it!
    db.custom_tables()
        .create_table(
            CustomTableSchema::new(
                "t_flex",
                vec![CustomColDef::new("id", CustomColType::Int64)],
                CustomTableEngine::MergeTree,
                vec!["id".into()],
            )
            .with_allow_extra_columns(true),
            false,
        )
        .unwrap();
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("t_flex", b"{\"id\":1}\n")
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("t_flex", b"{\"id\":2,\"extra_field\":\"keep_me\"}\n")
            .unwrap(),
        None
    );

    let _ = fs::remove_dir_all(&dir);
}

// =============================================================================
// Audit Remediation Regression Suite (Area 1: P0-1.1..P1-1.5, Area 2: P0-2.1..P0-2.5)
// =============================================================================

/// Helper for P0-1.2: parse a valid V2 `.ctseg` file, replace one column's compressed block
/// with an LZ4-wrapped custom raw block, recompute offsets/CRCs, and write back atomically.
fn rewrite_ctseg_column_raw_block(seg_path: &std::path::Path, target_col: &str, new_raw: &[u8]) {
    let orig = fs::read(seg_path).expect("read .ctseg");
    assert_eq!(&orig[0..4], b"CTSG");
    let version = u32::from_le_bytes(orig[4..8].try_into().unwrap());
    assert_eq!(version, 2);
    let dir_len = u32::from_le_bytes(orig[56..60].try_into().unwrap()) as usize;
    let dir_raw = &orig[64..64 + dir_len];
    let col_count = u32::from_le_bytes(dir_raw[0..4].try_into().unwrap()) as usize;

    struct RawDirEnt {
        col_id: u32,
        name: String,
        type_bytes: Vec<u8>,
        non_null_count: u32,
        offset: u64,
        compressed_len: u32,
        uncompressed_len: u32,
        block_crc32c: u32,
        zm_bytes: Vec<u8>,
        block_bytes: Vec<u8>,
    }

    let mut pos = 4usize;
    let mut entries = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        let col_id = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let name_len = u16::from_le_bytes(dir_raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let name = std::str::from_utf8(&dir_raw[pos..pos + name_len])
            .unwrap()
            .to_string();
        pos += name_len;
        let type_len = u16::from_le_bytes(dir_raw[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let type_bytes = dir_raw[pos..pos + type_len].to_vec();
        pos += type_len;
        let non_null_count = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let offset = u64::from_le_bytes(dir_raw[pos..pos + 8].try_into().unwrap());
        pos += 8;
        let compressed_len = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let uncompressed_len = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let block_crc32c = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let zm_start = pos;
        let zm_tag = dir_raw[pos];
        pos += 1;
        match zm_tag {
            0 => {}
            1..=3 => pos += 16,
            4 => {
                let min_len = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + min_len;
                let max_len = u32::from_le_bytes(dir_raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4 + max_len;
            }
            other => panic!("unexpected zm tag {other}"),
        }
        let zm_bytes = dir_raw[zm_start..pos].to_vec();
        let block_bytes = orig[offset as usize..(offset as usize + compressed_len as usize)].to_vec();
        entries.push(RawDirEnt {
            col_id,
            name,
            type_bytes,
            non_null_count,
            offset,
            compressed_len,
            uncompressed_len,
            block_crc32c,
            zm_bytes,
            block_bytes,
        });
    }

    let mut replaced = false;
    for ent in &mut entries {
        if ent.name == target_col {
            // V2 LZ4 codec tag = 0
            let mut comp = vec![0u8];
            comp.extend_from_slice(&lz4::compress(new_raw));
            ent.compressed_len = comp.len() as u32;
            ent.uncompressed_len = new_raw.len() as u32;
            ent.block_crc32c = crc32c(&comp);
            ent.block_bytes = comp;
            replaced = true;
        }
    }
    assert!(replaced, "column '{target_col}' not found in .ctseg");

    let encode_dir = |ents: &[RawDirEnt]| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(ents.len() as u32).to_le_bytes());
        for e in ents {
            buf.extend_from_slice(&e.col_id.to_le_bytes());
            buf.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            buf.extend_from_slice(e.name.as_bytes());
            buf.extend_from_slice(&(e.type_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&e.type_bytes);
            buf.extend_from_slice(&e.non_null_count.to_le_bytes());
            buf.extend_from_slice(&e.offset.to_le_bytes());
            buf.extend_from_slice(&e.compressed_len.to_le_bytes());
            buf.extend_from_slice(&e.uncompressed_len.to_le_bytes());
            buf.extend_from_slice(&e.block_crc32c.to_le_bytes());
            buf.extend_from_slice(&e.zm_bytes);
        }
        buf
    };

    let new_dir_len = encode_dir(&entries).len();
    let mut cur_off = (64 + new_dir_len) as u64;
    for ent in &mut entries {
        ent.offset = cur_off;
        cur_off += ent.compressed_len as u64;
    }
    let dir_bytes = encode_dir(&entries);
    assert_eq!(dir_bytes.len(), new_dir_len);

    let mut header_prefix = orig[0..56].to_vec();
    header_prefix.extend_from_slice(&(new_dir_len as u32).to_le_bytes());
    let mut crc_in = header_prefix.clone();
    crc_in.extend_from_slice(&dir_bytes);
    let dir_crc = crc32c(&crc_in);

    let mut out = Vec::new();
    out.extend_from_slice(&header_prefix);
    out.extend_from_slice(&dir_crc.to_le_bytes());
    out.extend_from_slice(&dir_bytes);
    for ent in &entries {
        out.extend_from_slice(&ent.block_bytes);
    }
    let file_crc = crc32c(&out);
    out.extend_from_slice(&file_crc.to_le_bytes());
    out.extend_from_slice(b"CTSG");
    fs::write(seg_path, &out).expect("rewrite .ctseg");
}

#[test]
fn test_audit_p0_1_1_ctseg_over_256mib_no_brick() {
    let dir = temp_test_dir("p0_1_1_256mib");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE big_t (id Int64, payload String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    // Two direct `.ctseg` segments of 10,000 rows x ~14 KiB unique strings (~140 MiB uncompressed each).
    // Combined per-column uncompressed size is ~280 MiB (> 256 MiB Zstd cap), while compressed files
    // are tiny (< 1 MiB). Columnar compaction MUST fall back to chunked row compaction rather than
    // writing an unreadable > 256 MiB column block that bricks the table!
    let pad = "x".repeat(14_000);
    let build_ndjson = |base_id: usize, rows: usize, pad_str: &str| -> Vec<u8> {
        let mut buf = Vec::with_capacity(rows * (pad_str.len() + 36));
        for i in 0..rows {
            let id = base_id + i;
            buf.extend_from_slice(b"{\"id\":");
            buf.extend_from_slice(id.to_string().as_bytes());
            buf.extend_from_slice(b",\"payload\":\"k");
            buf.extend_from_slice(id.to_string().as_bytes());
            buf.push(b'_');
            buf.extend_from_slice(pad_str.as_bytes());
            buf.extend_from_slice(b"\"}\n");
        }
        buf
    };

    let b1 = build_ndjson(1, 10_000, &pad);
    let b2 = build_ndjson(10_001, 10_000, &pad);
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("big_t", &b1)
            .unwrap(),
        Some(10_000)
    );
    drop(b1);
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("big_t", &b2)
            .unwrap(),
        Some(10_000)
    );
    drop(b2);

    // Compact table: MUST succeed via safe fallback and keep the table 100% readable!
    let rep = db.custom_tables().compact_table("big_t").unwrap();
    assert_eq!(rep.rows_before, 20_000);
    assert_eq!(rep.rows_after, 20_000);

    let res = db
        .query("SELECT COUNT(*), MIN(id), MAX(id) FROM big_t WHERE payload LIKE 'k1%'")
        .unwrap();
    assert!(json_as_i64(&res.rows[0][0]) > 0);
    let res_all = db.query("SELECT COUNT(*) FROM big_t").unwrap();
    assert_eq!(json_as_i64(&res_all.rows[0][0]), 20_000);

    // Single direct `.ctseg` ingest exceeding 256 MiB uncompressed (10,000 x 27 KiB = ~270 MiB):
    // MUST return `Ok(None)` fallback BEFORE mutating table/manifest!
    let big_pad = "y".repeat(27_000);
    let b3 = build_ndjson(30_001, 10_000, &big_pad);
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("big_t", &b3)
            .unwrap(),
        None,
        "direct .ctseg write > 256 MiB must cleanly return Ok(None) fallback"
    );
    drop(b3);

    // Table must remain intact and readable with original 20,000 rows.
    let res_after = db.query("SELECT COUNT(*) FROM big_t").unwrap();
    assert_eq!(json_as_i64(&res_after.rows[0][0]), 20_000);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_audit_p0_1_2_corrupt_dict_and_chunked_str_decoders() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // 1. COL_ENC_DICT_STR (6) with dict_len = u32::MAX (must NOT OOM-abort!)
        ("dict_oom", {
            let mut b = vec![6u8, 1u8, 0u8];
            b.extend_from_slice(&u32::MAX.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b
        }),
        // 2. COL_ENC_DICT_STR (6) with valid dict_len=2, code_width=1, but code=250 out of range!
        ("dict_oob_code", {
            let mut b = vec![6u8, 1u8, 0u8];
            b.extend_from_slice(&2u32.to_le_bytes());
            b.extend_from_slice(&1u32.to_le_bytes());
            b.push(b'a');
            b.extend_from_slice(&1u32.to_le_bytes());
            b.push(b'b');
            let mut codes = vec![0u8; 32];
            codes[17] = 250; // OOB code!
            b.extend_from_slice(&codes);
            b
        }),
        // 3. COL_ENC_STRING_CHUNKED (7) with non-canonical tile_rows=16 (!= CT_TILE_ROWS=32768)
        ("chunked_bad_tile_rows", {
            let mut b = vec![7u8];
            b.extend_from_slice(&16u32.to_le_bytes()); // bad tile_rows
            b.extend_from_slice(&2u32.to_le_bytes()); // num_tiles for 32 rows
            b.push(0u8); // has_nulls=0
            b.extend_from_slice(&0u64.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes());
            b
        }),
        // 4. COL_ENC_STRING_CHUNKED (7) with truncated string length/payload inside tile
        ("chunked_truncated_str", {
            let mut b = vec![7u8];
            b.extend_from_slice(&32_768u32.to_le_bytes());
            b.extend_from_slice(&1u32.to_le_bytes());
            b.push(0u8); // has_nulls=0
            b.extend_from_slice(&0u64.to_le_bytes()); // tile_offset[0]=0
            b.extend_from_slice(&9999u32.to_le_bytes()); // bogus len exceeding str_data
            b.extend_from_slice(b"short");
            b
        }),
        // 5. COL_ENC_STRING_CHUNKED (7) with out-of-bounds tile_offset
        ("chunked_oob_offset", {
            let mut b = vec![7u8];
            b.extend_from_slice(&32_768u32.to_le_bytes());
            b.extend_from_slice(&1u32.to_le_bytes());
            b.push(0u8);
            b.extend_from_slice(&999_999u64.to_le_bytes());
            b
        }),
    ];

    for (label, corrupt_raw) in cases {
        let dir = temp_test_dir(&format!("p0_1_2_{label}"));
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.query("CREATE TABLE bad_t (id Int64, s String) ENGINE = MergeTree() ORDER BY id")
                .unwrap();
            let mut nd = String::new();
            for i in 0..32i64 {
                nd.push_str(&format!("{{\"id\":{i},\"s\":\"v{}\"}}\n", i % 2));
            }
            db.custom_tables()
                .insert_json_each_row_columnar("bad_t", nd.as_bytes())
                .unwrap();
            db.custom_tables().flush_table("bad_t").unwrap();
        }

        // Locate the `.ctseg` file and inject the malicious column payload with valid CRCs.
        let tdir = dir.join("custom_tables").join("bad_t");
        let seg_path = fs::read_dir(&tdir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("ctseg"))
            .expect("expected .ctseg file");
        rewrite_ctseg_column_raw_block(&seg_path, "s", &corrupt_raw);

        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for sql in [
            "SELECT MIN(s), MAX(s) FROM bad_t",
            "SELECT COUNT(DISTINCT s) FROM bad_t",
            "SELECT COUNT(*) FROM bad_t WHERE s = 'v0'",
            "SELECT id, s FROM bad_t WHERE s LIKE '%v%'",
        ] {
            let err = db
                .query(sql)
                .expect_err(&format!("{label}: query `{sql}` must return Corruption error"));
            assert!(
                matches!(err, DbError::Corruption(_)),
                "{label}: expected DbError::Corruption for `{sql}`, got {err:?}"
            );
        }
        let scan_err = db
            .custom_tables()
            .scan_rows("bad_t", false)
            .expect_err(&format!("{label}: scan_rows must return Corruption error"));
        assert!(
            matches!(scan_err, DbError::Corruption(_)),
            "{label}: expected DbError::Corruption from scan_rows, got {scan_err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn test_audit_p0_1_3_fast_agg_bool_minmax_and_str_sum_avg_parity() {
    let dir = temp_test_dir("p0_1_3_agg_parity");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Part A: MIN/MAX on Bool columns (single-segment, multi-segment + memtable, GROUP BY, NULLs)
    db.query(
        "CREATE TABLE bool_t (
            grp Int64,
            flag Bool,
            nflag Nullable(Bool)
        ) ENGINE = MergeTree() ORDER BY grp",
    )
    .unwrap();
    let b1 = concat!(
        "{\"grp\":1,\"flag\":true,\"nflag\":true}\n",
        "{\"grp\":1,\"flag\":false,\"nflag\":null}\n",
        "{\"grp\":2,\"flag\":true,\"nflag\":true}\n",
        "{\"grp\":3,\"flag\":false,\"nflag\":null}\n",
    );
    db.custom_tables()
        .insert_json_each_row_columnar("bool_t", b1.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("bool_t").unwrap();

    // Single-segment ungrouped MIN/MAX on Bool
    let r = db
        .query("SELECT MIN(flag), MAX(flag), MIN(nflag), MAX(nflag) FROM bool_t")
        .unwrap();
    assert_eq!(r.rows[0][0], JsonValue::Bool(false));
    assert_eq!(r.rows[0][1], JsonValue::Bool(true));
    assert_eq!(r.rows[0][2], JsonValue::Bool(true));
    assert_eq!(r.rows[0][3], JsonValue::Bool(true));

    // Add memtable rows (tests segment + memtable merge for Bool MIN/MAX + GROUP BY)
    let b2 = concat!(
        "{\"grp\":2,\"flag\":true,\"nflag\":false}\n",
        "{\"grp\":4,\"flag\":false,\"nflag\":null}\n",
    );
    db.custom_tables()
        .insert_json_each_row_columnar("bool_t", b2.as_bytes())
        .unwrap();

    let rg = db
        .query(
            "SELECT grp, MIN(flag), MAX(flag), MIN(nflag), MAX(nflag) \
             FROM bool_t GROUP BY grp ORDER BY grp ASC",
        )
        .unwrap();
    assert_eq!(rg.rows.len(), 4);
    assert_eq!(rg.rows[0], vec![JsonValue::Int(1), JsonValue::Bool(false), JsonValue::Bool(true), JsonValue::Bool(true), JsonValue::Bool(true)]);
    assert_eq!(rg.rows[1], vec![JsonValue::Int(2), JsonValue::Bool(true), JsonValue::Bool(true), JsonValue::Bool(false), JsonValue::Bool(true)]);
    assert_eq!(rg.rows[2], vec![JsonValue::Int(3), JsonValue::Bool(false), JsonValue::Bool(false), JsonValue::Null, JsonValue::Null]);
    assert_eq!(rg.rows[3], vec![JsonValue::Int(4), JsonValue::Bool(false), JsonValue::Bool(false), JsonValue::Null, JsonValue::Null]);

    // Part B: SUM / AVG on String across PlainStr (<16 rows), DictStr (low-card), ChunkedStr (high-card >= 32768)
    for (tbl, count, unique_mod) in [
        ("str_plain", 10usize, 10usize),
        ("str_dict", 64usize, 4usize),
        ("str_chunked", 33_000usize, 33_000usize),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, num_s String) ENGINE = MergeTree() ORDER BY id"
        ))
        .unwrap();
        let mut nd = String::with_capacity(count * 32);
        let mut expected_sum = 0.0f64;
        for i in 0..count {
            let v = ((i % unique_mod) + 1) as f64 + 0.5;
            expected_sum += v;
            nd.push_str(&format!("{{\"id\":{i},\"num_s\":\"{v:.1}\"}}\n"));
        }
        let expected_avg = expected_sum / (count as f64);
        db.custom_tables()
            .insert_json_each_row_columnar(tbl, nd.as_bytes())
            .unwrap();
        db.custom_tables().flush_table(tbl).unwrap();

        let res = db
            .query(&format!("SELECT SUM(num_s), AVG(num_s) FROM {tbl}"))
            .unwrap();
        assert_f64_close(json_as_f64(&res.rows[0][0]), expected_sum, &format!("{tbl} SUM"));
        assert_f64_close(json_as_f64(&res.rows[0][1]), expected_avg, &format!("{tbl} AVG"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_audit_p1_1_4_int64_min_no_panic_and_gt_2p53_exactness() {
    let dir = temp_test_dir("p1_1_4_i64_exact");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE big_ints (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    let two_53: i64 = 1i64 << 53; // 9007199254740992
    let two_53_p1: i64 = two_53 + 1; // 9007199254740993 (rounds to 2^53 as f64!)
    let two_53_p2: i64 = two_53 + 2; // 9007199254740994

    // Segment 1: single-value segment with min == max == 2^53 + 1 (directly tests zone-map pruning!)
    db.custom_tables()
        .insert_json_each_row_columnar("big_ints", format!("{{\"id\":{two_53_p1}}}\n").as_bytes())
        .unwrap();
    db.custom_tables().flush_table("big_ints").unwrap();

    // Segment 2: boundary values including i64::MIN, 2^53, 2^53+1, 2^53+2, i64::MAX
    let seg2 = format!(
        "{{\"id\":{}}}\n{{\"id\":{two_53}}}\n{{\"id\":{two_53_p1}}}\n{{\"id\":{two_53_p2}}}\n{{\"id\":{}}}\n",
        i64::MIN,
        i64::MAX
    );
    db.custom_tables()
        .insert_json_each_row_columnar("big_ints", seg2.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("big_ints").unwrap();

    // Memtable: another 2^53 + 1 row to verify memtable exactness too!
    db.custom_tables()
        .insert_json_each_row_columnar("big_ints", format!("{{\"id\":{two_53_p1}}}\n").as_bytes())
        .unwrap();

    // 1. i64::MIN predicate MUST NOT panic on .abs()!
    let r_min = db
        .query(&format!("SELECT id FROM big_ints WHERE id = {}", i64::MIN))
        .unwrap();
    assert_eq!(r_min.rows.len(), 1);
    assert_eq!(json_as_i64(&r_min.rows[0][0]), i64::MIN);

    let r_gt_min = db
        .query(&format!("SELECT COUNT(*) FROM big_ints WHERE id > {}", i64::MIN))
        .unwrap();
    assert_eq!(json_as_i64(&r_gt_min.rows[0][0]), 6);

    // 2. `WHERE id <> 9007199254740992` MUST keep all three `2^53 + 1` rows (total 6 of 7 rows)!
    let r_neq = db
        .query(&format!("SELECT COUNT(*) FROM big_ints WHERE id <> {two_53}"))
        .unwrap();
    assert_eq!(json_as_i64(&r_neq.rows[0][0]), 6);
    let r_neq_rows = db
        .query(&format!("SELECT id FROM big_ints WHERE id <> {two_53}"))
        .unwrap();
    assert_eq!(r_neq_rows.rows.len(), 6);

    // 3. `WHERE id > 9007199254740992` MUST match all three `2^53 + 1`, `2^53 + 2`, and `i64::MAX` (5 rows)!
    let r_gt = db
        .query(&format!("SELECT COUNT(*) FROM big_ints WHERE id > {two_53}"))
        .unwrap();
    assert_eq!(json_as_i64(&r_gt.rows[0][0]), 5);
    let r_gt_rows = db
        .query(&format!("SELECT id FROM big_ints WHERE id > {two_53}"))
        .unwrap();
    assert_eq!(r_gt_rows.rows.len(), 5);

    // 4. `WHERE id <= 9007199254740992` MUST ONLY match `i64::MIN` and `2^53` (2 rows, NOT `2^53+1`)!
    let r_le = db
        .query(&format!("SELECT COUNT(*) FROM big_ints WHERE id <= {two_53}"))
        .unwrap();
    assert_eq!(json_as_i64(&r_le.rows[0][0]), 2);

    // 5. `WHERE id = 9007199254740992` MUST ONLY match `2^53` (1 row)!
    let r_eq = db
        .query(&format!("SELECT COUNT(*) FROM big_ints WHERE id = {two_53}"))
        .unwrap();
    assert_eq!(json_as_i64(&r_eq.rows[0][0]), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_audit_p1_1_5_nan_deterministic_minmax_and_float32_overflow() {
    let dir = temp_test_dir("p1_1_5_nan_f32");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Part A: NaN in MIN/MAX across 3 parallel tiles (70,000 rows) MUST be 100% deterministic!
    db.query("CREATE TABLE nan_t (id Int64, x Float64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let mut rows = Vec::with_capacity(70_000);
    for i in 0..70_000i64 {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(i));
        let val = if i == 0 || i == 32_768 || i == 65_536 {
            f64::NAN
        } else {
            10.0 + ((i % 90) as f64)
        };
        r.insert("x".into(), JsonValue::Float(val));
        rows.push(r);
    }
    db.custom_tables().insert_rows("nan_t", rows).unwrap();
    db.custom_tables().flush_table("nan_t").unwrap();

    for iter in 0..16 {
        let res = db.query("SELECT MIN(x), MAX(x) FROM nan_t").unwrap();
        let mn = json_as_f64(&res.rows[0][0]);
        let mx = json_as_f64(&res.rows[0][1]);
        assert!(!mn.is_nan(), "iter {iter}: MIN(x) returned NaN");
        assert!(!mx.is_nan(), "iter {iter}: MAX(x) returned NaN");
        assert_f64_close(mn, 10.0, "MIN(x) ignoring NaN");
        assert_f64_close(mx, 99.0, "MAX(x) ignoring NaN");
    }

    // Part B: Float32 overflow (`1e40` -> Infinity after narrowing) must NOT slip into columnar fast path!
    db.query("CREATE TABLE f32_t (id Int64, v Float32) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    let overflow_nd = "{\"id\":1,\"v\":1e40}\n";
    assert_eq!(
        db.custom_tables()
            .insert_json_each_row_columnar("f32_t", overflow_nd.as_bytes())
            .unwrap(),
        None,
        "Float32 overflow to Infinity must fall back cleanly instead of writing Infinity into zone maps"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_audit_p0_2_1_direct_join_rls_non_superuser_can_admin_and_extra_col() {
    let dir = temp_test_dir("p0_2_1_join_rls");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Non-superuser role WITH `can_admin = true` (previously circumvention `r_rls_policies` on direct join!)
    db.create_role(RoleDef {
        role_name: "ops_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();

    let mk_tbl = |name: &str, cols: Vec<CustomColDef>| {
        CustomTableSchema::new(name, cols, CustomTableEngine::MergeTree, vec!["id".into()])
            .with_allow_extra_columns(true)
    };
    db.custom_tables()
        .create_table(
            mk_tbl(
                "l_sec",
                vec![
                    CustomColDef::new("id", CustomColType::Int64),
                    CustomColDef::new("tenant", CustomColType::String),
                ],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .create_table(
            mk_tbl(
                "r_sec",
                vec![
                    CustomColDef::new("id", CustomColType::Int64),
                    CustomColDef::new("val", CustomColType::Int64),
                    CustomColDef::new("tenant", CustomColType::String),
                ],
            ),
            false,
        )
        .unwrap();
    db.custom_tables()
        .create_table(
            mk_tbl(
                "r_extra_sec",
                vec![
                    CustomColDef::new("id", CustomColType::Int64),
                    CustomColDef::new("val", CustomColType::Int64),
                ],
            ),
            false,
        )
        .unwrap();

    let mut l_rows = Vec::new();
    let mut r_rows = Vec::new();
    let mut re_rows = Vec::new();
    for (id, l_ten, r_ten, val) in [
        (1i64, "t1", "t1", 100i64),
        (2i64, "t1", "t2", 200i64), // right side belongs to t2 -> MUST be filtered out by r_sec RLS!
        (3i64, "t2", "t1", 300i64), // left side belongs to t2 -> MUST be filtered out by l_sec RLS!
    ] {
        let mut lr = CustomRow::new();
        lr.insert("id".into(), JsonValue::Int(id));
        lr.insert("tenant".into(), JsonValue::String(l_ten.into()));
        l_rows.push(lr);

        let mut rr = CustomRow::new();
        rr.insert("id".into(), JsonValue::Int(id));
        rr.insert("val".into(), JsonValue::Int(val));
        rr.insert("tenant".into(), JsonValue::String(r_ten.into()));
        r_rows.push(rr);

        let mut rer = CustomRow::new();
        rer.insert("id".into(), JsonValue::Int(id));
        rer.insert("val".into(), JsonValue::Int(val));
        rer.insert("ext_tenant".into(), JsonValue::String(r_ten.into())); // stored in __extra!
        re_rows.push(rer);
    }
    db.custom_tables().insert_rows("l_sec", l_rows).unwrap();
    db.custom_tables().insert_rows("r_sec", r_rows).unwrap();
    db.custom_tables()
        .insert_rows("r_extra_sec", re_rows)
        .unwrap();
    for t in ["l_sec", "r_sec", "r_extra_sec"] {
        db.custom_tables().flush_table(t).unwrap();
    }

    for (pname, tbl, col) in [
        ("pol_l", "l_sec", "tenant"),
        ("pol_r", "r_sec", "tenant"),
        ("pol_re", "r_extra_sec", "ext_tenant"),
    ] {
        db.create_policy(RlsPolicy {
            policy_name: pname.into(),
            table_name: tbl.into(),
            role_name: "ops_admin".into(),
            filter_column: col.into(),
            filter_value: "t1".into(),
            created_ns: 1,
        })
        .unwrap();
    }

    // 1. Direct join on declared RLS columns (neither `tenant` column is in SELECT!):
    // MUST enforce RLS on BOTH `l_sec` and `r_sec` for non-superuser `can_admin` role!
    let res = db
        .query_as_role(
            "SELECT l.id, r.val FROM l_sec AS l INNER JOIN r_sec AS r ON l.id = r.id ORDER BY l.id ASC",
            Some("ops_admin"),
        )
        .unwrap();
    assert_eq!(
        res.rows,
        vec![vec![JsonValue::Int(1), JsonValue::Int(100)]],
        "non-superuser can_admin role must see ONLY id=1 (both sides tenant=t1)"
    );

    // 2. Direct join where right table RLS filter column lives in `__extra`:
    // MUST decode `__extra` (not prune it away & over-filter to 0 rows) AND still exclude id=2!
    let res_extra = db
        .query_as_role(
            "SELECT l.id, re.val FROM l_sec AS l INNER JOIN r_extra_sec AS re ON l.id = re.id ORDER BY l.id ASC",
            Some("ops_admin"),
        )
        .unwrap();
    assert_eq!(
        res_extra.rows,
        vec![vec![JsonValue::Int(1), JsonValue::Int(100)]],
        "extra-column RLS policy on joined table must decode __extra and return id=1"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_audit_p0_2_2_join_unqualified_columns_not_dropped() {
    let dir = temp_test_dir("p0_2_2_unqual_join");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE uq_l (id Int64, l_name String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query(
        "CREATE TABLE uq_r (id Int64, r_name String, r_rank Int64) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar(
            "uq_l",
            b"{\"id\":1,\"l_name\":\"L1\"}\n{\"id\":2,\"l_name\":\"L2\"}\n",
        )
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar(
            "uq_r",
            b"{\"id\":1,\"r_name\":\"R1\",\"r_rank\":5}\n{\"id\":2,\"r_name\":\"R2\",\"r_rank\":20}\n",
        )
        .unwrap();
    db.custom_tables().flush_table("uq_l").unwrap();
    db.custom_tables().flush_table("uq_r").unwrap();

    // Unqualified column in SELECT
    let r1 = db
        .query("SELECT l.id, r_name FROM uq_l AS l JOIN uq_r AS r ON l.id = r.id ORDER BY l.id ASC")
        .unwrap();
    assert_eq!(r1.rows.len(), 2);
    assert_eq!(json_as_str(&r1.rows[0][1]), "R1");
    assert_eq!(json_as_str(&r1.rows[1][1]), "R2");

    // Unqualified column in WHERE
    let r2 = db
        .query(
            "SELECT l.id, r.r_name FROM uq_l AS l JOIN uq_r AS r ON l.id = r.id \
             WHERE r_rank > 10 ORDER BY l.id ASC",
        )
        .unwrap();
    assert_eq!(r2.rows.len(), 1);
    assert_eq!(json_as_i64(&r2.rows[0][0]), 2);
    assert_eq!(json_as_str(&r2.rows[0][1]), "R2");

    // Unqualified column in ORDER BY
    let r3 = db
        .query("SELECT l.id, l_name FROM uq_l AS l JOIN uq_r AS r ON l.id = r.id ORDER BY r_rank DESC")
        .unwrap();
    assert_eq!(r3.rows.len(), 2);
    assert_eq!(json_as_i64(&r3.rows[0][0]), 2);
    assert_eq!(json_as_str(&r3.rows[0][1]), "L2");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_audit_p0_2_3_mixed_inner_then_right_and_full_join() {
    let dir = temp_test_dir("p0_2_3_mixed_joins");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE ja (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE jb (id Int64, val Nullable(Int64)) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE jc (id Int64, label String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    db.custom_tables()
        .insert_json_each_row_columnar("ja", b"{\"id\":1}\n{\"id\":2}\n")
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("jb", b"{\"id\":1,\"val\":10}\n")
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("jc", b"{\"id\":1,\"label\":\"c1\"}\n{\"id\":3,\"label\":\"c3\"}\n")
        .unwrap();
    for t in ["ja", "jb", "jc"] {
        db.custom_tables().flush_table(t).unwrap();
    }

    // 1. INNER JOIN + RIGHT JOIN + WHERE b.val IS NULL:
    // MUST NOT push `b.val IS NULL` into `jb` (which would fabricate a phantom NULL row for c.id=1)!
    let r1 = db
        .query(
            "SELECT c.id, c.label, b.val \
             FROM ja AS a \
             INNER JOIN jb AS b ON a.id = b.id \
             RIGHT JOIN jc AS c ON b.id = c.id \
             WHERE b.val IS NULL \
             ORDER BY c.id ASC",
        )
        .unwrap();
    assert_eq!(
        r1.rows,
        vec![vec![
            JsonValue::Int(3),
            JsonValue::String("c3".into()),
            JsonValue::Null
        ]],
        "INNER + RIGHT JOIN with WHERE b.val IS NULL must return ONLY unmatched c.id=3"
    );

    // 2. Empty INNER JOIN followed by RIGHT JOIN / FULL OUTER JOIN:
    // MUST NOT break early and drop all rows from `jc`!
    db.query("CREATE TABLE ja_empty (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("ja_empty", b"{\"id\":999}\n")
        .unwrap();
    db.custom_tables().flush_table("ja_empty").unwrap();

    let r2 = db
        .query(
            "SELECT c.id, c.label \
             FROM ja_empty AS a \
             INNER JOIN jb AS b ON a.id = b.id \
             RIGHT JOIN jc AS c ON b.id = c.id \
             ORDER BY c.id ASC",
        )
        .unwrap();
    assert_eq!(r2.rows.len(), 2);
    assert_eq!(json_as_i64(&r2.rows[0][0]), 1);
    assert_eq!(json_as_i64(&r2.rows[1][0]), 3);

    let r3 = db
        .query(
            "SELECT c.id, c.label \
             FROM ja_empty AS a \
             INNER JOIN jb AS b ON a.id = b.id \
             FULL OUTER JOIN jc AS c ON b.id = c.id \
             ORDER BY c.id ASC",
        )
        .unwrap();
    assert_eq!(r3.rows.len(), 2);
    assert_eq!(json_as_i64(&r3.rows[0][0]), 1);
    assert_eq!(json_as_i64(&r3.rows[1][0]), 3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_audit_p0_2_4_semijoin_unaliased_left_table() {
    let dir = temp_test_dir("p0_2_4_unaliased_left");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE ord_u (orderkey Int64, custkey Int64) ENGINE = MergeTree() ORDER BY orderkey")
        .unwrap();
    db.query("CREATE TABLE cust_u (custkey Int64, cname String) ENGINE = MergeTree() ORDER BY custkey")
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar(
            "ord_u",
            b"{\"orderkey\":10,\"custkey\":1}\n{\"orderkey\":20,\"custkey\":2}\n{\"orderkey\":30,\"custkey\":99}\n",
        )
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar(
            "cust_u",
            b"{\"custkey\":1,\"cname\":\"Alice\"}\n{\"custkey\":2,\"cname\":\"Bob\"}\n",
        )
        .unwrap();
    db.custom_tables().flush_table("ord_u").unwrap();
    db.custom_tables().flush_table("cust_u").unwrap();

    // Unaliased left table referenced as `ord_u.custkey` in ON clause:
    let r1 = db
        .query(
            "SELECT ord_u.orderkey, c.cname \
             FROM ord_u JOIN cust_u AS c ON ord_u.custkey = c.custkey \
             ORDER BY ord_u.orderkey ASC",
        )
        .unwrap();
    assert_eq!(r1.rows.len(), 2);
    assert_eq!(json_as_i64(&r1.rows[0][0]), 10);
    assert_eq!(json_as_str(&r1.rows[0][1]), "Alice");
    assert_eq!(json_as_i64(&r1.rows[1][0]), 20);
    assert_eq!(json_as_str(&r1.rows[1][1]), "Bob");

    // Unaliased left table referenced with bare `custkey` in ON clause:
    let r2 = db
        .query(
            "SELECT orderkey, c.cname \
             FROM ord_u JOIN cust_u AS c ON custkey = c.custkey \
             ORDER BY orderkey ASC",
        )
        .unwrap();
    assert_eq!(r2.rows.len(), 2);
    assert_eq!(json_as_i64(&r2.rows[0][0]), 10);
    assert_eq!(json_as_str(&r2.rows[0][1]), "Alice");
    assert_eq!(json_as_i64(&r2.rows[1][0]), 20);
    assert_eq!(json_as_str(&r2.rows[1][1]), "Bob");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_audit_p0_2_5_join_where_in_subquery() {
    let dir = temp_test_dir("p0_2_5_in_subquery");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE sq_l (id Int64, grp Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE sq_r (id Int64, val Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE sq_allow (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    db.custom_tables()
        .insert_json_each_row_columnar(
            "sq_l",
            b"{\"id\":1,\"grp\":10}\n{\"id\":2,\"grp\":20}\n{\"id\":3,\"grp\":30}\n",
        )
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar(
            "sq_r",
            b"{\"id\":1,\"val\":100}\n{\"id\":2,\"val\":200}\n{\"id\":3,\"val\":300}\n",
        )
        .unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("sq_allow", b"{\"id\":1}\n{\"id\":3}\n")
        .unwrap();
    for t in ["sq_l", "sq_r", "sq_allow"] {
        db.custom_tables().flush_table(t).unwrap();
    }

    let r_in = db
        .query(
            "SELECT l.id, r.val \
             FROM sq_l AS l INNER JOIN sq_r AS r ON l.id = r.id \
             WHERE r.id IN (SELECT id FROM sq_allow) \
             ORDER BY l.id ASC",
        )
        .unwrap();
    assert_eq!(
        r_in.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(100)],
            vec![JsonValue::Int(3), JsonValue::Int(300)],
        ]
    );

    let r_not_in = db
        .query(
            "SELECT l.id, r.val \
             FROM sq_l AS l INNER JOIN sq_r AS r ON l.id = r.id \
             WHERE r.id NOT IN (SELECT id FROM sq_allow) \
             ORDER BY l.id ASC",
        )
        .unwrap();
    assert_eq!(
        r_not_in.rows,
        vec![vec![JsonValue::Int(2), JsonValue::Int(200)]]
    );

    let _ = fs::remove_dir_all(&dir);
}
