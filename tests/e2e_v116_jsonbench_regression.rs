//! Permanent CI end-to-end regression test for Official JSONBench (`ClickHouse/JSONBench`)
//! recursive `.ctseg` JSON dot-path shredding, lossless reconstruction, TDE compatibility,
//! lexer `$`-key support, sparse-segment residual Bloom soundness, and ALL 5 official queries
//! (`Q1`–`Q5`) with exact parity against row-scan evaluation and `query_cache_hits == 0`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::{parse as json_parse, JsonValue};
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::storage::custom_tables::{CustomColType, CustomRow};
use trajectdb::{DbConfig, QueryResult, TrajectDb};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v116_jsonbench_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

const Q1_SQL: &str = "SELECT data.commit.collection AS event, count() AS count FROM bluesky GROUP BY event ORDER BY count DESC;";
const Q2_SQL: &str = "SELECT data.commit.collection AS event, count() AS count, uniqExact(data.did) AS users FROM bluesky WHERE data.kind = 'commit' AND data.commit.operation = 'create' GROUP BY event ORDER BY count DESC;";
const Q3_SQL: &str = "SELECT data.commit.collection AS event, toHour(fromUnixTimestamp64Micro(data.time_us)) AS hour_of_day, count() AS count FROM bluesky WHERE data.kind = 'commit' AND data.commit.operation = 'create' AND data.commit.collection IN ('app.bsky.feed.post', 'app.bsky.feed.repost', 'app.bsky.feed.like') GROUP BY event, hour_of_day ORDER BY hour_of_day, event;";
const Q4_SQL: &str = "SELECT data.did::String AS user_id, min(fromUnixTimestamp64Micro(data.time_us)) AS first_post_ts FROM bluesky WHERE data.kind = 'commit' AND data.commit.operation = 'create' AND data.commit.collection = 'app.bsky.feed.post' GROUP BY user_id ORDER BY first_post_ts ASC LIMIT 3;";
const Q5_SQL: &str = "SELECT data.did::String AS user_id, date_diff('milliseconds', min(fromUnixTimestamp64Micro(data.time_us)), max(fromUnixTimestamp64Micro(data.time_us))) AS activity_span FROM bluesky WHERE data.kind = 'commit' AND data.commit.operation = 'create' AND data.commit.collection = 'app.bsky.feed.post' GROUP BY user_id ORDER BY activity_span DESC LIMIT 3;";

fn parse_json(s: &str) -> JsonValue {
    json_parse(s).unwrap_or_else(|e| panic!("failed to parse JSON {s}: {e}"))
}

fn open_db(dir: &PathBuf, key_ring: Option<KeyRing>) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.enable_query_cache = false;
    cfg.query_cache_capacity = 0;
    cfg.key_ring = key_ring;
    TrajectDb::open(cfg).unwrap()
}

fn row_str(v: &JsonValue) -> Option<&str> {
    match v {
        JsonValue::String(s) => Some(s.as_str()),
        JsonValue::Null => None,
        other => panic!("expected String or Null, got {other:?}"),
    }
}

fn row_i64(v: &JsonValue) -> i64 {
    match v {
        JsonValue::Int(x) => *x,
        other => panic!("expected Int, got {other:?}"),
    }
}

#[test]
fn test_json_shred_lossless_roundtrip_sql_ndjson_and_tde() {
    let dir = temp_test_dir("lossless_tde");
    let kr_valid = KeyRing::new(1, derive_key_from_secret("v116-jsonbench-tde-master"));
    let kr_wrong = KeyRing::new(1, derive_key_from_secret("v116-jsonbench-tde-wrong"));

    // Carefully crafted JSON objects testing every lossless edge case:
    // - nested objects up to depth 9 (depth 9 stays in residual!)
    // - arrays (`langs`, `facets`)
    // - literal dots in key names (`"a.b"` alongside `"a": {"b": ...}`)
    // - `$`-prefixed key (`commit.record.$type`)
    // - type-overflow (`commit.record.subject` String vs Object; `mixed` Int vs String vs Bool)
    // - explicit JSON `null`, empty object `{}`, booleans, floats, escaped quotes/unicode
    let ndjson_rows: Vec<&str> = vec![
        r#"{"did":"did:plc:u1","time_us":1732206349000167,"kind":"commit","active":true,"score":1.5,"mixed":42,"a.b":"literal_dot","a":{"b":"nested_dot"},"reply":null,"empty_obj":{},"commit":{"operation":"create","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"hello \"world\"\nline2","langs":["en","ja"],"subject":{"cid":"bafy1","uri":"at://u1/post/1"}}},"deep":{"d2":{"d3":{"d4":{"d5":{"d6":{"d7":{"d8":{"d9":"beyond_max_depth"}}}}}}}}}"#,
        r#"{"did":"did:plc:u2","time_us":1732206349500200,"kind":"commit","active":false,"score":2.25,"mixed":"now_a_string","a.b":"literal_dot_2","a":{"b":"nested_dot_2"},"commit":{"operation":"create","collection":"app.bsky.graph.follow","record":{"$type":"app.bsky.graph.follow","subject":"did:plc:u1"}}}"#,
        r#"{"did":"did:plc:u3","time_us":1732206350000300,"kind":"identity","active":true,"score":0.0,"mixed":true,"identity":{"did":"did:plc:u3","handle":"u3.bsky.social","seq":99}}"#,
        r#"{}"#,
    ];

    let sql_insert_json = r#"{"did":"did:plc:u4","time_us":1732206351000400,"kind":"commit","active":true,"score":3.75,"mixed":7,"a.b":"sql_dot","a":{"b":"sql_nested"},"commit":{"operation":"create","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"from_sql_insert","langs":["en"]}}}"#;

    let mut expected_all: Vec<JsonValue> = ndjson_rows.iter().map(|s| parse_json(s)).collect();
    expected_all.push(parse_json(sql_insert_json));
    expected_all.push(JsonValue::Null);

    {
        let db = open_db(&dir, Some(kr_valid.clone()));
        db.query("CREATE TABLE events (data JSON) ENGINE = MergeTree")
            .unwrap();

        // Segment 1: Zero-AST streaming NDJSON bulk shredder
        let slices: Vec<&[u8]> = ndjson_rows.iter().map(|s| s.as_bytes()).collect();
        let seg1 = db
            .ingest_ndjson_json_column_no_wal("events", "data", &slices)
            .unwrap();
        assert!(seg1 >= 1);

        // Segment 2: AST path (`insert_row` + `flush_table`) including a SQL NULL row!
        let mut r1: CustomRow = BTreeMap::new();
        r1.insert("data".to_string(), parse_json(sql_insert_json));
        let mut r2: CustomRow = BTreeMap::new();
        r2.insert("data".to_string(), JsonValue::Null);
        db.custom_tables()
            .insert_rows("events", vec![r1, r2])
            .unwrap();
        db.custom_tables().flush_table("events").unwrap();

        // Verify unquoted `$`-key SQL works (`data.commit.record.$type`)!
        let dollar_res = db
            .query(
                "SELECT data.commit.record.$type AS rec_type, count() AS cnt \
                 FROM events \
                 WHERE data.kind = 'commit' \
                 GROUP BY rec_type \
                 ORDER BY cnt DESC, rec_type ASC;",
            )
            .unwrap();
        assert_eq!(dollar_res.rows.len(), 2);
        assert_eq!(row_str(&dollar_res.rows[0][0]), Some("app.bsky.feed.post"));
        assert_eq!(row_i64(&dollar_res.rows[0][1]), 2);
        assert_eq!(
            row_str(&dollar_res.rows[1][0]),
            Some("app.bsky.graph.follow")
        );
        assert_eq!(row_i64(&dollar_res.rows[1][1]), 1);

        // Verify type-overflowed columns are NOT falsely pushed down (`resolve_json_subcol` == None),
        // while clean columns ARE resolved!
        assert!(
            db.custom_tables()
                .resolve_json_subcol("events", "data", "did")
                .is_some()
        );
        assert!(
            db.custom_tables()
                .resolve_json_subcol("events", "data", "commit.record.$type")
                .is_some()
        );
        assert!(
            db.custom_tables()
                .resolve_json_subcol("events", "data", "mixed")
                .is_none(),
            "type-overflow path 'mixed' must NOT bypass residual!"
        );
        assert!(
            db.custom_tables()
                .resolve_json_subcol("events", "data", "commit.record.subject")
                .is_none(),
            "type-overflow path 'commit.record.subject' must NOT bypass residual!"
        );

        // Verify 100% lossless `SELECT data` reconstruction across both segments!
        let sel = db.query("SELECT data FROM events;").unwrap();
        assert_eq!(sel.rows.len(), expected_all.len());
        let actual: Vec<JsonValue> = sel.rows.into_iter().map(|mut r| r.remove(0)).collect();
        assert_eq!(actual, expected_all);
        assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    }

    // Reopen under WRONG TDE key must fail closed!
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.query_cache_capacity = 0;
        cfg.key_ring = Some(kr_wrong);
        let bad_open = TrajectDb::open(cfg);
        assert!(
            bad_open.is_err(),
            "reopening TDE-encrypted shredded JSON table with wrong key must fail closed"
        );
    }

    // Reopen under VALID TDE key preserves 100% lossless JSON & fast-agg sub-columns!
    {
        let db = open_db(&dir, Some(kr_valid));
        let sel = db.query("SELECT data FROM events;").unwrap();
        let actual: Vec<JsonValue> = sel.rows.into_iter().map(|mut r| r.remove(0)).collect();
        assert_eq!(actual, expected_all);

        let dollar_res = db
            .query(
                "SELECT data.commit.record.$type AS rec_type, count() AS cnt \
                 FROM events \
                 WHERE data.kind = 'commit' \
                 GROUP BY rec_type \
                 ORDER BY cnt DESC, rec_type ASC;",
            )
            .unwrap();
        assert_eq!(dollar_res.rows.len(), 2);
        assert_eq!(row_str(&dollar_res.rows[0][0]), Some("app.bsky.feed.post"));
        assert_eq!(row_i64(&dollar_res.rows[0][1]), 2);
        assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    }

    let _ = fs::remove_dir_all(&dir);
}

fn build_bluesky_segments() -> (Vec<String>, Vec<String>, Vec<String>) {
    // Timestamps in UTC 2024-11-21:
    // - 14:00:00.000000 UTC = 1_732_197_600_000_000 us
    // - 15:00:00.000000 UTC = 1_732_201_200_000_000 us
    // - 16:00:00.000000 UTC = 1_732_204_800_000_000 us
    const H14: i64 = 1_732_197_600_000_000;
    const H15: i64 = 1_732_201_200_000_000;
    const H16: i64 = 1_732_204_800_000_000;

    let commit_event = |did: &str, time_us: i64, op: &str, col: &str, extra: &str| -> String {
        format!(
            r#"{{"did":"{did}","time_us":{time_us},"kind":"commit","commit":{{"rev":"rev1","operation":"{op}","collection":"{col}","rkey":"rk1","record":{{"$type":"{col}"{extra}}}}}}}"#
        )
    };
    let identity_event = |did: &str, time_us: i64| -> String {
        format!(
            r#"{{"did":"{did}","time_us":{time_us},"kind":"identity","identity":{{"did":"{did}","handle":"h.bsky.social","seq":1}}}}"#
        )
    };
    let account_event = |did: &str, time_us: i64| -> String {
        format!(
            r#"{{"did":"{did}","time_us":{time_us},"kind":"account","account":{{"active":true,"did":"{did}","seq":2}}}}"#
        )
    };

    // Segment 1: commits + identities across hours 14, 15, 16.
    // Carefully construct Q4 (earliest posts) and Q5 (boundary-crossing ms span!):
    // - did:plc:alpha posts at:
    //     min_us = H14 + 100_900 (ms bucket = ...100)
    //     max_us = H14 + 914_100 (ms bucket = ...914) -> boundary diff = 814 ms, elapsed = 813_200 us -> 813 ms!
    //   This directly verifies ClickHouse/DuckDB discrete millisecond boundary semantics!
    // - did:plc:beta posts at:
    //     min_us = H14 + 50_000  (earliest overall!)
    //     max_us = H14 + 550_000 (span = 500 ms)
    // - did:plc:gamma posts at:
    //     min_us = H14 + 75_000  (2nd earliest overall!)
    //     max_us = H14 + 775_200 (span = 700 ms, straddling seg 1 -> seg 2!)
    // - did:plc:delta posts at:
    //     min_us = H14 + 90_000  (3rd earliest overall!)
    //     max_us = H15 + 1_000   (span = 3_599_911 ms? Wait: H15 - H14 = 3_600_000 ms, so
    //                             (H15 + 1_000)/1000 - (H14 + 90_000)/1000 = 3_600_001 - 90 = 3_599_911 ms!)
    let seg1 = vec![
        // Posts (create)
        commit_event("did:plc:beta", H14 + 50_000, "create", "app.bsky.feed.post", r#","text":"beta1""#),
        commit_event("did:plc:gamma", H14 + 75_000, "create", "app.bsky.feed.post", r#","text":"gamma1""#),
        commit_event("did:plc:delta", H14 + 90_000, "create", "app.bsky.feed.post", r#","text":"delta1""#),
        commit_event("did:plc:alpha", H14 + 100_900, "create", "app.bsky.feed.post", r#","text":"alpha1""#),
        commit_event("did:plc:alpha", H14 + 914_100, "create", "app.bsky.feed.post", r#","text":"alpha2""#),
        commit_event("did:plc:eps", H15 + 200_000, "create", "app.bsky.feed.post", r#","text":"eps1""#),
        // Post (delete - MUST be excluded from Q2/Q3/Q4/Q5, INCLUDED in Q1!)
        commit_event("did:plc:beta", H14 + 10_000, "delete", "app.bsky.feed.post", ""),
        // Likes (create) - with subject as Object
        commit_event("did:plc:alpha", H14 + 10_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c1","uri":"u1"}"#),
        commit_event("did:plc:alpha", H14 + 20_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c2","uri":"u2"}"#),
        commit_event("did:plc:beta", H15 + 10_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c3","uri":"u3"}"#),
        commit_event("did:plc:gamma", H16 + 10_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c4","uri":"u4"}"#),
        // Reposts (create)
        commit_event("did:plc:beta", H15 + 30_000, "create", "app.bsky.feed.repost", r#","subject":{"cid":"c5","uri":"u5"}"#),
        // Follows (create) - subject as String (type overflow vs like/repost!)
        commit_event("did:plc:alpha", H14 + 40_000, "create", "app.bsky.graph.follow", r#","subject":"did:plc:beta""#),
        commit_event("did:plc:delta", H15 + 40_000, "create", "app.bsky.graph.follow", r#","subject":"did:plc:alpha""#),
        // Identity (no commit.collection -> NULL group in Q1!)
        identity_event("did:plc:id1", H14 + 5_000),
    ];

    // Segment 2: cross-segment shared DIDs for Q2 uniqExact & Q4/Q5 min/max!
    let seg2 = vec![
        // Posts (create)
        commit_event("did:plc:beta", H14 + 550_000, "create", "app.bsky.feed.post", r#","text":"beta2""#),
        commit_event("did:plc:gamma", H14 + 775_200, "create", "app.bsky.feed.post", r#","text":"gamma2""#),
        commit_event("did:plc:delta", H15 + 1_000, "create", "app.bsky.feed.post", r#","text":"delta2""#),
        commit_event("did:plc:eps", H15 + 200_000, "create", "app.bsky.feed.post", r#","text":"eps2_same_ts""#),
        // Likes (create) - duplicate did:plc:alpha across segments + new did:plc:zeta!
        commit_event("did:plc:alpha", H16 + 50_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c6","uri":"u6"}"#),
        commit_event("did:plc:zeta", H16 + 60_000, "create", "app.bsky.feed.like", r#","subject":{"cid":"c7","uri":"u7"}"#),
        // Reposts (create) - same did:plc:beta + new did:plc:eta
        commit_event("did:plc:beta", H15 + 70_000, "create", "app.bsky.feed.repost", r#","subject":{"cid":"c8","uri":"u8"}"#),
        commit_event("did:plc:eta", H16 + 70_000, "create", "app.bsky.feed.repost", r#","subject":{"cid":"c9","uri":"u9"}"#),
        // Follow (delete - included in Q1, excluded from Q2..Q5)
        commit_event("did:plc:gamma", H16 + 80_000, "delete", "app.bsky.graph.follow", ""),
        // Identity (NULL group in Q1)
        identity_event("did:plc:id2", H15 + 5_000),
    ];

    // Segment 3: SPARSE segment with ZERO `commit` events (tests sparse all-NULL virtual column + residual Bloom!)
    let seg3 = vec![
        account_event("did:plc:acc1", H16 + 100_000),
        account_event("did:plc:acc2", H16 + 200_000),
        identity_event("did:plc:id3", H16 + 300_000),
    ];

    (seg1, seg2, seg3)
}

fn assert_q1_to_q5_expected(results: &[QueryResult; 5]) {
    // Q1: 5 groups (post: 11, like: 6, NULL: 5, repost: 3, follow: 3)
    // Wait: let's verify counts:
    //   post: seg1(6 create + 1 delete) + seg2(4 create) = 11
    //   like: seg1(4) + seg2(2) = 6
    //   NULL: seg1(1 id) + seg2(1 id) + seg3(3 acc/id) = 5
    //   repost: seg1(1) + seg2(2) = 3
    //   follow: seg1(2) + seg2(1 delete) = 3
    let q1 = &results[0];
    assert_eq!(q1.rows.len(), 5, "Q1 rows: {:?}", q1.rows);
    assert_eq!(row_str(&q1.rows[0][0]), Some("app.bsky.feed.post"));
    assert_eq!(row_i64(&q1.rows[0][1]), 11);
    assert_eq!(row_str(&q1.rows[1][0]), Some("app.bsky.feed.like"));
    assert_eq!(row_i64(&q1.rows[1][1]), 6);
    assert_eq!(row_str(&q1.rows[2][0]), None, "Q1 must preserve NULL group");
    assert_eq!(row_i64(&q1.rows[2][1]), 5);
    // Rows 3 & 4 tie at count = 3 (`follow` and `repost`)
    let mut tie3: Vec<(Option<&str>, i64)> = q1.rows[3..5]
        .iter()
        .map(|r| (row_str(&r[0]), row_i64(&r[1])))
        .collect();
    tie3.sort();
    assert_eq!(
        tie3,
        vec![
            (Some("app.bsky.feed.repost"), 3),
            (Some("app.bsky.graph.follow"), 3),
        ]
    );

    // Q2: WHERE kind = 'commit' AND commit.operation = 'create'
    //   post: count=10, uniqExact(did)=5 (beta, gamma, delta, alpha, eps)
    //   like: count=6, uniqExact(did)=4 (alpha, beta, gamma, zeta)
    //   repost: count=3, uniqExact(did)=2 (beta, eta)
    //   follow: count=2, uniqExact(did)=2 (alpha, delta)
    let q2 = &results[1];
    assert_eq!(q2.rows.len(), 4, "Q2 rows: {:?}", q2.rows);
    assert_eq!(
        q2.rows
            .iter()
            .map(|r| (row_str(&r[0]), row_i64(&r[1]), row_i64(&r[2])))
            .collect::<Vec<_>>(),
        vec![
            (Some("app.bsky.feed.post"), 10, 5),
            (Some("app.bsky.feed.like"), 6, 4),
            (Some("app.bsky.feed.repost"), 3, 2),
            (Some("app.bsky.graph.follow"), 2, 2),
        ]
    );

    // Q3: hour_of_day x event IN (post, repost, like), ORDER BY hour_of_day, event
    //   h=14: like=2, post=7 (seg1: 5 create + seg2: beta2, gamma2)
    //   h=15: like=1, post=3 (seg1: eps1 + seg2: delta2, eps2), repost=2 (seg1: beta + seg2: beta)
    //   h=16: like=3 (seg1: gamma + seg2: alpha, zeta), repost=1 (seg2: eta)
    let q3 = &results[2];
    assert_eq!(
        q3.rows
            .iter()
            .map(|r| (row_str(&r[0]), row_i64(&r[1]), row_i64(&r[2])))
            .collect::<Vec<_>>(),
        vec![
            (Some("app.bsky.feed.like"), 14, 2),
            (Some("app.bsky.feed.post"), 14, 7),
            (Some("app.bsky.feed.like"), 15, 1),
            (Some("app.bsky.feed.post"), 15, 3),
            (Some("app.bsky.feed.repost"), 15, 2),
            (Some("app.bsky.feed.like"), 16, 3),
            (Some("app.bsky.feed.repost"), 16, 1),
        ]
    );

    // Q4: earliest 3 post creators (timestamps in ns = us * 1000)
    const H14: i64 = 1_732_197_600_000_000;
    let q4 = &results[3];
    assert_eq!(
        q4.rows
            .iter()
            .map(|r| (row_str(&r[0]), row_i64(&r[1])))
            .collect::<Vec<_>>(),
        vec![
            (Some("did:plc:beta"), (H14 + 50_000) * 1_000),
            (Some("did:plc:gamma"), (H14 + 75_000) * 1_000),
            (Some("did:plc:delta"), (H14 + 90_000) * 1_000),
        ]
    );

    // Q5: top 3 activity_span in milliseconds (discrete ms boundary crossings!):
    //   delta: floor((H15 + 1_000)/1000) - floor((H14 + 90_000)/1000) = 3_600_001 - 90 = 3_599_911
    //   alpha: floor((H14 + 914_100)/1000) - floor((H14 + 100_900)/1000) = 914 - 100 = 814 (NOT 813!)
    //   gamma: floor((H14 + 775_200)/1000) - floor((H14 + 75_000)/1000) = 775 - 75 = 700
    let q5 = &results[4];
    assert_eq!(
        q5.rows
            .iter()
            .map(|r| (row_str(&r[0]), row_i64(&r[1])))
            .collect::<Vec<_>>(),
        vec![
            (Some("did:plc:delta"), 3_599_911),
            (Some("did:plc:alpha"), 814),
            (Some("did:plc:gamma"), 700),
        ]
    );
}

#[test]
fn test_jsonbench_all_5_official_queries_exact_and_row_scan_parity() {
    let dir = temp_test_dir("q1_to_q5_parity");
    let db = open_db(&dir, None);

    db.query("CREATE TABLE bluesky (data JSON) ENGINE = MergeTree")
        .unwrap();
    db.query("CREATE TABLE bluesky_mem (data JSON) ENGINE = MergeTree")
        .unwrap();

    let (seg1, seg2, seg3) = build_bluesky_segments();

    // Ingest 3 segments into `bluesky` via zero-AST streaming shredder
    for seg in [&seg1, &seg2, &seg3] {
        let slices: Vec<&[u8]> = seg.iter().map(String::as_bytes).collect();
        db.ingest_ndjson_json_column_no_wal("bluesky", "data", &slices)
            .unwrap();
    }

    // Insert identical rows into `bluesky_mem` WITHOUT flushing -> guarantees row-scan fallback!
    let mut mem_rows = Vec::new();
    for seg in [&seg1, &seg2, &seg3] {
        for line in seg {
            let mut r: CustomRow = BTreeMap::new();
            r.insert("data".to_string(), parse_json(line));
            mem_rows.push(r);
        }
    }
    db.custom_tables()
        .insert_rows("bluesky_mem", mem_rows)
        .unwrap();

    // Confirm shredded sub-columns resolved across all 3 segments (including sparse Segment 3!)
    for (path, expected_ty) in [
        ("kind", CustomColType::String),
        ("did", CustomColType::String),
        ("time_us", CustomColType::Int64),
        ("commit.operation", CustomColType::String),
        ("commit.collection", CustomColType::String),
    ] {
        let resolved = db
            .custom_tables()
            .resolve_json_subcol("bluesky", "data", path)
            .unwrap_or_else(|| panic!("expected promoted sub-column for path '{path}'"));
        assert_eq!(resolved.col_type, expected_ty);
    }
    assert!(
        db.custom_tables()
            .resolve_json_subcol("bluesky", "data", "commit.record.subject")
            .is_none(),
        "polymorphic commit.record.subject (String vs Object) must not resolve"
    );
    assert!(
        db.custom_tables()
            .resolve_json_subcol("bluesky_mem", "data", "did")
            .is_none(),
        "memtable-resident control table must take row-scan path"
    );

    let queries = [Q1_SQL, Q2_SQL, Q3_SQL, Q4_SQL, Q5_SQL];
    // Expected max distinct column blocks touched per query across 3 segments (proves fast-agg
    // shredded pushdown ran and did NOT fall back to full-table row scan + JSON reconstruction!):
    // - Q1: 1 subcol (`commit.collection`) across 2 non-sparse segs -> <= 2 blocks
    // - Q2: 4 subcols (`kind`, `commit.operation`, `commit.collection`, `did`) across <=3 segs -> <= 12 blocks
    // - Q3: 4 subcols (`kind`, `commit.operation`, `commit.collection`, `time_us`) -> <= 12 blocks
    // - Q4: 5 subcols (`kind`, `commit.operation`, `commit.collection`, `did`, `time_us`) -> <= 15 blocks
    // - Q5: 5 subcols (`kind`, `commit.operation`, `commit.collection`, `did`, `time_us`) -> <= 15 blocks
    // (A full-row-scan fallback would read ALL ~14+ subcols + residual JSON = 40+ blocks!)
    let max_blocks_per_q = [3usize, 12, 12, 15, 15];
    let fast_results: [QueryResult; 5] = std::array::from_fn(|i| {
        db.custom_tables().clear_block_cache();
        let res = db.query(queries[i]).unwrap();
        let (_hits, _misses, _used, entries) = db.custom_tables().block_cache_stats();
        assert!(
            entries <= max_blocks_per_q[i],
            "Q{} read {entries} blocks (expected <= {}), indicating unwanted row-scan fallback!",
            i + 1,
            max_blocks_per_q[i]
        );
        res
    });
    assert_q1_to_q5_expected(&fast_results);

    // Compare every query against row-scan fallback on `bluesky_mem`!
    for (idx, sql) in queries.iter().enumerate() {
        let mem_sql = sql.replace("FROM bluesky", "FROM bluesky_mem");
        let mem_res = db.query(&mem_sql).unwrap();
        if idx == 0 {
            // Q1 has a 2-way tie at count=3; compare sorted sets!
            let mut a = fast_results[idx].rows.clone();
            let mut b = mem_res.rows.clone();
            a.sort_by(|x, y| format!("{x:?}").cmp(&format!("{y:?}")));
            b.sort_by(|x, y| format!("{x:?}").cmp(&format!("{y:?}")));
            assert_eq!(a, b, "Q1 fast-agg vs row-scan mismatch");
        } else {
            assert_eq!(
                fast_results[idx].rows,
                mem_res.rows,
                "Q{} fast-agg vs row-scan mismatch",
                idx + 1
            );
        }
    }

    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_jsonbench_all_5_official_queries_single_segment_fast_lanes() {
    let dir = temp_test_dir("q1_to_q5_single_seg");
    let db = open_db(&dir, None);
    db.query("CREATE TABLE bluesky (data JSON) ENGINE = MergeTree")
        .unwrap();

    let (seg1, seg2, seg3) = build_bluesky_segments();
    let mut all_lines: Vec<String> = Vec::new();
    all_lines.extend(seg1);
    all_lines.extend(seg2);
    all_lines.extend(seg3);
    let slices: Vec<&[u8]> = all_lines.iter().map(String::as_bytes).collect();
    db.ingest_ndjson_json_column_no_wal("bluesky", "data", &slices)
        .unwrap();

    let queries = [Q1_SQL, Q2_SQL, Q3_SQL, Q4_SQL, Q5_SQL];
    let results: [QueryResult; 5] = std::array::from_fn(|i| db.query(queries[i]).unwrap());
    assert_q1_to_q5_expected(&results);
    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_jsonbench_many_segments_gt_workers_parity() {
    // Regression guard: ingest 24 segments (> typical 16-vCPU worker count) so `num_tasks > max_workers`
    // in `ct_radix_agg.rs` multi-segment Q2/Q3/Q4/Q5 fast paths is always exercised in CI!
    let dir = temp_test_dir("q1_to_q5_24segs");
    let db = open_db(&dir, None);
    db.query("CREATE TABLE bluesky (data JSON) ENGINE = MergeTree")
        .unwrap();

    const SEGS: usize = 24;
    const BASE_US: i64 = 1_733_061_600_000_000; // 2024-12-01 14:00:00 UTC
    for s in 0..SEGS {
        let did = format!("did:plc:u{s:02}");
        let ts1 = BASE_US + (s as i64) * 10_000;
        let ts2 = ts1 + ((s as i64) + 1) * 1_000_000;
        let lines = [
            format!(
                r#"{{"did":"{did}","time_us":{ts1},"kind":"commit","commit":{{"operation":"create","collection":"app.bsky.feed.post","record":{{"$type":"app.bsky.feed.post","text":"a"}}}}}}"#
            ),
            format!(
                r#"{{"did":"{did}","time_us":{ts2},"kind":"commit","commit":{{"operation":"create","collection":"app.bsky.feed.post","record":{{"$type":"app.bsky.feed.post","text":"b"}}}}}}"#
            ),
            format!(
                r#"{{"did":"{did}","time_us":{ts1},"kind":"commit","commit":{{"operation":"create","collection":"app.bsky.feed.like"}}}}"#
            ),
        ];
        let slices: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
        db.ingest_ndjson_json_column_no_wal("bluesky", "data", &slices)
            .unwrap();
    }

    let q1 = db.query(Q1_SQL).unwrap();
    assert_eq!(row_i64(&q1.rows[0][1]), (SEGS * 2) as i64, "Q1 post count");
    assert_eq!(row_i64(&q1.rows[1][1]), SEGS as i64, "Q1 like count");

    let q2 = db.query(Q2_SQL).unwrap();
    assert_eq!(row_i64(&q2.rows[0][1]), (SEGS * 2) as i64, "Q2 post count");
    assert_eq!(row_i64(&q2.rows[0][2]), SEGS as i64, "Q2 distinct post users");
    assert_eq!(row_i64(&q2.rows[1][1]), SEGS as i64, "Q2 like count");
    assert_eq!(row_i64(&q2.rows[1][2]), SEGS as i64, "Q2 distinct like users");

    let q3 = db.query(Q3_SQL).unwrap();
    let q3_sum: i64 = q3.rows.iter().map(|r| row_i64(&r[2])).sum();
    assert_eq!(q3_sum, (SEGS * 3) as i64, "Q3 total across all 24 segments");

    let q4 = db.query(Q4_SQL).unwrap();
    assert_eq!(q4.rows.len(), 3);
    assert_eq!(row_str(&q4.rows[0][0]), Some("did:plc:u00"));

    let q5 = db.query(Q5_SQL).unwrap();
    assert_eq!(q5.rows.len(), 3);
    assert_eq!(row_str(&q5.rows[0][0]), Some("did:plc:u23"));
    assert_eq!(row_i64(&q5.rows[0][1]), 24_000);

    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn json_dotted_literal_key_vs_nested_path_flush_parity() {
    let dir = temp_test_dir("dotted_vs_nested");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE t_dot (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO t_dot VALUES \
         (1, '{\"http\":{\"status\":200}}'), \
         (2, '{\"http.status\":500}'), \
         (3, '{\"a.b\":42,\"a\":{\"b\":7}}')",
    )
    .unwrap();

    // Positive control table with only nested objects (no dotted literal keys).
    db.query("CREATE TABLE t_nested_only (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_nested_only VALUES (1, '{\"http\":{\"status\":200}}')")
        .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_table("t_dot").unwrap();
            db.custom_tables().flush_table("t_nested_only").unwrap();
        }
        let lit_cnt = db
            .query("SELECT count() FROM t_dot WHERE payload.http.status = 500")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&lit_cnt[0][0]),
            1,
            "[{phase}] payload.http.status = 500 must match literal dotted key"
        );

        let extract_cnt = db
            .query("SELECT count() FROM t_dot WHERE JSONExtractInt(payload, 'http.status') = 200")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&extract_cnt[0][0]),
            1,
            "[{phase}] JSONExtractInt(payload, 'http.status') = 200 must fall back to nested key"
        );

        let both_sum = db
            .query("SELECT sum(payload.a.b) FROM t_dot WHERE id = 3")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&both_sum[0][0]),
            42,
            "[{phase}] literal dotted key a.b must win over nested a.b in aggregates"
        );

        let ctrl_cnt = db
            .query("SELECT count() FROM t_nested_only WHERE payload.http.status = 200")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&ctrl_cnt[0][0]),
            1,
            "[{phase}] nested-only positive control"
        );
    }

    // Level-2 vs level-3 determinism check on flushed segments:
    // At apply level 2, prior-release behavior resolves `payload.http.status` via the nested
    // sub-column without checking alternate dotted-literal key spellings; at level 3, the
    // shredded fast path declines and falls back to exact dotted-literal evaluation.
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        assert!(
            db.custom_tables()
                .resolve_json_subcol("t_dot", "payload", "http.status")
                .is_some(),
            "level-2 apply must keep prior-release shredded resolution for nested http.status"
        );
        let l2_lit = db
            .query("SELECT count() FROM t_dot WHERE payload.http.status = 500")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&l2_lit[0][0]),
            0,
            "level-2 apply must preserve prior-release filter result for dotted literal key"
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        assert!(
            db.custom_tables()
                .resolve_json_subcol("t_dot", "payload", "http.status")
                .is_none(),
            "level-3 apply must decline shredded subcol when dotted literal key exists"
        );
        let l3_lit = db
            .query("SELECT count() FROM t_dot WHERE payload.http.status = 500")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&l3_lit[0][0]),
            1,
            "level-3 apply must match dotted literal key on flushed segments"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn json_path_object_segment_not_treated_as_null_after_flush() {
    let dir = temp_test_dir("json_obj_segment_not_null");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE t_obj (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    // Segment 1: scalar `args`.
    db.query("INSERT INTO t_obj VALUES (1, '{\"args\":\"x\"}')")
        .unwrap();
    db.custom_tables().flush_table("t_obj").unwrap();

    // Segment 2: object `args` plus a row truly missing `args` as positive NULL control.
    db.query("INSERT INTO t_obj VALUES (2, '{\"args\":{\"q\":1}}'), (3, '{\"other\":9}')")
        .unwrap();

    for phase in ["before_second_flush", "after_second_flush", "after_optimize"] {
        match phase {
            "after_second_flush" => {
                db.custom_tables().flush_table("t_obj").unwrap();
            }
            "after_optimize" => {
                db.query("OPTIMIZE TABLE t_obj FINAL").unwrap();
            }
            _ => {}
        }

        let cnt = db
            .query("SELECT count(payload.args) FROM t_obj")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            2,
            "[{phase}] count(payload.args) must include object-valued segment"
        );

        let nn = db
            .query("SELECT count() FROM t_obj WHERE payload.args IS NOT NULL")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&nn[0][0]),
            2,
            "[{phase}] WHERE payload.args IS NOT NULL must include object-valued segment"
        );

        // Positive control: row 3 genuinely lacks `args` and must be counted by IS NULL.
        let is_null = db
            .query("SELECT count() FROM t_obj WHERE payload.args IS NULL")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&is_null[0][0]),
            1,
            "[{phase}] WHERE payload.args IS NULL positive control"
        );

        let gb = db
            .query("SELECT payload.args, count() FROM t_obj GROUP BY payload.args")
            .unwrap()
            .rows;
        let null_grp_cnt: i64 = gb
            .iter()
            .filter(|r| matches!(r[0], JsonValue::Null))
            .map(|r| row_i64(&r[1]))
            .sum();
        assert_eq!(
            null_grp_cnt, 1,
            "[{phase}] GROUP BY payload.args must only place row 3 in NULL group, got {gb:?}"
        );
    }

    // Level-2 vs level-3 determinism check for write-side parent Bloom hashing and read-side
    // promoted-child guarding: flush a 2-segment table under level 2 (no parent object hash in
    // residual Bloom) and verify level 2 preserves prior-release count=1 while level 3 recovers
    // count=2 via promoted-child fallback.
    db.query("CREATE TABLE t_obj_l2 (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        db.query("INSERT INTO t_obj_l2 VALUES (1, '{\"args\":\"x\"}')")
            .unwrap();
        db.custom_tables().flush_table("t_obj_l2").unwrap();
        db.query("INSERT INTO t_obj_l2 VALUES (2, '{\"args\":{\"q\":1}}'), (3, '{\"other\":9}')")
            .unwrap();
        db.custom_tables().flush_table("t_obj_l2").unwrap();

        assert!(
            db.custom_tables()
                .resolve_json_subcol("t_obj_l2", "payload", "args")
                .is_some(),
            "level-2 apply must keep prior-release shredded resolution when flushed at level 2"
        );
        let l2_cnt = db
            .query("SELECT count(payload.args) FROM t_obj_l2")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&l2_cnt[0][0]),
            1,
            "level-2 apply must preserve prior-release count(payload.args) on level-2 segments"
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        assert!(
            db.custom_tables()
                .resolve_json_subcol("t_obj_l2", "payload", "args")
                .is_none(),
            "level-3 apply must detect promoted child args.q on pre-level-3 segments"
        );
        let l3_cnt = db
            .query("SELECT count(payload.args) FROM t_obj_l2")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&l3_cnt[0][0]),
            2,
            "level-3 apply must count both scalar and object-valued args segments"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn json_shred_node_local_flush_compact_ndjson_and_snapshot_import_respect_shard_apply_level() {
    let dir = temp_test_dir("json_shred_node_local_l2");
    let db = open_db(&dir, None);
    // Simulate a Multi-Raft node whose shard 0 is still at apply level 2, running maintenance
    // paths OUTSIDE any `ApplyLevelScope`.
    db.custom_tables().set_shard_apply_level(0, 2);

    // 1. Node-local flush_table outside ApplyLevelScope.
    db.query("CREATE TABLE t_obj_l2_flush (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_obj_l2_flush VALUES (1, '{\"args\":\"x\"}')")
        .unwrap();
    db.custom_tables().flush_table("t_obj_l2_flush").unwrap();
    db.query(
        "INSERT INTO t_obj_l2_flush VALUES (2, '{\"args\":{\"q\":1}}'), (3, '{\"other\":9}')",
    )
    .unwrap();
    db.custom_tables().flush_table("t_obj_l2_flush").unwrap();

    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let cnt = db
            .query("SELECT count(payload.args) FROM t_obj_l2_flush")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            1,
            "node-local flush on level-2 shard must preserve pre-level-3 Bloom behavior"
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        let cnt = db
            .query("SELECT count(payload.args) FROM t_obj_l2_flush")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            2,
            "level-3 read must recover object-valued args on level-2 flushed segment"
        );
    }

    // 2. Node-local compact_table outside ApplyLevelScope (time-partitioned so scalar and object
    //    partitions remain distinct segments across compaction rewrite).
    db.query(
        "CREATE TABLE t_obj_l2_cmp (id Int64, ts DateTime, payload JSON) \
         ENGINE = MergeTree PARTITION BY toStartOfHour(ts) ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t_obj_l2_cmp VALUES (1, 0, '{\"args\":\"x\"}')")
        .unwrap();
    db.custom_tables().flush_table("t_obj_l2_cmp").unwrap();
    db.query("INSERT INTO t_obj_l2_cmp VALUES (2, 3600, '{\"args\":{\"q\":1}}')")
        .unwrap();
    db.custom_tables().flush_table("t_obj_l2_cmp").unwrap();
    db.query("INSERT INTO t_obj_l2_cmp VALUES (3, 3600, '{\"other\":9}')")
        .unwrap();
    db.custom_tables().flush_table("t_obj_l2_cmp").unwrap();
    db.custom_tables().compact_table("t_obj_l2_cmp").unwrap();

    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let cnt = db
            .query("SELECT count(payload.args) FROM t_obj_l2_cmp")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            1,
            "node-local compact_table on level-2 shard must preserve pre-level-3 Bloom behavior"
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        let cnt = db
            .query("SELECT count(payload.args) FROM t_obj_l2_cmp")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            2,
            "level-3 read must count both partitions after level-2 compaction"
        );
    }

    // 3. Node-local ingest_ndjson_json_column_no_wal outside ApplyLevelScope.
    db.query("CREATE TABLE t_obj_l2_ndjson (payload JSON) ENGINE = MergeTree")
        .unwrap();
    let s1: [&[u8]; 1] = [br#"{"args":"x"}"#];
    let s2: [&[u8]; 2] = [br#"{"args":{"q":1}}"#, br#"{"other":9}"#];
    db.ingest_ndjson_json_column_no_wal("t_obj_l2_ndjson", "payload", &s1)
        .unwrap();
    db.ingest_ndjson_json_column_no_wal("t_obj_l2_ndjson", "payload", &s2)
        .unwrap();
    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let cnt = db
            .query("SELECT count(payload.args) FROM t_obj_l2_ndjson")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            1,
            "node-local NDJSON ingest on level-2 shard must preserve pre-level-3 Bloom behavior"
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        let cnt = db
            .query("SELECT count(payload.args) FROM t_obj_l2_ndjson")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            2,
            "level-3 read must count both segments after level-2 NDJSON ingest"
        );
    }

    // 4. Node-local import_snapshot_chunk_bytes into a level-2 store outside ApplyLevelScope:
    //    import one chunk with scalar `args` and a second chunk with object `args`.
    let dir_imp = temp_test_dir("json_shred_node_local_l2_imp");
    let db_imp = open_db(&dir_imp, None);
    db_imp.custom_tables().set_shard_apply_level(0, 2);

    let mut exported_chunks: Vec<String> = Vec::new();
    db.custom_tables()
        .stream_snapshot_chunks_at_level(64 * 1024, 2, |chunk| {
            exported_chunks.push(chunk);
            Ok(())
        })
        .unwrap();
    let reset_chunk = exported_chunks
        .iter()
        .find(|c| c.contains(r#""reset":true"#))
        .expect("reset chunk")
        .clone();
    db_imp
        .custom_tables()
        .import_snapshot_chunk_bytes(reset_chunk.as_bytes())
        .unwrap();
    let chunk_scalar = r#"{"v":2,"table":"t_obj_l2_flush","rows":[{"write_seq":1,"data":{"id":1,"payload":{"args":"x"}}}]}"#;
    let chunk_object = r#"{"v":2,"table":"t_obj_l2_flush","rows":[{"write_seq":2,"data":{"id":2,"payload":{"args":{"q":1}}}},{"write_seq":3,"data":{"id":3,"payload":{"other":9}}}]}"#;
    db_imp
        .custom_tables()
        .import_snapshot_chunk_bytes(chunk_scalar.as_bytes())
        .unwrap();
    db_imp
        .custom_tables()
        .import_snapshot_chunk_bytes(chunk_object.as_bytes())
        .unwrap();

    {
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
        let cnt = db_imp
            .query("SELECT count(payload.args) FROM t_obj_l2_flush")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            1,
            "import_snapshot_chunk_bytes on level-2 shard must preserve pre-level-3 Bloom behavior"
        );
    }
    {
        let _l3 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(3);
        let cnt = db_imp
            .query("SELECT count(payload.args) FROM t_obj_l2_flush")
            .unwrap()
            .rows;
        assert_eq!(
            row_i64(&cnt[0][0]),
            2,
            "level-3 read must recover object-valued args after level-2 snapshot chunk import"
        );
    }

    drop(db_imp);
    drop(db);
    let _ = fs::remove_dir_all(&dir_imp);
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn jshred_wide_table_keeps_fast_path_via_dotted_key_meta() {
    let dir = temp_test_dir("wide_dotted_meta");
    let db = open_db(&dir, None);

    // 1. AST-flushed wide JSON table with 400 distinct residual keys (saturates 256-bit residual
    //    Bloom filter) and zero literal dotted keys: nested promoted path `a.b` MUST keep its
    //    shredded sub-column fast path!
    db.query("CREATE TABLE j_wide_clean (id Int64, data JSON) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let mut rows = Vec::with_capacity(400);
    for i in 0..400i64 {
        let mut obj = BTreeMap::new();
        let mut inner = BTreeMap::new();
        inner.insert("b".to_string(), JsonValue::Int(i + 1));
        obj.insert("a".to_string(), JsonValue::Object(inner));
        obj.insert(format!("extra_field_{i}"), JsonValue::Int(i));
        let mut row = CustomRow::new();
        row.insert("id".into(), JsonValue::Int(i));
        row.insert("data".into(), JsonValue::Object(obj));
        rows.push(row);
    }
    db.custom_tables().insert_rows("j_wide_clean", rows).unwrap();
    db.custom_tables().flush_table("j_wide_clean").unwrap();

    let resolved = db
        .custom_tables()
        .resolve_json_subcol("j_wide_clean", "data", "a.b");
    assert!(
        resolved.is_some(),
        "wide JSON table with 400 distinct non-dotted keys must retain shredded fast path for a.b"
    );
    let sum_res = db
        .query("SELECT sum(data.a.b) FROM j_wide_clean")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&sum_res[0][0]), 400 * 401 / 2);

    // 2. Streaming NDJSON-ingested wide JSON table with 400 distinct residual keys + 1 unrelated
    //    literal dotted key ("x.y"): `a.b` STILL retains its shredded fast path via dotted_bloom!
    db.query("CREATE TABLE j_wide_ndjson (data JSON) ENGINE = MergeTree ORDER BY ()")
        .unwrap();
    let ndjson_owned: Vec<String> = (0..400)
        .map(|i| {
            if i == 0 {
                format!(r#"{{"a":{{"b":{}}},"x.y":1,"k_{i}":{i}}}"#, i + 1)
            } else {
                format!(r#"{{"a":{{"b":{}}},"k_{i}":{i}}}"#, i + 1)
            }
        })
        .collect();
    let ndjson_refs: Vec<&[u8]> = ndjson_owned.iter().map(|s| s.as_bytes()).collect();
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("j_wide_ndjson", "data", &ndjson_refs)
        .unwrap();
    let resolved_nd = db
        .custom_tables()
        .resolve_json_subcol("j_wide_ndjson", "data", "a.b");
    assert!(
        resolved_nd.is_some(),
        "NDJSON wide table with unrelated dotted key x.y must retain fast path for a.b"
    );
    let sum_nd = db
        .query("SELECT sum(data.a.b) FROM j_wide_ndjson")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&sum_nd[0][0]), 400 * 401 / 2);

    // 3. Soundness check: when a conflicting literal dotted key "a.b" IS present in residual,
    //    resolve_json_subcol MUST decline so results match row evaluation!
    db.query("CREATE TABLE j_wide_conflict (data JSON) ENGINE = MergeTree ORDER BY ()")
        .unwrap();
    let conflict_owned: Vec<String> = (0..400)
        .map(|i| {
            if i == 0 {
                r#"{"a.b":1000,"k_0":0}"#.to_string()
            } else {
                format!(r#"{{"a":{{"b":1}},"k_{i}":{i}}}"#)
            }
        })
        .collect();
    let conflict_refs: Vec<&[u8]> = conflict_owned.iter().map(|s| s.as_bytes()).collect();
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("j_wide_conflict", "data", &conflict_refs)
        .unwrap();
    assert!(
        db.custom_tables()
            .resolve_json_subcol("j_wide_conflict", "data", "a.b")
            .is_none(),
        "conflicting literal dotted key a.b in residual must decline shredded fast path"
    );
    let sum_conf = db
        .query("SELECT sum(data.a.b) FROM j_wide_conflict")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&sum_conf[0][0]), 1000 + 399);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn jshred_legacy_v1132_files_keep_fast_path_and_detect_conflicts_across_reopen() {
    let dir = temp_test_dir("legacy_v1132_dotted_cache");

    // 1. Write legacy pre-level-3 segments (no __jshred_flags: directory entry) covering:
    //    - AST flush with 500 flat non-dotted keys + promoted `a.b`
    //    - AST flush with 500 flat non-dotted keys + promoted `a.b` + conflicting literal `"a.b"`
    //    - NDJSON ingest with 500 flat dotted keys + promoted literal `"http.status_code"`
    {
        let db = open_db(&dir, None);
        let _l2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);

        db.query("CREATE TABLE leg_flat_clean (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let mut rows = Vec::with_capacity(500);
        for i in 0..500i64 {
            let mut obj = BTreeMap::new();
            let mut inner = BTreeMap::new();
            inner.insert("b".to_string(), JsonValue::Int(i + 1));
            obj.insert("a".to_string(), JsonValue::Object(inner));
            obj.insert(format!("flat_k_{i}"), JsonValue::Int(i));
            let mut row = CustomRow::new();
            row.insert("id".into(), JsonValue::Int(i));
            row.insert("payload".into(), JsonValue::Object(obj));
            rows.push(row);
        }
        db.custom_tables().insert_rows("leg_flat_clean", rows).unwrap();
        db.custom_tables().flush_table("leg_flat_clean").unwrap();

        db.query("CREATE TABLE leg_flat_conflict (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let mut crows = Vec::with_capacity(500);
        for i in 0..500i64 {
            let mut obj = BTreeMap::new();
            if i == 0 {
                obj.insert("a.b".to_string(), JsonValue::Int(10_000));
            } else {
                let mut inner = BTreeMap::new();
                inner.insert("b".to_string(), JsonValue::Int(1));
                obj.insert("a".to_string(), JsonValue::Object(inner));
            }
            obj.insert(format!("flat_k_{i}"), JsonValue::Int(i));
            let mut row = CustomRow::new();
            row.insert("id".into(), JsonValue::Int(i));
            row.insert("payload".into(), JsonValue::Object(obj));
            crows.push(row);
        }
        db.custom_tables()
            .insert_rows("leg_flat_conflict", crows)
            .unwrap();
        db.custom_tables().flush_table("leg_flat_conflict").unwrap();

        db.query("CREATE TABLE leg_ndjson_dotted (payload JSON) ENGINE = MergeTree ORDER BY ()")
            .unwrap();
        let nd_owned: Vec<String> = (0..500)
            .map(|i| {
                let status = if i % 5 == 0 { 200 } else { 404 };
                format!(r#"{{"http.status_code":{status},"attr.{i}":{i}}}"#)
            })
            .collect();
        let nd_refs: Vec<&[u8]> = nd_owned.iter().map(|s| s.as_bytes()).collect();
        db.custom_tables()
            .ingest_ndjson_json_column_no_wal("leg_ndjson_dotted", "payload", &nd_refs)
            .unwrap();
    }

    // Verify the legacy .ctseg files on disk really lack `__jshred_flags:` (exact v1.13.2 layout).
    for tbl in ["leg_flat_clean", "leg_flat_conflict", "leg_ndjson_dotted"] {
        let tbl_dir = dir.join("custom_tables").join(tbl);
        let mut saw_ctseg = false;
        for ent in fs::read_dir(&tbl_dir).unwrap().flatten() {
            if ent.path().extension().and_then(|s| s.to_str()) == Some("ctseg") {
                saw_ctseg = true;
                let bytes = fs::read(ent.path()).unwrap();
                assert!(
                    bytes.windows(b"__jshred_meta:".len()).any(|w| w == b"__jshred_meta:"),
                    "{tbl} legacy segment must contain __jshred_meta:"
                );
                assert!(
                    !bytes.windows(b"__jshred_flags:".len()).any(|w| w == b"__jshred_flags:"),
                    "{tbl} legacy segment must NOT contain __jshred_flags:"
                );
            }
        }
        assert!(saw_ctseg, "{tbl} must have flushed .ctseg file");
    }

    // 2. Reopen at level 3 / standalone and verify:
    //    (a) legacy file without dotted keys retains the shredded fast path on repeated queries,
    //    (b) legacy file with a conflicting literal dotted key declines and returns exact sum,
    //    (c) legacy NDJSON file with 500 flat dotted keys retains fast path for JSONExtractInt.
    let db = open_db(&dir, None);
    for pass in 0..2 {
        assert!(
            db.custom_tables()
                .resolve_json_subcol("leg_flat_clean", "payload", "a.b")
                .is_some(),
            "pass {pass}: legacy 500-key file without dotted keys must retain fast path"
        );
        let sum_clean = db
            .query("SELECT sum(payload.a.b) FROM leg_flat_clean")
            .unwrap()
            .rows;
        assert_eq!(row_i64(&sum_clean[0][0]), 500 * 501 / 2);

        assert!(
            db.custom_tables()
                .resolve_json_subcol("leg_flat_conflict", "payload", "a.b")
                .is_none(),
            "pass {pass}: legacy file with conflicting literal dotted key a.b must decline fast path"
        );
        let sum_conf = db
            .query("SELECT sum(payload.a.b) FROM leg_flat_conflict")
            .unwrap()
            .rows;
        assert_eq!(row_i64(&sum_conf[0][0]), 10_000 + 499);

        let escaped_http =
            trajectdb::storage::custom_tables::escape_jshred_key_seg("http.status_code");
        assert!(
            db.custom_tables()
                .resolve_json_subcol("leg_ndjson_dotted", "payload", &escaped_http)
                .is_some(),
            "pass {pass}: legacy 500-dotted-key NDJSON file must retain fast path for JSONExtractInt"
        );
        let cnt_http = db
            .query("SELECT count() FROM leg_ndjson_dotted WHERE JSONExtractInt(payload, 'http.status_code') = 200")
            .unwrap()
            .rows;
        assert_eq!(row_i64(&cnt_http[0][0]), 100);
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn jshred_dynamic_path_bloom_keeps_fast_path_for_http_status_code_and_hundreds_of_dotted_keys() {
    let dir = temp_test_dir("dynamic_bloom_dotted_and_http");
    let db = open_db(&dir, None);
    let escaped_http =
        trajectdb::storage::custom_tables::escape_jshred_key_seg("http.status_code").into_owned();

    // 1. New file with literal `"http.status_code"` + 600 distinct nested residual keys
    //    (saturates 256-bit residual Bloom, exercises dynamically-sized nested_bloom).
    db.query("CREATE TABLE new_http_nested (payload JSON) ENGINE = MergeTree ORDER BY ()")
        .unwrap();
    let http_nested: Vec<String> = (0..600)
        .map(|i| {
            let code = if i % 4 == 0 { 200 } else { 503 };
            format!(r#"{{"http.status_code":{code},"meta":{{"field_{i}":{i}}}}}"#)
        })
        .collect();
    let http_nested_refs: Vec<&[u8]> = http_nested.iter().map(|s| s.as_bytes()).collect();
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("new_http_nested", "payload", &http_nested_refs)
        .unwrap();
    assert!(
        db.custom_tables()
            .resolve_json_subcol("new_http_nested", "payload", &escaped_http)
            .is_some(),
        "JSONExtractInt(payload, 'http.status_code') must stay on fast path in new files with 600 nested keys"
    );
    let cnt = db
        .query("SELECT count() FROM new_http_nested WHERE JSONExtractInt(payload, 'http.status_code') = 200")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&cnt[0][0]), 150);

    // 2. Soundness: same 600 nested keys + 1 row holding conflicting nested `{"http":{"status_code":200}}`
    //    in residual MUST decline fast path so JSONExtractInt fallback includes that row!
    db.query("CREATE TABLE new_http_nested_conflict (payload JSON) ENGINE = MergeTree ORDER BY ()")
        .unwrap();
    let http_conf: Vec<String> = (0..600)
        .map(|i| {
            if i == 0 {
                r#"{"http":{"status_code":200},"meta":{"field_0":0}}"#.to_string()
            } else {
                let code = if i % 4 == 0 { 200 } else { 503 };
                format!(r#"{{"http.status_code":{code},"meta":{{"field_{i}":{i}}}}}"#)
            }
        })
        .collect();
    let http_conf_refs: Vec<&[u8]> = http_conf.iter().map(|s| s.as_bytes()).collect();
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("new_http_nested_conflict", "payload", &http_conf_refs)
        .unwrap();
    assert!(
        db.custom_tables()
            .resolve_json_subcol("new_http_nested_conflict", "payload", &escaped_http)
            .is_none(),
        "conflicting nested http.status_code in residual must decline fast path"
    );
    let cnt_conf = db
        .query("SELECT count() FROM new_http_nested_conflict WHERE JSONExtractInt(payload, 'http.status_code') = 200")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&cnt_conf[0][0]), 150);

    // 3. New file with 600 distinct dotted keys (`"attr.0".."attr.599"`) + promoted nested `a.b`
    //    + promoted literal `"http.status_code"`, via BOTH AST flush and streaming NDJSON ingest!
    db.query("CREATE TABLE new_600_dotted_ast (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let mut ast_rows = Vec::with_capacity(600);
    for i in 0..600i64 {
        let mut obj = BTreeMap::new();
        let mut inner = BTreeMap::new();
        inner.insert("b".to_string(), JsonValue::Int(i + 1));
        obj.insert("a".to_string(), JsonValue::Object(inner));
        obj.insert(
            "http.status_code".to_string(),
            JsonValue::Int(if i % 3 == 0 { 200 } else { 404 }),
        );
        obj.insert(format!("attr.{i}"), JsonValue::Int(i));
        let mut row = CustomRow::new();
        row.insert("id".into(), JsonValue::Int(i));
        row.insert("payload".into(), JsonValue::Object(obj));
        ast_rows.push(row);
    }
    db.custom_tables()
        .insert_rows("new_600_dotted_ast", ast_rows)
        .unwrap();
    db.custom_tables().flush_table("new_600_dotted_ast").unwrap();

    assert!(
        db.custom_tables()
            .resolve_json_subcol("new_600_dotted_ast", "payload", "a.b")
            .is_some(),
        "AST-flushed table with 600 dotted keys must retain fast path for nested a.b"
    );
    assert!(
        db.custom_tables()
            .resolve_json_subcol("new_600_dotted_ast", "payload", &escaped_http)
            .is_some(),
        "AST-flushed table with 600 dotted keys must retain fast path for JSONExtractInt http.status_code"
    );
    let sum_ab = db
        .query("SELECT sum(payload.a.b) FROM new_600_dotted_ast")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&sum_ab[0][0]), 600 * 601 / 2);
    let cnt_200 = db
        .query("SELECT count() FROM new_600_dotted_ast WHERE JSONExtractInt(payload, 'http.status_code') = 200")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&cnt_200[0][0]), 200);

    // 4. Streaming NDJSON table with 600 dotted keys + sparse second segment with 600 OTHER dotted
    //    keys and NO `http.status_code` -> fast path must hold across sparse multi-segment tables!
    db.query("CREATE TABLE new_600_dotted_ndjson (payload JSON) ENGINE = MergeTree ORDER BY ()")
        .unwrap();
    let seg1: Vec<String> = (0..600)
        .map(|i| format!(r#"{{"a":{{"b":{}}},"http.status_code":200,"attr.{i}":{i}}}"#, i + 1))
        .collect();
    let seg1_refs: Vec<&[u8]> = seg1.iter().map(|s| s.as_bytes()).collect();
    let seg2: Vec<String> = (600..1200)
        .map(|i| format!(r#"{{"a":{{"b":{}}},"other.{i}":{i}}}"#, i + 1))
        .collect();
    let seg2_refs: Vec<&[u8]> = seg2.iter().map(|s| s.as_bytes()).collect();
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("new_600_dotted_ndjson", "payload", &seg1_refs)
        .unwrap();
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("new_600_dotted_ndjson", "payload", &seg2_refs)
        .unwrap();

    assert!(
        db.custom_tables()
            .resolve_json_subcol("new_600_dotted_ndjson", "payload", "a.b")
            .is_some(),
        "multi-segment NDJSON table with 600 dotted keys per segment must retain fast path for a.b"
    );
    assert!(
        db.custom_tables()
            .resolve_json_subcol("new_600_dotted_ndjson", "payload", &escaped_http)
            .is_some(),
        "sparse multi-segment table with 600 dotted keys per segment must retain fast path for http.status_code"
    );
    let cnt_sparse = db
        .query("SELECT count() FROM new_600_dotted_ndjson WHERE JSONExtractInt(payload, 'http.status_code') = 200")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&cnt_sparse[0][0]), 600);

    // 5. Soundness with 600 dotted keys + 1 row holding conflicting literal `"a.b": 9999` in residual.
    db.query("CREATE TABLE new_600_dotted_conflict (payload JSON) ENGINE = MergeTree ORDER BY ()")
        .unwrap();
    let conf_600: Vec<String> = (0..600)
        .map(|i| {
            if i == 0 {
                r#"{"a.b":9999,"attr.0":0}"#.to_string()
            } else {
                format!(r#"{{"a":{{"b":1}},"attr.{i}":{i}}}"#)
            }
        })
        .collect();
    let conf_600_refs: Vec<&[u8]> = conf_600.iter().map(|s| s.as_bytes()).collect();
    db.custom_tables()
        .ingest_ndjson_json_column_no_wal("new_600_dotted_conflict", "payload", &conf_600_refs)
        .unwrap();
    assert!(
        db.custom_tables()
            .resolve_json_subcol("new_600_dotted_conflict", "payload", "a.b")
            .is_none(),
        "600-dotted-key table with conflicting literal a.b must decline fast path"
    );
    let sum_c600 = db
        .query("SELECT sum(payload.a.b) FROM new_600_dotted_conflict")
        .unwrap()
        .rows;
    assert_eq!(row_i64(&sum_c600[0][0]), 9999 + 599);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
