//! Standalone regression test for TRA-83 (public APIs that predate the fix):
//! `MIN`/`MAX` on integer core span columns (`start_ns`, `end_ns` > 2^60 where f64 ULP is 256 ns)
//! MUST preserve exact `i64` precision and return `JsonValue::Int`, across flushed segments,
//! memtable, grouped queries, custom tables (`Int64`), and distributed coordinator scatter-gather!

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::server::http::spawn_server;

fn make_temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra83_{tag}_{}_{}",
        std::process::id(),
        trajectdb::model::ids::now_unix_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_tra83_min_max_int64_exact_spans_custom_table_and_coordinator() {
    let dir = make_temp_dir("exact");
    let db = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();

    // Timestamps > 2^60 (~1.74e18 ns) where f64 spacing is 256 ns — low bits +13, +97, +127 are
    // destroyed if cast to f64!
    let base: u64 = 1_740_000_000_000_000_000;
    let t_min: u64 = base + 13;
    let t_mid: u64 = base + 97;
    let t_max_end: u64 = base + 127;

    let mut s1 = Span {
        trace_id: TraceId(1u128.to_be_bytes()),
        span_id: SpanId(1u64.to_be_bytes()),
        name: "s1".into(),
        kind: SpanKind::Llm,
        user_id: "u1".into(),
        start_ns: t_min,
        end_ns: t_mid,
        ..Span::default()
    };
    s1.input_tokens = 11;
    let s2 = Span {
        trace_id: TraceId(2u128.to_be_bytes()),
        span_id: SpanId(2u64.to_be_bytes()),
        name: "s2".into(),
        kind: SpanKind::Llm,
        user_id: "u1".into(),
        start_ns: t_mid,
        end_ns: t_max_end,
        ..Span::default()
    };
    db.ingest_spans(vec![s1]).unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![s2]).unwrap();

    // 1. Scalar MIN/MAX on flushed + memtable spans
    let res = db
        .query("SELECT MIN(start_ns), MAX(end_ns) FROM spans")
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(
        res.rows[0][0],
        JsonValue::Int(t_min as i64),
        "TRA-83: MIN(start_ns) must be exact Int({t_min}), got {:?}",
        res.rows[0][0]
    );
    assert_eq!(
        res.rows[0][1],
        JsonValue::Int(t_max_end as i64),
        "TRA-83: MAX(end_ns) must be exact Int({t_max_end}), got {:?}",
        res.rows[0][1]
    );

    // 2. Segment-only O(1) metadata-only shortcut (`SELECT MIN(start_ns), MAX(start_ns) FROM spans`)
    let db_seg_only = TrajectDb::open(DbConfig::new(dir.join("seg_only"))).unwrap();
    let r1_start: u64 = 1_733_900_000_123_456_789;
    let r2_start: u64 = 1_733_900_000_123_456_900;
    db_seg_only
        .ingest_spans(vec![
            Span {
                trace_id: TraceId(10u128.to_be_bytes()),
                span_id: SpanId(10u64.to_be_bytes()),
                name: "r1".into(),
                kind: SpanKind::Llm,
                start_ns: r1_start,
                end_ns: r1_start + 1_000,
                ..Span::default()
            },
            Span {
                trace_id: TraceId(10u128.to_be_bytes()),
                span_id: SpanId(11u64.to_be_bytes()),
                name: "r2".into(),
                kind: SpanKind::Llm,
                start_ns: r2_start,
                end_ns: r2_start + 1_000,
                ..Span::default()
            },
        ])
        .unwrap();
    db_seg_only.flush().unwrap();
    let o1_res = db_seg_only
        .query("SELECT MIN(start_ns), MAX(start_ns) FROM spans")
        .unwrap();
    assert_eq!(
        o1_res.rows,
        vec![vec![
            JsonValue::Int(r1_start as i64),
            JsonValue::Int(r2_start as i64),
        ]],
        "O(1) zonemap shortcut on segment-only DB must return exact Int64 repro timestamps"
    );
    drop(db_seg_only);

    // 2b. Grouped MIN/MAX on spans
    let grp = db
        .query("SELECT user_id, MIN(start_ns), MAX(end_ns) FROM spans GROUP BY user_id")
        .unwrap();
    assert_eq!(grp.rows.len(), 1);
    assert_eq!(grp.rows[0][1], JsonValue::Int(t_min as i64));
    assert_eq!(grp.rows[0][2], JsonValue::Int(t_max_end as i64));

    // 3. Sibling control: custom table Int64 MIN/MAX preserves exact 64-bit precision
    db.query("CREATE TABLE ct_ts (id Int64, ts Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query(&format!(
        "INSERT INTO ct_ts (id, ts) VALUES (1, {}), (2, {})",
        t_min as i64, t_max_end as i64
    ))
    .unwrap();
    let ct_res = db.query("SELECT MIN(ts), MAX(ts) FROM ct_ts").unwrap();
    assert_eq!(ct_res.rows[0][0], JsonValue::Int(t_min as i64));
    assert_eq!(ct_res.rows[0][1], JsonValue::Int(t_max_end as i64));

    // 4. Sibling control: Distributed Coordinator scatter-gather MIN/MAX across 2 shards
    let db1 = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let t_s1_max: u64 = base + 219;
    db1.ingest_spans(vec![Span {
        trace_id: TraceId(3u128.to_be_bytes()),
        span_id: SpanId(3u64.to_be_bytes()),
        name: "s3".into(),
        kind: SpanKind::Llm,
        user_id: "u1".into(),
        start_ns: base + 55,
        end_ns: t_s1_max,
        ..Span::default()
    }])
    .unwrap();
    db1.flush().unwrap();

    let srv0 = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2).unwrap();
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    let mut s = std::net::TcpStream::connect(&coord.addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let body = r#"{"query":"SELECT MIN(start_ns) AS mn, MAX(end_ns) AS mx FROM spans"}"#;
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    std::io::Write::write_all(&mut s, req.as_bytes()).unwrap();
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut s, &mut raw).unwrap();
    let jbody = raw.split_once("\r\n\r\n").unwrap_or_else(|| panic!("bad HTTP response: {raw}")).1;
    let parsed = trajectdb::codec::json::parse(jbody)
        .unwrap_or_else(|e| panic!("bad JSON ({e}): {jbody}"));
    let rows = parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("missing rows in coordinator response: {jbody}"));
    assert_eq!(rows.len(), 1, "unexpected rows: {jbody}");
    let (mn_val, mx_val) = match &rows[0] {
        JsonValue::Array(a) => (a[0].clone(), a[1].clone()),
        JsonValue::Object(m) => (m["mn"].clone(), m["mx"].clone()),
        other => panic!("unexpected row shape: {other:?}"),
    };
    assert_eq!(
        mn_val,
        JsonValue::Int(t_min as i64),
        "TRA-83 coordinator MIN(start_ns) must be exact Int({t_min}), got {mn_val:?}"
    );
    assert_eq!(
        mx_val,
        JsonValue::Int(t_s1_max as i64),
        "TRA-83 coordinator MAX(end_ns) must be exact Int({t_s1_max}), got {mx_val:?}"
    );

    drop(coord);
    drop(srv0);
    drop(srv1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tra83_hourly_integer_extrema_match_masked_and_unmasked_rows() {
    const HOUR: u64 = 3_600_000_000_000;
    const BASE: u64 = 1_762_041_600_000_000_000;
    const ROWS: u64 = 65_537;
    let dir = make_temp_dir("hourly");
    let mut config = DbConfig::new(&dir);
    config.span_memtable_flush_rows = 100_000;
    config.enable_query_cache = false;
    let db = TrajectDb::open(config).unwrap();

    // One large segment spans several worker partitions, with an empty hour in the middle.
    let make_span = |i: u64| {
        let start = BASE + [0, 1, 3][i as usize % 3] * HOUR + i * 17 + 13;
        Span {
            trace_id: TraceId((u128::from(i % 127) + 1).to_be_bytes()),
            span_id: SpanId((i + 1).to_be_bytes()),
            name: "step".into(),
            kind: SpanKind::Llm,
            model: if i.is_multiple_of(5) { "m1" } else { "m2" }.into(),
            start_ns: start,
            end_ns: start + 71 + i % 251,
            input_tokens: i % 193 + 11,
            output_tokens: i % 71 + 7,
            cache_read_tokens: i % 10,
            step_index: (i % 19) as u32,
            ..Span::default()
        }
    };
    db.ingest_spans((0..ROWS).map(make_span).collect()).unwrap();
    db.flush().unwrap();
    for predicate in ["", "WHERE model = 'm1'"] {
        let reference = db
            .query(&format!(
                "SELECT toStartOfHour(start_ns) AS h, uniq(trace_id)
             FROM spans {predicate} GROUP BY h ORDER BY h"
            ))
            .unwrap();
        let result = db
            .query(&format!(
                "SELECT toStartOfHour(start_ns) AS h, uniq(trace_id), min(start_ns), max(end_ns),
                    min(duration_ns), max(input_tokens), min(output_tokens), max(total_tokens),
                    max(cache_read_tokens), min(step_index), count(*)
             FROM spans {predicate} GROUP BY h ORDER BY h"
            ))
            .unwrap();
        assert_eq!(result.segments_scanned, 1);
        assert_eq!(result.rows.len(), 3);
        assert_eq!(reference.rows.len(), 3);
        for (index, hour) in [0, 1, 3].into_iter().enumerate() {
            let row = &result.rows[index];
            assert_eq!(row[..2], reference.rows[index]);
            let bucket = BASE + hour * HOUR;
            let spans: Vec<_> = (0..ROWS)
                .filter(|i| *i % 3 == index as u64 && (predicate.is_empty() || i.is_multiple_of(5)))
                .map(make_span)
                .collect();
            let expected = [
                spans.iter().map(|s| s.start_ns).min().unwrap(),
                spans.iter().map(|s| s.end_ns).max().unwrap(),
                spans.iter().map(Span::duration_ns).min().unwrap(),
                spans.iter().map(|s| s.input_tokens).max().unwrap(),
                spans.iter().map(|s| s.output_tokens).min().unwrap(),
                spans.iter().map(Span::total_tokens).max().unwrap(),
                spans.iter().map(|s| s.cache_read_tokens).max().unwrap(),
                spans.iter().map(|s| u64::from(s.step_index)).min().unwrap(),
                spans.len() as u64,
            ];
            assert_eq!(row[0], JsonValue::Int(bucket as i64));
            assert_eq!(row.len(), 2 + expected.len());
            for (actual, value) in row[2..].iter().zip(expected) {
                assert!(
                    matches!(actual, JsonValue::Int(v) if *v == value as i64),
                    "{predicate} {bucket}: {actual:?}, expected {value}"
                );
            }
        }
    }
    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unsigned_min_max_covers_segments_and_memtable() {
    let dir = make_temp_dir("unsigned_seg_mem");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query(
        "CREATE TABLE t_u (\
            id Int64, \
            a UInt8, \
            b UInt16, \
            tokens UInt32, \
            d UInt64, \
            n Nullable(UInt32), \
            s Int64\
         ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    let insert_batch = |db: &TrajectDb, start: i64, end: i64| {
        let mut vals = Vec::new();
        for id in start..=end {
            let a = 10 + (id % 100);
            let v = 1000 + 20 * id;
            vals.push(format!("({id}, {a}, {v}, {v}, {v}, {v}, {v})"));
        }
        db.query(&format!("INSERT INTO t_u VALUES {}", vals.join(", ")))
            .unwrap();
    };
    insert_batch(&db, 0, 100);
    db.custom_tables().flush_table("t_u").unwrap();
    insert_batch(&db, 101, 200);
    db.custom_tables().flush_table("t_u").unwrap();
    db.query("INSERT INTO t_u VALUES (999, 50, 1500, 1500, 1500, 1500, 1500)")
        .unwrap();

    let expected = vec![vec![
        JsonValue::Int(10),
        JsonValue::Int(109),
        JsonValue::Int(1000),
        JsonValue::Int(5000),
        JsonValue::Int(1000),
        JsonValue::Int(5000),
        JsonValue::Int(1000),
        JsonValue::Int(5000),
        JsonValue::Int(1000),
        JsonValue::Int(5000),
        JsonValue::Int(1000),
        JsonValue::Int(5000),
    ]];
    let sql = "SELECT min(a), max(a), min(b), max(b), min(tokens), max(tokens), \
                      min(d), max(d), min(n), max(n), min(s), max(s) FROM t_u";
    let sql_where = "SELECT min(a), max(a), min(b), max(b), min(tokens), max(tokens), \
                            min(d), max(d), min(n), max(n), min(s), max(s) FROM t_u WHERE id >= 0";

    // Control with WHERE (column scan path).
    assert_eq!(db.query(sql_where).unwrap().rows, expected, "WHERE control");
    // Unfiltered metadata path with flushed segments + memtable row.
    assert_eq!(
        db.query(sql).unwrap().rows,
        expected,
        "unfiltered MIN/MAX must cover both flushed segments and memtable"
    );

    // Reopen from disk (WAL replays row 999 back into memtable) and verify again.
    drop(db);
    let mut cfg2 = DbConfig::new(&dir);
    cfg2.enable_query_cache = false;
    let db = TrajectDb::open(cfg2).unwrap();
    assert_eq!(
        db.query(sql).unwrap().rows,
        expected,
        "after reopen, unfiltered MIN/MAX must cover segments and replayed memtable"
    );

    // Control after flushing the remaining memtable row.
    db.custom_tables().flush_table("t_u").unwrap();
    assert_eq!(
        db.query(sql).unwrap().rows,
        expected,
        "after final flush, unfiltered MIN/MAX must stay exact"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn uint64_int64_max_boundary_and_above_int64_max_fallback() {
    let dir = make_temp_dir("u64_i64_boundary");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Up to i64::MAX (9_223_372_036_854_775_807): segments + memtable fold into exact Int64.
    for (tbl, sink, lit) in [
        ("t_u64_unq", "sink_unq", "9223372036854775807"),
        ("t_u64_q", "sink_q", "'9223372036854775807'"),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, d UInt64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE {sink} (id Int64, v UInt64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO {sink} VALUES (1, 0), (2, 0)"))
            .unwrap();

        let vals: Vec<String> = (0..=200i64)
            .map(|id| format!("({id}, {})", 1000 + 20 * id))
            .collect();
        db.query(&format!("INSERT INTO {tbl} VALUES {}", vals.join(", ")))
            .unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES (999, {lit})"))
            .unwrap();

        let res_mem = db
            .query(&format!("SELECT min(d), max(d) FROM {tbl}"))
            .unwrap();
        assert_eq!(
            res_mem.rows,
            vec![vec![JsonValue::Int(1000), JsonValue::Int(i64::MAX)]],
            "{tbl}: segments + memtable i64::MAX"
        );

        db.query(&format!(
            "UPDATE {sink} SET v = (SELECT max(d) FROM {tbl}) WHERE id = 1"
        ))
        .unwrap();
        db.query(&format!(
            "ALTER TABLE {sink} UPDATE v = (SELECT max(d) FROM {tbl}) WHERE id = 2"
        ))
        .unwrap();
        let sink_res = db
            .query(&format!("SELECT id, v FROM {sink} ORDER BY id"))
            .unwrap();
        assert_eq!(
            sink_res.rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(i64::MAX)],
                vec![JsonValue::Int(2), JsonValue::Int(i64::MAX)],
            ],
            "{tbl}: DML subquery max(d) at i64::MAX into UInt64 sink"
        );

        db.custom_tables().flush_table(tbl).unwrap();
        let res_flushed = db
            .query(&format!("SELECT min(d), max(d) FROM {tbl}"))
            .unwrap();
        assert_eq!(
            res_flushed.rows,
            vec![vec![JsonValue::Int(1000), JsonValue::Int(i64::MAX)]],
            "{tbl}: flushed i64::MAX must stay exact Int"
        );
    }

    // Memtable-only (>= 128 rows: 1..=199 plus i64::MAX).
    db.query("CREATE TABLE t_u64_mem (id Int64, d UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let mut vals: Vec<String> = (1..=199i64).map(|id| format!("({id}, {id})")).collect();
    vals.push("(200, 9223372036854775807)".to_string());
    db.query(&format!("INSERT INTO t_u64_mem VALUES {}", vals.join(", ")))
        .unwrap();
    let res_only_mem = db.query("SELECT min(d), max(d) FROM t_u64_mem").unwrap();
    assert_eq!(
        res_only_mem.rows,
        vec![vec![JsonValue::Int(1), JsonValue::Int(i64::MAX)]],
        "memtable-only i64::MAX must return exact Int"
    );

    // Above i64::MAX: flushed 200-row table with u64::MAX falls back to the legacy Float64 arm
    // so toFloat64(max(d)) and casts keep returning 1.8446744073709552e19 instead of NULL.
    db.query("CREATE TABLE t_u64_over (id Int64, d UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let mut over_vals: Vec<String> = (1..=199i64)
        .map(|id| format!("({id}, {})", 1000 + 20 * id))
        .collect();
    over_vals.push("(200, 18446744073709551615)".to_string());
    db.query(&format!(
        "INSERT INTO t_u64_over VALUES {}",
        over_vals.join(", ")
    ))
    .unwrap();
    db.custom_tables().flush_table("t_u64_over").unwrap();
    let expected_f64 = u64::MAX as f64;
    let res_over = db
        .query("SELECT min(d), max(d), toFloat64(max(d)) FROM t_u64_over")
        .unwrap();
    assert_eq!(
        res_over.rows,
        vec![vec![
            JsonValue::Int(1020),
            JsonValue::Float(expected_f64),
            JsonValue::Float(expected_f64),
        ]],
        "flushed u64::MAX must fall back to legacy Float64 representation"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
