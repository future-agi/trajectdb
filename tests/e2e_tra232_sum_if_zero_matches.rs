//! Regression tests for TRA-232:
//! `sumIf`/`sum_if`/`sumKahanIf` return numeric `0` on zero matches, while `sumOrNullIf`,
//! `sumIfOrNull`, and `sumOrNull(x) FILTER (WHERE ...)` return `NULL`, across row path,
//! vectorized spans path, general spill path, and distributed coordinator scatter-gather.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext};
use trajectdb::query::parser::parse_query;
use trajectdb::server::http::spawn_server;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra232_{tag}_{}_{}",
            std::process::id(),
            trajectdb::model::ids::now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn http_post_sql(addr: &str, sql: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect coordinator");
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let body = format!(
        r#"{{"query":"{}"}}"#,
        sql.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, resp.to_string())
}

#[test]
fn test_tra232_sum_if_vs_sum_or_null_if_all_local_paths() {
    let dir = TempDir::new("local");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Row path (custom table)
    db.query("CREATE TABLE q (g String, x Float64, ok UInt8) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    db.query("INSERT INTO q VALUES ('a', 1, 1), ('b', 2, 1)")
        .unwrap();

    let grp = db
        .query(
            "SELECT g, sumIf(x, ok = 0), sum_if(x, ok = 0), sumKahanIf(x, ok = 0), \
                    sumOrNullIf(x, ok = 0), sumIfOrNull(x, ok = 0), countIf(ok = 0) \
             FROM q GROUP BY g ORDER BY g ASC",
        )
        .unwrap();
    assert_eq!(grp.rows.len(), 2);
    for (ri, gname) in ["a", "b"].into_iter().enumerate() {
        assert_eq!(grp.rows[ri][0], JsonValue::String(gname.into()));
        assert_eq!(grp.rows[ri][1].as_f64(), Some(0.0), "sumIf 0 matches ({gname})");
        assert_eq!(grp.rows[ri][2].as_f64(), Some(0.0), "sum_if 0 matches ({gname})");
        assert_eq!(grp.rows[ri][3].as_f64(), Some(0.0), "sumKahanIf 0 matches ({gname})");
        assert_eq!(grp.rows[ri][4], JsonValue::Null, "sumOrNullIf 0 matches ({gname})");
        assert_eq!(grp.rows[ri][5], JsonValue::Null, "sumIfOrNull 0 matches ({gname})");
        assert_eq!(grp.rows[ri][6], JsonValue::Int(0));
    }

    // Ungrouped + arithmetic + FILTER (WHERE ...)
    let ungrp = db
        .query(
            "SELECT sum(x) - sumIf(x, ok = 0), \
                    sumKahanIf(x, ok = 0), \
                    sumOrNull(x) FILTER (WHERE ok = 0), \
                    SUM(x) FILTER (WHERE ok = 0), \
                    sumOrNullIf(x, ok = 0), \
                    sumIfOrNull(x, ok = 0), \
                    sumIf(x, ok = 1), \
                    sumOrNullIf(x, ok = 1) \
             FROM q",
        )
        .unwrap();
    assert_eq!(ungrp.rows[0][0].as_f64(), Some(3.0), "sum(x) - sumIf(x, ok = 0) must be 3");
    assert_eq!(ungrp.rows[0][1].as_f64(), Some(0.0), "sumKahanIf ungrouped");
    assert_eq!(ungrp.rows[0][2], JsonValue::Null, "sumOrNull(x) FILTER (WHERE ok = 0) must be NULL");
    assert_eq!(ungrp.rows[0][3].as_f64(), Some(0.0), "SUM(x) FILTER (WHERE ok = 0) must be 0");
    assert_eq!(ungrp.rows[0][4], JsonValue::Null);
    assert_eq!(ungrp.rows[0][5], JsonValue::Null);
    assert_eq!(ungrp.rows[0][6].as_f64(), Some(3.0), "sumIf(x, ok = 1)");
    assert_eq!(ungrp.rows[0][7].as_f64(), Some(3.0), "sumOrNullIf(x, ok = 1)");

    let none = db.query("SELECT sum(x) FROM q WHERE x > 100").unwrap();
    assert_eq!(none.rows[0][0], JsonValue::Null, "plain sum over zero rows stays NULL");

    // 2a. Spill configured on the 2-row `q`. `with_spill` raises the threshold to at least
    //     4 KiB and `execute_aggregation` only spills when rows x 128 >= threshold, so this
    //     query stays below the gate and runs the in-memory path (2b forces the spill path).
    let spill_dir = dir.0.join("spill");
    std::fs::create_dir_all(&spill_dir).unwrap();
    let qctx_spill = QueryExecutionContext::new(None, 16 * 1024 * 1024, None)
        .with_spill(spill_dir, 1);
    let spilled = execute_statement_with_ctx(
        &db,
        parse_query(
            "SELECT g, sumIf(x, ok = 0), sumOrNullIf(x, ok = 0), sumIfOrNull(x, ok = 0) FROM q GROUP BY g ORDER BY g ASC",
        )
        .unwrap(),
        None,
        "",
        &qctx_spill,
    )
    .unwrap();
    assert_eq!(spilled.rows.len(), 2);
    for row in &spilled.rows {
        assert_eq!(row[1].as_f64(), Some(0.0), "spill sumIf");
        assert_eq!(row[2], JsonValue::Null, "spill sumOrNullIf");
        assert_eq!(row[3], JsonValue::Null, "spill sumIfOrNull");
    }

    // 2b. General spill path, forced. `qs` has 64 rows in 64 groups (64 x 128 = 8 KiB, above
    //     the 4 KiB floor), and 64 groups of 7 leaves exceed the 4 KiB hash-aggregator budget,
    //     so the run must flush partitions to disk and finalize through
    //     `GeneralSpillLeaf::SumIf`. Every leaf here has a spill rewrite; `sumKahanIf` has none
    //     and would send the query back to the in-memory path, so it stays out of this query.
    const SPILL_GROUPS: usize = 64;
    db.query("CREATE TABLE qs (g String, x Float64, ok UInt8) ENGINE = MergeTree ORDER BY g")
        .unwrap();
    let forced_values: Vec<String> = (0..SPILL_GROUPS)
        .map(|i| format!("('g_{i:02}', {}, 1)", i + 1))
        .collect();
    db.query(&format!("INSERT INTO qs VALUES {}", forced_values.join(", ")))
        .unwrap();
    let forced_dir = dir.0.join("spill_forced");
    std::fs::create_dir_all(&forced_dir).unwrap();
    let qctx_forced = QueryExecutionContext::new(None, 16 * 1024 * 1024, None)
        .with_spill(forced_dir.clone(), 1);
    let forced = execute_statement_with_ctx(
        &db,
        parse_query(
            "SELECT g, sumIf(x, ok = 0), sumOrNullIf(x, ok = 0), sumIfOrNull(x, ok = 0), \
                    sum_if(x, ok = 0), sumIf(x, ok = 1), sumOrNullIf(x, ok = 1), countIf(ok = 0) \
             FROM qs GROUP BY g ORDER BY g ASC",
        )
        .unwrap(),
        None,
        "",
        &qctx_forced,
    )
    .unwrap();
    assert!(
        qctx_forced.exec_stats.agg_spill_flushes() > 0,
        "the sumIf GROUP BY must itself run the general spill aggregation and flush to disk"
    );
    assert!(
        forced_dir.join(".spill").exists(),
        "spill root directory must be created during the spill run"
    );
    assert_eq!(forced.rows.len(), SPILL_GROUPS);
    for (i, row) in forced.rows.iter().enumerate() {
        let x = (i + 1) as f64;
        assert_eq!(row[0], JsonValue::String(format!("g_{i:02}")), "spill group order");
        assert_eq!(row[1].as_f64(), Some(0.0), "spill sumIf (g_{i:02})");
        assert_eq!(row[2], JsonValue::Null, "spill sumOrNullIf (g_{i:02})");
        assert_eq!(row[3], JsonValue::Null, "spill sumIfOrNull (g_{i:02})");
        assert_eq!(row[4].as_f64(), Some(0.0), "spill sum_if (g_{i:02})");
        assert_eq!(row[5].as_f64(), Some(x), "spill sumIf(x, ok = 1) (g_{i:02})");
        assert_eq!(row[6].as_f64(), Some(x), "spill sumOrNullIf(x, ok = 1) (g_{i:02})");
        assert_eq!(row[7], JsonValue::Int(0), "spill countIf(ok = 0) (g_{i:02})");
    }

    // 3. Vectorized spans fast path (flushed + memtable)
    let tid = TraceId::new_random();
    let base: u64 = 1_760_000_000_000_000_000;
    db.ingest_spans(vec![
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "m1".into(),
            cost_usd: 1.5,
            start_ns: base,
            end_ns: base + 1_000,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "m2".into(),
            cost_usd: 2.5,
            start_ns: base + 10_000,
            end_ns: base + 11_000,
            ..Span::default()
        },
    ])
    .unwrap();
    db.flush().unwrap();

    let vec_grp = db
        .query(
            "SELECT model, sumIf(cost_usd, status = 'ERROR'), sumOrNullIf(cost_usd, status = 'ERROR'), \
                    sumIfOrNull(cost_usd, status = 'ERROR'), sum(cost_usd) - sumIf(cost_usd, status = 'ERROR') \
             FROM spans GROUP BY model ORDER BY model ASC",
        )
        .unwrap();
    assert_eq!(vec_grp.rows.len(), 2);
    assert_eq!(vec_grp.rows[0][1].as_f64(), Some(0.0));
    assert_eq!(vec_grp.rows[0][2], JsonValue::Null);
    assert_eq!(vec_grp.rows[0][3], JsonValue::Null);
    assert_eq!(vec_grp.rows[0][4].as_f64(), Some(1.5));
    assert_eq!(vec_grp.rows[1][1].as_f64(), Some(0.0));
    assert_eq!(vec_grp.rows[1][2], JsonValue::Null);
    assert_eq!(vec_grp.rows[1][3], JsonValue::Null);
    assert_eq!(vec_grp.rows[1][4].as_f64(), Some(2.5));
}

#[test]
fn test_tra232_distributed_two_shards_sum_if_vs_sum_or_null_if() {
    let dir = TempDir::new("dist");
    let mut ring = ConsistentHashRing::new(64);
    let mut _dbs = Vec::new();
    let mut _srvs = Vec::new();
    let base: u64 = 1_760_000_000_000_000_000;
    for (sid, cost) in [(0u32, 1.5), (1u32, 2.5)] {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tra232-shard-{sid}");
        cfg.enable_query_cache = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        db.ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "m1".into(),
            cost_usd: cost,
            start_ns: base + (sid as u64) * 10_000,
            end_ns: base + (sid as u64) * 10_000 + 1_000,
            ..Span::default()
        }])
        .unwrap();
        db.flush().unwrap();
        db.query("CREATE TABLE q (g String, x Float64, ok UInt8) ENGINE = MergeTree ORDER BY g")
            .unwrap();
        db.query(if sid == 0 {
            "INSERT INTO q VALUES ('a', 1, 1)"
        } else {
            "INSERT INTO q VALUES ('b', 2, 1)"
        })
        .unwrap();
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        _dbs.push(db);
        _srvs.push(srv);
    }
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    let (code, body) = http_post_sql(
        &addr,
        "SELECT model, sumIf(cost_usd, status = 'ERROR') AS sif, sumOrNullIf(cost_usd, status = 'ERROR') AS son, sumIfOrNull(cost_usd, status = 'ERROR') AS sion FROM spans GROUP BY model",
    );
    assert_eq!(code, 200, "coordinator HTTP {code}: {body}");
    let parsed = trajectdb::codec::json::parse(&body).unwrap();
    let rows = parsed.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows.len(), 1, "unexpected rows: {body}");
    let (sif, son, sion) = match &rows[0] {
        JsonValue::Array(a) => (&a[1], &a[2], &a[3]),
        JsonValue::Object(m) => (&m["sif"], &m["son"], &m["sion"]),
        other => panic!("unexpected row: {other:?}"),
    };
    assert_eq!(sif.as_f64(), Some(0.0), "distributed sumIf 0 matches: {body}");
    assert_eq!(son, &JsonValue::Null, "distributed sumOrNullIf 0 matches: {body}");
    assert_eq!(sion, &JsonValue::Null, "distributed sumIfOrNull 0 matches: {body}");

    // 2-shard derived-table form, with ok = 1 positive controls.
    let (code, body) = http_post_sql(
        &addr,
        "SELECT sumIf(x, ok = 0) AS sif, sumOrNullIf(x, ok = 0) AS son, sumIf(x, ok = 1) AS sok, sumOrNullIf(x, ok = 1) AS sonok FROM (SELECT * FROM q)",
    );
    assert_eq!(code, 200, "coordinator HTTP {code}: {body}");
    let parsed = trajectdb::codec::json::parse(&body).unwrap();
    let rows = parsed.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows.len(), 1, "unexpected derived rows: {body}");
    let (sif, son, sok, sonok) = match &rows[0] {
        JsonValue::Array(a) => (&a[0], &a[1], &a[2], &a[3]),
        JsonValue::Object(m) => (&m["sif"], &m["son"], &m["sok"], &m["sonok"]),
        other => panic!("unexpected row: {other:?}"),
    };
    assert_eq!(sif.as_f64(), Some(0.0), "distributed derived sumIf 0 matches: {body}");
    assert_eq!(son, &JsonValue::Null, "distributed derived sumOrNullIf 0 matches: {body}");
    assert_eq!(sok.as_f64(), Some(3.0), "distributed derived sumIf(x, ok = 1): {body}");
    assert_eq!(sonok.as_f64(), Some(3.0), "distributed derived sumOrNullIf(x, ok = 1): {body}");
}
