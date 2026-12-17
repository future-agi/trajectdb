use std::collections::{HashMap, HashSet};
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
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext};
use trajectdb::query::parser::parse_query;
use trajectdb::server::http::spawn_server;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra57_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_f64_unit(&mut self) -> f64 {
        (self.next() as f64) / (u64::MAX as f64)
    }
}

fn oracle_disc_i64(vals: &[i64], p: f64, desc: bool) -> i64 {
    let mut s = vals.to_vec();
    if desc {
        s.sort_by(|a, b| b.cmp(a));
    } else {
        s.sort();
    }
    let n = s.len();
    let idx = ((p * (n as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    s[idx]
}

fn oracle_disc_f64(vals: &[f64], p: f64, desc: bool) -> f64 {
    let mut s = vals.to_vec();
    if desc {
        s.sort_by(|a, b| b.total_cmp(a));
    } else {
        s.sort_by(|a, b| a.total_cmp(b));
    }
    let n = s.len();
    let idx = ((p * (n as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    s[idx]
}

#[test]
fn test_tra57_exact_repro_and_cont_preserved() {
    let dir = TempDir::new("repro");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query("CREATE TABLE pd (x Int64) ENGINE = MergeTree ORDER BY x")
        .unwrap();
    db.query("INSERT INTO pd VALUES (1), (2), (3), (4)")
        .unwrap();

    let disc_asc = db
        .query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x) FROM pd")
        .unwrap();
    assert_eq!(disc_asc.rows[0][0].as_f64(), Some(2.0));

    let disc_desc = db
        .query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x DESC) FROM pd")
        .unwrap();
    assert_eq!(disc_desc.rows[0][0].as_f64(), Some(3.0));

    let cont_asc = db
        .query("SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x) FROM pd")
        .unwrap();
    assert_eq!(cont_asc.rows[0][0].as_f64(), Some(2.5));

    let cont_desc = db
        .query("SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x DESC) FROM pd")
        .unwrap();
    assert_eq!(cont_desc.rows[0][0].as_f64(), Some(2.5));

    db.query("CREATE TABLE pd2 (x Int64) ENGINE = MergeTree ORDER BY x")
        .unwrap();
    db.query("INSERT INTO pd2 VALUES (1), (2)").unwrap();
    assert_eq!(
        db.query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x) FROM pd2")
            .unwrap()
            .rows[0][0]
            .as_f64(),
        Some(1.0)
    );
    assert_eq!(
        db.query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x DESC) FROM pd2")
            .unwrap()
            .rows[0][0]
            .as_f64(),
        Some(2.0)
    );

    db.query("CREATE TABLE pd3 (x Int64) ENGINE = MergeTree ORDER BY x")
        .unwrap();
    db.query("INSERT INTO pd3 VALUES (10), (20), (30)")
        .unwrap();
    assert_eq!(
        db.query("SELECT PERCENTILE_DISC(0.9) WITHIN GROUP (ORDER BY x) FROM pd3")
            .unwrap()
            .rows[0][0]
            .as_f64(),
        Some(30.0)
    );
    assert_eq!(
        db.query("SELECT PERCENTILE_DISC(0.9) WITHIN GROUP (ORDER BY x DESC) FROM pd3")
            .unwrap()
            .rows[0][0]
            .as_f64(),
        Some(10.0)
    );

    // Out-of-range p must fail closed instead of silently clamping (including derived queries).
    let err_hi = db
        .query("SELECT PERCENTILE_DISC(1.5) WITHIN GROUP (ORDER BY x) FROM pd")
        .expect_err("p=1.5 must error");
    assert!(
        err_hi.to_string().contains("out of range"),
        "unexpected p=1.5 error: {err_hi}"
    );
    let err_lo = db
        .query("SELECT PERCENTILE_DISC(-0.1) WITHIN GROUP (ORDER BY x) FROM pd")
        .expect_err("p=-0.1 must error");
    assert!(
        err_lo.to_string().contains("out of range"),
        "unexpected p=-0.1 error: {err_lo}"
    );
    let err_derived = db
        .query("SELECT PERCENTILE_DISC(1.5) WITHIN GROUP (ORDER BY x) FROM (SELECT x FROM pd) sub")
        .expect_err("derived query with p=1.5 must error");
    assert!(
        err_derived.to_string().contains("out of range"),
        "unexpected derived p=1.5 error: {err_derived}"
    );

    // FILTER (WHERE ...) clause on PERCENTILE_DISC (ASC and DESC)
    // Filtered subset of {1,2,3,4} where x >= 2 is {2,3,4}:
    // p=0.5 ASC -> ceil(1.5)-1 = idx 1 -> 3; p=0.5 DESC -> {4,3,2}[1] -> 3;
    // Filtered subset where x <= 2 is {1,2}: p=0.5 ASC -> 1, p=0.5 DESC -> 2.
    assert_eq!(
        db.query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x ASC) FILTER (WHERE x <= 2) FROM pd")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
    assert_eq!(
        db.query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x DESC) FILTER (WHERE x <= 2) FROM pd")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    assert_eq!(
        db.query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x ASC) FILTER (WHERE x > 100) FROM pd")
            .unwrap()
            .rows[0][0],
        JsonValue::Null
    );
}

#[test]
fn test_tra57_property_custom_table_and_spans_above_2048() {
    let dir = TempDir::new("prop");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let mut rng = XorShift64(0x5757_cafe_babe_1234);

    // Part A: Custom table with varying sizes including n > 2,048 (up to 4,000), duplicates,
    // both ungrouped and grouped, ASC & DESC, fixed + random p values.
    db.query("CREATE TABLE pts (g String, v Int64) ENGINE = MergeTree ORDER BY (g, v)")
        .unwrap();

    let group_sizes: &[(&str, usize)] = &[
        ("g1", 1),
        ("g2", 2),
        ("g3", 3),
        ("g4", 4),
        ("g7", 7),
        ("g50", 50),
        ("g257", 257),
        ("g3500", 3_500), // strictly > HybridQuantile::EXACT_CAP (2,048)
    ];

    let mut by_group: HashMap<String, Vec<i64>> = HashMap::new();
    let mut all_vals: Vec<i64> = Vec::new();
    for &(g, n) in group_sizes {
        let mut vals = Vec::with_capacity(n);
        let mut chunk = String::new();
        for i in 0..n {
            // Deliberately wide spaced values with duplicates so interpolation or DDSketch
            // would produce values NOT in the input set!
            let v = ((rng.next() % 137) as i64) * 1000 + 7;
            vals.push(v);
            all_vals.push(v);
            if !chunk.is_empty() {
                chunk.push(',');
            }
            chunk.push_str(&format!("('{g}',{v})"));
            if (i + 1) % 500 == 0 || i + 1 == n {
                db.query(&format!("INSERT INTO pts VALUES {chunk}")).unwrap();
                chunk.clear();
            }
        }
        by_group.insert(g.to_string(), vals);
    }

    let fixed_ps = [0.0, 0.1, 0.25, 0.5, 0.9, 1.0];
    let mut test_ps: Vec<f64> = fixed_ps.to_vec();
    for _ in 0..6 {
        // Round to 6 decimals so SQL literal parses identically to the f64 passed to oracle
        let p = (rng.next_f64_unit() * 1_000_000.0).round() / 1_000_000.0;
        test_ps.push(p);
    }

    let all_set: HashSet<i64> = all_vals.iter().copied().collect();
    for &p in &test_ps {
        for desc in [false, true] {
            let dir_kw = if desc { "DESC" } else { "ASC" };
            // Ungrouped (n = 3,824 > 2,048)
            let res = db
                .query(&format!(
                    "SELECT PERCENTILE_DISC({p}) WITHIN GROUP (ORDER BY v {dir_kw}) FROM pts"
                ))
                .unwrap();
            let got = res.rows[0][0].as_i64().unwrap_or_else(|| {
                res.rows[0][0].as_f64().unwrap() as i64
            });
            let expected = oracle_disc_i64(&all_vals, p, desc);
            assert!(
                all_set.contains(&got),
                "ungrouped p={p} {dir_kw}: got {got} is NOT an element of input"
            );
            assert_eq!(
                got, expected,
                "ungrouped p={p} {dir_kw}: expected {expected}, got {got}"
            );

            // Grouped (includes n = 1, 2, 3, 4, 7, 50, 257, AND 3,500 > 2,048!)
            let gres = db
                .query(&format!(
                    "SELECT g, PERCENTILE_DISC({p}) WITHIN GROUP (ORDER BY v {dir_kw}) FROM pts GROUP BY g"
                ))
                .unwrap();
            assert_eq!(gres.rows.len(), group_sizes.len());
            for row in &gres.rows {
                let g = row[0].as_str().unwrap();
                let gv = by_group.get(g).unwrap();
                let gset: HashSet<i64> = gv.iter().copied().collect();
                let got = row[1].as_i64().unwrap_or_else(|| row[1].as_f64().unwrap() as i64);
                let expected = oracle_disc_i64(gv, p, desc);
                assert!(
                    gset.contains(&got),
                    "group {g} p={p} {dir_kw}: got {got} is NOT an input element"
                );
                assert_eq!(
                    got, expected,
                    "group {g} p={p} {dir_kw}: expected {expected}, got {got}"
                );
            }
        }
    }

    // Part B: Vectorized `spans` columnar GROUP BY path (`HybridQuantile::ExactUnbounded`)
    // with group sizes up to 10,000 (>> 2,048 DDSketch threshold!), flushed to columnar segments!
    let span_groups: &[(&str, usize)] = &[("m_small", 4), ("m_mid", 2_500), ("m_big", 10_000)];
    let mut span_by_model: HashMap<String, Vec<f64>> = HashMap::new();
    let mut span_all: Vec<f64> = Vec::new();
    let mut batch: Vec<Span> = Vec::with_capacity(12_504);
    let base_ns = 1_700_000_000_000_000_000u64;
    let mut seq = 0u64;
    for &(model, n) in span_groups {
        let mut vals = Vec::with_capacity(n);
        for i in 0..n {
            // Distinct spaced integer costs so DDSketch's 1% relative error bucket midpoint
            // is guaranteed NOT to match exact input values!
            let cost = if model == "m_small" {
                (i as f64 + 1.0) * 10.0 // {10.0, 20.0, 30.0, 40.0}
            } else {
                ((rng.next() % 500) as f64) * 17.0 + 3.0
            };
            vals.push(cost);
            span_all.push(cost);
            batch.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                model: model.to_string(),
                start_ns: base_ns + seq * 1_000,
                end_ns: base_ns + seq * 1_000 + (cost as u64) * 1_000_000,
                cost_usd: cost,
                ..Span::default()
            });
            seq += 1;
        }
        span_by_model.insert(model.to_string(), vals);
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    // Also create a quantileState MV over spans to verify MV rewrite NEVER intercepts PERCENTILE_DISC!
    db.query(
        "CREATE MATERIALIZED VIEW mv_q AS SELECT model, quantileState(0.5)(cost_usd) AS q50 FROM spans GROUP BY model",
    )
    .unwrap();

    let span_all_bits: HashSet<u64> = span_all.iter().map(|v| v.to_bits()).collect();
    let mut part_b_ps = vec![0.0, 0.1, 0.25, 0.5, 0.73, 0.9, 1.0];
    for _ in 0..4 {
        let rp = (rng.next_f64_unit() * 1_000_000.0).round() / 1_000_000.0;
        part_b_ps.push(rp);
    }
    for &p in &part_b_ps {
        for desc in [false, true] {
            let dir_kw = if desc { "DESC" } else { "ASC" };
            // Ungrouped over 12,504 flushed spans (>> 2,048!)
            let res = db
                .query(&format!(
                    "SELECT PERCENTILE_DISC({p}) WITHIN GROUP (ORDER BY cost_usd {dir_kw}) FROM spans"
                ))
                .unwrap();
            let got = res.rows[0][0].as_f64().unwrap();
            let expected = oracle_disc_f64(&span_all, p, desc);
            assert!(
                span_all_bits.contains(&got.to_bits()),
                "spans ungrouped p={p} {dir_kw}: got {got} is NOT an exact input element"
            );
            assert_eq!(
                got.to_bits(),
                expected.to_bits(),
                "spans ungrouped p={p} {dir_kw}: expected {expected}, got {got}"
            );

            // Grouped by model (including m_small={10,20,30,40}, m_mid=2500, m_big=10000!)
            let gres = db
                .query(&format!(
                    "SELECT model, PERCENTILE_DISC({p}) WITHIN GROUP (ORDER BY cost_usd {dir_kw}) FROM spans GROUP BY model"
                ))
                .unwrap();
            assert_eq!(gres.rows.len(), span_groups.len());
            for row in &gres.rows {
                let m = row[0].as_str().unwrap();
                let mv = span_by_model.get(m).unwrap();
                let m_bits: HashSet<u64> = mv.iter().map(|v| v.to_bits()).collect();
                let got = row[1].as_f64().unwrap();
                let expected = oracle_disc_f64(mv, p, desc);
                assert!(
                    m_bits.contains(&got.to_bits()),
                    "spans group {m} p={p} {dir_kw}: got {got} is NOT an exact input element (DDSketch/interpolation leak!)"
                );
                assert_eq!(
                    got.to_bits(),
                    expected.to_bits(),
                    "spans group {m} p={p} {dir_kw}: expected {expected}, got {got}"
                );
            }
        }
    }

    // Verify PERCENTILE_CONT still interpolates on m_small {10,20,30,40} -> 25.0
    let cont_small = db
        .query("SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY cost_usd) FROM spans WHERE model = 'm_small'")
        .unwrap();
    assert_eq!(cont_small.rows[0][0].as_f64(), Some(25.0));
    let disc_small_asc = db
        .query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd ASC) FROM spans WHERE model = 'm_small'")
        .unwrap();
    assert_eq!(disc_small_asc.rows[0][0].as_f64(), Some(20.0));
    let disc_small_desc = db
        .query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd DESC) FROM spans WHERE model = 'm_small'")
        .unwrap();
    assert_eq!(disc_small_desc.rows[0][0].as_f64(), Some(30.0));
    // Verify JsonValue::Null on empty set
    let empty_res = db
        .query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd) FROM spans WHERE model = 'no_such_model'")
        .unwrap();
    assert_eq!(empty_res.rows[0][0], JsonValue::Null);
}

#[test]
fn test_tra57_vectorized_int_exactness_memory_budget_spill_and_mv_rejection() {
    let dir = TempDir::new("int_mem_mv");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // 1. Vectorized integer exactness (> 2^53): start_ns base 1.7e18 + {1, 3, 5}
    //    MUST return exact JsonValue::Int(1_700_000_000_000_000_003), NOT a rounded Float!
    let base: u64 = 1_700_000_000_000_000_000;
    let exact_spans: Vec<Span> = [1u64, 3, 5]
        .into_iter()
        .map(|off| {
            let mut attrs = std::collections::BTreeMap::new();
            attrs.insert("big".into(), JsonValue::Int((base + off) as i64));
            Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                model: "exact_int_model".into(),
                start_ns: base + off,
                end_ns: base + off + 100,
                cost_usd: off as f64,
                attributes: attrs,
                ..Span::default()
            }
        })
        .collect();
    db.ingest_spans(exact_spans).unwrap();
    db.flush().unwrap();

    let r_ungrouped = db
        .query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY start_ns) FROM spans")
        .unwrap();
    assert_eq!(
        r_ungrouped.rows[0][0],
        JsonValue::Int((base + 3) as i64),
        "vectorized PERCENTILE_DISC on start_ns (>2^53) must return exact Int ...003"
    );
    let r_grouped = db
        .query("SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY start_ns) FROM spans GROUP BY model")
        .unwrap();
    assert_eq!(
        r_grouped.rows[0][1],
        JsonValue::Int((base + 3) as i64),
        "grouped vectorized PERCENTILE_DISC on start_ns (>2^53) must return exact Int ...003"
    );
    let r_attr_ungrouped = db
        .query("SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY attributes.big) FROM spans")
        .unwrap();
    assert_eq!(
        r_attr_ungrouped.rows[0][0],
        JsonValue::Int((base + 3) as i64),
        "PERCENTILE_DISC on int attribute (>2^53) must return exact Int ...003"
    );
    let r_attr_grouped = db
        .query("SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY attributes.big) FROM spans GROUP BY model")
        .unwrap();
    assert_eq!(
        r_attr_grouped.rows[0][1],
        JsonValue::Int((base + 3) as i64),
        "grouped PERCENTILE_DISC on int attribute (>2^53) must return exact Int ...003"
    );

    // 2. MV scope: snapshot MV with PERCENTILE_DISC succeeds (exact), while ClickHouse
    //    incremental MV (ENGINE = AggregatingMergeTree) rejects direct, nested, and UNION
    //    PERCENTILE_DISC, with a quantileState positive control!
    db.query("CREATE MATERIALIZED VIEW mv_disc_snap AS SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd) AS d FROM spans GROUP BY model")
        .expect("snapshot CREATE MATERIALIZED VIEW with PERCENTILE_DISC must succeed");
    let snap_rows = db.query("SELECT d FROM mv_disc_snap").unwrap();
    assert_eq!(snap_rows.rows[0][0].as_f64(), Some(3.0));

    let mv_err1 = db
        .query("CREATE MATERIALIZED VIEW mv_disc_ch ENGINE = AggregatingMergeTree ORDER BY model AS SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd) AS d FROM spans GROUP BY model")
        .expect_err("ClickHouse incremental MV with PERCENTILE_DISC must be rejected");
    assert!(
        mv_err1.to_string().contains("PERCENTILE_DISC"),
        "unexpected ClickHouse MV direct error: {mv_err1}"
    );
    let mv_err2 = db
        .query("CREATE MATERIALIZED VIEW mv_disc_ch_nested ENGINE = AggregatingMergeTree ORDER BY model AS SELECT model, COALESCE(PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd), 0) AS d FROM spans GROUP BY model")
        .expect_err("ClickHouse incremental MV with nested PERCENTILE_DISC must be rejected");
    assert!(
        mv_err2.to_string().contains("PERCENTILE_DISC"),
        "unexpected ClickHouse MV nested error: {mv_err2}"
    );
    // Snapshot MV with UNION ALL + PERCENTILE_DISC also succeeds (exact)!
    db.query("CREATE MATERIALIZED VIEW mv_disc_snap_union AS SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd) AS d FROM spans GROUP BY model UNION ALL SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd) AS d FROM spans GROUP BY model")
        .expect("snapshot CREATE MATERIALIZED VIEW with UNION ALL + PERCENTILE_DISC must succeed");
    let snap_u_rows = db.query("SELECT d FROM mv_disc_snap_union").unwrap();
    assert_eq!(snap_u_rows.rows.len(), 2);
    assert_eq!(snap_u_rows.rows[0][0].as_f64(), Some(3.0));
    assert_eq!(snap_u_rows.rows[1][0].as_f64(), Some(3.0));

    // Positive controls: ClickHouse incremental MV with quantileState and snapshot MV with PERCENTILE_CONT succeed!
    db.query("CREATE MATERIALIZED VIEW mv_qstate_ok ENGINE = AggregatingMergeTree ORDER BY model AS SELECT model, quantileState(0.5)(cost_usd) AS q FROM spans GROUP BY model")
        .expect("ClickHouse incremental MV with quantileState must succeed");
    db.query("CREATE MATERIALIZED VIEW mv_cont_ok AS SELECT model, PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY cost_usd) AS c FROM spans GROUP BY model")
        .expect("CREATE MATERIALIZED VIEW with PERCENTILE_CONT must still succeed");

    // 3. Memory budget enforcement & disk spill on a single large ExactUnbounded group!
    let mut big_batch = Vec::with_capacity(20_000);
    for i in 1u64..=20_000 {
        big_batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "mem_big".into(),
            start_ns: base + i * 2 + 1,
            end_ns: base + i * 2 + 101,
            cost_usd: i as f64,
            ..Span::default()
        });
    }
    db.ingest_spans(big_batch).unwrap();
    db.flush().unwrap();

    // Tight 64 KiB budget with NO spill_dir: 20,000 samples * 8 B = 160 KiB > 64 KiB -> MUST error!
    let qctx_tight = QueryExecutionContext {
        max_memory_bytes: 64 * 1024,
        spill_dir: None,
        ..QueryExecutionContext::default()
    };
    let mem_stmt = parse_query(
        "SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd) FROM spans WHERE model = 'mem_big' GROUP BY model",
    )
    .unwrap();
    let mem_err = execute_statement_with_ctx(&db, mem_stmt, None, "__default__", &qctx_tight)
        .expect_err("20k ExactUnbounded group (160 KiB) must exceed 64 KiB max_memory_bytes");
    assert!(
        mem_err.to_string().to_ascii_lowercase().contains("memory"),
        "expected memory limit error, got: {mem_err}"
    );

    // Positive control under the same 64 KiB qctx: COUNT(*) must succeed!
    let qctx_tight_ctrl = QueryExecutionContext {
        max_memory_bytes: 64 * 1024,
        spill_dir: None,
        ..QueryExecutionContext::default()
    };
    let ctrl_cnt = execute_statement_with_ctx(
        &db,
        parse_query("SELECT COUNT(*) FROM spans WHERE model = 'mem_big'").unwrap(),
        None,
        "__default__",
        &qctx_tight_ctrl,
    )
    .expect("COUNT(*) must succeed under the same 64 KiB budget");
    assert_eq!(ctrl_cnt.rows[0][0], JsonValue::Int(20_000));

    // With spill_dir enabled and tight spill threshold (32 KiB): MUST succeed with exact float AND exact Int,
    // AND must actually spill to disk!
    let spill_dir = dir.0.join("spill");
    std::fs::create_dir_all(&spill_dir).unwrap();
    let flushes_before = trajectdb::query::spill::total_agg_spill_flushes();
    let bytes_before = trajectdb::query::spill::total_agg_spill_bytes();
    let qctx_spill = QueryExecutionContext {
        max_memory_bytes: 32 * 1024 * 1024,
        spill_dir: Some(spill_dir.clone()),
        spill_threshold_bytes: Some(32 * 1024),
        ..QueryExecutionContext::default()
    };
    let spilled_f = execute_statement_with_ctx(
        &db,
        parse_query(
            "SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY cost_usd) FROM spans WHERE model = 'mem_big' GROUP BY model",
        )
        .unwrap(),
        None,
        "__default__",
        &qctx_spill,
    )
    .unwrap();
    assert_eq!(spilled_f.rows[0][1].as_f64(), Some(10_000.0));
    assert!(
        trajectdb::query::spill::total_agg_spill_flushes() > flushes_before,
        "spill run must flush at least one part_*.spill partition to disk"
    );
    assert!(
        trajectdb::query::spill::total_agg_spill_bytes() > bytes_before,
        "spill run must write non-zero spilled bytes"
    );
    assert!(
        spill_dir.join(".spill").exists(),
        "spill root directory must be created during spill run"
    );

    let spilled_i = execute_statement_with_ctx(
        &db,
        parse_query(
            "SELECT model, PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY start_ns) FROM spans WHERE model = 'mem_big' GROUP BY model",
        )
        .unwrap(),
        None,
        "__default__",
        &qctx_spill,
    )
    .unwrap();
    assert_eq!(
        spilled_i.rows[0][1],
        JsonValue::Int((base + 10_000 * 2 + 1) as i64),
        "spilled integer PERCENTILE_DISC must preserve exact >2^53 Int64"
    );
}

fn http_post_sql(addr: &str, sql: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect coordinator");
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let body = format!(
        r#"{{"sql":"{}"}}"#,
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
fn test_tra57_distributed_two_shards_150k_group_exact_and_50k_control() {
    let dir = TempDir::new("dist_150k");
    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tra57-shard-{sid}");
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    // Populate 150,000 distinct cost_usd values (1..=150000) across 2 shards (75k per shard!)
    // plus a 50,000-row control group (1..=50000, 25k per shard).
    // Shard 0 gets 1..=75000 (big) + 1..=25000 (ctrl); Shard 1 gets 75001..=150000 (big) + 25001..=50000 (ctrl).
    // Note: if Dremel truncates at 100k, big_150k drops values >100k and p=0.5 returns 50000 instead of 75000,
    // p=0.99 returns 99000 instead of 148500, p=1.0 returns 100000 instead of 150000!
    let base_ns = 1_700_000_000_000_000_000u64;
    for (sid, db) in dbs.iter().enumerate() {
        let big_start = if sid == 0 { 1u64 } else { 75_001u64 };
        let big_end = if sid == 0 { 75_000u64 } else { 150_000u64 };
        for chunk_start in (big_start..=big_end).step_by(15_000) {
            let chunk_end = (chunk_start + 14_999).min(big_end);
            let batch: Vec<Span> = (chunk_start..=chunk_end)
                .map(|v| Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    kind: SpanKind::Llm,
                    model: "big_150k".into(),
                    start_ns: base_ns + v,
                    end_ns: base_ns + v + 10,
                    cost_usd: v as f64,
                    ..Span::default()
                })
                .collect();
            db.ingest_spans(batch).unwrap();
        }
        let ctrl_start = if sid == 0 { 1u64 } else { 25_001u64 };
        let ctrl_end = if sid == 0 { 25_000u64 } else { 50_000u64 };
        let ctrl_batch: Vec<Span> = (ctrl_start..=ctrl_end)
            .map(|v| Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                model: "ctrl_50k".into(),
                start_ns: base_ns + v,
                end_ns: base_ns + v + 10,
                cost_usd: v as f64,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(ctrl_batch).unwrap();
        db.flush().unwrap();
    }

    for (p, asc_big, desc_big, asc_ctrl, desc_ctrl) in [
        (0.5, 75_000.0, 75_001.0, 25_000.0, 25_001.0),
        (0.99, 148_500.0, 1_501.0, 49_500.0, 501.0),
        (1.0, 150_000.0, 1.0, 50_000.0, 1.0),
    ] {
        for (dir_kw, exp_big, exp_ctrl) in [("ASC", asc_big, asc_ctrl), ("DESC", desc_big, desc_ctrl)]
        {
            let sql = format!(
                "SELECT model, PERCENTILE_DISC({p}) WITHIN GROUP (ORDER BY cost_usd {dir_kw}) AS d FROM spans GROUP BY model ORDER BY model"
            );
            let (st, body) = http_post_sql(&addr, &sql);
            assert_eq!(st, 200, "coordinator query failed ({sql}): {body}");
            let jv = trajectdb::codec::json::parse(&body).unwrap();
            let rows = jv.get("rows").and_then(|v| v.as_array()).unwrap();
            assert_eq!(rows.len(), 2, "expected 2 groups: {body}");
            let mut got_map: HashMap<String, f64> = HashMap::new();
            for r in rows {
                if let Some(arr) = r.as_array() {
                    got_map.insert(
                        arr[0].as_str().unwrap().to_string(),
                        arr[1].as_f64().unwrap(),
                    );
                } else {
                    let m = r
                        .get("model")
                        .and_then(|v| v.as_str())
                        .unwrap_or_else(|| panic!("missing model in row: {r:?}"))
                        .to_string();
                    let d = r
                        .get("d")
                        .and_then(|v| v.as_f64())
                        .unwrap_or_else(|| panic!("missing d in row: {r:?}"));
                    got_map.insert(m, d);
                }
            }
            assert_eq!(
                got_map.get("big_150k").copied(),
                Some(exp_big),
                "distributed 150k group p={p} {dir_kw} mismatch (must NOT truncate at 100k!)"
            );
            assert_eq!(
                got_map.get("ctrl_50k").copied(),
                Some(exp_ctrl),
                "distributed 50k control group p={p} {dir_kw} mismatch"
            );
        }
    }

    // Bad p over coordinator must return 400 error (not NULL)
    let (st_bad, body_bad) = http_post_sql(
        &addr,
        "SELECT PERCENTILE_DISC(1.5) WITHIN GROUP (ORDER BY cost_usd) FROM spans",
    );
    assert_eq!(st_bad, 400, "coordinator bad p must return 400: {body_bad}");
    assert!(body_bad.contains("out of range"), "unexpected body: {body_bad}");

    drop(coord);
    drop(servers);
}

#[test]
fn test_tra57_clickhouse_types_follow_ordered_values_despite_alias_collisions() {
    let dir = TempDir::new("wire_types");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE pd (x Int16, label String, tag String) ENGINE = MergeTree ORDER BY x")
        .unwrap();
    // DISC returns the ordered value, so its wire type follows that value even when the
    // output alias names a String column, the result is all NULL, or FILTER (WHERE ...)
    // wraps the ordered value.
    let sql = "SELECT PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x DESC) AS label, \
                      PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x + 0.5) AS tag, \
                      PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x) FILTER (WHERE x > 9) AS other, \
                      PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x) AS mid FROM pd";
    let expected = ["Int16", "Float64", "Int16", "Float64"];
    let empty = db.query(sql).unwrap();
    assert_eq!(empty.rows, vec![vec![JsonValue::Null; 4]]);
    assert_eq!(empty.clickhouse_column_types_with_db(&db, Some(sql)), expected);

    db.query("INSERT INTO pd VALUES (7, 'one', 'two')").unwrap();
    let one = db.query(sql).unwrap();
    assert_eq!(one.clickhouse_column_types_with_db(&db, Some(sql)), expected);
    // A client without a catalog can still infer the value type from a non-NULL row.
    let hints = one.clickhouse_column_types(Some(sql));
    assert_eq!(&hints[..2], ["Int64", "Float64"]);
    assert_eq!(one.rows[0][0], JsonValue::Int(7));
    assert_eq!(one.rows[0][1], JsonValue::Float(7.5));
    assert_eq!(one.rows[0][2], JsonValue::Null);
}
