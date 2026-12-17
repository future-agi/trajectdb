//! Regression tests for TRA-234:
//! ClickHouse `quantileExact`, `quantilesExact`, `quantileExactIf`, `quantilesExactIf`,
//! and `quantile[s]ExactMerge` select `sorted[floor(p * n)]` (clamped to `n - 1` when `p >= 1`)
//! across custom tables, vectorized spans, Merge combinators, and distributed scatter-gather,
//! while `quantile`, `p25..p99`, `median`, and `PERCENTILE_CONT` continue linear interpolation.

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
use trajectdb::server::http::spawn_server;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra234_{tag}_{}_{}",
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
fn test_tra234_quantile_exact_clickhouse_semantics_all_paths() {
    let dir = TempDir::new("all_paths");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Custom table (row path): {1, 2, 3, 4}
    db.query("CREATE TABLE q (x Float64) ENGINE = MergeTree ORDER BY x")
        .unwrap();
    db.query("INSERT INTO q VALUES (1), (2), (3), (4)").unwrap();

    let r = db
        .query(
            "SELECT \
               quantileExact(0.5)(x), \
               quantileExact(0.5, x), \
               quantileExact(0.9)(x), \
               quantilesExact(0.25, 0.5, 0.9)(x), \
               quantileExactIf(0.5)(x, x > 0), \
               quantilesExactIf(0.25, 0.5)(x, x > 0), \
               quantile(0.5)(x), \
               PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x), \
               PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x), \
               median(x), \
               quantileExactWeighted(0.5)(x, 1) \
             FROM q",
        )
        .unwrap();
    assert_eq!(r.rows[0][0].as_f64(), Some(3.0), "quantileExact(0.5)(x)");
    assert_eq!(r.rows[0][1].as_f64(), Some(3.0), "quantileExact(0.5, x)");
    assert_eq!(r.rows[0][2].as_f64(), Some(4.0), "quantileExact(0.9)(x)");
    assert_eq!(
        r.rows[0][3],
        JsonValue::Array(vec![
            JsonValue::Float(2.0),
            JsonValue::Float(3.0),
            JsonValue::Float(4.0),
        ]),
        "quantilesExact(0.25, 0.5, 0.9)(x)"
    );
    assert_eq!(r.rows[0][4].as_f64(), Some(3.0), "quantileExactIf(0.5)");
    assert_eq!(
        r.rows[0][5],
        JsonValue::Array(vec![JsonValue::Float(2.0), JsonValue::Float(3.0)]),
        "quantilesExactIf(0.25, 0.5)"
    );
    // Controls: quantile / PERCENTILE_CONT keep linear interpolation; PERCENTILE_DISC stays PG ceil(p*n)-1
    assert_eq!(r.rows[0][6].as_f64(), Some(2.5), "quantile(0.5) stays 2.5");
    assert_eq!(r.rows[0][7].as_f64(), Some(2.5), "PERCENTILE_CONT(0.5) stays 2.5");
    assert_eq!(r.rows[0][8].as_f64(), Some(2.0), "PERCENTILE_DISC(0.5) stays 2.0");
    // Acceptance 4 controls: median keeps interpolating; quantileExactWeighted with weight 1
    // returns the first element whose cumulative weight reaches 0.5 * 4 = 2.
    assert_eq!(r.rows[0][9].as_f64(), Some(2.5), "median(x) stays 2.5");
    assert_eq!(r.rows[0][10].as_f64(), Some(2.0), "quantileExactWeighted(0.5)(x, 1) stays 2");

    // 2. Spans vectorized path (flushed): {1000, 2000, 3000, 4000}
    let tid = TraceId::new_random();
    let base: u64 = 1_760_000_000_000_000_000;
    let spans: Vec<Span> = [1000u64, 2000, 3000, 4000]
        .into_iter()
        .enumerate()
        .map(|(i, dur)| Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "m1".into(),
            start_ns: base + (i as u64) * 10_000,
            end_ns: base + (i as u64) * 10_000 + dur,
            ..Span::default()
        })
        .collect();
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let sp_r = db
        .query(
            "SELECT model, \
               quantileExact(0.5)(duration_ns), \
               quantileExact(0.5, duration_ns), \
               quantilesExact(0.25, 0.5, 0.9)(duration_ns), \
               p50(duration_ns), \
               median(duration_ns) \
             FROM spans GROUP BY model",
        )
        .unwrap();
    assert_eq!(sp_r.rows[0][1].as_f64(), Some(3000.0), "spans vectorized quantileExact(0.5)");
    assert_eq!(sp_r.rows[0][2].as_f64(), Some(3000.0), "spans vectorized quantileExact(0.5, col)");
    assert_eq!(
        sp_r.rows[0][3],
        JsonValue::Array(vec![
            JsonValue::Float(2000.0),
            JsonValue::Float(3000.0),
            JsonValue::Float(4000.0),
        ]),
        "spans vectorized quantilesExact"
    );
    assert_eq!(sp_r.rows[0][4].as_f64(), Some(2500.0), "p50 stays interpolating");
    assert_eq!(sp_r.rows[0][5].as_f64(), Some(2500.0), "median stays interpolating");

    // Acceptance 2: the repro step 4 query without GROUP BY, and its SELECT DISTINCT form.
    let sp_ungrouped = db
        .query("SELECT quantileExact(0.5)(duration_ns) FROM spans")
        .unwrap();
    assert_eq!(sp_ungrouped.rows.len(), 1, "ungrouped spans quantileExact: one row");
    assert_eq!(
        sp_ungrouped.rows[0][0].as_f64(),
        Some(3000.0),
        "spans quantileExact(0.5) without GROUP BY"
    );
    let step4 = "SELECT model, quantileExact(0.5)(duration_ns) FROM spans GROUP BY model";
    let sp_grouped = db.query(step4).unwrap();
    let sp_distinct = db
        .query(&step4.replacen("SELECT ", "SELECT DISTINCT ", 1))
        .unwrap();
    assert_eq!(sp_grouped.rows.len(), 1, "step 4 query: one model");
    assert_eq!(sp_grouped.rows[0][1].as_f64(), Some(3000.0), "step 4 query");
    assert_eq!(
        sp_distinct.rows, sp_grouped.rows,
        "SELECT DISTINCT form of the step 4 query must return the same rows"
    );

    // 3. State/Merge combinators
    let mg = db
        .query(
            "SELECT quantileExactMerge(0.5)(st) FROM ( \
               SELECT quantileExactState(0.5)(x) AS st FROM q WHERE x <= 2 \
               UNION ALL \
               SELECT quantileExactState(0.5)(x) AS st FROM q WHERE x >= 3 \
             ) AS t",
        )
        .unwrap();
    assert_eq!(mg.rows[0][0].as_f64(), Some(3.0), "quantileExactMerge(0.5)");

    // 4. Custom table after flush (segment path): same values as step 1.
    // db.flush() does not flush custom tables locally, so flush `q` explicitly.
    db.custom_tables().flush_table("q").unwrap();
    let rf = db
        .query(
            "SELECT \
               quantileExact(0.5)(x), \
               quantileExact(0.5, x), \
               quantileExact(0.9)(x), \
               quantilesExact(0.25, 0.5, 0.9)(x), \
               quantileExactIf(0.5)(x, x > 0), \
               quantilesExactIf(0.25, 0.5)(x, x > 0), \
               quantile(0.5)(x), \
               PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x), \
               PERCENTILE_DISC(0.5) WITHIN GROUP (ORDER BY x), \
               median(x), \
               quantileExactWeighted(0.5)(x, 1) \
             FROM q",
        )
        .unwrap();
    assert_eq!(rf.rows[0][0].as_f64(), Some(3.0), "quantileExact(0.5)(x) (flushed)");
    assert_eq!(rf.rows[0][1].as_f64(), Some(3.0), "quantileExact(0.5, x) (flushed)");
    assert_eq!(rf.rows[0][2].as_f64(), Some(4.0), "quantileExact(0.9)(x) (flushed)");
    assert_eq!(
        rf.rows[0][3],
        JsonValue::Array(vec![
            JsonValue::Float(2.0),
            JsonValue::Float(3.0),
            JsonValue::Float(4.0),
        ]),
        "quantilesExact(0.25, 0.5, 0.9)(x) (flushed)"
    );
    assert_eq!(rf.rows[0][4].as_f64(), Some(3.0), "quantileExactIf(0.5) (flushed)");
    assert_eq!(
        rf.rows[0][5],
        JsonValue::Array(vec![JsonValue::Float(2.0), JsonValue::Float(3.0)]),
        "quantilesExactIf(0.25, 0.5) (flushed)"
    );
    assert_eq!(rf.rows[0][6].as_f64(), Some(2.5), "quantile(0.5) stays 2.5 (flushed)");
    assert_eq!(rf.rows[0][7].as_f64(), Some(2.5), "PERCENTILE_CONT(0.5) stays 2.5 (flushed)");
    assert_eq!(rf.rows[0][8].as_f64(), Some(2.0), "PERCENTILE_DISC(0.5) stays 2.0 (flushed)");
    assert_eq!(rf.rows[0][9].as_f64(), Some(2.5), "median(x) stays 2.5 (flushed)");
    assert_eq!(
        rf.rows[0][10].as_f64(),
        Some(2.0),
        "quantileExactWeighted(0.5)(x, 1) stays 2 (flushed)"
    );
}

#[test]
fn test_tra234_distributed_two_shards_quantile_exact() {
    let dir = TempDir::new("dist");
    let mut ring = ConsistentHashRing::new(64);
    let mut _dbs = Vec::new();
    let mut _srvs = Vec::new();
    let base: u64 = 1_760_000_000_000_000_000;
    for (sid, durs) in [(0u32, [1000u64, 2000]), (1u32, [3000u64, 4000])] {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tra234-shard-{sid}");
        cfg.enable_query_cache = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        let spans: Vec<Span> = durs
            .into_iter()
            .enumerate()
            .map(|(i, dur)| Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                model: "m1".into(),
                start_ns: base + (sid as u64) * 100_000 + (i as u64) * 10_000,
                end_ns: base + (sid as u64) * 100_000 + (i as u64) * 10_000 + dur,
                ..Span::default()
            })
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        _dbs.push(db);
        _srvs.push(srv);
    }
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    let (code, body) = http_post_sql(
        &addr,
        "SELECT model, quantileExact(0.5)(duration_ns) AS q50, quantilesExact(0.25, 0.5, 0.9)(duration_ns) AS qs, quantileExactIf(0.5)(duration_ns, duration_ns > 0) AS qif FROM spans GROUP BY model",
    );
    assert_eq!(code, 200, "coordinator HTTP {code}: {body}");
    let parsed = trajectdb::codec::json::parse(&body).unwrap();
    let rows = parsed.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(rows.len(), 1, "unexpected rows: {body}");
    let (q50, qs, qif) = match &rows[0] {
        JsonValue::Array(a) => (&a[1], &a[2], &a[3]),
        JsonValue::Object(m) => (&m["q50"], &m["qs"], &m["qif"]),
        other => panic!("unexpected row: {other:?}"),
    };
    assert_eq!(q50.as_f64(), Some(3000.0), "distributed quantileExact(0.5): {body}");
    assert_eq!(
        qs,
        &JsonValue::Array(vec![
            JsonValue::Float(2000.0),
            JsonValue::Float(3000.0),
            JsonValue::Float(4000.0),
        ]),
        "distributed quantilesExact: {body}"
    );
    assert_eq!(qif.as_f64(), Some(3000.0), "distributed quantileExactIf(0.5): {body}");
}

/// Deterministic SplitMix64 so the property test is reproducible without a `rand` dependency.
struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Independent oracle (ClickHouse `quantileExact`): sort, then take sorted[min(floor(p * n), n - 1)].
fn ch_exact_oracle(sorted: &[f64], p: f64) -> f64 {
    let n = sorted.len();
    let idx = ((p * (n as f64)).floor() as usize).min(n - 1);
    sorted[idx]
}

/// Levels from the TRA-234 acceptance check, as SQL literal text and as the oracle's f64.
const TRA234_LEVELS: [(&str, f64); 7] = [
    ("0", 0.0),
    ("0.01", 0.01),
    ("0.25", 0.25),
    ("0.5", 0.5),
    ("0.9", 0.9),
    ("0.99", 0.99),
    ("1", 1.0),
];

/// Sizes from 1 to 10,000, including both sides of the vectorized exact cap (2,048).
const TRA234_SIZES: [usize; 8] = [1, 2, 7, 2047, 2048, 2049, 5000, 10_000];

fn assert_is_oracle_element(got: &JsonValue, sorted: &[f64], p: f64, what: &str) {
    let g = got
        .as_f64()
        .unwrap_or_else(|| panic!("{what}: expected a number, got {got:?}"));
    assert!(
        sorted.contains(&g),
        "{what}: {g} is not an element of the input (n = {})",
        sorted.len()
    );
    assert_eq!(
        g,
        ch_exact_oracle(sorted, p),
        "{what}: expected sorted[min(floor(p * n), n - 1)] with p = {p}, n = {}",
        sorted.len()
    );
}

#[test]
fn test_tra234_property_random_multisets_across_flushed_segments() {
    let dir = TempDir::new("property");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let mut rng = SplitMix64(0x7A23_4C0D_E5EE_D001);
    let all_levels = TRA234_LEVELS
        .iter()
        .map(|(s, _)| *s)
        .collect::<Vec<_>>()
        .join(", ");

    // 1. Custom tables (row path), each multiset split over up to 4 flushed segments.
    for &n in &TRA234_SIZES {
        let table = format!("tra234_prop_{n}");
        db.query(&format!(
            "CREATE TABLE {table} (id UInt64, x Float64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        // Small value range forces duplicates; multiples of 0.5 are exact in f64.
        let range = (n as u64 / 4).max(1) + 1;
        let values: Vec<f64> = (0..n)
            .map(|_| (rng.next_u64() % range) as f64 * 0.5 - 7.0)
            .collect();
        let chunk = n.div_ceil(4).max(1);
        for (ci, part) in values.chunks(chunk).enumerate() {
            let rows: Vec<std::collections::BTreeMap<String, JsonValue>> = part
                .iter()
                .enumerate()
                .map(|(j, &x)| {
                    let mut r = std::collections::BTreeMap::new();
                    r.insert("id".to_string(), JsonValue::Int((ci * chunk + j) as i64));
                    r.insert("x".to_string(), JsonValue::Float(x));
                    r
                })
                .collect();
            db.custom_tables().insert_rows(&table, rows).unwrap();
            db.custom_tables().flush_table(&table).unwrap();
        }
        let mut sorted = values.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));

        let cnt = db.query(&format!("SELECT count() FROM {table}")).unwrap();
        assert_eq!(cnt.rows[0][0].as_i64(), Some(n as i64), "{table}: row count");

        for &(ps, p) in &TRA234_LEVELS {
            let r = db
                .query(&format!(
                    "SELECT quantileExact({ps})(x), quantileExact({ps}, x), \
                     quantileExactIf({ps})(x, 1) FROM {table}"
                ))
                .unwrap();
            assert_is_oracle_element(&r.rows[0][0], &sorted, p, &format!("{table} quantileExact({ps})(x)"));
            assert_is_oracle_element(&r.rows[0][1], &sorted, p, &format!("{table} quantileExact({ps}, x)"));
            assert_is_oracle_element(&r.rows[0][2], &sorted, p, &format!("{table} quantileExactIf({ps})(x, 1)"));

            let half = n.div_ceil(2);
            let mg = db
                .query(&format!(
                    "SELECT quantileExactMerge({ps})(st) FROM ( \
                       SELECT quantileExactState({ps})(x) AS st FROM {table} WHERE id < {half} \
                       UNION ALL \
                       SELECT quantileExactState({ps})(x) AS st FROM {table} WHERE id >= {half} \
                     ) AS t"
                ))
                .unwrap();
            assert_is_oracle_element(&mg.rows[0][0], &sorted, p, &format!("{table} quantileExactMerge({ps})"));
        }

        let qs = db
            .query(&format!("SELECT quantilesExact({all_levels})(x) FROM {table}"))
            .unwrap();
        let arr = qs.rows[0][0]
            .as_array()
            .unwrap_or_else(|| panic!("{table} quantilesExact: expected an array"));
        assert_eq!(arr.len(), TRA234_LEVELS.len(), "{table} quantilesExact: one value per level");
        for (got, &(ps, p)) in arr.iter().zip(TRA234_LEVELS.iter()) {
            assert_is_oracle_element(got, &sorted, p, &format!("{table} quantilesExact level {ps}"));
        }
    }

    // 2. Spans (vectorized path), one model per size, every model spread over 4 flushed segments.
    let base: u64 = 1_760_000_000_000_000_000;
    let mut by_model: Vec<(String, Vec<f64>)> = Vec::new();
    let mut chunks: Vec<Vec<Span>> = vec![Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for &n in &TRA234_SIZES {
        let model = format!("tra234-prop-{n}");
        let range = (n as u64 / 4).max(1) + 1;
        let mut durs = Vec::with_capacity(n);
        for i in 0..n {
            let dur = (1 + rng.next_u64() % range) * 1000;
            durs.push(dur as f64);
            let start = base + (i as u64) * 10_000;
            chunks[i % 4].push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                model: model.as_str().into(),
                start_ns: start,
                end_ns: start + dur,
                ..Span::default()
            });
        }
        durs.sort_by(|a, b| a.total_cmp(b));
        by_model.push((model, durs));
    }
    for part in chunks {
        db.ingest_spans(part).unwrap();
        db.flush().unwrap();
    }

    let row_for = |res: &trajectdb::QueryResult, model: &str| -> Vec<JsonValue> {
        res.rows
            .iter()
            .find(|row| row[0].as_str() == Some(model))
            .cloned()
            .unwrap_or_else(|| panic!("no GROUP BY row for model {model}"))
    };
    for &(ps, p) in &TRA234_LEVELS {
        let r = db
            .query(&format!(
                "SELECT model, count(), quantileExact({ps})(duration_ns), \
                 quantileExact({ps}, duration_ns) FROM spans GROUP BY model"
            ))
            .unwrap();
        for (model, sorted) in &by_model {
            let row = row_for(&r, model.as_str());
            assert_eq!(row[1].as_i64(), Some(sorted.len() as i64), "{model}: span count");
            assert_is_oracle_element(&row[2], sorted, p, &format!("{model} quantileExact({ps})(duration_ns)"));
            assert_is_oracle_element(&row[3], sorted, p, &format!("{model} quantileExact({ps}, duration_ns)"));
        }
    }
    let qs = db
        .query(&format!(
            "SELECT model, quantilesExact({all_levels})(duration_ns) FROM spans GROUP BY model"
        ))
        .unwrap();
    for (model, sorted) in &by_model {
        let row = row_for(&qs, model.as_str());
        let arr = row[1]
            .as_array()
            .unwrap_or_else(|| panic!("{model} quantilesExact: expected an array"));
        assert_eq!(arr.len(), TRA234_LEVELS.len(), "{model} quantilesExact: one value per level");
        for (got, &(ps, p)) in arr.iter().zip(TRA234_LEVELS.iter()) {
            assert_is_oracle_element(got, sorted, p, &format!("{model} quantilesExact level {ps}"));
        }
    }
}
