//! End-to-End Integration Verification Suite for TrajectDB v1.12.0 Wave 2A
//! (Engine & SQL Hot-Path Wiring: Tracks 1, 2, 3A & 3C).
//!
//! Covers:
//! 1. Track 1 SQL Hot Path (`src/engine.rs` + `src/query/executor.rs`):
//!    - `CompressionProfile` propagated into `CustomTableStore` & `ColumnarStore`
//!    - ClickBench-like & TPC-H-like `MergeTree` `.ctseg` tables (`ORDER BY (...)`),
//!      `OPTIMIZE TABLE ... FINAL`, filtered `GROUP BY`, `MIN`/`MAX`, `COUNT(DISTINCT)`,
//!      and streaming zero-copy multi-table star/chain joins (`lineitem JOIN orders JOIN part`)
//!      with specialized inner arithmetic (`l_extendedprice * (1 - l_discount)`, `CASE WHEN ...`),
//!      BP128/ALP/FDBP/ZDF3 storage density, 100% exact parity, and zero stack overflow.
//!    - Compressed `.tseg` `spans` execution (`DecodedF64Col::Alp` `cost_usd_col` + `DecodedU64Col::Bp128`).
//! 2. Track 2 Stateless Read-Only Replicas + Lock-Free 2-Phase Manifest Tailer + NVMe Cache:
//!    - Shared `ObjectStore` writer (`object_store_primary: true`) publishing `spans` + `traces`/`end_users`
//!      custom tables (`ObjectStoreManifest.custom_tables_manifest_key`).
//!    - Concurrent stateless read-only replicas (`read_only: true`, zero `.trajectdb.lock`, zero local
//!      `.tseg`/`.ctseg`), fail-closed `DbError::PermissionDenied` on all mutating APIs & SQL DDL/DML,
//!      live batch-2 manifest tailing via `spawn_manifest_tailer` & `refresh_object_store_manifest_nonblocking`,
//!      reader & NVMe cache Prometheus metrics (including `--stateless-s3` + `nvme_cache_dir`).
//! 3. Track 3C SQL-Native CBO Hybrid Search (`PrefilterFirst` & `IndexFirstFusedRrf`):
//!    - `Span.embedding`, `COSINE_DISTANCE`, `L2_DISTANCE`, `DOT_PRODUCT`, `RRF`, `BM25_SCORE`
//!    - `EXPLAIN` displaying `HybridSearchPlan(...)`
//!    - Exact RRF ordering and 0 cross-tenant RLS leaks under scoped non-admin role + RLS policy.
//! 4. Track 3A ClickHouse Ecosystem SQL & PGwire Tx Tolerance:
//!    - `system.databases`, `system.functions`, `system.clusters`, `system.one` (admin & non-admin RBAC)
//!    - `version()`, `currentDatabase()`/`current_database()` honoring session DB context,
//!      `timezone()`, `serverTimeZone()`, `displayName()`, `revision()`, `uptime()`, `currentUser()`,
//!      and `COMMIT` without active transaction returning OK cleanly.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::codec::compress::CompressionProfile;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{AuthenticatedPrincipal, DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfQuantBits, IvfVectorItem};
use trajectdb::storage::object_store::InMemoryObjectStore;
use trajectdb::storage::stateless_ingest::StatelessS3Config;
use trajectdb::storage::vector::l2_normalize;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_v112_wave2a_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp test dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn json_f64(v: &JsonValue) -> f64 {
    match v {
        JsonValue::Int(i) => *i as f64,
        JsonValue::Float(f) => *f,
        other => panic!("expected numeric JsonValue, got {other:?}"),
    }
}

fn json_i64(v: &JsonValue) -> i64 {
    match v {
        JsonValue::Int(i) => *i,
        JsonValue::Float(f) => *f as i64,
        other => panic!("expected integer JsonValue, got {other:?}"),
    }
}

fn json_str(v: &JsonValue) -> &str {
    match v {
        JsonValue::String(s) => s.as_str(),
        other => panic!("expected string JsonValue, got {other:?}"),
    }
}

fn assert_close(actual: f64, expected: f64, label: &str) {
    let diff = (actual - expected).abs();
    let tol = 1e-4 * expected.abs().max(1.0);
    assert!(
        diff <= tol,
        "{label}: expected {expected}, got {actual} (diff={diff}, tol={tol})"
    );
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_files_recursive(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_span(
    tid: TraceId,
    sid: SpanId,
    project_id: &str,
    model: &str,
    name: &str,
    input: &str,
    output: &str,
    cost_usd: f64,
    duration_ns: u64,
    input_tokens: u64,
    embedding: Option<Vec<f32>>,
) -> Span {
    let start_ns = now_unix_nanos();
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{}}}"#,
        tid.to_hex(),
        sid.to_hex(),
        start_ns + duration_ns
    );
    let mut sp = Span::from_json(&json::parse(&raw).expect("parse span json")).expect("span json");
    sp.kind = SpanKind::Llm;
    sp.status = SpanStatus::Ok;
    sp.model = model.to_string();
    sp.provider = "openai".to_string();
    sp.input_tokens = input_tokens;
    sp.output_tokens = 64;
    sp.cost_usd = cost_usd;
    sp.input_messages = vec![ChatMessage::new("user", input)];
    sp.output_text = output.to_string();
    sp.attributes.insert(
        "project_id".to_string(),
        JsonValue::String(project_id.to_string()),
    );
    sp.embedding = embedding;
    sp
}

fn prom_metric_value(metrics: &str, name: &str) -> Option<f64> {
    for line in metrics.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix(name)
            && (rest.starts_with(' ') || rest.starts_with('\t'))
        {
            return rest.trim().parse::<f64>().ok();
        }
    }
    None
}

// =============================================================================
// TEST 1: Track 1 End-to-End SQL Hot Path (`.ctseg` ClickBench & TPC-H Joins + `.tseg`)
// =============================================================================

#[test]
fn test_wave2_track1_sql_hotpath_ctseg_joins_and_tseg_compressed() {
    let td = TempDir::new("track1_hotpath");
    let mut cfg = DbConfig::new(td.path());
    cfg.compression_profile = CompressionProfile::Fast;
    let db = TrajectDb::open(cfg).expect("open db");

    // 1. Create ClickBench-like `hits` + TPC-H-like `lineitem`, `orders`, `part` MergeTree tables.
    db.query(
        "CREATE TABLE hits (
            event_date Int64,
            user_id Int64,
            region String,
            adv_engine Int64,
            url String,
            response_ms Float64
        ) ENGINE = MergeTree ORDER BY (event_date, user_id)",
    )
    .expect("create hits");

    db.query(
        "CREATE TABLE orders (
            o_orderkey Int64,
            o_custkey Int64,
            o_orderpriority String,
            o_orderdate Int64,
            o_mktsegment String
        ) ENGINE = MergeTree ORDER BY (o_orderkey)",
    )
    .expect("create orders");

    db.query(
        "CREATE TABLE part (
            p_partkey Int64,
            p_brand String,
            p_type String,
            p_size Int64
        ) ENGINE = MergeTree ORDER BY (p_partkey)",
    )
    .expect("create part");

    db.query(
        "CREATE TABLE lineitem (
            l_orderkey Int64,
            l_partkey Int64,
            l_shipdate Int64,
            l_shipmode String,
            l_extendedprice Float64,
            l_discount Float64,
            l_tax Float64,
            l_quantity Int64
        ) ENGINE = MergeTree ORDER BY (l_shipdate, l_orderkey)",
    )
    .expect("create lineitem");

    // Populate `hits` (3,000 rows in 2 batches so OPTIMIZE merges & sorts into compressed `.ctseg`).
    let regions = ["us-east", "us-west", "eu-west", "ap-south", "eu-central"];
    let mut exp_hits_by_region: HashMap<&str, (i64, f64, i64, i64)> = HashMap::new();
    let mut exp_distinct_users: HashSet<i64> = HashSet::new();
    let mut hits_batch1 = Vec::with_capacity(1500);
    let mut hits_batch2 = Vec::with_capacity(1500);
    for i in 0..3000i64 {
        let event_date = 20260101 + ((i * 7) % 30);
        let user_id = (i * 13) % 250;
        let region = regions[(i as usize) % regions.len()];
        let adv_engine = i % 11;
        let response_ms = ((i % 400) as f64) * 0.25 + 1.5;
        let url = format!(
            "https://analytics.example.com/v1/item/{}/view?q={}",
            i % 80,
            i % 9
        );

        if adv_engine >= 3 {
            let e = exp_hits_by_region
                .entry(region)
                .or_insert((0, 0.0, i64::MAX, i64::MIN));
            e.0 += 1;
            e.1 += response_ms;
            e.2 = e.2.min(event_date);
            e.3 = e.3.max(event_date);
            exp_distinct_users.insert(user_id);
        }

        let mut row = CustomRow::new();
        row.insert("event_date".into(), JsonValue::Int(event_date));
        row.insert("user_id".into(), JsonValue::Int(user_id));
        row.insert("region".into(), JsonValue::String(region.into()));
        row.insert("adv_engine".into(), JsonValue::Int(adv_engine));
        row.insert("url".into(), JsonValue::String(url));
        row.insert("response_ms".into(), JsonValue::Float(response_ms));
        if i < 1500 {
            hits_batch1.push(row);
        } else {
            hits_batch2.push(row);
        }
    }
    db.insert_custom_rows("hits", hits_batch1).unwrap();
    db.custom_tables().flush_all().unwrap();
    db.insert_custom_rows("hits", hits_batch2).unwrap();
    db.custom_tables().flush_all().unwrap();
    db.query("OPTIMIZE TABLE hits FINAL")
        .expect("optimize hits");

    // Populate `orders` (400), `part` (120), `lineitem` (4,000 rows across 2 flushed segments).
    let priorities = ["1-URGENT", "2-HIGH", "3-MEDIUM", "4-NOT SPECIFIED", "5-LOW"];
    let segments = ["BUILDING", "AUTOMOBILE", "MACHINERY", "HOUSEHOLD"];
    let brands = ["Brand#11", "Brand#22", "Brand#33", "Brand#44", "Brand#55"];
    let ptypes = [
        "PROMO BURNISHED TIN",
        "PROMO POLISHED STEEL",
        "STANDARD ANODIZED BRASS",
        "ECONOMY PLATED COPPER",
    ];
    let shipmodes = ["MAIL", "SHIP", "AIR", "TRUCK", "RAIL"];

    let mut order_map: HashMap<i64, (&str, i64, &str)> = HashMap::new();
    let mut order_rows = Vec::with_capacity(400);
    for ok in 1..=400i64 {
        let prio = priorities[(ok as usize) % priorities.len()];
        let odate = 19950101 + (ok % 120);
        let seg = segments[(ok as usize) % segments.len()];
        order_map.insert(ok, (prio, odate, seg));
        let mut r = CustomRow::new();
        r.insert("o_orderkey".into(), JsonValue::Int(ok));
        r.insert("o_custkey".into(), JsonValue::Int((ok * 3) % 90 + 1));
        r.insert("o_orderpriority".into(), JsonValue::String(prio.into()));
        r.insert("o_orderdate".into(), JsonValue::Int(odate));
        r.insert("o_mktsegment".into(), JsonValue::String(seg.into()));
        order_rows.push(r);
    }
    db.insert_custom_rows("orders", order_rows).unwrap();
    db.query("OPTIMIZE TABLE orders FINAL").unwrap();

    let mut part_map: HashMap<i64, (&str, &str, i64)> = HashMap::new();
    let mut part_rows = Vec::with_capacity(120);
    for pk in 1..=120i64 {
        let br = brands[(pk as usize) % brands.len()];
        let pt = ptypes[(pk as usize) % ptypes.len()];
        let sz = (pk % 50) + 1;
        part_map.insert(pk, (br, pt, sz));
        let mut r = CustomRow::new();
        r.insert("p_partkey".into(), JsonValue::Int(pk));
        r.insert("p_brand".into(), JsonValue::String(br.into()));
        r.insert("p_type".into(), JsonValue::String(pt.into()));
        r.insert("p_size".into(), JsonValue::Int(sz));
        part_rows.push(r);
    }
    db.insert_custom_rows("part", part_rows).unwrap();
    db.query("OPTIMIZE TABLE part FINAL").unwrap();

    // Ground truth accumulators for 4 distinct join/agg shapes!
    let mut exp_s1_by_seg: HashMap<&str, f64> = HashMap::new();
    let mut exp_s2a_promo_rev = 0.0f64;
    let mut exp_s2a_total_rev = 0.0f64;
    let mut exp_s2b_by_brand: HashMap<&str, (i64, f64)> = HashMap::new();
    let mut exp_s2c_by_shipmode: HashMap<&str, (f64, f64)> = HashMap::new();

    let mut li_batch1 = Vec::with_capacity(2000);
    let mut li_batch2 = Vec::with_capacity(2000);
    for i in 0..4000i64 {
        let l_orderkey = ((i * 17) % 400) + 1;
        let l_partkey = ((i * 23) % 120) + 1;
        let l_shipdate = 19950101 + ((i * 11) % 200);
        let l_shipmode = shipmodes[(i as usize) % shipmodes.len()];
        let l_extendedprice = (((i % 500) + 10) as f64) * 12.50;
        let l_discount = ((i % 10) as f64) * 0.01;
        let l_tax = ((i % 8) as f64) * 0.01;
        let l_quantity = (i % 50) + 1;

        let rev = l_extendedprice * (1.0 - l_discount);
        let (prio, odate, mktseg) = order_map[&l_orderkey];
        let (brand, ptype, psize) = part_map[&l_partkey];

        if l_shipdate >= 19950150 && odate < 19950190 {
            *exp_s1_by_seg.entry(mktseg).or_insert(0.0) += rev;
        }
        if (19950120..19950220).contains(&l_shipdate) {
            exp_s2a_total_rev += rev;
            if ptype.starts_with("PROMO") {
                exp_s2a_promo_rev += rev;
            }
        }
        if l_shipdate >= 19950130 && odate >= 19950120 && psize <= 35 {
            let e = exp_s2b_by_brand.entry(brand).or_insert((0, 0.0));
            e.0 += 1;
            e.1 += rev;
        }
        if l_shipmode == "MAIL" || l_shipmode == "SHIP" {
            let e = exp_s2c_by_shipmode.entry(l_shipmode).or_insert((0.0, 0.0));
            if prio == "1-URGENT" || prio == "2-HIGH" {
                e.0 += 1.0;
            } else {
                e.1 += 1.0;
            }
        }

        let mut r = CustomRow::new();
        r.insert("l_orderkey".into(), JsonValue::Int(l_orderkey));
        r.insert("l_partkey".into(), JsonValue::Int(l_partkey));
        r.insert("l_shipdate".into(), JsonValue::Int(l_shipdate));
        r.insert("l_shipmode".into(), JsonValue::String(l_shipmode.into()));
        r.insert("l_extendedprice".into(), JsonValue::Float(l_extendedprice));
        r.insert("l_discount".into(), JsonValue::Float(l_discount));
        r.insert("l_tax".into(), JsonValue::Float(l_tax));
        r.insert("l_quantity".into(), JsonValue::Int(l_quantity));
        if i < 2000 {
            li_batch1.push(r);
        } else {
            li_batch2.push(r);
        }
    }
    db.insert_custom_rows("lineitem", li_batch1).unwrap();
    db.custom_tables().flush_all().unwrap();
    db.insert_custom_rows("lineitem", li_batch2).unwrap();
    db.custom_tables().flush_all().unwrap();
    db.query("OPTIMIZE TABLE lineitem FINAL")
        .expect("optimize lineitem");

    // Verify compressed `.ctseg` storage density on disk (raw 4,000-row lineitem is > 220 KB uncompressed).
    let mut ctseg_files = Vec::new();
    collect_files_recursive(td.path(), &mut ctseg_files);
    let li_ctseg_bytes: u64 = ctseg_files
        .iter()
        .filter(|p| {
            p.to_string_lossy().contains("lineitem")
                && p.extension().and_then(|e| e.to_str()) == Some("ctseg")
        })
        .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    assert!(
        li_ctseg_bytes > 0 && li_ctseg_bytes < 160_000,
        "expected compact BP128/ALP/FDBP lineitem `.ctseg`, got {li_ctseg_bytes} bytes"
    );

    // 2. ClickBench filtered GROUP BY + MIN/MAX + COUNT(DISTINCT) parity check!
    let r_cb = db
        .query(
            "SELECT region, COUNT(*) AS cnt, SUM(response_ms) AS total_ms,
                    MIN(event_date) AS min_d, MAX(event_date) AS max_d
             FROM hits
             WHERE adv_engine >= 3
             GROUP BY region
             ORDER BY region ASC",
        )
        .expect("clickbench group by");
    assert_eq!(r_cb.rows.len(), exp_hits_by_region.len());
    for row in &r_cb.rows {
        let reg = json_str(&row[0]);
        let (ecnt, esum, emin, emax) = exp_hits_by_region[reg];
        assert_eq!(json_i64(&row[1]), ecnt, "hits cnt for {reg}");
        assert_close(json_f64(&row[2]), esum, &format!("hits sum for {reg}"));
        assert_eq!(json_i64(&row[3]), emin, "hits min_d for {reg}");
        assert_eq!(json_i64(&row[4]), emax, "hits max_d for {reg}");
    }

    let r_cd = db
        .query("SELECT COUNT(DISTINCT user_id) AS uniq_users FROM hits WHERE adv_engine >= 3")
        .expect("clickbench count distinct");
    assert_eq!(json_i64(&r_cd.rows[0][0]), exp_distinct_users.len() as i64);

    // 3. TPC-H Streaming Join Mode S1 (`lineitem JOIN orders GROUP BY o_mktsegment`)
    let r_s1 = db
        .query(
            "SELECT o.o_mktsegment, SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue
             FROM lineitem AS l
             INNER JOIN orders AS o ON l.l_orderkey = o.o_orderkey
             WHERE l.l_shipdate >= 19950150 AND o.o_orderdate < 19950190
             GROUP BY o.o_mktsegment
             ORDER BY revenue DESC",
        )
        .expect("tpch S1 join");
    assert_eq!(r_s1.rows.len(), exp_s1_by_seg.len());
    for row in &r_s1.rows {
        let seg = json_str(&row[0]);
        assert_close(json_f64(&row[1]), exp_s1_by_seg[seg], &format!("S1 {seg}"));
    }

    // 4. TPC-H Streaming Join Mode S2-A (ungrouped CASE WHEN p.p_type LIKE 'PROMO%' ...)
    let r_s2a = db
        .query(
            "SELECT
                SUM(CASE WHEN p.p_type LIKE 'PROMO%' THEN l.l_extendedprice * (1.0 - l.l_discount) ELSE 0.0 END) AS promo_rev,
                SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS total_rev
             FROM lineitem AS l
             INNER JOIN part AS p ON l.l_partkey = p.p_partkey
             WHERE l.l_shipdate >= 19950120 AND l.l_shipdate < 19950220",
        )
        .expect("tpch S2-A join");
    assert_eq!(r_s2a.rows.len(), 1);
    assert_close(
        json_f64(&r_s2a.rows[0][0]),
        exp_s2a_promo_rev,
        "S2-A promo_rev",
    );
    assert_close(
        json_f64(&r_s2a.rows[0][1]),
        exp_s2a_total_rev,
        "S2-A total_rev",
    );

    // 5. TPC-H Streaming Join Mode S2-B (3-way star join lineitem JOIN orders JOIN part GROUP BY p_brand)
    let r_s2b = db
        .query(
            "SELECT p.p_brand, COUNT(*) AS cnt, SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS rev
             FROM lineitem AS l
             INNER JOIN orders AS o ON l.l_orderkey = o.o_orderkey
             INNER JOIN part AS p ON l.l_partkey = p.p_partkey
             WHERE l.l_shipdate >= 19950130 AND o.o_orderdate >= 19950120 AND p.p_size <= 35
             GROUP BY p.p_brand
             ORDER BY p.p_brand ASC",
        )
        .expect("tpch S2-B 3-way join");
    assert_eq!(r_s2b.rows.len(), exp_s2b_by_brand.len());
    for row in &r_s2b.rows {
        let br = json_str(&row[0]);
        let (ecnt, erev) = exp_s2b_by_brand[br];
        assert_eq!(json_i64(&row[1]), ecnt, "S2-B cnt {br}");
        assert_close(json_f64(&row[2]), erev, &format!("S2-B rev {br}"));
    }

    // 6. TPC-H Streaming Join Mode S2-C (probe-rel GROUP BY l_shipmode + CASE WHEN)
    let r_s2c = db
        .query(
            "SELECT
                l.l_shipmode,
                SUM(CASE WHEN o.o_orderpriority = '1-URGENT' OR o.o_orderpriority = '2-HIGH' THEN 1 ELSE 0 END) AS high_line_count,
                SUM(CASE WHEN o.o_orderpriority != '1-URGENT' AND o.o_orderpriority != '2-HIGH' THEN 1 ELSE 0 END) AS low_line_count
             FROM orders AS o
             INNER JOIN lineitem AS l ON o.o_orderkey = l.l_orderkey
             WHERE l.l_shipmode IN ('MAIL', 'SHIP')
             GROUP BY l.l_shipmode
             ORDER BY l.l_shipmode ASC",
        )
        .expect("tpch S2-C join");
    assert_eq!(r_s2c.rows.len(), exp_s2c_by_shipmode.len());
    for row in &r_s2c.rows {
        let sm = json_str(&row[0]);
        let (eh, el) = exp_s2c_by_shipmode[sm];
        assert_close(json_f64(&row[1]), eh, &format!("S2-C high {sm}"));
        assert_close(json_f64(&row[2]), el, &format!("S2-C low {sm}"));
    }

    // 7. Compressed `.tseg` `spans` execution (`DecodedF64Col::Alp` `cost_usd_col` + `DecodedU64Col::Bp128`)
    let models = ["gpt-4o", "claude-3.7", "gemini-2.5"];
    let mut exp_tseg_cnt = 0i64;
    let mut exp_tseg_sum = 0.0f64;
    let mut exp_tseg_min = f64::INFINITY;
    let mut exp_tseg_max = f64::NEG_INFINITY;
    let mut exp_tseg_by_model: HashMap<&str, (f64, i64)> = HashMap::new();

    let mut spans = Vec::with_capacity(600);
    for i in 0..600u64 {
        let model = models[(i as usize) % models.len()];
        let cost = ((i % 25) as f64 + 1.0) * 0.01;
        let dur_ns = (100 + (i % 50) * 10) * 1_000_000;
        let in_tok = 50 + (i % 100);
        if cost > 0.10 {
            exp_tseg_cnt += 1;
            exp_tseg_sum += cost;
            exp_tseg_min = exp_tseg_min.min(cost);
            exp_tseg_max = exp_tseg_max.max(cost);
            let e = exp_tseg_by_model.entry(model).or_insert((0.0, 0));
            e.0 += cost;
            e.1 += in_tok as i64;
        }
        spans.push(make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "perf-proj",
            model,
            "llm.call",
            "prompt",
            "reply",
            cost,
            dur_ns,
            in_tok,
            None,
        ));
    }
    db.ingest_spans(spans).expect("ingest spans");
    db.flush().expect("flush spans to compressed .tseg");

    let r_tseg_agg = db
        .query(
            "SELECT COUNT(*), SUM(cost_usd), MIN(cost_usd), MAX(cost_usd)
             FROM spans
             WHERE cost_usd > 0.10",
        )
        .expect("tseg compressed filter+agg");
    assert_eq!(json_i64(&r_tseg_agg.rows[0][0]), exp_tseg_cnt);
    assert_close(
        json_f64(&r_tseg_agg.rows[0][1]),
        exp_tseg_sum,
        "tseg sum cost",
    );
    assert_close(
        json_f64(&r_tseg_agg.rows[0][2]),
        exp_tseg_min,
        "tseg min cost",
    );
    assert_close(
        json_f64(&r_tseg_agg.rows[0][3]),
        exp_tseg_max,
        "tseg max cost",
    );

    let r_tseg_grp = db
        .query(
            "SELECT model, SUM(cost_usd), SUM(input_tokens)
             FROM spans
             WHERE cost_usd > 0.10
             GROUP BY model
             ORDER BY model ASC",
        )
        .expect("tseg compressed group by");
    assert_eq!(r_tseg_grp.rows.len(), exp_tseg_by_model.len());
    for row in &r_tseg_grp.rows {
        let m = json_str(&row[0]);
        let (ec, et) = exp_tseg_by_model[m];
        assert_close(json_f64(&row[1]), ec, &format!("tseg grp cost {m}"));
        assert_eq!(json_i64(&row[2]), et, "tseg grp input_tokens {m}");
    }
}

// =============================================================================
// TEST 2: Track 2 Stateless Read-Only Replica + Live Tailer + Remote Custom Tables + NVMe Cache
// =============================================================================

#[test]
fn test_wave2_track2_stateless_readonly_replica_tailer_and_nvme_cache() {
    let store = Arc::new(InMemoryObjectStore::new());
    let prefix = "prod-tenant-cluster";

    let writer_dir = TempDir::new("t2_writer");
    let reader_shared_dir = TempDir::new("t2_reader_shared");
    let reader_nvme_dir = TempDir::new("t2_reader_nvme");

    // 1. Open primary writer backed by shared `ObjectStore`.
    let mut w_cfg = DbConfig::new(writer_dir.path());
    w_cfg.cold_store = Some(store.clone());
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(w_cfg).expect("open writer");
    assert!(!writer.is_read_only());

    // Ingest Batch 1: `spans` + `trace_sessions` + `end_users` custom tables!
    // (Also test a custom table named `traces` shadowing/coexisting if created via MergeTree!)
    let mut batch1_spans = Vec::new();
    for i in 0..25u64 {
        batch1_spans.push(make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "acme",
            "gpt-4o",
            &format!("batch1_span_{i}"),
            "hello batch 1",
            "ok",
            0.05,
            10_000_000,
            100,
            None,
        ));
    }
    writer.ingest_spans(batch1_spans).expect("ingest batch1 spans");

    writer
        .query(
            "CREATE TABLE trace_sessions (
                session_uid String,
                project_id String,
                latency_ms Float64
            ) ENGINE = MergeTree ORDER BY (project_id)",
        )
        .expect("create trace_sessions custom table");
    writer
        .query(
            "CREATE TABLE end_users (
                user_id String,
                plan_tier String,
                credits Int64
            ) ENGINE = MergeTree ORDER BY (user_id)",
        )
        .expect("create end_users custom table");

    let mut ts_rows1 = Vec::new();
    for i in 0..12 {
        let mut r = CustomRow::new();
        r.insert("session_uid".into(), JsonValue::String(format!("sess-b1-{i}")));
        r.insert("project_id".into(), JsonValue::String("acme".into()));
        r.insert("latency_ms".into(), JsonValue::Float(100.0 + i as f64));
        ts_rows1.push(r);
    }
    writer.insert_custom_rows("trace_sessions", ts_rows1).unwrap();

    let mut eu_rows1 = Vec::new();
    for i in 0..5 {
        let mut r = CustomRow::new();
        r.insert("user_id".into(), JsonValue::String(format!("u-{i}")));
        r.insert("plan_tier".into(), JsonValue::String("enterprise".into()));
        r.insert("credits".into(), JsonValue::Int(1000 * (i + 1)));
        eu_rows1.push(r);
    }
    writer.insert_custom_rows("end_users", eu_rows1).unwrap();
    writer.flush().expect("writer batch1 flush");

    // 2. Open TWO concurrent read-only replicas sharing the SAME `reader_shared_dir` (NO `.trajectdb.lock` conflict!).
    let make_reader_cfg = |nvme_dir: Option<&Path>| {
        let mut r_cfg = DbConfig::new(reader_shared_dir.path())
            .with_read_only(true)
            .with_manifest_poll_interval_ms(40);
        r_cfg.cold_store = Some(store.clone());
        r_cfg.object_store_prefix = prefix.to_string();
        if let Some(nd) = nvme_dir {
            r_cfg = r_cfg.with_nvme_cache(nd, 16 * 1024 * 1024);
        }
        r_cfg
    };
    let reader1 = TrajectDb::open(make_reader_cfg(Some(reader_nvme_dir.path())))
        .expect("open reader1");
    let reader2 = TrajectDb::open(make_reader_cfg(None)).expect("open concurrent reader2");
    assert!(reader1.is_read_only());
    assert!(reader2.is_read_only());

    // Zero `.trajectdb.lock`, `.tseg`, or `.ctseg` files in `reader_shared_dir`!
    let mut reader_files = Vec::new();
    collect_files_recursive(reader_shared_dir.path(), &mut reader_files);
    assert!(
        !reader_files.iter().any(|p| {
            let s = p.to_string_lossy();
            s.ends_with(".trajectdb.lock") || s.ends_with(".tseg") || s.ends_with(".ctseg")
        }),
        "read-only replica must not create local lock/.tseg/.ctseg files in data_dir: {reader_files:?}"
    );

    // 3. Reject ALL mutating entrypoints with `DbError::PermissionDenied`!
    let dummy_span = make_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "acme",
        "gpt-4o",
        "blocked",
        "in",
        "out",
        0.01,
        1_000_000,
        10,
        None,
    );
    assert!(matches!(
        reader1.ingest_span(dummy_span.clone()),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.ingest_spans(vec![dummy_span]),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.insert_custom_rows("end_users", vec![CustomRow::new()]),
        Err(DbError::PermissionDenied(_))
    ));
    let dummy_score = EvalScore {
        score_id: "s-1".into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.9),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::Heuristic,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: now_unix_nanos(),
        version_ns: now_unix_nanos(),
    };
    assert!(matches!(
        reader1.put_score(dummy_score),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.flush(),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.compact(),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.vacuum(),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.drop_table("end_users"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.query("CREATE TABLE blocked_tbl (x Int64)"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.query("INSERT INTO end_users (user_id, plan_tier, credits) VALUES ('x', 'free', 1)"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.query("DROP TABLE end_users"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reader1.query("OPTIMIZE TABLE end_users FINAL"),
        Err(DbError::PermissionDenied(_))
    ));

    // 4. Verify Batch 1 parity across BOTH `spans` AND remote custom tables (`trace_sessions`, `end_users`)!
    let r_sp1 = reader1
        .query("SELECT COUNT(*), SUM(cost_usd) FROM spans")
        .expect("reader1 spans query");
    assert_eq!(json_i64(&r_sp1.rows[0][0]), 25);
    assert_close(json_f64(&r_sp1.rows[0][1]), 25.0 * 0.05, "reader1 batch1 cost");

    let r_ts1 = reader1
        .query("SELECT COUNT(*), SUM(latency_ms) FROM trace_sessions")
        .expect("reader1 trace_sessions query");
    assert_eq!(json_i64(&r_ts1.rows[0][0]), 12);

    let r_eu1 = reader1
        .query("SELECT COUNT(*), SUM(credits) FROM end_users")
        .expect("reader1 end_users query");
    assert_eq!(json_i64(&r_eu1.rows[0][0]), 5);
    assert_eq!(json_i64(&r_eu1.rows[0][1]), 15_000);

    let epoch_before = reader1.reader_manifest_epoch();
    assert!(epoch_before >= 1, "expected mounted epoch >= 1");

    // 5. Spawn background manifest tailer on `reader1`, ingest Batch 2 on `writer` + flush!
    let shutdown = Arc::new(AtomicBool::new(false));
    let tailer_handle = reader1.spawn_manifest_tailer(Duration::from_millis(40), shutdown.clone());

    let mut batch2_spans = Vec::new();
    for i in 0..15u64 {
        batch2_spans.push(make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "acme",
            "claude-3.7",
            &format!("batch2_span_{i}"),
            "hello batch 2",
            "ok",
            0.10,
            20_000_000,
            200,
            None,
        ));
    }
    writer.ingest_spans(batch2_spans).unwrap();
    let mut eu_rows2 = Vec::new();
    for i in 5..8 {
        let mut r = CustomRow::new();
        r.insert("user_id".into(), JsonValue::String(format!("u-{i}")));
        r.insert("plan_tier".into(), JsonValue::String("pro".into()));
        r.insert("credits".into(), JsonValue::Int(500));
        eu_rows2.push(r);
    }
    writer.insert_custom_rows("end_users", eu_rows2).unwrap();
    let mut ts_rows2 = Vec::new();
    for i in 12..20 {
        let mut r = CustomRow::new();
        r.insert("session_uid".into(), JsonValue::String(format!("sess-b2-{i}")));
        r.insert("project_id".into(), JsonValue::String("acme".into()));
        r.insert("latency_ms".into(), JsonValue::Float(250.0));
        ts_rows2.push(r);
    }
    writer.insert_custom_rows("trace_sessions", ts_rows2).unwrap();
    writer.flush().expect("writer batch2 flush");

    // Wait until `reader1` tailer picks up the new epoch & batch 2 rows!
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if reader1.reader_manifest_epoch() > epoch_before {
            let cnt = json_i64(
                &reader1
                    .query("SELECT COUNT(*) FROM spans")
                    .unwrap()
                    .rows[0][0],
            );
            let eu_cnt = json_i64(
                &reader1
                    .query("SELECT COUNT(*) FROM end_users")
                    .unwrap()
                    .rows[0][0],
            );
            if cnt == 40 && eu_cnt == 8 {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "manifest tailer did not observe batch 2 within 5s (epoch={})",
            reader1.reader_manifest_epoch()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    shutdown.store(true, Ordering::Release);
    tailer_handle.join().expect("join tailer");

    // Verify `reader2` direct zero-stall non-blocking refresh also sees batch 2!
    let refreshed = reader2
        .refresh_object_store_manifest_nonblocking()
        .expect("reader2 nonblocking refresh");
    assert!(refreshed, "reader2 should detect epoch bump");
    assert_eq!(
        json_i64(&reader2.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]),
        40
    );
    assert_eq!(
        json_i64(
            &reader2
                .query("SELECT COUNT(*) FROM trace_sessions")
                .unwrap()
                .rows[0][0]
        ),
        20
    );
    assert_eq!(
        json_i64(
            &reader2
                .query("SELECT SUM(credits) FROM end_users")
                .unwrap()
                .rows[0][0]
        ),
        16_500
    );
    assert!(!reader2.refresh_object_store_manifest_nonblocking().unwrap());

    // 6. Verify Prometheus reader & NVMe cache metrics on `reader1`!
    let _ = reader1
        .query("SELECT model, COUNT(*) FROM spans GROUP BY model")
        .unwrap();
    let prom = reader1.prometheus_metrics().expect("reader1 prometheus metrics");
    assert!(
        prom_metric_value(&prom, "trajectdb_reader_manifest_epoch")
            .is_some_and(|v| v > epoch_before as f64),
        "missing/stale trajectdb_reader_manifest_epoch in metrics:\n{prom}"
    );
    assert!(
        prom_metric_value(&prom, "trajectdb_reader_manifest_lag_secs").is_some_and(|v| v >= 0.0),
        "missing trajectdb_reader_manifest_lag_secs"
    );
    assert_eq!(
        prom_metric_value(&prom, "trajectdb_reader_refresh_errors_total"),
        Some(0.0)
    );
    assert!(
        prom_metric_value(&prom, "trajectdb_nvme_cache_hits_total").is_some(),
        "missing trajectdb_nvme_cache_hits_total"
    );
    assert!(
        prom_metric_value(&prom, "trajectdb_nvme_cache_misses_total").is_some_and(|v| v >= 1.0),
        "expected >= 1 trajectdb_nvme_cache_misses_total"
    );
    assert!(
        prom_metric_value(&prom, "trajectdb_nvme_cache_evictions_total").is_some(),
        "missing trajectdb_nvme_cache_evictions_total"
    );

    // 7. Verify `--stateless-s3` mode ALSO wires `NvmeDiskCache` + emits `trajectdb_nvme_cache_*` metrics!
    let s3_store = Arc::new(InMemoryObjectStore::new());
    let s3_dir = TempDir::new("t2_stateless_s3");
    let s3_nvme = TempDir::new("t2_stateless_s3_nvme");
    let s3_cache_sub = s3_dir.path().join("s3_local_cache");
    let s3_cfg = DbConfig::new(s3_dir.path())
        .with_stateless_s3(
            s3_store.clone(),
            StatelessS3Config::new("stateless-prefix", &s3_cache_sub),
        )
        .with_nvme_cache(s3_nvme.path(), 8 * 1024 * 1024);
    let s3_db = TrajectDb::open(s3_cfg).expect("open stateless s3 db");
    s3_db
        .ingest_span(make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "acme",
            "gpt-4o",
            "s3_span",
            "in",
            "out",
            0.02,
            5_000_000,
            20,
            None,
        ))
        .unwrap();
    s3_db.flush().expect("flush stateless s3");
    let r_s3 = s3_db
        .query("SELECT COUNT(*) FROM spans")
        .expect("query stateless s3");
    assert_eq!(json_i64(&r_s3.rows[0][0]), 1);
    let s3_prom = s3_db.prometheus_metrics().expect("stateless s3 prometheus metrics");
    assert!(
        prom_metric_value(&s3_prom, "trajectdb_nvme_cache_hits_total").is_some(),
        "stateless-s3 must expose trajectdb_nvme_cache_hits_total"
    );
    assert!(
        prom_metric_value(&s3_prom, "trajectdb_nvme_cache_misses_total").is_some(),
        "stateless-s3 must expose trajectdb_nvme_cache_misses_total"
    );
}

// =============================================================================
// TEST 3: Track 3C SQL-Native CBO Hybrid Search (`PrefilterFirst` & `IndexFirstFusedRrf`) + RLS
// =============================================================================

#[test]
fn test_wave2_track3c_sql_cbo_hybrid_search_and_rls_isolation() {
    let td = TempDir::new("track3c_hybrid");
    let db = TrajectDb::open(DbConfig::new(td.path())).expect("open db");

    // 16-dim unit query vector pointing along axis 0 & 1.
    let mut qvec = vec![0.0f32; 16];
    qvec[0] = 1.0;
    qvec[1] = 0.5;
    l2_normalize(&mut qvec);
    let qvec_sql = format!(
        "[{}]",
        qvec.iter()
            .map(|v| format!("{v:.6}"))
            .collect::<Vec<_>>()
            .join(", ")
    );

    let make_vec = |align: f32, ortho_idx: usize| -> Vec<f32> {
        let mut v = vec![0.0f32; 16];
        v[0] = align;
        v[1] = align * 0.5;
        v[ortho_idx % 14 + 2] = 1.0 - align.abs();
        l2_normalize(&mut v);
        v
    };

    let mut spans = Vec::with_capacity(4_200);
    let mut ivf_items = Vec::with_capacity(4_200);

    let acme_best_tid = TraceId::new_random();
    let acme_best_sid = SpanId::new_random();
    let acme_best_vec = make_vec(0.99, 2);
    spans.push(make_span(
        acme_best_tid,
        acme_best_sid,
        "acme",
        "gpt-4o",
        "gateway_call",
        "upstream timeout retry backoff succeeded",
        "timeout retry handled cleanly",
        0.05,
        5_000_000,
        120,
        Some(acme_best_vec.clone()),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: acme_best_tid,
        span_id: acme_best_sid,
        tenant_id: "acme".into(),
        vector: acme_best_vec,
    });

    let acme_text_tid = TraceId::new_random();
    let acme_text_sid = SpanId::new_random();
    let acme_text_vec = make_vec(0.05, 3);
    spans.push(make_span(
        acme_text_tid,
        acme_text_sid,
        "acme",
        "gpt-4o",
        "worker_retry",
        "socket timeout retry attempt 2",
        "retrying request",
        0.03,
        4_000_000,
        80,
        Some(acme_text_vec.clone()),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: acme_text_tid,
        span_id: acme_text_sid,
        tenant_id: "acme".into(),
        vector: acme_text_vec,
    });

    let acme_vec_tid = TraceId::new_random();
    let acme_vec_sid = SpanId::new_random();
    let acme_vec_emb = make_vec(0.96, 4);
    spans.push(make_span(
        acme_vec_tid,
        acme_vec_sid,
        "acme",
        "gpt-4o",
        "semantic_match",
        "completely unrelated billing invoice",
        "invoice generated",
        0.02,
        3_000_000,
        60,
        Some(acme_vec_emb.clone()),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: acme_vec_tid,
        span_id: acme_vec_sid,
        tenant_id: "acme".into(),
        vector: acme_vec_emb,
    });

    for i in 0..5 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let emb = make_vec(0.1 + 0.05 * (i as f32), 5 + i);
        spans.push(make_span(
            tid,
            sid,
            "acme",
            "gpt-4o",
            &format!("acme_bg_{i}"),
            "normal healthcheck request",
            "healthy",
            0.01,
            1_000_000,
            20,
            Some(emb.clone()),
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "acme".into(),
            vector: emb,
        });
    }

    // Tenant 'beta' trap span with PERFECT text + PERFECT vector!
    let beta_trap_tid = TraceId::new_random();
    let beta_trap_sid = SpanId::new_random();
    spans.push(make_span(
        beta_trap_tid,
        beta_trap_sid,
        "beta",
        "gpt-4o",
        "beta_secret",
        "timeout retry timeout retry timeout retry secret",
        "beta secret timeout retry",
        0.09,
        8_000_000,
        150,
        Some(qvec.clone()),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: beta_trap_tid,
        span_id: beta_trap_sid,
        tenant_id: "beta".into(),
        vector: qvec.clone(),
    });

    // Bulk 'beta' spans so total corpus > 4,100 (triggers CBO `IndexFirstFusedRrf` on unfiltered query!)
    for i in 0..4_150 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let emb = make_vec(-0.2 + ((i % 7) as f32) * 0.03, 6 + (i % 10));
        spans.push(make_span(
            tid,
            sid,
            "beta",
            "claude-3.7",
            "beta_bg",
            "routine background event",
            "done",
            0.01,
            1_000_000,
            15,
            Some(emb.clone()),
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "beta".into(),
            vector: emb,
        });
    }

    db.ingest_spans(spans).expect("ingest hybrid corpus");
    db.flush().expect("flush hybrid corpus");

    let ivf_cfg = IvfBuildConfig {
        dim: 16,
        nlist: 8,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    let ivf_sum = db
        .build_ivf_vector_index(&ivf_items, &ivf_cfg)
        .expect("build TIV2 index");
    assert_eq!(ivf_sum.total_vectors, ivf_items.len() as u64);

    // 1. Filtered Hybrid RRF query (`PrefilterFirst` because selective `WHERE project_id = 'acme'`).
    let sql_filtered = format!(
        "SELECT trace_id, project_id, RRF(BM25_SCORE('timeout retry'), COSINE_DISTANCE(embedding, {qvec_sql})) AS score
         FROM spans
         WHERE project_id = 'acme'
         ORDER BY score DESC
         LIMIT 5"
    );

    let explain_filtered = db
        .query(&format!("EXPLAIN {sql_filtered}"))
        .expect("explain filtered hybrid");
    let explain_filtered_txt = explain_filtered.text_output.unwrap_or_default();
    assert!(
        explain_filtered_txt.contains("HybridSearchPlan(")
            && explain_filtered_txt.contains("PrefilterFirst"),
        "expected HybridSearchPlan(PrefilterFirst) in EXPLAIN, got:\n{explain_filtered_txt}"
    );

    let res_filtered = db.query(&sql_filtered).expect("exec filtered hybrid");
    assert_eq!(res_filtered.rows.len(), 5);
    assert_eq!(
        json_str(&res_filtered.rows[0][0]),
        acme_best_tid.to_hex(),
        "acme_best should rank #1 in RRF fusion"
    );
    let mut prev_score = f64::INFINITY;
    for row in &res_filtered.rows {
        assert_eq!(
            json_str(&row[1]),
            "acme",
            "no beta tenant allowed in filtered query"
        );
        let sc = json_f64(&row[2]);
        assert!(
            sc > 0.0 && sc <= prev_score + 1e-12,
            "scores must be descending positive RRF"
        );
        prev_score = sc;
    }

    // 2. Unfiltered Hybrid RRF query over > 4,100 rows -> CBO chooses `IndexFirstFusedRrf`!
    let sql_unfiltered = format!(
        "SELECT trace_id, project_id, RRF(BM25_SCORE('timeout retry'), COSINE_DISTANCE(embedding, {qvec_sql})) AS score
         FROM spans
         ORDER BY score DESC
         LIMIT 5"
    );
    let explain_unfiltered = db
        .query(&format!("EXPLAIN {sql_unfiltered}"))
        .expect("explain unfiltered hybrid");
    let explain_unfiltered_txt = explain_unfiltered.text_output.unwrap_or_default();
    assert!(
        explain_unfiltered_txt.contains("HybridSearchPlan(")
            && explain_unfiltered_txt.contains("IndexFirstFusedRrf"),
        "expected HybridSearchPlan(IndexFirstFusedRrf) in EXPLAIN, got:\n{explain_unfiltered_txt}"
    );
    let res_unfiltered = db.query(&sql_unfiltered).expect("exec unfiltered hybrid");
    assert_eq!(res_unfiltered.rows.len(), 5);
    assert_eq!(
        json_str(&res_unfiltered.rows[0][0]),
        beta_trap_tid.to_hex(),
        "beta_trap should rank #1 for admin unfiltered query"
    );

    // 3. Enforce strict RBAC + RLS tenant isolation on CBO Hybrid Search (ZERO cross-tenant leaks!).
    db.create_role(RoleDef {
        role_name: "acme_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .expect("create acme_reader role");
    db.create_policy(RlsPolicy {
        policy_name: "acme_only_spans".into(),
        table_name: "spans".into(),
        role_name: "acme_reader".into(),
        filter_column: "project_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .expect("create acme RLS policy");

    let res_rls = db
        .query_as_role(&sql_unfiltered, Some("acme_reader"))
        .expect("rls hybrid query");
    assert!(!res_rls.rows.is_empty());
    assert_eq!(
        json_str(&res_rls.rows[0][0]),
        acme_best_tid.to_hex(),
        "RLS must promote acme_best to #1 and hide beta_trap"
    );
    for row in &res_rls.rows {
        assert_eq!(
            json_str(&row[1]),
            "acme",
            "RLS LEAK: non-acme span returned to acme_reader!"
        );
    }

    let sql_cross = format!(
        "SELECT trace_id, RRF(BM25_SCORE('timeout retry'), COSINE_DISTANCE(embedding, {qvec_sql})) AS score
         FROM spans
         WHERE project_id = 'beta'
         ORDER BY score DESC
         LIMIT 5"
    );
    let res_cross = db
        .query_as_role(&sql_cross, Some("acme_reader"))
        .expect("cross-tenant probe");
    assert!(
        res_cross.rows.is_empty(),
        "cross-tenant hybrid query must return 0 rows under RLS, got {}",
        res_cross.rows.len()
    );

    // 4. Verify `Span.embedding` column + `COSINE_DISTANCE`, `L2_DISTANCE`, `DOT_PRODUCT` directly in SQL!
    let sql_vec_funcs = format!(
        "SELECT trace_id,
                COSINE_DISTANCE(embedding, {qvec_sql}) AS cos_d,
                L2_DISTANCE(embedding, {qvec_sql}) AS l2_d,
                DOT_PRODUCT(embedding, {qvec_sql}) AS dp
         FROM spans
         WHERE project_id = 'acme'
         ORDER BY l2_d ASC
         LIMIT 2"
    );
    let res_vf = db.query(&sql_vec_funcs).expect("sql vector funcs");
    assert_eq!(res_vf.rows.len(), 2);
    assert_eq!(json_str(&res_vf.rows[0][0]), acme_best_tid.to_hex());
    assert!(json_f64(&res_vf.rows[0][1]) < 0.05);
    assert!(json_f64(&res_vf.rows[0][2]) < 0.35);
    assert!(json_f64(&res_vf.rows[0][3]) > 0.95);
}

// =============================================================================
// TEST 4: Track 3A ClickHouse Ecosystem SQL + `system.*` RBAC + PGwire Tx Tolerance
// =============================================================================

#[test]
fn test_wave2_track3a_clickhouse_ecosystem_sql_and_pgwire_tx() {
    let td = TempDir::new("track3a_ecosystem");
    let db = TrajectDb::open(DbConfig::new(td.path())).expect("open db");

    db.query("CREATE DATABASE analytics_db")
        .expect("create analytics_db");

    // 1. ClickHouse / BI ecosystem scalar functions (`version`, `currentDatabase`, `timezone`, etc.)
    let r_meta = db
        .query(
            "SELECT
                version() AS v,
                currentDatabase() AS cur_db1,
                current_database() AS cur_db2,
                timezone() AS tz,
                serverTimeZone() AS stz,
                displayName() AS dn,
                revision() AS rev,
                uptime() AS up,
                currentUser() AS usr",
        )
        .expect("ecosystem metadata functions");
    assert_eq!(r_meta.rows.len(), 1);
    assert_eq!(json_str(&r_meta.rows[0][0]), "24.8.1.1");
    assert_eq!(json_str(&r_meta.rows[0][1]), "default");
    assert_eq!(json_str(&r_meta.rows[0][2]), "default");
    assert_eq!(json_str(&r_meta.rows[0][3]), "UTC");
    assert_eq!(json_str(&r_meta.rows[0][4]), "UTC");
    assert_eq!(json_str(&r_meta.rows[0][5]), "trajectdb");
    assert_eq!(json_i64(&r_meta.rows[0][6]), 54467);
    assert!(json_i64(&r_meta.rows[0][7]) >= 0);
    assert!(!json_str(&r_meta.rows[0][8]).is_empty());

    // 2. Active session DB context + actor via `execute_sql_with_database_and_role`!
    db.create_role(RoleDef {
        role_name: "bi_analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .expect("create bi_analyst role");

    let principal = AuthenticatedPrincipal {
        actor: "alice@example.com".into(),
        resolved_role: Some("bi_analyst".into()),
        is_admin: false,
        is_superuser: false,
        can_write: false,
        tenant_scopes: vec!["acme".into()],
        unscoped_single_tenant: false,
        auth_method: "api_key",
        forwarding_credential: None,
    };
    let r_ctx = db
        .execute_sql_with_database_and_role(
            "SELECT currentDatabase(), current_database(), currentUser()",
            Some("analytics_db"),
            &principal,
        )
        .expect("session db context query");
    assert_eq!(json_str(&r_ctx.rows[0][0]), "analytics_db");
    assert_eq!(json_str(&r_ctx.rows[0][1]), "analytics_db");
    assert_eq!(json_str(&r_ctx.rows[0][2]), "alice@example.com");

    // 3. `system.databases`, `system.functions`, `system.clusters`, `system.one`
    //    accessible to BOTH admin AND scoped non-admin role (`bi_analyst`), with RT5-P1-9
    //    tenant isolation: admin sees `analytics_db`, `bi_analyst` with `None` sees only
    //    `default`/`system`, and `bi_analyst` with active DB `Some("analytics_db")` sees it too!
    let r_dbs_admin = db
        .query("SELECT name FROM system.databases ORDER BY name ASC")
        .expect("admin system.databases");
    let admin_db_names: Vec<&str> = r_dbs_admin.rows.iter().map(|r| json_str(&r[0])).collect();
    assert!(
        admin_db_names.contains(&"default")
            && admin_db_names.contains(&"analytics_db")
            && admin_db_names.contains(&"system"),
        "admin missing expected dbs: {admin_db_names:?}"
    );

    let r_dbs = db
        .execute_sql_with_database_and_role(
            "SELECT name FROM system.databases ORDER BY name ASC",
            None,
            &principal,
        )
        .expect("non-admin system.databases");
    let db_names: Vec<&str> = r_dbs.rows.iter().map(|r| json_str(&r[0])).collect();
    assert_eq!(
        db_names,
        vec!["default", "system"],
        "non-admin without active DB or table grants in analytics_db must not enumerate it: {db_names:?}"
    );

    let r_dbs_active = db
        .execute_sql_with_database_and_role(
            "SELECT name FROM system.databases ORDER BY name ASC",
            Some("analytics_db"),
            &principal,
        )
        .expect("non-admin active-db system.databases");
    let active_db_names: Vec<&str> = r_dbs_active.rows.iter().map(|r| json_str(&r[0])).collect();
    assert!(
        active_db_names.contains(&"default")
            && active_db_names.contains(&"analytics_db")
            && active_db_names.contains(&"system"),
        "non-admin with active DB analytics_db missing expected dbs: {active_db_names:?}"
    );

    let r_fns = db
        .execute_sql_with_database_and_role("SELECT name FROM system.functions", None, &principal)
        .expect("non-admin system.functions");
    let fn_names: HashSet<String> = r_fns
        .rows
        .iter()
        .map(|r| json_str(&r[0]).to_ascii_lowercase())
        .collect();
    for expected_fn in [
        "version",
        "currentdatabase",
        "timezone",
        "cosine_distance",
        "l2_distance",
        "dot_product",
        "rrf",
    ] {
        assert!(
            fn_names.contains(expected_fn),
            "system.functions missing '{expected_fn}'"
        );
    }

    let r_cl = db
        .execute_sql_with_database_and_role(
            "SELECT cluster, shard_num, replica_num FROM system.clusters",
            None,
            &principal,
        )
        .expect("non-admin system.clusters");
    assert!(!r_cl.rows.is_empty());

    let r_one = db
        .execute_sql_with_database_and_role("SELECT dummy FROM system.one", None, &principal)
        .expect("non-admin system.one");
    assert_eq!(r_one.rows.len(), 1);
    assert_eq!(json_i64(&r_one.rows[0][0]), 0);

    // 4. Scalar vector & RRF functions directly on literals!
    let r_vec = db
        .query(
            "SELECT
                COSINE_DISTANCE([1.0, 0.0], [0.0, 1.0]) AS cos_d,
                L2_DISTANCE([0.0, 0.0], [3.0, 4.0]) AS l2_d,
                DOT_PRODUCT([2.0, 3.0], [4.0, 5.0]) AS dp,
                RRF(1, 2, 60) AS rrf_v",
        )
        .expect("scalar vector functions");
    assert_close(json_f64(&r_vec.rows[0][0]), 1.0, "cosine([1,0],[0,1])");
    assert_close(json_f64(&r_vec.rows[0][1]), 5.0, "l2([0,0],[3,4])");
    assert_close(json_f64(&r_vec.rows[0][2]), 23.0, "dot([2,3],[4,5])");
    assert_close(
        json_f64(&r_vec.rows[0][3]),
        1.0 / 61.0 + 1.0 / 62.0,
        "rrf(1, 2, 60)",
    );

    // 5. PGwire tx edge-case semantics (`COMMIT` without active tx returns OK cleanly for
    //    psycopg3/SQLAlchemy; RT5-P1-9: duplicate `BEGIN` on an already-active session errors
    //    instead of silently attaching a second caller to the open transaction).
    let r_commit_noop = db
        .query("COMMIT")
        .expect("COMMIT without active tx must succeed cleanly for psycopg3/SQLAlchemy");
    assert!(!r_commit_noop.rows.is_empty());

    let r_begin1 = db.query("BEGIN").expect("first BEGIN");
    assert_eq!(r_begin1.rows.len(), 1);
    assert!(
        db.query("BEGIN").is_err(),
        "second BEGIN while a transaction is already active in the session must fail cleanly"
    );
    db.query("COMMIT").expect("COMMIT active tx");
    db.query("COMMIT")
        .expect("redundant COMMIT after tx closed");
}

#[test]
fn repro_replacing_mergetree_bm25_pending_merge_parity() {
    let dir = TempDir::new("rmt_bm25_pending");
    let db = TrajectDb::open(DbConfig::new(dir.path())).expect("open db");

    db.query(
        "CREATE TABLE rmt_logs (id Int64, service String, body String) ENGINE = ReplacingMergeTree() ORDER BY id",
    )
    .expect("create ReplacingMergeTree");

    // Batch 1 (flushed into segment 1)
    db.query(
        "INSERT INTO rmt_logs (id, service, body) VALUES \
         (1, 'a', 'connection timeout during upstream retry'), \
         (2, 'a', 'timeout after connection pool exhausted'), \
         (3, 'a', 'timeout retry timeout backoff timeline'), \
         (4, 'b', 'connection timeout in background worker'), \
         (5, 'b', 'healthy request completed fast')",
    )
    .expect("insert batch 1");
    db.flush().expect("flush batch 1");

    // Batch 2 (creates a second unmerged segment / pending merge state, plus an update to id=5)
    db.query(
        "INSERT INTO rmt_logs (id, service, body) VALUES \
         (6, 'a', 'timestamp drift caused connection timeout retry'), \
         (7, 'a', 'plain status heartbeat ok'), \
         (8, 'b', 'connection reset retry timeout'), \
         (5, 'b', 'connection timeout replaced row')",
    )
    .expect("insert batch 2");
    db.flush().expect("flush batch 2");

    let queries = [
        ("two_words", "SELECT id, BM25_SCORE(body, 'timeout retry') AS s FROM rmt_logs WHERE service = 'a' ORDER BY s DESC, id ASC LIMIT 5"),
        ("topk_single_order", "SELECT id, BM25_SCORE(body, 'timeout retry') AS s FROM rmt_logs WHERE service = 'a' ORDER BY s DESC LIMIT 3"),
        ("quoted_phrase", "SELECT id, BM25_SCORE(body, '\"connection timeout\"') AS s FROM rmt_logs WHERE service = 'a' ORDER BY s DESC, id ASC LIMIT 5"),
        ("prefix", "SELECT id, BM25_SCORE(body, 'time*') AS s FROM rmt_logs WHERE service = 'a' ORDER BY s DESC, id ASC LIMIT 5"),
        ("fuzzy", "SELECT id, BM25_SCORE(body, 'timout~1') AS s FROM rmt_logs WHERE service = 'a' ORDER BY s DESC, id ASC LIMIT 5"),
    ];

    let mut before_results: HashMap<&str, Vec<(i64, f64)>> = HashMap::new();
    for (label, sql) in &queries {
        let res = db.query(sql).expect("query before optimize");
        let rows: Vec<(i64, f64)> = res
            .rows
            .iter()
            .map(|r| (json_i64(&r[0]), json_f64(&r[1])))
            .collect();
        before_results.insert(*label, rows);
    }

    db.query("OPTIMIZE TABLE rmt_logs FINAL")
        .expect("optimize table final");

    for (label, sql) in &queries {
        let res = db.query(sql).expect("query after optimize");
        let after: Vec<(i64, f64)> = res
            .rows
            .iter()
            .map(|r| (json_i64(&r[0]), json_f64(&r[1])))
            .collect();
        let before = &before_results[*label];
        assert!(
            after.iter().any(|(_, s)| *s > 0.0),
            "[{label}] positive control failed: expected positive BM25 scores after OPTIMIZE FINAL, got {after:?}"
        );
        assert_eq!(
            before.len(),
            after.len(),
            "[{label}] row count mismatch before ({before:?}) vs after ({after:?}) OPTIMIZE FINAL"
        );
        for (idx, ((bid, bs), (aid, as_))) in before.iter().zip(after.iter()).enumerate() {
            assert_eq!(
                bid, aid,
                "[{label}] rank {idx} id mismatch before ({before:?}) vs after ({after:?}) OPTIMIZE FINAL"
            );
            assert!(
                (bs - as_).abs() <= 1e-9,
                "[{label}] rank {idx} score mismatch before={bs} vs after={as_} (before={before:?}, after={after:?})"
            );
        }
    }
}

#[test]
fn repro_tenant_rls_bm25_parity_and_isolation() {
    let dir_shared = TempDir::new("tenant_bm25_shared");
    let mut cfg_s = DbConfig::new(dir_shared.path());
    cfg_s.vector_dim = 8;
    let db = TrajectDb::open(cfg_s).expect("open shared db");

    let dir_ctrl = TempDir::new("tenant_bm25_ctrl");
    let mut cfg_c = DbConfig::new(dir_ctrl.path());
    cfg_c.vector_dim = 8;
    let ctrl = TrajectDb::open(cfg_c).expect("open control db");

    let create_sql =
        "CREATE TABLE tenant_docs (id Int64, tenant String, service String, body String) ENGINE = MergeTree() ORDER BY id";
    db.query(create_sql).unwrap();
    ctrl.query(create_sql).unwrap();

    let alpha_insert = "INSERT INTO tenant_docs (id, tenant, service, body) VALUES \
        (1, 'alpha', 'api', 'connection timeout during upstream retry'), \
        (2, 'alpha', 'api', 'timeout after connection pool drained'), \
        (3, 'alpha', 'api', 'connector retry backoff succeeded'), \
        (4, 'alpha', 'worker', 'connection timeout background job'), \
        (5, 'alpha', 'worker', 'healthy heartbeat ok')";
    db.query(alpha_insert).unwrap();
    ctrl.query(alpha_insert).unwrap();

    // Heavy skewed beta vocabulary ONLY in shared DB (must NOT distort alpha's IDF/avgdl!).
    let mut beta_vals = Vec::new();
    for i in 100..160 {
        beta_vals.push(format!(
            "({i}, 'beta', 'api', 'timeout timeout connection retry connector extra words payload {i}')"
        ));
    }
    db.query(&format!(
        "INSERT INTO tenant_docs (id, tenant, service, body) VALUES {}",
        beta_vals.join(",")
    ))
    .unwrap();

    let norm_vec = |raw: [f32; 8]| -> Vec<f32> {
        let mut v = raw.to_vec();
        l2_normalize(&mut v);
        v
    };

    let mut alpha_spans = Vec::new();
    let mut shared_spans = Vec::new();
    for (idx, (svc, text)) in [
        ("api", "connection timeout during upstream retry"),
        ("api", "timeout after connection pool drained"),
        ("worker", "connection timeout background job"),
        ("worker", "healthy heartbeat ok"),
    ]
    .into_iter()
    .enumerate()
    {
        let emb = norm_vec([1.0, idx as f32 * 0.1, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        let sp = make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "alpha",
            "gpt-4o",
            svc,
            "prompt",
            text,
            0.01,
            1_000_000,
            20,
            Some(emb),
        );
        alpha_spans.push(sp.clone());
        shared_spans.push(sp);
    }
    for i in 0..40 {
        let emb = norm_vec([1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        let sp = make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "beta",
            "gpt-4o",
            "api",
            "prompt",
            &format!("timeout connection retry beta skew document {i}"),
            0.01,
            1_000_000,
            20,
            Some(emb),
        );
        shared_spans.push(sp);
    }
    ctrl.ingest_spans(alpha_spans).unwrap();
    db.ingest_spans(shared_spans).unwrap();
    db.flush().unwrap();
    ctrl.flush().unwrap();

    db.create_role(RoleDef {
        role_name: "alpha_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["tenant_docs".to_string(), "spans".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "alpha_docs_rls".into(),
        table_name: "tenant_docs".into(),
        role_name: "alpha_reader".into(),
        filter_column: "tenant".into(),
        filter_value: "alpha".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "alpha_spans_rls".into(),
        table_name: "spans".into(),
        role_name: "alpha_reader".into(),
        filter_column: "project_id".into(),
        filter_value: "alpha".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // 1. Custom table BM25 parity for words, top-k single-order, quoted phrase, prefix*, fuzzy~1!
    for (label, sql) in [
        ("words", "SELECT id, BM25_SCORE(body, 'timeout retry') AS s FROM tenant_docs WHERE service = 'api' ORDER BY s DESC, id ASC LIMIT 5"),
        ("topk_single_order", "SELECT id, BM25_SCORE(body, 'timeout retry') AS s FROM tenant_docs WHERE service = 'api' ORDER BY s DESC LIMIT 3"),
        ("phrase", "SELECT id, BM25_SCORE(body, '\"connection timeout\"') AS s FROM tenant_docs WHERE service = 'api' ORDER BY s DESC, id ASC LIMIT 5"),
        ("prefix", "SELECT id, BM25_SCORE(body, 'conn*') AS s FROM tenant_docs WHERE service = 'api' ORDER BY s DESC, id ASC LIMIT 5"),
        ("fuzzy", "SELECT id, BM25_SCORE(body, 'timout~1') AS s FROM tenant_docs WHERE service = 'api' ORDER BY s DESC, id ASC LIMIT 5"),
    ] {
        let tenant_res = db
            .query_as_role(sql, Some("alpha_reader"))
            .expect("tenant custom table BM25 query");
        let ctrl_res = ctrl.query(sql).expect("control custom table BM25 query");
        assert!(
            ctrl_res.rows.iter().any(|r| json_f64(&r[1]) > 0.0),
            "[{label}] positive control: expected positive BM25 scores"
        );
        assert_eq!(tenant_res.rows.len(), ctrl_res.rows.len(), "[{label}] row count mismatch");
        for (idx, (tr, cr)) in tenant_res.rows.iter().zip(ctrl_res.rows.iter()).enumerate() {
            assert_eq!(json_i64(&tr[0]), json_i64(&cr[0]), "[{label}] rank {idx} id mismatch");
            let ts = json_f64(&tr[1]);
            let cs = json_f64(&cr[1]);
            assert!(
                (ts - cs).abs() <= 1e-6,
                "[{label}] rank {idx} score mismatch: tenant={ts} vs isolated_control={cs}"
            );
        }
    }

    // 2. Span BM25 with WHERE under tenant RLS must match isolated alpha control DB!
    let span_sql =
        "SELECT name, BM25_SCORE(output_text, 'timeout retry') AS s FROM spans WHERE name = 'api' ORDER BY s DESC LIMIT 5";
    let t_span = db
        .query_as_role(span_sql, Some("alpha_reader"))
        .expect("tenant span BM25");
    let c_span = ctrl.query(span_sql).expect("control span BM25");
    assert_eq!(t_span.rows.len(), c_span.rows.len());
    for (idx, (tr, cr)) in t_span.rows.iter().zip(c_span.rows.iter()).enumerate() {
        let ts = json_f64(&tr[1]);
        let cs = json_f64(&cr[1]);
        assert!(
            (ts - cs).abs() <= 1e-6,
            "[spans] rank {idx} score mismatch: tenant={ts} vs isolated_control={cs}"
        );
    }

    // 3. Tenant-scoped HYBRID SEARCH must succeed for non-admin role and return zero beta rows!
    let hs = db
        .query_as_role("HYBRID SEARCH 'timeout retry' LIMIT 5", Some("alpha_reader"))
        .expect("tenant-scoped HYBRID SEARCH must succeed for non-admin with RLS");
    assert!(
        !hs.rows.is_empty(),
        "positive control: tenant HYBRID SEARCH must return matching alpha spans"
    );
    let alpha_tids: HashSet<String> = ctrl
        .query("SELECT trace_id FROM spans")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| json_str(&r[0]).to_string())
        .collect();
    for row in &hs.rows {
        let tid = json_str(&row[0]);
        assert!(
            alpha_tids.contains(tid),
            "HYBRID SEARCH returned non-alpha trace_id {tid}"
        );
    }
}

#[test]
fn repro_spans_fulltext_index_survives_large_span_reopen_and_prunes_segments() {
    let dir = TempDir::new("span_ft_reopen_prune");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 8;

    let needle_tid = TraceId::new_random();
    let camel_tid = TraceId::new_random();
    let large_tid = TraceId::new_random();
    {
        let db = TrajectDb::open(cfg.clone()).expect("open db");
        // Segment 0: contains `needle_alpha_token` and a camelCase identifier `StripeCardError`
        let mut s0 = Vec::new();
        for i in 0..8 {
            let tid = if i == 0 {
                needle_tid
            } else if i == 1 {
                camel_tid
            } else {
                TraceId::new_random()
            };
            let out = if i == 0 {
                "critical needle_alpha_token detected in timeout execution".to_string()
            } else if i == 1 {
                "payment gateway raised StripeCardError on retry".to_string()
            } else {
                format!("routine seg0 status message {i}")
            };
            s0.push(make_span(
                tid,
                SpanId::new_random(),
                "acme",
                "gpt-4o",
                "seg0_span",
                "prompt",
                &out,
                0.01,
                1_000_000,
                20,
                None,
            ));
        }
        db.ingest_spans(s0).unwrap();
        db.flush().unwrap();

        // Segments 1 & 2: unrelated traffic (must be pruned when searching needle_alpha_token!)
        for seg_idx in 1..=2 {
            let mut batch = Vec::new();
            for i in 0..8 {
                batch.push(make_span(
                    TraceId::new_random(),
                    SpanId::new_random(),
                    "acme",
                    "gpt-4o",
                    "other_span",
                    "prompt",
                    &format!("unrelated telemetry segment {seg_idx} item {i}"),
                    0.01,
                    1_000_000,
                    20,
                    None,
                ));
            }
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }

        // Segment 3: contains a large > 4 KiB field + > 1 input message
        let mut big = make_span(
            large_tid,
            SpanId::new_random(),
            "acme",
            "gpt-4o",
            "large_span",
            "first user turn",
            &format!("{} oversized_tail_beacon", "padding ".repeat(700)),
            0.01,
            1_000_000,
            20,
            None,
        );
        big.input_messages.push(ChatMessage {
            role: "assistant".into(),
            content: "second turn assistant_history_sentinel".into(),
            name: None,
            tool_call_id: None,
            tool_calls: Vec::new(),
            parts: None,
        });
        db.ingest_spans(vec![big]).unwrap();
        db.flush().unwrap();
    }

    // Reopen database with no manual admin rebuild!
    let db = TrajectDb::open(cfg).expect("reopen db");

    // 1. Positive control: MATCHES finds needle, prunes unrelated segments, and decodes ONLY
    //    candidate rows instead of full-scanning every span across all 4 segments!
    trajectdb::query::executor::reset_exact_matches_spans_decoded();
    let res_needle = db
        .query("SELECT trace_id FROM spans WHERE MATCHES 'needle_alpha_token'")
        .expect("MATCHES needle_alpha_token after reopen");
    let decoded = trajectdb::query::executor::exact_matches_spans_decoded();
    assert_eq!(res_needle.rows.len(), 1);
    assert_eq!(json_str(&res_needle.rows[0][0]), needle_tid.to_hex());
    assert!(
        res_needle.segments_pruned >= 2,
        "MATCHES after reopen with a >4KiB span in another segment must prune non-matching segments, got segments_pruned={}, segments_scanned={}",
        res_needle.segments_pruned,
        res_needle.segments_scanned
    );
    assert!(
        decoded <= 4,
        "per-segment .tidx candidate pruning must avoid full-scanning all 25 spans, got decoded={decoded}"
    );

    // 2. Positive control: camelCase sub-token inside `StripeCardError` MUST NOT be missed!
    let res_camel = db
        .query("SELECT trace_id FROM spans WHERE MATCHES 'stripe'")
        .expect("MATCHES camelCase sub-token");
    assert_eq!(res_camel.rows.len(), 1);
    assert_eq!(json_str(&res_camel.rows[0][0]), camel_tid.to_hex());

    // 3. Positive control: large >4KiB span's tail token & 2nd input message are STILL found!
    let res_big = db
        .query("SELECT trace_id FROM spans WHERE MATCHES 'oversized_tail_beacon'")
        .expect("MATCHES oversized_tail_beacon");
    assert_eq!(res_big.rows.len(), 1);
    assert_eq!(json_str(&res_big.rows[0][0]), large_tid.to_hex());

    let res_msg2 = db
        .query("SELECT trace_id FROM spans WHERE MATCHES 'assistant_history_sentinel'")
        .expect("MATCHES assistant_history_sentinel");
    assert_eq!(res_msg2.rows.len(), 1);
    assert_eq!(json_str(&res_msg2.rows[0][0]), large_tid.to_hex());

    // 4. BM25_SCORE (single-pass & prefix two-pass) returns exact positive score matching full scan
    //    with no manual rebuild!
    let bm25_exact = db
        .query("SELECT trace_id, BM25_SCORE('needle_alpha_token') AS s FROM spans ORDER BY s DESC LIMIT 3")
        .expect("BM25_SCORE after reopen");
    assert!(!bm25_exact.rows.is_empty());
    assert_eq!(json_str(&bm25_exact.rows[0][0]), needle_tid.to_hex());
    let bm25_score_topk = json_f64(&bm25_exact.rows[0][1]);
    assert!(bm25_score_topk > 0.0, "expected positive BM25 score");

    // Cross-check exact BM25 score parity against generic full-corpus scoring (unranked query)
    let bm25_generic = db
        .query(&format!(
            "SELECT BM25_SCORE('needle_alpha_token') FROM spans WHERE trace_id = '{}'",
            needle_tid.to_hex()
        ))
        .expect("generic BM25 parity");
    let bm25_score_generic = json_f64(&bm25_generic.rows[0][0]);
    assert!(
        (bm25_score_topk - bm25_score_generic).abs() <= 1e-9,
        "BM25 top-K ({bm25_score_topk}) must equal full-corpus generic BM25 ({bm25_score_generic}) bit-for-bit"
    );

    let bm25_pfx = db
        .query("SELECT trace_id, BM25_SCORE('time*') AS s FROM spans ORDER BY s DESC LIMIT 3")
        .expect("BM25_SCORE prefix after reopen");
    assert!(!bm25_pfx.rows.is_empty());
    assert_eq!(json_str(&bm25_pfx.rows[0][0]), needle_tid.to_hex());
    assert!(json_f64(&bm25_pfx.rows[0][1]) > 0.0);

    // 5. Clean store reopen (no >4KiB / multi-message spans) keeps fulltext index complete with
    //    zero exact fallback span decodes!
    let dir_clean = TempDir::new("span_ft_clean_reopen");
    let mut cfg_clean = DbConfig::new(dir_clean.path());
    cfg_clean.vector_dim = 8;
    let clean_tid = TraceId::new_random();
    {
        let db_c = TrajectDb::open(cfg_clean.clone()).unwrap();
        for seg_idx in 0..3 {
            let tid = if seg_idx == 0 {
                clean_tid
            } else {
                TraceId::new_random()
            };
            let out = if seg_idx == 0 {
                "fresh_reopen_beacon_z9 in segment zero"
            } else {
                "background telemetry heartbeat"
            };
            db_c.ingest_spans(vec![make_span(
                tid,
                SpanId::new_random(),
                "acme",
                "gpt-4o",
                "normal_node",
                "prompt",
                out,
                0.01,
                1_000_000,
                20,
                None,
            )])
            .unwrap();
            db_c.flush().unwrap();
        }
    }
    let db_c = TrajectDb::open(cfg_clean).unwrap();
    trajectdb::query::executor::reset_exact_matches_spans_decoded();
    let res_clean = db_c
        .query("SELECT trace_id FROM spans WHERE MATCHES 'fresh_reopen_beacon_z9'")
        .unwrap();
    assert_eq!(res_clean.rows.len(), 1);
    assert_eq!(json_str(&res_clean.rows[0][0]), clean_tid.to_hex());
    assert_eq!(
        trajectdb::query::executor::exact_matches_spans_decoded(),
        0,
        "clean reopen must preserve fulltext_complete without falling back to exact scan"
    );
    assert!(
        res_clean.segments_pruned >= 2,
        "clean reopen MATCHES must prune unrelated segments"
    );
}

#[test]
fn repro_sql_hybrid_and_filtered_vector_uses_index_and_matches_explain() {
    use trajectdb::query::executor::{
        execute_statement_with_ctx, QueryExecutionContext, QueryResult,
    };
    use trajectdb::query::parser::parse_query;

    let dir = TempDir::new("hybrid_index_explain_route");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 16;
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).expect("open db");

    let make_vec = |hot_w: f32, slot: usize| -> Vec<f32> {
        let mut v = vec![0.0f32; 16];
        v[0] = hot_w;
        v[1 + (slot % 15)] = 1.0 - hot_w.abs().min(0.9);
        l2_normalize(&mut v);
        v
    };
    let qvec = make_vec(1.0, 0);
    let qvec_sql = format!(
        "[{}]",
        qvec.iter()
            .map(|x| format!("{x:.6}"))
            .collect::<Vec<_>>()
            .join(", ")
    );

    // Random 16-byte trace IDs + two distinct spans sharing ONE trace ID (proving full 24-byte
    // `(TraceId, SpanId)` filtering works instead of sequential-u64 bitmaps).
    let shared_tid = TraceId::new_random();
    let shared_sid_best = SpanId::new_random();
    let shared_sid_other = SpanId::new_random();
    let mut spans = Vec::new();
    let mut ivf_items = Vec::new();

    spans.push(make_span(
        shared_tid,
        shared_sid_best,
        "acme",
        "gpt-4o",
        "acme_shared_best",
        "gateway retry timeout",
        "timeout retry timeout gateway error",
        0.04,
        2_000_000,
        60,
        Some(make_vec(0.99, 1)),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: shared_tid,
        span_id: shared_sid_best,
        tenant_id: "acme".into(),
        vector: make_vec(0.99, 1),
    });

    spans.push(make_span(
        shared_tid,
        shared_sid_other,
        "acme",
        "claude-3.7",
        "acme_shared_other",
        "routine check",
        "unrelated heartbeat ok",
        0.01,
        1_000_000,
        20,
        Some(make_vec(-0.5, 2)),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: shared_tid,
        span_id: shared_sid_other,
        tenant_id: "acme".into(),
        vector: make_vec(-0.5, 2),
    });

    // Additional acme + beta spans (random 16-byte trace IDs)
    for i in 0..40 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let emb = make_vec(0.4 + (i as f32) * 0.01, 2 + (i % 12));
        let model = if i % 2 == 0 { "gpt-4o" } else { "claude-3.7" };
        let out = if i % 5 == 0 {
            format!("gateway timeout retry acme sample {i}")
        } else {
            format!("normal acme traffic {i}")
        };
        spans.push(make_span(
            tid,
            sid,
            "acme",
            model,
            &format!("acme_s_{i}"),
            "prompt",
            &out,
            0.01,
            1_000_000,
            20,
            Some(emb.clone()),
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "acme".into(),
            vector: emb,
        });
    }
    let beta_top_tid = TraceId::new_random();
    let beta_top_sid = SpanId::new_random();
    spans.push(make_span(
        beta_top_tid,
        beta_top_sid,
        "beta",
        "gpt-4o",
        "beta_top",
        "timeout retry timeout retry",
        "gateway timeout retry timeout retry",
        0.09,
        5_000_000,
        90,
        Some(qvec.clone()),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: beta_top_tid,
        span_id: beta_top_sid,
        tenant_id: "beta".into(),
        vector: qvec.clone(),
    });
    for i in 0..300 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let emb = make_vec(-0.3 + ((i % 7) as f32) * 0.05, 3 + (i % 12));
        spans.push(make_span(
            tid,
            sid,
            "beta",
            if i % 3 == 0 { "gpt-4o" } else { "claude-3.7" },
            "beta_bg",
            "prompt",
            "background beta telemetry",
            0.01,
            1_000_000,
            15,
            Some(emb.clone()),
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "beta".into(),
            vector: emb,
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let run_checked = |sql: &str, role: Option<&str>| -> (String, QueryResult, u64, u64, u64) {
        let explain = db
            .query_as_role(&format!("EXPLAIN {sql}"), role)
            .expect("explain query")
            .text_output
            .unwrap_or_default();
        let qctx = QueryExecutionContext::default();
        let res = execute_statement_with_ctx(
            &db,
            parse_query(sql).expect("parse sql"),
            role,
            "__default__",
            &qctx,
        )
        .expect("exec sql");
        let vtk = qctx.exec_stats.vector_topk_routes();
        let cbo = qctx.exec_stats.cbo_hybrid_routes();
        let ivf_probes = qctx.exec_stats.ivf_index_probes();
        // Assert strict EXPLAIN <-> runtime route counter agreement!
        if explain.contains("ExecutionRoute: CboHybrid(") {
            assert_eq!(
                (vtk, cbo),
                (0, 1),
                "EXPLAIN named CboHybrid but runtime counters were (vtk={vtk}, cbo={cbo}) for:\n{sql}\nEXPLAIN:\n{explain}"
            );
        } else if explain.contains("ExecutionRoute: VectorTopKSnapshot(") {
            assert_eq!(
                (vtk, cbo),
                (1, 0),
                "EXPLAIN named VectorTopKSnapshot but runtime counters were (vtk={vtk}, cbo={cbo}) for:\n{sql}\nEXPLAIN:\n{explain}"
            );
        } else if explain.contains("ExecutionRoute: GenericScan") {
            assert_eq!(
                (vtk, cbo),
                (0, 0),
                "EXPLAIN named GenericScan but runtime counters were (vtk={vtk}, cbo={cbo}) for:\n{sql}\nEXPLAIN:\n{explain}"
            );
        } else {
            panic!("EXPLAIN missing ExecutionRoute line for:\n{sql}\nEXPLAIN:\n{explain}");
        }
        (explain, res, vtk, cbo, ivf_probes)
    };

    let sql_rrf_unfiltered = format!(
        "SELECT span_id, project_id, RRF(BM25_SCORE('timeout retry'), COSINE_DISTANCE(embedding, {qvec_sql})) AS score \
         FROM spans ORDER BY score DESC LIMIT 5"
    );
    let sql_rrf_filtered = format!(
        "SELECT span_id, project_id, RRF(BM25_SCORE('timeout retry'), COSINE_DISTANCE(embedding, {qvec_sql})) AS score \
         FROM spans WHERE project_id = 'acme' AND model = 'gpt-4o' ORDER BY score DESC LIMIT 5"
    );
    let sql_vec_filtered = format!(
        "SELECT span_id, project_id, COSINE_DISTANCE(embedding, {qvec_sql}) AS dist \
         FROM spans WHERE project_id = 'acme' AND model = 'gpt-4o' ORDER BY dist ASC LIMIT 5"
    );
    let sql_generic = format!(
        "SELECT span_id, RRF(BM25_SCORE('timeout retry'), COSINE_DISTANCE(embedding, {qvec_sql})) AS score \
         FROM spans ORDER BY score DESC NULLS FIRST LIMIT 5"
    );

    // Phase 1: BEFORE building `.tivf` -> EXPLAIN must honestly report VectorTopKSnapshot(tiv2=false)
    // and NEVER claim IndexFirstFusedRrf / tiv2=true!
    let (exp_no_ivf, brute_unfiltered, vtk0, cbo0, ivf0) = run_checked(&sql_rrf_unfiltered, None);
    assert!(
        exp_no_ivf.contains("ExecutionRoute: VectorTopKSnapshot(tiv2=false"),
        "without .tivf, EXPLAIN must report VectorTopKSnapshot(tiv2=false), got:\n{exp_no_ivf}"
    );
    assert!(
        !exp_no_ivf.contains("IndexFirstFusedRrf"),
        "without .tivf, EXPLAIN must never claim IndexFirstFusedRrf, got:\n{exp_no_ivf}"
    );
    assert_eq!((vtk0, cbo0, ivf0), (1, 0, 0));

    let (_exp_no_ivf_f, brute_filtered, _, _, _) = run_checked(&sql_rrf_filtered, None);

    // Generic route check (`NULLS FIRST` on RRF declined by both routes)
    let (exp_gen, _, vtk_g, cbo_g, _) = run_checked(&sql_generic, None);
    assert!(exp_gen.contains("ExecutionRoute: GenericScan"));
    assert_eq!((vtk_g, cbo_g), (0, 0));

    // Phase 2: Build `.tivf` index AND ingest a live unflushed memtable span!
    let ivf_cfg = IvfBuildConfig {
        dim: 16,
        nlist: 4,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&ivf_items, &ivf_cfg)
        .expect("build TIV2 index");

    // 2a. Unfiltered RRF now runs on CboHybrid with `.tivf` index probes AND matches brute-force!
    let (exp_ivf_u, res_ivf_u, vtk_u, cbo_u, probes_u) = run_checked(&sql_rrf_unfiltered, None);
    assert!(
        exp_ivf_u.contains("ExecutionRoute: CboHybrid(") && exp_ivf_u.contains("tiv2=true"),
        "with .tivf, EXPLAIN must report CboHybrid with tiv2=true, got:\n{exp_ivf_u}"
    );
    assert_eq!((vtk_u, cbo_u), (0, 1));
    assert!(probes_u >= 1, "expected .tivf probe on unfiltered RRF");
    let got_u: Vec<&str> = res_ivf_u.rows.iter().map(|r| json_str(&r[0])).collect();
    let want_u: Vec<&str> = brute_unfiltered
        .rows
        .iter()
        .map(|r| json_str(&r[0]))
        .collect();
    assert_eq!(got_u[0], want_u[0], "top-1 RRF winner must match brute-force");
    let overlap_u = got_u.iter().filter(|id| want_u.contains(id)).count();
    assert!(
        overlap_u >= 4,
        "expected high RRF overlap vs brute-force: got={got_u:?}, want={want_u:?}"
    );

    // 2b. Filtered RRF AND filtered vector-only MUST both run on CboHybrid using `.tivf`!
    let (exp_ivf_f, res_ivf_f, vtk_f, cbo_f, probes_f) = run_checked(&sql_rrf_filtered, None);
    assert!(exp_ivf_f.contains("ExecutionRoute: CboHybrid(") && exp_ivf_f.contains("tiv2=true"));
    assert_eq!((vtk_f, cbo_f), (0, 1));
    assert!(probes_f >= 1, "filtered RRF must probe .tivf");
    assert_eq!(
        json_str(&res_ivf_f.rows[0][0]),
        shared_sid_best.to_hex(),
        "filtered RRF must pick exact span within multi-span trace"
    );
    let got_f: Vec<&str> = res_ivf_f.rows.iter().map(|r| json_str(&r[0])).collect();
    let want_f: Vec<&str> = brute_filtered
        .rows
        .iter()
        .map(|r| json_str(&r[0]))
        .collect();
    assert_eq!(got_f[0], want_f[0]);

    let (exp_vec_f, res_vec_f, vtk_vf, cbo_vf, probes_vf) = run_checked(&sql_vec_filtered, None);
    assert!(exp_vec_f.contains("ExecutionRoute: CboHybrid(") && exp_vec_f.contains("tiv2=true"));
    assert_eq!((vtk_vf, cbo_vf), (0, 1));
    assert!(probes_vf >= 1, "filtered COSINE_DISTANCE must probe .tivf");
    assert_eq!(json_str(&res_vec_f.rows[0][0]), shared_sid_best.to_hex());

    // 2c. RLS tenant role (both without WHERE and WITH WHERE!) runs on CboHybrid using `.tivf`
    //     with ZERO cross-tenant rows!
    db.create_role(RoleDef {
        role_name: "acme_hybrid_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "acme_hybrid_only".into(),
        table_name: "spans".into(),
        role_name: "acme_hybrid_reader".into(),
        filter_column: "project_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let sql_rls_where = format!(
        "SELECT span_id, project_id, RRF(BM25_SCORE('timeout retry'), COSINE_DISTANCE(embedding, {qvec_sql})) AS score \
         FROM spans WHERE model = 'gpt-4o' ORDER BY score DESC LIMIT 5"
    );
    for sql in [&sql_rrf_unfiltered, &sql_rls_where] {
        let (exp_r, res_r, vtk_r, cbo_r, probes_r) =
            run_checked(sql, Some("acme_hybrid_reader"));
        assert!(exp_r.contains("ExecutionRoute: CboHybrid(") && exp_r.contains("tiv2=true"));
        assert_eq!((vtk_r, cbo_r), (0, 1));
        assert!(probes_r >= 1, "RLS hybrid query must probe .tivf");
        assert!(!res_r.rows.is_empty());
        assert_eq!(json_str(&res_r.rows[0][0]), shared_sid_best.to_hex());
        for row in &res_r.rows {
            assert_eq!(
                json_str(&row[1]),
                "acme",
                "expected only acme tenant rows under RLS"
            );
        }
    }

    // 2d. Live ingest during `.tivf` index routing: unflushed memtable span with exact match is
    //     immediately visible while `.tivf` STILL serves covered segments!
    let live_tid = TraceId::new_random();
    let live_sid = SpanId::new_random();
    db.ingest_spans(vec![make_span(
        live_tid,
        live_sid,
        "acme",
        "gpt-4o",
        "live_memtable_winner",
        "timeout retry timeout retry timeout retry",
        "timeout retry timeout retry live memtable winner",
        0.02,
        9_000_000,
        40,
        Some(qvec.clone()),
    )])
    .unwrap();
    // Note: intentionally NOT flushed!
    let (_exp_live, res_live, vtk_l, cbo_l, probes_l) =
        run_checked(&sql_rls_where, Some("acme_hybrid_reader"));
    assert_eq!((vtk_l, cbo_l), (0, 1));
    assert!(probes_l >= 1, "live-ingest hybrid query must still probe .tivf");
    assert_eq!(
        json_str(&res_live.rows[0][0]),
        live_sid.to_hex(),
        "live unflushed memtable span must rank #1 during active .tivf routing"
    );
}

/// `HYBRID SEARCH` enforces wildcard `*` RLS policies, non-superuser `can_admin` RLS policies,
/// fail-closed refusal when a non-superuser role lacks an applicable policy, Merkle hydration of
/// large RLS attributes, LWW tombstones & updates, and `max_query_memory_bytes`.
#[test]
fn hybrid_search_rls_wildcard_admin_merkle_lww_and_memory_budget() {
    let dir = TempDir::new("hybrid_search_rls_lww");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Roles:
    // 1. oidc_wildcard: non-superuser with wildcard `*` policy (tenant_a).
    // 2. scoped_admin: non-superuser with `can_admin = true` AND policy on `spans` (tenant_a).
    // 3. unscoped_reader: non-superuser with `allowed_tables = {"*"}` and NO policy (must fail closed).
    for (name, can_admin) in [
        ("oidc_wildcard", false),
        ("scoped_admin", true),
        ("unscoped_reader", false),
    ] {
        db.create_role(RoleDef {
            role_name: name.into(),
            is_superuser: false,
            can_write: false,
            can_admin,
            allowed_tables: HashSet::from(["*".to_string()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }
    db.create_policy(RlsPolicy {
        policy_name: "pol_oidc_star".into(),
        table_name: "*".into(),
        role_name: "oidc_wildcard".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_a".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_scoped_admin".into(),
        table_name: "spans".into(),
        role_name: "scoped_admin".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_a".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Spans:
    // - live tenant_a span with large Merkle-offloaded attributes (>6 KiB)
    // - deleted tenant_a span (will be removed via DELETE FROM spans)
    // - superseded tenant_a span (v1 text replaced by v2 text)
    // - tenant_b span with matching text (must never appear for tenant_a roles)
    let tid_a_live = TraceId::new_random();
    let sid_a_live = SpanId::new_random();
    let mut sp_a_live = make_span(
        tid_a_live,
        sid_a_live,
        "tenant_a",
        "gpt-4o",
        "live_a",
        "prompt",
        "hybridneedle live merkle alpha",
        0.01,
        1_000,
        10,
        None,
    );
    sp_a_live.attributes.insert(
        "large_blob_pad".into(),
        JsonValue::String("x".repeat(6_000)),
    );

    let tid_a_del = TraceId::new_random();
    let sid_a_del = SpanId::new_random();
    let sp_a_del = make_span(
        tid_a_del,
        sid_a_del,
        "tenant_a",
        "gpt-4o",
        "deleted_a",
        "prompt",
        "hybridneedle deleted_marker_xyz",
        0.01,
        1_000,
        10,
        None,
    );

    let tid_a_upd = TraceId::new_random();
    let sid_a_upd = SpanId::new_random();
    let mut sp_a_v1 = make_span(
        tid_a_upd,
        sid_a_upd,
        "tenant_a",
        "gpt-4o",
        "upd_a",
        "prompt",
        "hybridneedle stale_v1_marker",
        0.01,
        1_000,
        10,
        None,
    );
    sp_a_v1.attributes.insert("_version".into(), JsonValue::Int(1));
    let mut sp_a_v2 = make_span(
        tid_a_upd,
        sid_a_upd,
        "tenant_a",
        "gpt-4o",
        "upd_a",
        "prompt",
        "hybridneedle fresh_v2_marker",
        0.01,
        1_000,
        10,
        None,
    );
    sp_a_v2.attributes.insert("_version".into(), JsonValue::Int(2));

    let tid_b = TraceId::new_random();
    let sid_b = SpanId::new_random();
    let mut sp_b = make_span(
        tid_b,
        sid_b,
        "tenant_b",
        "gpt-4o",
        "other_b",
        "prompt",
        "hybridneedle beta_only_row",
        0.01,
        1_000,
        10,
        None,
    );
    sp_b.attributes.insert(
        "large_blob_pad".into(),
        JsonValue::String("y".repeat(6_000)),
    );

    db.ingest_spans(vec![sp_a_live, sp_a_del, sp_a_v1, sp_b])
        .unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![sp_a_v2]).unwrap();
    db.flush().unwrap();
    db.query(&format!(
        "DELETE FROM spans WHERE span_id = '{}'",
        sid_a_del.to_hex()
    ))
    .unwrap();
    db.flush().unwrap();

    // Unscoped non-superuser role must be refused fail-closed.
    assert!(
        db.query_as_role("HYBRID SEARCH 'hybridneedle' LIMIT 20", Some("unscoped_reader"))
            .is_err(),
        "non-superuser role without a spans or '*' policy must be denied on HYBRID SEARCH"
    );

    // Both wildcard `*` OIDC role and non-superuser `can_admin` role must see ONLY live tenant_a
    // spans (including the Merkle-offloaded span and v2 update, excluding deleted, v1, and tenant_b).
    for role in ["oidc_wildcard", "scoped_admin"] {
        let res = db
            .query_as_role("HYBRID SEARCH 'hybridneedle' LIMIT 20", Some(role))
            .unwrap();
        let got_sids: HashSet<String> = res
            .rows
            .iter()
            .filter_map(|r| r.get(1).and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        assert!(
            got_sids.contains(&sid_a_live.to_hex()),
            "[{role}] Merkle-offloaded tenant_a span must be hydrated and returned: {got_sids:?}"
        );
        assert!(
            got_sids.contains(&sid_a_upd.to_hex()),
            "[{role}] LWW-updated tenant_a span must be returned: {got_sids:?}"
        );
        assert!(
            !got_sids.contains(&sid_a_del.to_hex()),
            "[{role}] deleted span must be excluded: {got_sids:?}"
        );
        assert!(
            !got_sids.contains(&sid_b.to_hex()),
            "[{role}] tenant_b span must never appear: {got_sids:?}"
        );
        let all_text: String = res
            .rows
            .iter()
            .map(|r| JsonValue::Array(r.clone()).to_canonical_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !all_text.contains("stale_v1_marker") && !all_text.contains("beta_only_row"),
            "[{role}] stale LWW v1 or cross-tenant text appeared: {all_text}"
        );
    }

    // Memory budget check: open with a tiny max_query_memory_bytes and confirm HYBRID SEARCH fails cleanly.
    drop(db);
    let mut tiny_cfg = DbConfig::new(&dir.0);
    tiny_cfg.auto_sketch_embeddings = false;
    tiny_cfg.max_query_memory_bytes = 1024;
    let db_tiny = TrajectDb::open(tiny_cfg).unwrap();
    let mem_err = db_tiny
        .query_as_role("HYBRID SEARCH 'hybridneedle' LIMIT 20", Some("oidc_wildcard"))
        .expect_err("HYBRID SEARCH must honor max_query_memory_bytes");
    assert!(
        mem_err.to_string().to_ascii_lowercase().contains("memory"),
        "expected memory budget error, got: {mem_err}"
    );
}

/// Custom-table BM25 ranking and stats fall back to the full RLS path whenever an active RLS
/// policy references an undeclared extra column, and honor `max_query_memory_bytes`.
#[test]
fn custom_table_bm25_undeclared_rls_column_and_memory_budget() {
    let dir = TempDir::new("custom_bm25_extra_rls");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Schema declares ONLY (id, body) — default allow_extra_columns = true.
    db.query("CREATE TABLE notes_extra (id Int64, body String) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    let mut rows: Vec<CustomRow> = Vec::new();
    for i in 0..8i64 {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert(
            "body".into(),
            JsonValue::String(format!("alpha extra note timeout retry doc {i}")),
        );
        r.insert("extra_tenant".into(), JsonValue::String("org_a".into()));
        r.insert("project_id".into(), JsonValue::String("org_a".into()));
        rows.push(r);
    }
    for i in 100..120i64 {
        let mut r = CustomRow::new();
        r.insert("id".into(), JsonValue::Int(i));
        r.insert(
            "body".into(),
            JsonValue::String(format!("beta extra note timeout retry timeout doc {i}")),
        );
        r.insert("extra_tenant".into(), JsonValue::String("org_b".into()));
        r.insert("project_id".into(), JsonValue::String("org_b".into()));
        rows.push(r);
    }
    db.insert_custom_rows("notes_extra", rows).unwrap();

    // Role 1: explicit policy on undeclared column `extra_tenant`.
    // Role 2: inherited `spans` policy on undeclared column `project_id`.
    for (role, table, col) in [
        ("extra_direct_r", "notes_extra", "extra_tenant"),
        ("extra_inherited_r", "spans", "project_id"),
    ] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["notes_extra".to_string(), "spans".to_string()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{role}"),
            table_name: table.into(),
            role_name: role.into(),
            filter_column: col.into(),
            filter_value: "org_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    for role in ["extra_direct_r", "extra_inherited_r"] {
        let res = db
            .query_as_role(
                "SELECT id, BM25_SCORE(body, 'timeout retry') AS s FROM notes_extra ORDER BY s DESC LIMIT 10",
                Some(role),
            )
            .unwrap();
        assert_eq!(res.rows.len(), 8, "[{role}] expected only 8 org_a rows");
        for row in &res.rows {
            let id = json_i64(&row[0]);
            assert!(id < 100, "[{role}] cross-tenant row id={id} returned");
        }
    }

    // Memory budget check on ReplacingMergeTree custom table BM25 with unmerged rows.
    db.query(
        "CREATE TABLE rmt_budget (id Int64, tenant String, ver Int64, body String) \
         ENGINE = ReplacingMergeTree(ver) ORDER BY id",
    )
    .unwrap();
    let pad = "budgetterm ".repeat(300);
    let mut batch1 = Vec::new();
    let mut batch2 = Vec::new();
    for i in 0..40i64 {
        let mut r1 = CustomRow::new();
        r1.insert("id".into(), JsonValue::Int(i));
        r1.insert("tenant".into(), JsonValue::String("org_a".into()));
        r1.insert("ver".into(), JsonValue::Int(1));
        r1.insert("body".into(), JsonValue::String(format!("{pad} v1_{i}")));
        batch1.push(r1);
        let mut r2 = CustomRow::new();
        r2.insert("id".into(), JsonValue::Int(i));
        r2.insert("tenant".into(), JsonValue::String("org_a".into()));
        r2.insert("ver".into(), JsonValue::Int(2));
        r2.insert("body".into(), JsonValue::String(format!("{pad} v2_{i}")));
        batch2.push(r2);
    }
    db.insert_custom_rows("rmt_budget", batch1).unwrap();
    db.insert_custom_rows("rmt_budget", batch2).unwrap();
    drop(db);

    let mut tiny_cfg = DbConfig::new(&dir.0);
    tiny_cfg.auto_sketch_embeddings = false;
    tiny_cfg.max_query_memory_bytes = 4096;
    let db_tiny = TrajectDb::open(tiny_cfg).unwrap();
    let err = db_tiny
        .query("SELECT id, BM25_SCORE(body, 'budgetterm') AS s FROM rmt_budget FINAL ORDER BY s DESC LIMIT 5")
        .expect_err("custom-table BM25 with unmerged rows must honor max_query_memory_bytes");
    assert!(
        err.to_string().to_ascii_lowercase().contains("memory"),
        "expected memory budget error, got: {err}"
    );
}

/// Under `.tivf`-backed `CboHybrid` RRF, a BM25-only hit with an antipodal vector (outside top-M)
/// receives only its BM25 RRF term and never a fabricated vector rank `m + 1`.
#[test]
fn hybrid_rrf_antipodal_bm25_only_does_not_receive_fabricated_vector_rank() {
    let dir = TempDir::new("rrf_no_fabricated_rank");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    let mut qvec = vec![1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]; l2_normalize(&mut qvec);
    let qvec_sql = "[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]";

    let mut spans = Vec::with_capacity(260);
    let mut ivf_items = Vec::with_capacity(260);

    // Balanced hybrid span: aligned vector + matches 'rareneedle'.
    let tid_bal = TraceId::new_random();
    let sid_bal = SpanId::new_random();
    let mut v_bal = vec![1.0f32, 0.01, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]; l2_normalize(&mut v_bal);
    spans.push(make_span(
        tid_bal,
        sid_bal,
        "acme",
        "gpt-4o",
        "balanced_hybrid",
        "prompt",
        "rareneedle balanced result",
        0.01,
        1_000,
        10,
        Some(v_bal.clone()),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: tid_bal,
        span_id: sid_bal,
        tenant_id: "acme".into(),
        vector: v_bal,
    });

    // Antipodal BM25-only span: very high BM25 term frequency, opposite direction vector (-1, 0...).
    let tid_anti = TraceId::new_random();
    let sid_anti = SpanId::new_random();
    let mut v_anti = vec![-1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]; l2_normalize(&mut v_anti);
    spans.push(make_span(
        tid_anti,
        sid_anti,
        "acme",
        "gpt-4o",
        "antipodal_text_only",
        "prompt",
        "rareneedle rareneedle rareneedle rareneedle rareneedle",
        0.01,
        1_000,
        10,
        Some(v_anti.clone()),
    ));
    ivf_items.push(IvfVectorItem {
        trace_id: tid_anti,
        span_id: sid_anti,
        tenant_id: "acme".into(),
        vector: v_anti,
    });

    // 240 filler spans with positive x alignment so antipodal span is guaranteed outside vector top-M.
    for i in 0..240usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let angle = 0.05 + (i as f32) * 0.004;
        let mut v = vec![angle.cos(), angle.sin(), 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]; l2_normalize(&mut v);
        spans.push(make_span(
            tid,
            sid,
            "acme",
            "gpt-4o",
            "filler",
            "prompt",
            "ordinary background span text",
            0.01,
            1_000,
            10,
            Some(v.clone()),
        ));
        ivf_items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: "acme".into(),
            vector: v,
        });
    }

    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        nlist: 8,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&ivf_items, &ivf_cfg).unwrap();

    let sql = format!(
        "SELECT span_id, RRF(BM25_SCORE('rareneedle'), COSINE_DISTANCE(embedding, {qvec_sql})) AS rrf \
         FROM spans ORDER BY rrf DESC LIMIT 5"
    );
    let exp = db.query(&format!("EXPLAIN {sql}")).unwrap();
    let exp_txt = exp.text_output.as_deref().unwrap_or("");
    assert!(
        exp_txt.contains("ExecutionRoute: CboHybrid(") && exp_txt.contains("tiv2=true"),
        "expected CboHybrid(tiv2=true), got:\n{exp_txt}"
    );
    assert!(
        !exp_txt.contains("exact_tv01_rerank"),
        "EXPLAIN must not claim exact_tv01_rerank for approximate IVF search:\n{exp_txt}"
    );

    let res = db.query(&sql).unwrap();
    assert_eq!(
        json_str(&res.rows[0][0]),
        sid_bal.to_hex(),
        "balanced hybrid hit must outrank antipodal BM25-only hit: {:?}",
        res.rows
    );
    if let Some(anti_row) = res
        .rows
        .iter()
        .find(|r| json_str(&r[0]) == sid_anti.to_hex())
    {
        let anti_score = json_f64(&anti_row[1]);
        assert!(
            anti_score <= (1.0 / 61.0) + 1e-9,
            "antipodal BM25-only hit must receive at most its BM25-only RRF term (<= 1/61), got {anti_score}"
        );
    }
    let _ = qvec;
}

/// Full-text completeness stamp excludes non-primary docs, read-only opens fall back when the
/// saved index lags behind flushed segments or WAL, post-crash WAL replay of multimodal records
/// invalidates the stamp, and flushed segments persist hydrated BM25 token totals.
#[test]
fn fulltext_completeness_non_primary_readonly_and_wal_multimodal_replay() {
    use std::collections::BTreeMap;
    use trajectdb::model::ids::Hash256;
    use trajectdb::multimodal::{
        ComputerAction, ComputerActionType, MediaAsset, MediaModality, VoiceSpeaker, VoiceTurn,
    };

    let dir = TempDir::new("ft_completeness_wal_ro");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let big_out = format!("{} hydratedtokencountneedle", "alpha ".repeat(1_000));
        let sp = make_span(
            tid,
            sid,
            "acme",
            "gpt-4o",
            "hydrated_span",
            "prompt",
            &big_out,
            0.01,
            1_000,
            10,
            None,
        );
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();

        // Write multimodal records AFTER flush (into WAL + eval_lsm) and simulate non-primary docs.
        db.put_media_blob(
            b"img",
            MediaAsset {
                asset_id: "m_wal_1".into(),
                trace_id: tid,
                span_id: Some(sid),
                user_id: "u1".into(),
                step_index: 1,
                timestamp_ns: now_unix_nanos(),
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
            width: Some(64),
            height: Some(64),
            duration_ms: None,
            sample_rate_hz: None,
            fps: None,
            codec: "png".into(),
            transcript: "mediawalreplayneedle".into(),
            caption: "cap".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
        db.put_computer_action(ComputerAction {
            action_id: "a_wal_1".into(),
            trace_id: tid,
            span_id: Some(sid),
            user_id: "u1".into(),
            step_index: 1,
            timestamp_ns: now_unix_nanos(),
            action_type: ComputerActionType::Click,
            x: Some(1),
            y: Some(2),
            end_x: None,
            end_y: None,
            button: "left".into(),
            text_input: "actionwalreplayneedle".into(),
            key_combo: String::new(),
            scroll_dx: 0,
            scroll_dy: 0,
            target_selector: "#ok".into(),
            app_name: "App".into(),
            window_title: "Win".into(),
            url: "https://example.test".into(),
            viewport_w: Some(800),
            viewport_h: Some(600),
            before_media_id: None,
            after_media_id: None,
            audio_media_id: None,
            latency_ms: 0.0,
            succeeded: true,
            attributes: BTreeMap::new(),
        })
        .unwrap();
        db.put_voice_turn(VoiceTurn {
            turn_id: "v_wal_1".into(),
            session_id: "s_wal_1".into(),
            trace_id: tid,
            span_id: Some(sid),
            user_id: "u1".into(),
            turn_index: 1,
            speaker: VoiceSpeaker::User,
            speech_start_ns: 1,
            speech_end_ns: 2,
            spoken_text: "voicewalreplayneedle".into(),
            ..VoiceTurn::default()
        })
        .unwrap();
    }

    // Reopen cleanly and verify WAL-replayed multimodal texts + large hydrated output are all searchable!
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        for needle in [
            "hydratedtokencountneedle",
            "mediawalreplayneedle",
            "actionwalreplayneedle",
            "voicewalreplayneedle",
        ] {
            let r = db
                .query(&format!(
                    "SELECT COUNT(*) FROM spans WHERE MATCHES '{needle}'"
                ))
                .unwrap();
            assert_eq!(
                r.rows[0][0].as_i64(),
                Some(1),
                "reopened store must find '{needle}'"
            );
        }
    }

    // Read-only open when `columnar.flushed_lsn > idx_watermark_lsn` (older saved fulltext.tidx
    // with a matching completeness stamp from an earlier flush) must mark `fulltext_complete = false`
    // and fall back to exact scan so newly flushed spans are never missed.
    let ro_dir = TempDir::new("ft_ro_stale_idx");
    let idx_backup = ro_dir.0.join("indexes_backup");
    {
        let mut cfg = DbConfig::new(&ro_dir.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let sp1 = make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "acme",
            "gpt-4o",
            "seg1",
            "prompt",
            "initialindexedspan",
            0.01,
            1_000,
            10,
            None,
        );
        db.ingest_spans(vec![sp1]).unwrap();
        db.flush().unwrap();
    }
    // Snapshot the stamped indexes/ directory at watermark L1.
    fs::create_dir_all(&idx_backup).unwrap();
    for entry in fs::read_dir(ro_dir.0.join("indexes")).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            fs::copy(entry.path(), idx_backup.join(entry.file_name())).unwrap();
        }
    }
    // Flush a second segment advancing `columnar.flushed_lsn` to L2 > L1.
    {
        let mut cfg = DbConfig::new(&ro_dir.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let sp2 = make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "acme",
            "gpt-4o",
            "seg2",
            "prompt",
            "readonlyflushedbehindneedle",
            0.01,
            1_000,
            10,
            None,
        );
        db.ingest_spans(vec![sp2]).unwrap();
        db.flush().unwrap();
    }
    // Restore the L1 indexes/ files (with valid L1 completeness stamp) while segments are at L2.
    for entry in fs::read_dir(&idx_backup).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            fs::copy(entry.path(), ro_dir.0.join("indexes").join(entry.file_name())).unwrap();
        }
    }
    let mut ro_cfg = DbConfig::new(&ro_dir.0);
    ro_cfg.auto_sketch_embeddings = false;
    ro_cfg.read_only = true;
    let db_ro = TrajectDb::open(ro_cfg).unwrap();
    let r_ro = db_ro
        .query("SELECT COUNT(*) FROM spans WHERE MATCHES 'readonlyflushedbehindneedle'")
        .unwrap();
    assert_eq!(
        r_ro.rows[0][0].as_i64(),
        Some(1),
        "read-only open with flushed_lsn > idx_watermark_lsn must find newly flushed span"
    );
}

/// `MATCHES` with backslashes and quotes inside >2 KiB attributes finds exact rows after flush/reopen.
#[test]
fn matches_json_escaped_backslash_and_quotes_on_large_attributes() {
    let dir = TempDir::new("matches_json_escape");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let mut sp = make_span(
            tid,
            sid,
            "acme",
            "gpt-4o",
            "win_path_span",
            "prompt",
            "ok",
            0.01,
            1_000,
            10,
            None,
        );
        sp.attributes
            .insert("pad_large".into(), JsonValue::String("z".repeat(4_096)));
        sp.attributes.insert(
            "req.path".into(),
            JsonValue::String(r"C:\logs\app.txt".into()),
        );
        sp.attributes.insert(
            "req.quote".into(),
            JsonValue::String("say_\"hello\"".into()),
        );
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();
    }
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    let r_path = db
        .query(r#"SELECT span_id FROM spans WHERE MATCHES 'req.path=C:\logs\app.txt'"#)
        .unwrap();
    assert_eq!(r_path.rows.len(), 1);
    assert_eq!(json_str(&r_path.rows[0][0]), sid.to_hex());

    let r_quote = db
        .query(r#"SELECT span_id FROM spans WHERE MATCHES 'req.quote=say_"hello"'"#)
        .unwrap();
    assert_eq!(r_quote.rows.len(), 1);
    assert_eq!(json_str(&r_quote.rows[0][0]), sid.to_hex());
}

/// Vector-ordered queries projecting `BM25_SCORE(...)` or nested large attributes such as
/// `attributes.request.model` hydrate Merkle-offloaded payloads before projection evaluation.
#[test]
fn vector_projection_hydrates_bm25_score_and_nested_large_attributes() {
    let dir = TempDir::new("vec_proj_hydration");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    let mut qvec = vec![1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]; l2_normalize(&mut qvec);
    let qvec_sql = "[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]";
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let mut sp = make_span(
        tid,
        sid,
        "acme",
        "core-model",
        "large_proj_span",
        "prompt",
        &format!("{} offloadedbm25needle", "filler ".repeat(1_000)),
        0.01,
        1_000,
        10,
        Some(qvec.clone()),
    );
    let mut req_obj = std::collections::BTreeMap::new();
    req_obj.insert("model".into(), JsonValue::String("nested-large-model".into()));
    req_obj.insert("pad".into(), JsonValue::String("p".repeat(5_000)));
    sp.attributes
        .insert("request".into(), JsonValue::Object(req_obj));

    let mut spans = vec![sp];
    let mut items = vec![IvfVectorItem {
        trace_id: tid,
        span_id: sid,
        tenant_id: "acme".into(),
        vector: qvec.clone(),
    }];
    for i in 0..30usize {
        let t = TraceId::new_random();
        let s = SpanId::new_random();
        let mut v = vec![0.2f32, 0.9, (i as f32) * 0.01, 0.0, 0.0, 0.0, 0.0, 0.0]; l2_normalize(&mut v);
        spans.push(make_span(
            t,
            s,
            "acme",
            "gpt-4o",
            "bg",
            "p",
            "background",
            0.01,
            1_000,
            10,
            Some(v.clone()),
        ));
        items.push(IvfVectorItem {
            trace_id: t,
            span_id: s,
            tenant_id: "acme".into(),
            vector: v,
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        nlist: 4,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();

    let r_bm25 = db
        .query(&format!(
            "SELECT span_id, BM25_SCORE('offloadedbm25needle') AS s FROM spans \
             WHERE project_id = 'acme' ORDER BY COSINE_DISTANCE(embedding, {qvec_sql}) ASC LIMIT 3"
        ))
        .unwrap();
    assert_eq!(json_str(&r_bm25.rows[0][0]), sid.to_hex());
    assert!(
        json_f64(&r_bm25.rows[0][1]) > 0.0,
        "BM25_SCORE projection on vector-ordered query must hydrate Merkle-offloaded text"
    );

    let r_nested = db
        .query(&format!(
            "SELECT span_id, attributes.request.model FROM spans \
             WHERE project_id = 'acme' ORDER BY COSINE_DISTANCE(embedding, {qvec_sql}) ASC LIMIT 3"
        ))
        .unwrap();
    assert_eq!(json_str(&r_nested.rows[0][0]), sid.to_hex());
    assert_eq!(
        r_nested.rows[0][1].as_str(),
        Some("nested-large-model"),
        "nested attributes.request.model must hydrate rather than matching core column 'model'"
    );
}

/// Filtered vector and hybrid queries over `.tivf` execute in streaming bounded memory without
/// materializing all matching rows (succeeding under a tight memory budget on 768-dim spans).
#[test]
fn vector_and_hybrid_index_streaming_bounded_memory_under_tight_budget() {
    let dir = TempDir::new("streaming_bounded_768d");
    const DIM: usize = 768;
    const N_SPANS: usize = 1_600;
    let mut qvec = vec![0.0f32; DIM];
    qvec[0] = 1.0;

    let winner_sid = SpanId::new_random();
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.auto_sketch_embeddings = false;
        cfg.vector_dim = DIM;
        let db = TrajectDb::open(cfg).unwrap();

        let mut ivf_items = Vec::with_capacity(N_SPANS);
        for chunk in 0..8usize {
            let mut batch = Vec::with_capacity(N_SPANS / 8);
            for j in 0..(N_SPANS / 8) {
                let idx = chunk * (N_SPANS / 8) + j;
                let tid = TraceId::new_random();
                let sid = if idx == 42 {
                    winner_sid
                } else {
                    SpanId::new_random()
                };
                let mut v = vec![0.0f32; DIM];
                if idx == 42 {
                    v[0] = 1.0;
                } else {
                    v[0] = 0.05 + ((idx % 50) as f32) * 0.005;
                    v[(idx % (DIM - 1)) + 1] = 1.0;
                    l2_normalize(&mut v);
                }
                let txt = if idx == 42 {
                    "streamneedle exact winner"
                } else if idx.is_multiple_of(10) {
                    "streamneedle background"
                } else {
                    "ordinary background row"
                };
                batch.push(make_span(
                    tid,
                    sid,
                    "acme",
                    "gpt-4o",
                    "s768",
                    "prompt",
                    txt,
                    0.01,
                    1_000,
                    10,
                    Some(v.clone()),
                ));
                ivf_items.push(IvfVectorItem {
                    trace_id: tid,
                    span_id: sid,
                    tenant_id: "acme".into(),
                    vector: v,
                });
            }
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
        let ivf_cfg = IvfBuildConfig {
            dim: DIM,
            nlist: 16,
            rabitq_bits: IvfQuantBits::Bits4,
            ..IvfBuildConfig::default()
        };
        db.build_ivf_vector_index(&ivf_items, &ivf_cfg).unwrap();
    }

    // Reopen with a tight 16 MiB budget (full materialization of 1,600 x 768-dim Span+RowMap
    // exceeds 16 MiB, whereas streaming bounded-memory execution stays far below it).
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.vector_dim = DIM;
    cfg.max_query_memory_bytes = 16 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    let mut q_parts = vec!["0.0"; DIM];
    q_parts[0] = "1.0";
    let qvec_sql = format!("[{}]", q_parts.join(","));

    let r_vec = db
        .query(&format!(
            "SELECT span_id FROM spans WHERE model = 'gpt-4o' \
             ORDER BY COSINE_DISTANCE(embedding, {qvec_sql}) ASC LIMIT 5"
        ))
        .expect("filtered 768-dim vector search must succeed within 16 MiB budget");
    assert_eq!(json_str(&r_vec.rows[0][0]), winner_sid.to_hex());

    let r_rrf = db
        .query(&format!(
            "SELECT span_id FROM spans WHERE model = 'gpt-4o' \
             ORDER BY RRF(BM25_SCORE('streamneedle'), COSINE_DISTANCE(embedding, {qvec_sql})) DESC LIMIT 5"
        ))
        .expect("filtered 768-dim hybrid RRF must succeed within 16 MiB budget");
    assert_eq!(json_str(&r_rrf.rows[0][0]), winner_sid.to_hex());
}

/// `EXPLAIN` matches runtime execution route for non-main branches, non-superuser `can_admin`
/// roles with RLS, apply level 2 RLS+WHERE queries, and JOIN / branch `MATCHES` pruning guards.
#[test]
fn explain_parity_for_branch_non_superuser_admin_and_level2_rls() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext};
    use trajectdb::query::parser::parse_query;

    let dir = TempDir::new("explain_route_parity");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();

    let mut qvec = vec![1.0f32, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]; l2_normalize(&mut qvec);
    let qvec_sql = "[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]";
    let mut spans = Vec::new();
    let mut items = Vec::new();
    for i in 0..40usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        let mut v = vec![1.0f32, (i as f32) * 0.05, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]; l2_normalize(&mut v);
        spans.push(make_span(
            tid,
            sid,
            if i % 2 == 0 { "acme" } else { "beta" },
            "gpt-4o",
            "s_par",
            "prompt",
            "parityneedle text",
            0.01,
            1_000,
            10,
            Some(v.clone()),
        ));
        items.push(IvfVectorItem {
            trace_id: tid,
            span_id: sid,
            tenant_id: if i % 2 == 0 { "acme".into() } else { "beta".into() },
            vector: v,
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    let ivf_cfg = IvfBuildConfig {
        dim: 8,
        nlist: 4,
        rabitq_bits: IvfQuantBits::Bits4,
        ..IvfBuildConfig::default()
    };
    db.build_ivf_vector_index(&items, &ivf_cfg).unwrap();

    db.create_role(RoleDef {
        role_name: "admin_with_rls".into(),
        is_superuser: false,
        can_write: false,
        can_admin: true,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_admin_rls".into(),
        table_name: "spans".into(),
        role_name: "admin_with_rls".into(),
        filter_column: "project_id".into(),
        filter_value: "acme".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let check_parity = |sql: &str, branch: Option<&str>, role: Option<&str>| {
        let exp = db
            .query_as_role_on_branch(&format!("EXPLAIN {sql}"), branch, role)
            .unwrap()
            .text_output
            .unwrap_or_default();
        let mut qctx = QueryExecutionContext::default();
        if let Some(br) = branch {
            qctx = qctx.with_branch(br);
        }
        let _ = execute_statement_with_ctx(
            &db,
            parse_query(sql).expect("parse sql"),
            role,
            "__default__",
            &qctx,
        )
        .unwrap();
        let vtk = qctx.exec_stats.vector_topk_routes();
        let cbo = qctx.exec_stats.cbo_hybrid_routes();
        if exp.contains("ExecutionRoute: CboHybrid(") {
            assert_eq!((vtk, cbo), (0, 1), "EXPLAIN/runtime mismatch:\n{exp}");
        } else if exp.contains("ExecutionRoute: VectorTopKSnapshot(") {
            assert_eq!((vtk, cbo), (1, 0), "EXPLAIN/runtime mismatch:\n{exp}");
        } else if exp.contains("ExecutionRoute: GenericScan") {
            assert_eq!((vtk, cbo), (0, 0), "EXPLAIN/runtime mismatch:\n{exp}");
        } else {
            panic!("missing ExecutionRoute in EXPLAIN:\n{exp}");
        }
        exp
    };

    let sql_rrf = format!(
        "SELECT span_id, RRF(BM25_SCORE('parityneedle'), COSINE_DISTANCE(embedding, {qvec_sql})) AS s \
         FROM spans WHERE model = 'gpt-4o' ORDER BY s DESC LIMIT 5"
    );
    // 1. Non-superuser `can_admin` role with RLS at level 3: EXPLAIN == runtime.
    let _ = check_parity(&sql_rrf, None, Some("admin_with_rls"));

    // 2. Apply level 2: RLS + WHERE + RRF bails out of CboHybrid in BOTH EXPLAIN and runtime.
    {
        let _l2 = ApplyLevelScope::enter(2);
        let exp_l2 = check_parity(&sql_rrf, None, Some("admin_with_rls"));
        assert!(
            !exp_l2.contains("ExecutionRoute: CboHybrid("),
            "level-2 RLS+WHERE RRF must not advertise CboHybrid:\n{exp_l2}"
        );
    }

    // 3. Non-main branch: EXPLAIN honors `qctx_has_branch` and does not prune branch MATCHES.
    db.query("CREATE BRANCH 'parity_br'").unwrap();
    let exp_br = check_parity(&sql_rrf, Some("parity_br"), None);
    assert!(
        !exp_br.contains("ExecutionRoute: CboHybrid("),
        "non-main branch must not advertise CboHybrid:\n{exp_br}"
    );
    let br_res = db
        .query_as_role_on_branch(
            "SELECT COUNT(*) FROM spans WHERE MATCHES 'parityneedle'",
            Some("parity_br"),
            None,
        )
        .unwrap();
    assert_eq!(br_res.rows[0][0].as_i64(), Some(40));
    let _ = qvec;
}
