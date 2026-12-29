//! End-to-end regression suite covering query resource guards, expression evaluation bounds,
//! parser disambiguation, view metadata walks, temporal read ordering, and bounded score reads.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::ast::{BinOp, Expr, Literal};
use trajectdb::query::cbo::{
    build_written_order_plan, CboJoinType, CboOptimizeOptions, CostBasedJoinOptimizer, JoinEdge,
    JoinPlanNode, TableStats, DEFAULT_MAX_CBO_RELATIONS,
};
use trajectdb::query::executor::{
    derived_merge_budget_skip_count, live_view_dependency_parse_count,
    set_derived_merge_budget_for_test, set_where_alias_expansion_budget_for_test,
    temporal_cond_eval_step_count, vectorized_span_scan_call_count,
    where_alias_expansion_visit_count, DEFAULT_DERIVED_MERGE_MAX_EXPR_BYTES,
    DEFAULT_DERIVED_MERGE_MAX_EXPR_NODES, DEFAULT_WHERE_ALIAS_MAX_BYTES,
    DEFAULT_WHERE_ALIAS_MAX_NODES, MAX_EVAL_JSON_DEPTH,
};
use trajectdb::query::planner::{extract_pushdown_hints_with_budget, PushdownHints};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
};
use trajectdb::storage::backup::MaterializedView;
use trajectdb::storage::eval_lsm::{
    reset_score_rows_decoded_or_cloned_on_this_thread, score_rows_decoded_or_cloned_on_this_thread,
    EvalLsmStore,
};

/// Stack for tests that must not recurse without bound: half of what the server gives a
/// connection thread. Unoptimized builds need up to 2 MiB for one query's frames alone.
const SMALL_STACK_BYTES: usize = 4 * 1024 * 1024;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);
static WHERE_ALIAS_BUDGET_LOCK: Mutex<()> = Mutex::new(());
static DERIVED_MERGE_BUDGET_LOCK: Mutex<()> = Mutex::new(());

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_sql_cbo_score_{tag}_{}_{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_uncached(dir: &Path) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.enable_query_cache = false;
    TrajectDb::open(cfg).expect("open db")
}

fn open_uncached_with_mem(dir: &Path, max_memory_bytes: usize) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = max_memory_bytes;
    TrajectDb::open(cfg).expect("open db with memory budget")
}

fn trace_id_from_u64(n: u64) -> TraceId {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&n.to_be_bytes());
    bytes[0] = 0xAA;
    TraceId(bytes)
}

fn span_id_from_u64(n: u64) -> SpanId {
    SpanId(n.to_be_bytes())
}

fn make_score(
    score_id: &str,
    trace_id: TraceId,
    name: &str,
    value_num: f64,
    rationale: &str,
    created_ns: u64,
) -> EvalScore {
    EvalScore {
        score_id: score_id.to_string(),
        trace_id,
        span_id: None,
        name: name.to_string(),
        value_num: Some(value_num),
        value_bool: Some(value_num >= 0.5),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".to_string(),
        rationale: rationale.to_string(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns,
        version_ns: created_ns,
    }
}

// ── Minimal ClickHouse Native TCP decoder for wire type verification ─────────

#[derive(Debug, Clone, PartialEq)]
enum NativeVal {
    Null,
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
}

#[derive(Debug)]
struct NativeResult {
    columns: Vec<(String, String)>,
    rows: Vec<Vec<NativeVal>>,
}

fn read_u8<R: Read>(r: &mut R) -> u8 {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).unwrap();
    b[0]
}

fn read_u16_le<R: Read>(r: &mut R) -> u16 {
    let mut b = [0u8; 2];
    r.read_exact(&mut b).unwrap();
    u16::from_le_bytes(b)
}

fn read_i16_le<R: Read>(r: &mut R) -> i16 {
    let mut b = [0u8; 2];
    r.read_exact(&mut b).unwrap();
    i16::from_le_bytes(b)
}

fn read_i32_le<R: Read>(r: &mut R) -> i32 {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).unwrap();
    i32::from_le_bytes(b)
}

fn read_u32_le<R: Read>(r: &mut R) -> u32 {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).unwrap();
    u32::from_le_bytes(b)
}

fn read_i64_le<R: Read>(r: &mut R) -> i64 {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).unwrap();
    i64::from_le_bytes(b)
}

fn read_u64_le<R: Read>(r: &mut R) -> u64 {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).unwrap();
    u64::from_le_bytes(b)
}

fn read_f64_le<R: Read>(r: &mut R) -> f64 {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).unwrap();
    f64::from_le_bytes(b)
}

fn read_native_state_prefix<R: Read>(r: &mut R, ty: &str) {
    let t = ty.trim();
    if t.starts_with("LowCardinality(") && t.ends_with(')') {
        let _ver = read_u64_le(r);
        return;
    }
    if let Some(inner) = t
        .strip_prefix("Nullable(")
        .and_then(|s| s.strip_suffix(')'))
    {
        read_native_state_prefix(r, inner);
    }
}

fn decode_native_col<R: Read>(r: &mut R, ty: &str, n_rows: usize) -> Vec<NativeVal> {
    if n_rows == 0 {
        return Vec::new();
    }
    let t = ty.trim();
    if let Some(inner) = t
        .strip_prefix("LowCardinality(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let ser_type = read_u64_le(r);
        let key_type = ser_type & 0x0f;
        let (dict_inner, is_nullable) = match inner
            .strip_prefix("Nullable(")
            .and_then(|s| s.strip_suffix(')'))
        {
            Some(u) => (u, true),
            None => (inner, false),
        };
        let dict_len = read_u64_le(r) as usize;
        let mut dict = decode_native_col(r, dict_inner, dict_len);
        if is_nullable && !dict.is_empty() {
            dict[0] = NativeVal::Null;
        }
        let num_keys = read_u64_le(r) as usize;
        assert_eq!(num_keys, n_rows);
        let mut out = Vec::with_capacity(n_rows);
        for _ in 0..n_rows {
            let idx = match key_type {
                0 => usize::from(read_u8(r)),
                1 => usize::from(read_u16_le(r)),
                2 => read_u32_le(r) as usize,
                _ => read_u64_le(r) as usize,
            };
            out.push(dict[idx].clone());
        }
        return out;
    }
    if let Some(inner) = t
        .strip_prefix("Nullable(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut flags = vec![0u8; n_rows];
        r.read_exact(&mut flags).unwrap();
        let mut vals = decode_native_col(r, inner, n_rows);
        for (v, f) in vals.iter_mut().zip(flags) {
            if f != 0 {
                *v = NativeVal::Null;
            }
        }
        return vals;
    }
    match t {
        "UInt8" | "Bool" => (0..n_rows)
            .map(|_| NativeVal::UInt(u64::from(read_u8(r))))
            .collect(),
        "UInt16" => (0..n_rows)
            .map(|_| NativeVal::UInt(u64::from(read_u16_le(r))))
            .collect(),
        "UInt32" => (0..n_rows)
            .map(|_| NativeVal::UInt(u64::from(read_u32_le(r))))
            .collect(),
        "UInt64" => (0..n_rows).map(|_| NativeVal::UInt(read_u64_le(r))).collect(),
        "Int8" => (0..n_rows)
            .map(|_| NativeVal::Int(i64::from(read_u8(r) as i8)))
            .collect(),
        "Int16" => (0..n_rows)
            .map(|_| NativeVal::Int(i64::from(read_i16_le(r))))
            .collect(),
        "Int32" => (0..n_rows)
            .map(|_| NativeVal::Int(i64::from(read_i32_le(r))))
            .collect(),
        "Int64" => (0..n_rows).map(|_| NativeVal::Int(read_i64_le(r))).collect(),
        "Float64" => (0..n_rows).map(|_| NativeVal::Float(read_f64_le(r))).collect(),
        "String" => (0..n_rows)
            .map(|_| NativeVal::Str(read_ch_string(r, 1024 * 1024).unwrap()))
            .collect(),
        "Nothing" => (0..n_rows)
            .map(|_| {
                let _ = read_u8(r);
                NativeVal::Null
            })
            .collect(),
        other => panic!("unexpected Native column type in decoder: '{other}'"),
    }
}

fn read_block_info<R: Read>(r: &mut R) {
    loop {
        match read_varint(r).unwrap() {
            0 => break,
            1 => {
                let _ = read_u8(r);
            }
            2 => {
                let _ = read_i32_le(r);
            }
            other => panic!("unexpected BlockInfo field {other}"),
        }
    }
}

fn native_tcp_query(addr: SocketAddr, sql: &str) -> Result<NativeResult, (i32, String)> {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    let mut hello = Vec::new();
    write_varint(&mut hello, 0).unwrap();
    write_ch_string(&mut hello, "sql-cbo-client").unwrap();
    write_varint(&mut hello, 24).unwrap();
    write_varint(&mut hello, 1).unwrap();
    write_varint(&mut hello, 54405).unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "").unwrap();
    stream.write_all(&hello).unwrap();

    assert_eq!(read_varint(&mut stream).unwrap(), 0);
    let _srv_name = read_ch_string(&mut stream, 4096).unwrap();
    let _major = read_varint(&mut stream).unwrap();
    let _minor = read_varint(&mut stream).unwrap();
    let srv_rev = read_varint(&mut stream).unwrap();
    let _tz = read_ch_string(&mut stream, 4096).unwrap();
    let _disp = read_ch_string(&mut stream, 4096).unwrap();
    if srv_rev >= 54401 {
        let _patch = read_varint(&mut stream).unwrap();
    }

    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap();
    write_ch_string(&mut q, "q-sql-cbo").unwrap();
    q.push(0);
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 2).unwrap();
    write_varint(&mut q, 0).unwrap();
    write_ch_string(&mut q, sql).unwrap();
    write_varint(&mut q, 2).unwrap();
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    write_varint(&mut q, 0).unwrap();
    stream.write_all(&q).unwrap();

    let mut columns: Vec<(String, String)> = Vec::new();
    let mut rows: Vec<Vec<NativeVal>> = Vec::new();

    loop {
        match read_varint(&mut stream).unwrap() {
            1 => {
                let _table = read_ch_string(&mut stream, 4096).unwrap();
                read_block_info(&mut stream);
                let num_cols = read_varint(&mut stream).unwrap() as usize;
                let num_rows = read_varint(&mut stream).unwrap() as usize;
                let mut block_cols = Vec::with_capacity(num_cols);
                let mut col_data = Vec::with_capacity(num_cols);
                for _ in 0..num_cols {
                    let cname = read_ch_string(&mut stream, 4096).unwrap();
                    let ctype = read_ch_string(&mut stream, 4096).unwrap();
                    let vals = if num_rows > 0 {
                        read_native_state_prefix(&mut stream, &ctype);
                        decode_native_col(&mut stream, &ctype, num_rows)
                    } else {
                        Vec::new()
                    };
                    block_cols.push((cname, ctype));
                    col_data.push(vals);
                }
                if !block_cols.is_empty() && columns.is_empty() {
                    columns = block_cols;
                }
                for r in 0..num_rows {
                    let mut row = Vec::with_capacity(num_cols);
                    for c in &col_data {
                        row.push(c[r].clone());
                    }
                    rows.push(row);
                }
            }
            2 => {
                let code = read_i32_le(&mut stream);
                let _name = read_ch_string(&mut stream, 4096).unwrap();
                let msg = read_ch_string(&mut stream, 16384).unwrap();
                let _stack = read_ch_string(&mut stream, 16384).unwrap();
                let _nested = read_u8(&mut stream);
                return Err((code, msg));
            }
            3 => {
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
            }
            5 => break,
            6 => {
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_u8(&mut stream);
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_u8(&mut stream);
            }
            14 => {
                let _table = read_ch_string(&mut stream, 4096).unwrap();
                read_block_info(&mut stream);
                let num_cols = read_varint(&mut stream).unwrap() as usize;
                let num_rows = read_varint(&mut stream).unwrap() as usize;
                assert_eq!(num_rows, 0);
                for _ in 0..num_cols {
                    let _ = read_ch_string(&mut stream, 4096).unwrap();
                    let _ = read_ch_string(&mut stream, 4096).unwrap();
                }
            }
            other => panic!("unexpected ClickHouse Native packet {other} for `{sql}`"),
        }
    }

    Ok(NativeResult { columns, rows })
}

// ============================================================================
// 1. Vectorized span scan owned-cell memory accounting
// ============================================================================

#[test]
fn vectorized_span_scan_charges_actual_wide_row_bytes_and_releases_heap_evictions() {
    let dir = TempDirGuard::new("vec_span_mem");
    // 256 KiB budget: easily fits 120 narrow rows (~20 KiB) or top-3 wide rows (~75 KiB),
    // but 120 wide rows (~2.8 MiB) must fail cleanly instead of flat 256B*120 = 30 KiB.
    let db = open_uncached_with_mem(dir.path(), 256 * 1024);

    let wide_name = "x".repeat(4096);
    let mut spans = Vec::with_capacity(120);
    for i in 1..=120u64 {
        spans.push(Span {
            trace_id: trace_id_from_u64(i),
            span_id: span_id_from_u64(i),
            name: format!("{wide_name}_{i:04}"),
            start_ns: 1_750_000_000_000_000_000 + i * 1_000_000,
            end_ns: 1_750_000_000_000_000_000 + i * 1_000_000 + 500_000,
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Default::default()
        });
    }
    db.ingest_spans(spans).unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }

        // Narrow scan enters try_vectorized_span_scan and succeeds well within budget.
        let before = vectorized_span_scan_call_count();
        let narrow = db
            .query("SELECT trace_id, span_id, duration_ms FROM spans ORDER BY start_ns DESC LIMIT 120")
            .unwrap_or_else(|e| panic!("{phase} narrow scan failed: {e}"));
        assert_eq!(narrow.rows.len(), 120, "{phase} narrow row count");
        assert!(
            vectorized_span_scan_call_count() > before,
            "{phase} must exercise try_vectorized_span_scan"
        );

        // Wide unordered projection exceeds 256 KiB and must fail cleanly.
        let before_wide = vectorized_span_scan_call_count();
        let wide_unordered = db.query(
            "SELECT trace_id, span_id, name, name AS n2, name AS n3, name AS n4, name AS n5, name AS n6 FROM spans",
        );
        assert!(
            vectorized_span_scan_call_count() > before_wide,
            "{phase} wide unordered scan must enter try_vectorized_span_scan"
        );
        assert!(
            wide_unordered.is_err(),
            "{phase} wide unordered scan must reject when actual owned bytes exceed memory budget"
        );

        // Wide Top-K with large K exceeds budget cleanly.
        let wide_big_k = db.query(
            "SELECT trace_id, span_id, name, name AS n2, name AS n3, name AS n4, name AS n5, name AS n6 \
             FROM spans ORDER BY start_ns DESC LIMIT 80",
        );
        assert!(
            wide_big_k.is_err(),
            "{phase} wide ORDER BY LIMIT 80 must reject under 256 KiB budget"
        );

        // Wide Top-K with small K performs repeated heap replacements over all 120 spans and
        // succeeds because evicted heap items release their actual reserved bytes.
        let wide_small_k = db
            .query(
                "SELECT trace_id, span_id, name, name AS n2, name AS n3, name AS n4, name AS n5, name AS n6 \
                 FROM spans ORDER BY start_ns DESC LIMIT 3",
            )
            .unwrap_or_else(|e| panic!("{phase} wide LIMIT 3 should succeed with eviction release: {e}"));
        assert_eq!(wide_small_k.rows.len(), 3, "{phase} top-3 wide rows");
    }

    // Subsequent normal query remains healthy after budget errors.
    let ok = db.query("SELECT count() FROM spans").unwrap();
    assert_eq!(ok.rows, vec![vec![JsonValue::Int(120)]]);
}

// ============================================================================
// 2. Computed container nesting depth guard & iterative disposal
// ============================================================================

#[test]
fn computed_container_depth_bound_and_iterative_disposal_on_small_stack() {
    let dir = TempDirGuard::new("container_depth");
    let db = open_uncached(dir.path());
    let db_for_thread = db.clone();

    let handle = thread::Builder::new()
        .name("small-stack-depth".into())
        .stack_size(SMALL_STACK_BYTES)
        .spawn(move || {
            // Flat scalar fold of 10,000 items stays cheap and exact.
            let flat = db_for_thread
                .query("SELECT arrayFold((acc, x) -> acc + x, range(10000), 0)")
                .unwrap();
            assert_eq!(flat.rows, vec![vec![JsonValue::Int(49_995_000)]]);

            // Boundary depth (MAX_EVAL_JSON_DEPTH = 128): initial `[0]` has depth 1; wrapping
            // 127 times produces depth 128 and succeeds.
            let ok_iters = MAX_EVAL_JSON_DEPTH - 1;
            let at_limit = db_for_thread.query(&format!(
                "SELECT isNotNull(arrayFold((acc, x) -> [acc], range({ok_iters}), [0]))"
            ));
            assert!(
                at_limit.is_ok(),
                "depth {} should succeed, got: {:?}",
                MAX_EVAL_JSON_DEPTH,
                at_limit.err()
            );

            // One past boundary (depth 129) must return a clean error without stack overflow.
            let over_iters = MAX_EVAL_JSON_DEPTH;
            let over_limit = db_for_thread.query(&format!(
                "SELECT arrayFold((acc, x) -> [acc], range({over_iters}), [0])"
            ));
            assert!(
                over_limit.is_err(),
                "depth {} must return a clean depth error",
                MAX_EVAL_JSON_DEPTH + 1
            );

            // Tuple and map folding past the depth cap also fail cleanly without aborting.
            let over_tuple = db_for_thread.query(&format!(
                "SELECT arrayFold((acc, x) -> tuple(acc, x), range({}), tuple(0, 0))",
                MAX_EVAL_JSON_DEPTH + 2
            ));
            assert!(over_tuple.is_err(), "nested tuple fold over depth cap must fail");

            let over_map = db_for_thread.query(&format!(
                "SELECT arrayFold((acc, x) -> map('k', acc), range({}), map('k', 0))",
                MAX_EVAL_JSON_DEPTH + 2
            ));
            assert!(over_map.is_err(), "nested map fold over depth cap must fail");

            let over_push = db_for_thread.query(&format!(
                "SELECT arrayFold((acc, x) -> arrayPushBack([], acc), range({}), [0])",
                MAX_EVAL_JSON_DEPTH + 2
            ));
            assert!(
                over_push.is_err(),
                "nested arrayPushBack fold over depth cap must fail"
            );

            // Early cancellation interrupts cleanly.
            let cancel = Arc::new(AtomicBool::new(true));
            let cancelled = db_for_thread.query_with_cancel(
                "SELECT arrayFold((acc, x) -> acc + x, range(10000), 0)",
                None,
                "depth-cancel",
                Some(cancel),
            );
            assert!(cancelled.is_err(), "pre-cancelled fold must fail promptly");

            // Worker continues serving healthy queries afterward.
            let healthy = db_for_thread.query("SELECT 40 + 2").unwrap();
            assert_eq!(healthy.rows, vec![vec![JsonValue::Int(42)]]);
        })
        .expect("spawn small-stack thread");

    handle.join().expect("small-stack thread must not abort");
}

// ============================================================================
// 3. Bounded and cycle-safe SELECT alias expansion in WHERE
// ============================================================================

struct WhereAliasBudgetResetGuard;
impl Drop for WhereAliasBudgetResetGuard {
    fn drop(&mut self) {
        set_where_alias_expansion_budget_for_test(
            DEFAULT_WHERE_ALIAS_MAX_NODES,
            DEFAULT_WHERE_ALIAS_MAX_BYTES,
        );
    }
}

#[test]
fn where_select_alias_expansion_cycles_shadowing_and_budget() {
    let _lock = WHERE_ALIAS_BUDGET_LOCK.lock().unwrap();
    let _reset = WhereAliasBudgetResetGuard;

    let dir = TempDirGuard::new("where_alias");
    let db = open_uncached(dir.path());
    db.query("CREATE TABLE items (id Int64, val Int64, arr Array(Int64)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO items VALUES (1, 5, [1, 2]), (2, 15, [3, 4]), (3, 25, [5])")
        .unwrap();

    // Non-source self-referencing alias in WHERE is rejected as a cycle.
    let self_cycle = db.query("SELECT x + 1 AS x FROM items WHERE x > 0");
    assert!(self_cycle.is_err(), "non-source self-referencing alias must fail");

    // Mutual cycle in WHERE is rejected cleanly.
    let mutual_cycle = db.query("SELECT b + 1 AS a, a + 1 AS b FROM items WHERE a > 0");
    assert!(mutual_cycle.is_err(), "mutual alias cycle must fail");

    // Genuine source-column self-reference preserves source shadowing identically with & without LIMIT.
    let shadow_full = db
        .query("SELECT id, val + 100 AS val FROM items WHERE val > 10 ORDER BY id")
        .unwrap();
    let shadow_lim = db
        .query("SELECT id, val + 100 AS val FROM items WHERE val > 10 ORDER BY id LIMIT 10")
        .unwrap();
    assert_eq!(shadow_full.rows, shadow_lim.rows);
    assert_eq!(
        shadow_full.rows,
        vec![
            vec![JsonValue::Int(2), JsonValue::Int(115)],
            vec![JsonValue::Int(3), JsonValue::Int(125)],
        ]
    );

    // Legitimate acyclic alias chain works identically with and without LIMIT.
    let chain_full = db
        .query("SELECT id, val + 1 AS a, a * 2 AS b FROM items WHERE b > 20 ORDER BY id")
        .unwrap();
    let chain_lim = db
        .query("SELECT id, val + 1 AS a, a * 2 AS b FROM items WHERE b > 20 ORDER BY id LIMIT 10")
        .unwrap();
    assert_eq!(chain_full.rows, chain_lim.rows);
    assert_eq!(
        chain_full.rows,
        vec![
            vec![JsonValue::Int(2), JsonValue::Int(16), JsonValue::Int(32)],
            vec![JsonValue::Int(3), JsonValue::Int(26), JsonValue::Int(52)],
        ]
    );

    // Lambda parameter with same name as SELECT alias stays bound to lambda parameter.
    let lambda_shadow = db
        .query("SELECT id, arraySum(arrayMap(a -> a + 10, arr)) AS a FROM items WHERE a > 25 ORDER BY id")
        .unwrap();
    assert_eq!(
        lambda_shadow.rows,
        vec![vec![JsonValue::Int(2), JsonValue::Int(27)]]
    );

    // Fan-out expansion under a low test budget stops with bounded visits.
    set_where_alias_expansion_budget_for_test(24, 4096);
    let visits_before = where_alias_expansion_visit_count();
    let fanout = db.query(
        "SELECT id, val + val AS a, a + a AS b, b + b AS c, c + c AS d, d + d AS e \
         FROM items WHERE e > 0",
    );
    let visits_delta = where_alias_expansion_visit_count().saturating_sub(visits_before);
    assert!(fanout.is_err(), "fan-out exceeding alias node budget must fail");
    assert!(
        visits_delta <= 64,
        "alias expansion visits must stay bounded under low budget, got {visits_delta}"
    );

    // Cancellation propagates cleanly.
    let cancel = Arc::new(AtomicBool::new(true));
    let cancelled = db.query_with_cancel(
        "SELECT id, val + 1 AS a FROM items WHERE a > 0",
        None,
        "alias-cancel",
        Some(cancel),
    );
    assert!(cancelled.is_err());
}

/// Only the copies that repeated aliases add count against the expansion budget, not the literals
/// of the statement.
#[test]
fn long_in_lists_run_next_to_select_aliases() {
    let _lock = WHERE_ALIAS_BUDGET_LOCK.lock().unwrap();
    let _reset = WhereAliasBudgetResetGuard;
    let dir = TempDirGuard::new("where_alias_in_list");
    let db = open_uncached(dir.path());
    let trace_id = TraceId::new_random();
    db.ingest_spans(vec![Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: "wanted".into(),
        ..Span::default()
    }])
    .unwrap();
    db.query("CREATE TABLE t (id Int64, a Int64) ENGINE = MergeTree ORDER BY id").unwrap();
    db.query("INSERT INTO t VALUES (1, 10), (2, 20), (70000, 30)").unwrap();

    for len in [5_000usize, 50_000] {
        let traces: Vec<String> = (1..len)
            .map(|n| format!("'{n:032x}'"))
            .chain([format!("'{}'", trace_id.to_hex())])
            .collect();
        let traces = traces.join(",");
        let ids = (1..=len).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        for (sql, rows) in [
            (format!("SELECT name AS nm, trace_id FROM spans WHERE trace_id IN ({traces}) LIMIT 2"), 1),
            (format!("SELECT duration_ms/1000 AS secs FROM spans WHERE trace_id IN ({traces})"), 1),
            (format!("SELECT name AS nm FROM spans WHERE nm = 'wanted' AND trace_id IN ({traces})"), 1),
            (format!("SELECT name AS nm FROM spans WHERE trace_id NOT IN ({traces})"), 0),
            (format!("SELECT t.id, t.a + u.a AS z FROM t JOIN t u ON t.id = u.id WHERE t.id IN ({ids})"), 2),
            (format!("SELECT id, a + 1 AS b FROM (SELECT id, a FROM t LIMIT 100) s WHERE id IN ({ids})"), 2),
            (format!("SELECT id, a + 1 AS b FROM t WHERE b > 15 AND id IN ({ids})"), 1),
            (format!("SELECT id, id IN ({ids}) AS hit FROM t WHERE hit"), 2),
        ] {
            let got = db.query(&sql).unwrap_or_else(|e| panic!("{len}: {}: {e}", &sql[..80]));
            assert_eq!(got.rows.len(), rows, "{len}: {}", &sql[..80]);
        }
    }

    // The default budget still stops an expression that doubles with every alias.
    let doubled: Vec<String> = (1..=16).map(|n| format!("x{} + x{} AS x{n}", n - 1, n - 1)).collect();
    let err = db
        .query(&format!("SELECT a + 1 AS x0, {} FROM t WHERE x16 > 0", doubled.join(", ")))
        .unwrap_err()
        .to_string();
    assert!(err.contains("exceeded expression budget"), "{err}");
}

// ============================================================================
// 4. Cumulative set-operation budget & iterative SetOp evaluation
// ============================================================================

#[test]
fn nested_parenthesized_set_operations_budget_precedence_and_iterative_eval() {
    let dir = TempDirGuard::new("nested_setop");
    let db = open_uncached(dir.path());
    let db_for_thread = db.clone();

    // Build a shallowly parenthesized tree of `total_ops` UNION ALL operators (leaves = total_ops + 1).
    fn build_parenthesized_union_tree(total_ops: usize) -> String {
        let mut leaves: Vec<String> = (1..=(total_ops + 1))
            .map(|i| format!("SELECT {i} AS v"))
            .collect();
        while leaves.len() > 1 {
            let mut next = Vec::with_capacity(leaves.len().div_ceil(2));
            let mut it = leaves.into_iter();
            while let Some(a) = it.next() {
                if let Some(b) = it.next() {
                    next.push(format!("({a} UNION ALL {b})"));
                } else {
                    next.push(a);
                }
            }
            leaves = next;
        }
        leaves.pop().unwrap()
    }

    let handle = thread::Builder::new()
        .name("small-stack-setop".into())
        .stack_size(SMALL_STACK_BYTES)
        .spawn(move || {
            // Exactly 32 total set operations across nested parentheses succeeds iteratively.
            let sql_32 = build_parenthesized_union_tree(32);
            let res_32 = db_for_thread
                .query(&sql_32)
                .expect("32 nested set operations should succeed");
            assert_eq!(res_32.rows.len(), 33);

            // 33 total set operations split across shallow parenthesized subchains is refused.
            let sql_33 = build_parenthesized_union_tree(33);
            let res_33 = db_for_thread.query(&sql_33);
            assert!(
                res_33.is_err(),
                "33 nested set operations must exceed cumulative budget"
            );

            // CTE set operations count toward the same cumulative budget.
            let cte_over = format!(
                "WITH u AS ({}) SELECT * FROM u UNION ALL SELECT 999 AS v",
                build_parenthesized_union_tree(32)
            );
            assert!(
                db_for_thread.query(&cte_over).is_err(),
                "CTE + outer set operations totaling 33 must be refused"
            );

            // Mixed UNION / INTERSECT / EXCEPT with parentheses preserves exact set semantics.
            let mixed = db_for_thread
                .query(
                    "((SELECT 1 AS v UNION ALL SELECT 2 UNION ALL SELECT 3) \
                      EXCEPT (SELECT 2 AS v)) \
                     INTERSECT (SELECT 1 AS v UNION ALL SELECT 3 UNION ALL SELECT 4)",
                )
                .unwrap();
            let mut vals: Vec<i64> = mixed
                .rows
                .iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect();
            vals.sort_unstable();
            assert_eq!(vals, vec![1, 3]);

            // Prepared read statements follow the same budget & return exact results.
            db_for_thread
                .prepare_statement_as_role(
                    "p_setop",
                    "((SELECT 10 AS v UNION ALL SELECT 20) EXCEPT SELECT 20 AS v)",
                    None,
                )
                .unwrap();
            let prep = db_for_thread
                .execute_prepared_as_role("p_setop", &[], None)
                .unwrap();
            assert_eq!(prep.rows, vec![vec![JsonValue::Int(10)]]);

            // Healthy follow-up query on the same worker.
            let ok = db_for_thread.query("SELECT 7 AS v").unwrap();
            assert_eq!(ok.rows, vec![vec![JsonValue::Int(7)]]);
        })
        .expect("spawn small-stack setop thread");

    handle.join().expect("small-stack setop thread must not abort");
}

// ============================================================================
// 5. Preflight expression budget before derived-table merging
// ============================================================================

struct DerivedMergeBudgetResetGuard;
impl Drop for DerivedMergeBudgetResetGuard {
    fn drop(&mut self) {
        set_derived_merge_budget_for_test(
            DEFAULT_DERIVED_MERGE_MAX_EXPR_NODES,
            DEFAULT_DERIVED_MERGE_MAX_EXPR_BYTES,
        );
    }
}

#[test]
fn derived_table_merge_preflight_budget_falls_back_cleanly_with_exact_results() {
    let _lock = DERIVED_MERGE_BUDGET_LOCK.lock().unwrap();
    let _reset = DerivedMergeBudgetResetGuard;

    let dir = TempDirGuard::new("derived_merge");
    let db = open_uncached(dir.path());
    db.query("CREATE TABLE nums (id Int64, v Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO nums VALUES (1, 3), (2, 7), (3, 11)")
        .unwrap();

    let nested_sql = "SELECT id, y + y AS z FROM (\
        SELECT id, x + x + x AS y FROM (\
            SELECT id, v + v + v AS x FROM nums\
        )\
    ) ORDER BY id";

    // Unmerged control using LIMIT to prevent flattening.
    let control_sql = "SELECT id, y + y AS z FROM (\
        SELECT id, x + x + x AS y FROM (\
            SELECT id, v + v + v AS x FROM nums LIMIT 1000\
        ) LIMIT 1000\
    ) ORDER BY id";

    let expected = db.query(control_sql).unwrap();
    assert_eq!(
        expected.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(54)],
            vec![JsonValue::Int(2), JsonValue::Int(126)],
            vec![JsonValue::Int(3), JsonValue::Int(198)],
        ]
    );

    // Force a tiny derived-merge preflight budget so merging is skipped cleanly without
    // partial renames, producing exact results via normal subquery materialization.
    set_derived_merge_budget_for_test(12, 256);
    let skips_before = derived_merge_budget_skip_count();
    let actual = db.query(nested_sql).unwrap();
    let skips_after = derived_merge_budget_skip_count();
    assert!(
        skips_after > skips_before,
        "expected derived-merge preflight skip under tight budget"
    );
    assert_eq!(actual.rows, expected.rows);

    // Cancellation stops promptly.
    let cancel = Arc::new(AtomicBool::new(true));
    let cancelled = db.query_with_cancel(nested_sql, None, "dm-cancel", Some(cancel));
    assert!(cancelled.is_err());
}

// ============================================================================
// 6. Arrow disambiguation in higher-order array calls
// ============================================================================

#[test]
fn higher_order_array_calls_disambiguate_json_arrow_extraction_and_lambdas() {
    let dir = TempDirGuard::new("arrow_hof");
    let db = open_uncached(dir.path());

    let mut sp = Span {
        trace_id: trace_id_from_u64(1),
        span_id: span_id_from_u64(1),
        name: "hof_span".into(),
        start_ns: 1_750_000_000_000_000_000,
        end_ns: 1_750_000_000_001_000_000,
        ..Default::default()
    };
    sp.attributes.insert(
        "scores".into(),
        JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2), JsonValue::Int(3)]),
    );
    sp.attributes.insert(
        "flags".into(),
        JsonValue::Array(vec![JsonValue::Int(0), JsonValue::Int(1)]),
    );
    sp.attributes.insert(
        "tags".into(),
        JsonValue::Array(vec![
            JsonValue::String("alpha".into()),
            JsonValue::String("beta".into()),
        ]),
    );
    let mut nested = BTreeMap::new();
    nested.insert(
        "scores".into(),
        JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]),
    );
    sp.attributes.insert("nested".into(), JsonValue::Object(nested));
    db.ingest_span(sp).unwrap();

    let bare_sum = db
        .query("SELECT arraySum(attributes->'scores') FROM spans")
        .unwrap();
    let qual_sum = db
        .query("SELECT arraySum(spans.attributes->'scores') FROM spans")
        .unwrap();
    assert_eq!(bare_sum.rows, qual_sum.rows);
    let sum_num = bare_sum.rows[0][0]
        .as_f64()
        .or_else(|| bare_sum.rows[0][0].as_i64().map(|v| v as f64))
        .expect("numeric sum");
    assert!((sum_num - 6.0).abs() < 1e-9, "expected 6, got {sum_num}");

    let exists_flags = db
        .query("SELECT arrayExists(attributes->'flags') FROM spans")
        .unwrap();
    assert!(
        matches!(
            exists_flags.rows[0][0],
            JsonValue::Bool(true) | JsonValue::Int(1)
        ),
        "expected truthy arrayExists(attributes->'flags'), got {:?}",
        exists_flags.rows[0][0]
    );

    let exists_tags = db
        .query("SELECT arrayExists(x -> x = 'alpha', attributes->'tags') FROM spans")
        .unwrap();
    assert!(
        matches!(
            exists_tags.rows[0][0],
            JsonValue::Bool(true) | JsonValue::Int(1)
        ),
        "expected truthy arrayExists(x -> x = 'alpha', attributes->'tags'), got {:?}",
        exists_tags.rows[0][0]
    );

    let mapped = db
        .query("SELECT arrayMap(x -> x + 1, attributes->'scores') FROM spans")
        .unwrap();
    assert_eq!(
        mapped.rows,
        vec![vec![JsonValue::Array(vec![
            JsonValue::Int(2),
            JsonValue::Int(3),
            JsonValue::Int(4),
        ])]]
    );

    let nested_sum = db
        .query("SELECT arraySum(attributes->'nested'->'scores') FROM spans")
        .unwrap();
    let nested_num = nested_sum.rows[0][0]
        .as_f64()
        .or_else(|| nested_sum.rows[0][0].as_i64().map(|v| v as f64))
        .expect("numeric nested sum");
    assert!((nested_num - 30.0).abs() < 1e-9);

    // Genuine constant-return lambda remains parsed as a lambda.
    let const_lambda = db
        .query("SELECT arrayMap(x -> 1, [10, 20, 30])")
        .unwrap();
    assert_eq!(
        const_lambda.rows,
        vec![vec![JsonValue::Array(vec![
            JsonValue::Int(1),
            JsonValue::Int(1),
            JsonValue::Int(1),
        ])]]
    );
}

// ============================================================================
// 7. Single budgeted OR/AND pushdown hint extraction
// ============================================================================

#[test]
fn pushdown_hint_extraction_bounds_or_and_visits_and_preserves_soundness() {
    fn build_alt_tree(depth: usize) -> Expr {
        if depth == 0 {
            return Expr::Binary {
                left: Box::new(Expr::Column("output_text".into())),
                op: BinOp::Like,
                right: Box::new(Expr::Literal(Literal::Str("%needle%".into()))),
            };
        }
        let op = if depth.is_multiple_of(2) {
            BinOp::Or
        } else {
            BinOp::And
        };
        Expr::Binary {
            left: Box::new(build_alt_tree(depth - 1)),
            op,
            right: Box::new(build_alt_tree(depth - 1)),
        }
    }

    // Even for deep alternating OR/AND trees, visits stay strictly within budget.
    let budget = 48usize;
    for depth in [4, 8, 12] {
        let tree = build_alt_tree(depth);
        let mut hints = PushdownHints::default();
        let visits = extract_pushdown_hints_with_budget(&tree, &mut hints, budget);
        assert!(
            visits <= budget + 1,
            "depth {depth}: visits {visits} exceeded budget {budget}"
        );
    }

    // Top-level safe AND hint (`model = 'model-a'`) is preserved even when a sibling OR group
    // exhausts its visit budget, and query results match unpruned truth including a branch
    // without a common text needle.
    let dir = TempDirGuard::new("or_and_hints");
    let db = open_uncached(dir.path());
    let spans = vec![
        Span {
            trace_id: trace_id_from_u64(1),
            span_id: span_id_from_u64(1),
            name: "s1".into(),
            model: "model-a".into(),
            output_text: "alpha needle text".into(),
            start_ns: 1_750_000_000_000_000_001,
            end_ns: 1_750_000_000_000_001_000,
            ..Default::default()
        },
        Span {
            trace_id: trace_id_from_u64(2),
            span_id: span_id_from_u64(2),
            name: "s2".into(),
            model: "model-a".into(),
            output_text: "completely different branch".into(),
            start_ns: 1_750_000_000_000_000_002,
            end_ns: 1_750_000_000_000_002_000,
            ..Default::default()
        },
        Span {
            trace_id: trace_id_from_u64(3),
            span_id: span_id_from_u64(3),
            name: "s3".into(),
            model: "other-model".into(),
            output_text: "alpha needle text".into(),
            start_ns: 1_750_000_000_000_000_003,
            end_ns: 1_750_000_000_000_003_000,
            ..Default::default()
        },
    ];
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let res = db
        .query(
            "SELECT name FROM spans \
             WHERE model = 'model-a' \
               AND ((output_text LIKE '%needle%' AND name = 's1') OR output_text LIKE '%different%') \
             ORDER BY name",
        )
        .unwrap();
    assert_eq!(
        res.rows,
        vec![
            vec![JsonValue::String("s1".into())],
            vec![JsonValue::String("s2".into())],
        ]
    );
}

// ============================================================================
// 8. Memoized live-view dependency validation & schema walks
// ============================================================================

#[test]
fn live_view_diamond_dag_memoizes_parses_and_enforces_cycles_and_depth_limit() {
    let dir = TempDirGuard::new("live_view_dag");
    let db = open_uncached(dir.path());

    db.query("CREATE TABLE lv_base (id Int64, v Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO lv_base VALUES (1, 10)").unwrap();

    // 5-level diamond DAG (depth 5 <= 8) with 2^4 = 16 paths through only 5 unique views.
    db.query("CREATE VIEW lv0 AS SELECT id, v FROM lv_base").unwrap();
    db.query("CREATE VIEW lv1 AS SELECT a.id AS id, a.v + b.v AS v FROM lv0 a JOIN lv0 b ON a.id = b.id")
        .unwrap();
    db.query("CREATE VIEW lv2 AS SELECT a.id AS id, a.v + b.v AS v FROM lv1 a JOIN lv1 b ON a.id = b.id")
        .unwrap();
    db.query("CREATE VIEW lv3 AS SELECT a.id AS id, a.v + b.v AS v FROM lv2 a JOIN lv2 b ON a.id = b.id")
        .unwrap();
    db.query("CREATE VIEW lv4 AS SELECT a.id AS id, a.v + b.v AS v FROM lv3 a JOIN lv3 b ON a.id = b.id")
        .unwrap();

    let parses_before = live_view_dependency_parse_count();
    let res = db.query("SELECT id, v FROM lv4").unwrap();
    let parses_delta = live_view_dependency_parse_count().saturating_sub(parses_before);
    assert_eq!(res.rows, vec![vec![JsonValue::Int(1), JsonValue::Int(160)]]);
    assert!(
        parses_delta <= 10,
        "memoized diamond dependency validation should parse each unique view once, got {parses_delta}"
    );

    // CTE shadowing a live view name works cleanly without triggering false cycles.
    let cte = db
        .query("WITH lv1 AS (SELECT 99 AS id, 777 AS v) SELECT id, v FROM lv1")
        .unwrap();
    assert_eq!(cte.rows, vec![vec![JsonValue::Int(99), JsonValue::Int(777)]]);

    // Depth-8 limit: a 9-hop chain (`c0 -> c1 -> ... -> c9`) must be rejected on read.
    db.query("CREATE VIEW c0 AS SELECT id, v FROM lv_base").unwrap();
    for i in 1..=9 {
        let prev = i - 1;
        db.query(&format!("CREATE VIEW c{i} AS SELECT id, v FROM c{prev}"))
            .unwrap();
    }
    assert!(
        db.query("SELECT id, v FROM c9").is_err(),
        "9-hop live-view chain must fail depth-8 validation"
    );

    // True cycle between live views must be rejected (either at DDL or on read).
    db.query("CREATE TABLE cyc_seed (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE VIEW cyc_a AS SELECT id FROM cyc_seed").unwrap();
    db.query("CREATE VIEW cyc_b AS SELECT id FROM cyc_a").unwrap();
    let replace_res = db.query("CREATE OR REPLACE VIEW cyc_a AS SELECT id FROM cyc_b");
    if replace_res.is_ok() {
        assert!(
            db.query("SELECT id FROM cyc_a").is_err(),
            "cyclic live views must be rejected on read"
        );
    }

    // Independent query after errors succeeds.
    assert_eq!(
        db.query("SELECT v FROM lv0").unwrap().rows,
        vec![vec![JsonValue::Int(10)]]
    );
}

// ============================================================================
// 9. Bounded snapshot view metadata recursion
// ============================================================================

#[test]
fn snapshot_view_self_and_mutual_metadata_recursion_is_bounded() {
    let dir = TempDirGuard::new("snap_mv_rec");

    // Initialize storage and create a normal control table, then close DB cleanly.
    {
        let db = open_uncached(dir.path());
        db.query("CREATE TABLE good_ctrl (id Int64, label String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO good_ctrl VALUES (42, 'healthy')")
            .unwrap();
        db.flush().unwrap();
    }

    // Seed pre-existing self-referential and mutually-referencing snapshot MV definitions
    // directly into `eval_lsm`.
    {
        let mut lsm = EvalLsmStore::open(dir.path().join("eval_lsm"), 4 * 1024 * 1024).unwrap();
        let make_mv = |name: &str, sql: &str| MaterializedView {
            name: name.to_string(),
            query_sql: sql.to_string(),
            columns: vec!["id".to_string()],
            rows: vec![vec![JsonValue::Int(7)]],
            created_ns: 1,
            last_refreshed_ns: 1,
            owner_role: None,
        };
        lsm.put_materialized_view(&make_mv("mv_self", "SELECT * FROM mv_self"))
            .unwrap();
        lsm.put_materialized_view(&make_mv("mv_mut_a", "SELECT * FROM mv_mut_b"))
            .unwrap();
        lsm.put_materialized_view(&make_mv("mv_mut_b", "SELECT * FROM mv_mut_a"))
            .unwrap();
        lsm.flush().unwrap();
    }

    let db = open_uncached(dir.path());
    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let tcp_addr = tcp_srv.addr();
    let db_for_thread = db.clone();

    let handle = thread::Builder::new()
        .name("small-stack-snap-mv".into())
        .stack_size(SMALL_STACK_BYTES)
        .spawn(move || {
            // Reading and describing self- and mutually-referencing snapshot MVs must terminate
            // cleanly without overflowing a small stack.
            for sql in [
                "SELECT * FROM mv_self",
                "SELECT * FROM mv_mut_a",
                "DESCRIBE TABLE mv_self",
                "DESCRIBE TABLE mv_mut_a",
            ] {
                let _ = db_for_thread.query(sql);
                let _ = native_tcp_query(tcp_addr, sql);
            }

            // Unrelated table metadata and wire types remain completely intact.
            let ctrl = native_tcp_query(tcp_addr, "SELECT id, label FROM good_ctrl")
                .expect("unrelated control table must succeed over Native TCP");
            assert_eq!(ctrl.columns[0].1, "Int64");
            assert_eq!(ctrl.columns[1].1, "String");
            assert_eq!(
                ctrl.rows,
                vec![vec![NativeVal::Int(42), NativeVal::Str("healthy".into())]]
            );
        })
        .expect("spawn small-stack thread");

    handle.join().expect("snapshot MV metadata walk must not overflow stack");
}

// ============================================================================
// 10. Bounded greedy join planning & off-lock optimization
// ============================================================================

#[test]
fn greedy_join_planning_bounds_work_falls_back_on_cap_and_optimizes_off_lock() {
    fn make_chain(n: usize) -> (Vec<TableStats>, Vec<JoinEdge>) {
        let tables: Vec<TableStats> = (0..n)
            .map(|i| {
                let mut ndv = HashMap::new();
                ndv.insert("k".to_string(), 100 + i as u64 * 10);
                TableStats {
                    name: format!("t{i}"),
                    row_count: 1_000 + (i as u64) * 500,
                    avg_row_bytes: 64,
                    column_ndv: ndv,
                    selectivity: 0.5,
                }
            })
            .collect();
        let edges: Vec<JoinEdge> = (0..n.saturating_sub(1))
            .map(|i| JoinEdge {
                left_rel: i,
                right_rel: i + 1,
                left_col: "k".to_string(),
                right_col: "k".to_string(),
                join_type: CboJoinType::Inner,
            })
            .collect();
        (tables, edges)
    }

    // 12/13 transition and 15-way graph produce valid plans with bounded greedy evaluations.
    for n in [12usize, 13, 15] {
        let (tables, edges) = make_chain(n);
        let out = CostBasedJoinOptimizer::optimize_with_options(
            &tables,
            &edges,
            &CboOptimizeOptions::default(),
        );
        assert!(!out.stats.cancelled);
        assert!(!out.stats.fell_back_to_written_order);
        if n >= 13 {
            assert!(
                out.stats.greedy_pair_evals <= n * n,
                "n={n}: expected cached adjacency evals <= {}, got {}",
                n * n,
                out.stats.greedy_pair_evals
            );
        }
    }

    // Over-cap relation budget falls back deterministically to written order.
    let (tables15, edges15) = make_chain(15);
    let written = build_written_order_plan(&tables15, &edges15);
    let capped = CostBasedJoinOptimizer::optimize_with_options(
        &tables15,
        &edges15,
        &CboOptimizeOptions {
            max_relations: 8,
            ..CboOptimizeOptions::default()
        },
    );
    assert!(capped.stats.fell_back_to_written_order);
    assert_eq!(format!("{:?}", capped.plan), format!("{:?}", written));

    // Low greedy evaluation cap also falls back cleanly.
    let eval_capped = CostBasedJoinOptimizer::optimize_with_options(
        &tables15,
        &edges15,
        &CboOptimizeOptions {
            max_greedy_evals: 2,
            ..CboOptimizeOptions::default()
        },
    );
    assert!(eval_capped.stats.fell_back_to_written_order);

    // Cancellation flag triggers immediate fallback.
    let cancel_fn = || true;
    let cancelled = CostBasedJoinOptimizer::optimize_with_options(
        &tables15,
        &edges15,
        &CboOptimizeOptions {
            check_cancel: Some(&cancel_fn),
            ..CboOptimizeOptions::default()
        },
    );
    assert!(cancelled.stats.cancelled);
    assert!(cancelled.stats.fell_back_to_written_order);

    // End-to-end 14-way join + EXPLAIN executes cleanly while a concurrent writer makes progress.
    let dir = TempDirGuard::new("cbo_offlock");
    let db = open_uncached(dir.path());
    for i in 0..14 {
        db.query(&format!(
            "CREATE TABLE j{i} (k Int64, v{i} Int64) ENGINE = MergeTree ORDER BY k"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO j{i} VALUES (1, {i})"))
            .unwrap();
    }
    db.query("CREATE TABLE writer_t (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    let mut join_sql = String::from("SELECT j0.k, j13.v13 FROM j0");
    for i in 1..14 {
        join_sql.push_str(&format!(" INNER JOIN j{i} ON j{}.k = j{i}.k", i - 1));
    }

    let db_w = db.clone();
    let writer = thread::spawn(move || {
        for i in 1..=20 {
            db_w.query(&format!("INSERT INTO writer_t VALUES ({i})"))
                .unwrap();
        }
    });
    let res = db.query(&join_sql).unwrap();
    let explain = db.query(&format!("EXPLAIN {join_sql}")).unwrap();
    writer.join().unwrap();

    assert_eq!(res.rows, vec![vec![JsonValue::Int(1), JsonValue::Int(13)]]);
    assert!(!explain.rows.is_empty());
}

type PlanRow = BTreeMap<String, Option<i64>>;

/// Reference interpreter for a [`JoinPlanNode`]: the probe side is the preserved side of
/// `Left`/`Semi`/`Anti` joins and unmatched build columns are NULL-extended.
fn eval_join_plan(node: &JoinPlanNode, rels: &[Vec<PlanRow>]) -> (Vec<String>, Vec<PlanRow>) {
    let (build, probe, join_keys, join_type) = match node {
        JoinPlanNode::Scan { rel_idx, .. } => {
            let rows = rels[*rel_idx].clone();
            return (rows[0].keys().cloned().collect(), rows);
        }
        JoinPlanNode::HashJoin {
            build,
            probe,
            join_keys,
            join_type,
            ..
        } => (build, probe, join_keys, *join_type),
    };
    let (build_cols, build_rows) = eval_join_plan(build, rels);
    let (probe_cols, probe_rows) = eval_join_plan(probe, rels);
    let mut out = Vec::new();
    for p in &probe_rows {
        let matches: Vec<&PlanRow> = build_rows
            .iter()
            .filter(|b| {
                join_keys
                    .iter()
                    .all(|(bk, pk)| b[bk].is_some() && b[bk] == p[pk])
            })
            .collect();
        match join_type {
            CboJoinType::Semi if !matches.is_empty() => out.push(p.clone()),
            CboJoinType::Anti if matches.is_empty() => out.push(p.clone()),
            CboJoinType::Semi | CboJoinType::Anti => {}
            CboJoinType::Inner | CboJoinType::Left => {
                for b in &matches {
                    let mut row = p.clone();
                    row.extend(b.iter().map(|(k, v)| (k.clone(), *v)));
                    out.push(row);
                }
                if matches.is_empty() && join_type == CboJoinType::Left {
                    let mut row = p.clone();
                    row.extend(build_cols.iter().map(|c| (c.clone(), None)));
                    out.push(row);
                }
            }
        }
    }
    let mut cols = probe_cols;
    if matches!(join_type, CboJoinType::Inner | CboJoinType::Left) {
        cols.extend(build_cols);
    }
    (cols, out)
}

fn rel(cols: [&str; 2], rows: &[[i64; 2]]) -> Vec<PlanRow> {
    rows.iter()
        .map(|r| {
            cols.iter()
                .zip(r)
                .map(|(c, v)| (c.to_string(), Some(*v)))
                .collect()
        })
        .collect()
}

fn edge(l: usize, r: usize, lc: &str, rc: &str, join_type: CboJoinType) -> JoinEdge {
    JoinEdge {
        left_rel: l,
        right_rel: r,
        left_col: lc.to_string(),
        right_col: rc.to_string(),
        join_type,
    }
}

/// Relations `t0 (a_id, a_v)`, `t1 (b_id, b_v)`, and `t2 (c_id, c_v)` as tables, reference rows,
/// and planner statistics. Every relation has rows without a partner, and `t2` also fans out on
/// `a_id = 1`.
fn outer_join_fixture(tag: &str) -> (TempDirGuard, TrajectDb, [Vec<PlanRow>; 3], Vec<TableStats>) {
    let t0 = [[1i64, 10], [2, 20], [3, 30]];
    let t1 = [[1i64, 100], [2, 200], [7, 700], [8, 800]];
    let t2 = [[1i64, 1000], [1, 1001], [3, 3000], [9, 9000], [9, 9001]];
    let rels = [
        rel(["a_id", "a_v"], &t0),
        rel(["b_id", "b_v"], &t1),
        rel(["c_id", "c_v"], &t2),
    ];
    let tables: Vec<TableStats> = rels
        .iter()
        .enumerate()
        .map(|(i, rows)| TableStats {
            name: format!("t{i}"),
            row_count: rows.len() as u64,
            avg_row_bytes: 16,
            column_ndv: HashMap::new(),
            selectivity: 1.0,
        })
        .collect();

    let dir = TempDirGuard::new(tag);
    let db = open_uncached(dir.path());
    for (name, cols, rows) in [
        ("t0", ["a_id", "a_v"], &t0[..]),
        ("t1", ["b_id", "b_v"], &t1[..]),
        ("t2", ["c_id", "c_v"], &t2[..]),
    ] {
        db.query(&format!(
            "CREATE TABLE {name} ({} Int64, {} Int64) ENGINE = MergeTree ORDER BY {}",
            cols[0], cols[1], cols[0]
        ))
        .unwrap();
        for r in rows {
            db.query(&format!("INSERT INTO {name} VALUES ({}, {})", r[0], r[1]))
                .unwrap();
        }
    }
    (dir, db, rels, tables)
}

/// Rows of an integer query in the order it returns them.
fn nullable_ints(db: &TrajectDb, sql: &str) -> Vec<Vec<Option<i64>>> {
    db.query(sql)
        .unwrap_or_else(|e| panic!("{e}: {sql}"))
        .rows
        .iter()
        .map(|r| {
            r.iter()
                .map(|v| match v {
                    JsonValue::Null => None,
                    JsonValue::Int(i) => Some(*i),
                    other => panic!("unexpected value {other:?} from {sql}"),
                })
                .collect()
        })
        .collect()
}

#[test]
fn capped_or_cancelled_join_planning_keeps_outer_join_rows_and_nulls() {
    let (_dir, db, rels, tables) = outer_join_fixture("cbo_outer_fallback");
    let sql_rows = |sql: &str| -> Vec<Vec<Option<i64>>> {
        let mut rows = nullable_ints(&db, sql);
        rows.sort();
        rows
    };

    let cancel_fn = || true;
    let limits = [
        (
            "relation cap",
            CboOptimizeOptions {
                max_relations: 2,
                ..CboOptimizeOptions::default()
            },
        ),
        (
            "edge cap",
            CboOptimizeOptions {
                max_edges: 0,
                ..CboOptimizeOptions::default()
            },
        ),
        (
            "cancel",
            CboOptimizeOptions {
                check_cancel: Some(&cancel_fn),
                ..CboOptimizeOptions::default()
            },
        ),
    ];
    let fallback = |edges: &[JoinEdge], opts: &CboOptimizeOptions<'_>| -> Option<JoinPlanNode> {
        let out = CostBasedJoinOptimizer::optimize_with_options(&tables, edges, opts);
        assert!(out.stats.fell_back_to_written_order, "{edges:?}");
        out.plan
    };

    // Join lists that written order represents: the capped plan returns what the SQL returns.
    // Semi and anti joins keep only the left columns.
    use CboJoinType::{Anti, Inner, Left, Semi};
    let all = "t0.a_id, t0.a_v, t1.b_id, t1.b_v, t2.c_id, t2.c_v";
    let left = "t0.a_id, t0.a_v, t1.b_id, t1.b_v";
    let represented: Vec<(&str, &str, Vec<JoinEdge>)> = vec![
        (
            all,
            "LEFT JOIN t1 AS t1 ON t0.a_id = t1.b_id CROSS JOIN t2 AS t2",
            vec![edge(0, 1, "a_id", "b_id", Left)],
        ),
        (
            all,
            "CROSS JOIN t1 AS t1 LEFT JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![edge(0, 2, "a_id", "c_id", Left)],
        ),
        (
            all,
            "INNER JOIN t1 AS t1 ON t0.a_id = t1.b_id LEFT JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Inner),
                edge(0, 2, "a_id", "c_id", Left),
            ],
        ),
        (
            all,
            "LEFT JOIN t1 AS t1 ON t0.a_id = t1.b_id LEFT JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Left),
                edge(0, 2, "a_id", "c_id", Left),
            ],
        ),
        // The last key reads the NULL-extended side of the accumulated relations.
        (
            all,
            "LEFT JOIN t1 AS t1 ON t0.a_id = t1.b_id \
             LEFT JOIN t2 AS t2 ON t0.a_id = t2.c_id AND t1.b_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Left),
                edge(0, 2, "a_id", "c_id", Left),
                edge(1, 2, "b_id", "c_id", Left),
            ],
        ),
        (
            all,
            "LEFT JOIN t1 AS t1 ON t0.a_id = t1.b_id INNER JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Left),
                edge(0, 2, "a_id", "c_id", Inner),
            ],
        ),
        (
            left,
            "INNER JOIN t1 AS t1 ON t0.a_id = t1.b_id LEFT SEMI JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Inner),
                edge(0, 2, "a_id", "c_id", Semi),
            ],
        ),
        (
            left,
            "LEFT JOIN t1 AS t1 ON t0.a_id = t1.b_id LEFT ANTI JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Left),
                edge(0, 2, "a_id", "c_id", Anti),
            ],
        ),
    ];
    for (cols, joins, edges) in &represented {
        let expected = sql_rows(&format!("SELECT {cols} FROM t0 AS t0 {joins}"));
        for (limit, opts) in &limits {
            let plan = fallback(edges, opts)
                .unwrap_or_else(|| panic!("{limit}: no written-order plan for {joins}"));
            let (_, rows) = eval_join_plan(&plan, &rels);
            let mut planned: Vec<Vec<Option<i64>>> =
                rows.into_iter().map(|r| r.into_values().collect()).collect();
            planned.sort();
            assert_eq!(planned, expected, "{limit}: {joins}\n{}", plan.format_explain());
        }
    }

    // Edges carry no nesting, so other graphs get no plan rather than a wrongly nested one.
    let unrepresented: Vec<(&str, Vec<JoinEdge>)> = vec![
        // `(t0 JOIN t1) RIGHT JOIN t2`, not `(t1 x t2) LEFT JOIN t0`.
        (
            "right join over inner",
            vec![
                edge(0, 1, "a_id", "b_id", Inner),
                edge(2, 0, "c_id", "a_id", Left),
            ],
        ),
        (
            "right join over cross",
            vec![edge(2, 0, "c_id", "a_id", Left)],
        ),
        (
            "right semi join",
            vec![edge(2, 0, "c_id", "a_id", Semi)],
        ),
        // A full join preserves both sides.
        (
            "both sides preserved",
            vec![
                edge(0, 2, "a_id", "c_id", Left),
                edge(2, 0, "c_id", "a_id", Left),
            ],
        ),
        // `t0 LEFT JOIN (t1 JOIN t2)`
        (
            "nested right side",
            vec![
                edge(0, 2, "a_id", "c_id", Left),
                edge(1, 2, "b_id", "c_id", Inner),
            ],
        ),
        (
            "left and anti in one join",
            vec![
                edge(0, 2, "a_id", "c_id", Left),
                edge(1, 2, "b_id", "c_id", Anti),
            ],
        ),
        ("unknown relation", vec![edge(0, 3, "a_id", "x", Inner)]),
        ("self join key", vec![edge(1, 1, "b_id", "b_v", Inner)]),
    ];
    for (graph, edges) in &unrepresented {
        assert!(build_written_order_plan(&tables, edges).is_none(), "{graph}");
        for (limit, opts) in &limits {
            assert!(fallback(edges, opts).is_none(), "{graph} / {limit}");
        }
    }

    // Statements over the relation cap execute their joins as written, RIGHT and FULL included.
    // Padding with single-row cross joins crosses the cap without changing any row.
    db.query("CREATE TABLE one (o_id Int64) ENGINE = MergeTree ORDER BY o_id")
        .unwrap();
    db.query("INSERT INTO one VALUES (1)").unwrap();
    let padding: String = (0..DEFAULT_MAX_CBO_RELATIONS)
        .map(|i| format!(" CROSS JOIN one AS p{i}"))
        .collect();
    // `t0 JOIN t1` is (1, 100) and (2, 200); `t2` matches only `a_id = 1`, twice.
    let both = [
        [Some(1), Some(100), Some(1000)],
        [Some(1), Some(100), Some(1001)],
    ];
    let left_only = [Some(2), Some(200), None];
    let right_only = [3000, 9000, 9001].map(|v| [None, None, Some(v)]);
    let rows_of = |parts: &[&[[Option<i64>; 3]]]| {
        let mut rows: Vec<Vec<Option<i64>>> =
            parts.concat().iter().map(|r| r.to_vec()).collect();
        rows.sort();
        rows
    };
    let outer_cases = [
        ("LEFT", "", "", rows_of(&[&both, &[left_only]])),
        ("RIGHT", "", "", rows_of(&[&both, &right_only])),
        ("FULL", "", "", rows_of(&[&both, &[left_only], &right_only])),
        // A filter on the accumulated side sees the NULL-extended rows.
        ("LEFT", "", "t1.b_v = 200", rows_of(&[&[left_only]])),
        ("RIGHT", "", "t1.b_v IS NULL", rows_of(&[&right_only])),
        ("FULL", "", "t1.b_v IS NULL", rows_of(&[&right_only])),
        ("FULL", "", "t0.a_id >= 1", rows_of(&[&both, &[left_only]])),
        // The same filter in `ON` decides matching only.
        (
            "LEFT",
            " AND t1.b_v = 200",
            "",
            rows_of(&[&[[Some(1), Some(100), None], left_only]]),
        ),
        (
            "FULL",
            " AND t1.b_v = 200",
            "",
            rows_of(&[
                &[[Some(1), Some(100), None], left_only],
                &[1000, 1001].map(|v| [None, None, Some(v)]),
                &right_only,
            ]),
        ),
    ];
    for (kind, on, filter, expected) in outer_cases {
        let from = format!(
            "SELECT t0.a_id, t1.b_v, t2.c_v FROM t0 AS t0 \
             INNER JOIN t1 AS t1 ON t0.a_id = t1.b_id \
             {kind} JOIN t2 AS t2 ON t0.a_id = t2.c_id{on}"
        );
        let filter = match filter {
            "" => String::new(),
            f => format!(" WHERE {f}"),
        };
        for padding in ["", padding.as_str()] {
            let sql = format!("{from}{padding}{filter}");
            assert_eq!(sql_rows(&sql), expected, "{sql}");
            // A cancelled statement returns an error, never rows of a fallback plan.
            let cancelled = db.query_with_cancel(&sql, None, "", Some(Arc::new(AtomicBool::new(true))));
            assert!(
                matches!(cancelled, Err(DbError::QueryCancelled(_))),
                "{sql}: {cancelled:?}"
            );
        }
    }
}

/// The unlimited planner returns the rows of the parsed SQL for a flat join list, and no plan for
/// a graph whose nesting its edges cannot carry. The SQL then runs as parsed, also where the
/// statement is not a direct read.
#[test]
fn unlimited_join_planning_matches_parsed_sql_or_returns_no_plan() {
    use CboJoinType::{Anti, Inner, Left, Semi};
    let (_dir, db, rels, tables) = outer_join_fixture("cbo_unlimited");
    type Rows = Vec<Vec<Option<i64>>>;
    let first = |rows: &Rows, k: usize| -> Rows { rows.iter().take(k).cloned().collect() };

    // Flat lists: join, edges, and rows in output order.
    let ids = [Some(1), Some(10), Some(1), Some(100), Some(1)];
    let fan = |v: i64| [&ids[..], &[Some(v)]].concat();
    let t2_unmatched = vec![Some(2), Some(20), Some(2), Some(200), None, None];
    let t1_unmatched = vec![Some(3), Some(30), None, None, Some(3), Some(3000)];
    let flat: Vec<(&str, Vec<JoinEdge>, Rows)> = vec![
        (
            "INNER JOIN t1 AS t1 ON t0.a_id = t1.b_id LEFT JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Inner),
                edge(0, 2, "a_id", "c_id", Left),
            ],
            vec![fan(1000), fan(1001), t2_unmatched.clone()],
        ),
        (
            "LEFT JOIN t1 AS t1 ON t0.a_id = t1.b_id INNER JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Left),
                edge(0, 2, "a_id", "c_id", Inner),
            ],
            vec![fan(1000), fan(1001), t1_unmatched.clone()],
        ),
        (
            "LEFT JOIN t1 AS t1 ON t0.a_id = t1.b_id \
             INNER JOIN t2 AS t2 ON t0.a_id = t2.c_id AND t1.b_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Left),
                edge(0, 2, "a_id", "c_id", Inner),
                edge(1, 2, "b_id", "c_id", Inner),
            ],
            vec![fan(1000), fan(1001)],
        ),
        (
            "LEFT JOIN t1 AS t1 ON t0.a_id = t1.b_id LEFT JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                edge(0, 1, "a_id", "b_id", Left),
                edge(0, 2, "a_id", "c_id", Left),
            ],
            vec![fan(1000), fan(1001), t2_unmatched, t1_unmatched],
        ),
    ];
    for (joins, edges, expected) in &flat {
        let plan = CostBasedJoinOptimizer::optimize(&tables, edges)
            .unwrap_or_else(|| panic!("no plan for {joins}"));
        let planned: Rows = eval_join_plan(&plan, &rels)
            .1
            .into_iter()
            .map(|r| r.into_values().collect())
            .collect();
        assert_eq!(&planned, expected, "{joins}\n{}", plan.format_explain());
        let sql = format!(
            "SELECT t0.a_id, t0.a_v, t1.b_id, t1.b_v, t2.c_id, t2.c_v FROM t0 AS t0 {joins}"
        );
        for k in 1..=expected.len() + 1 {
            let got = nullable_ints(&db, &format!("{sql} LIMIT {k}"));
            assert_eq!(got, first(expected, k), "{joins} LIMIT {k}");
        }
    }

    // Nested and right joins: edges, the SQL they come from, and its rows in output order. The
    // second column is `t0.a_v`.
    let four: Vec<TableStats> = tables.iter().chain([&tables[0]]).cloned().collect();
    let no_partner = |a_id: i64, width: usize| -> Vec<Option<i64>> {
        let mut row = vec![Some(a_id), Some(a_id * 10)];
        row.resize(width, None);
        row
    };
    let right_only = |c_id: i64, c_v: i64| vec![None, None, None, None, Some(c_id), Some(c_v)];
    let nested: Vec<(&[TableStats], Vec<JoinEdge>, &str, Rows)> = vec![
        // `t0 LEFT JOIN (t1 JOIN t2)`, not `(t0 x t1) LEFT JOIN t2`.
        (
            &tables,
            vec![
                edge(0, 2, "a_id", "c_id", Left),
                edge(1, 2, "b_id", "c_id", Inner),
            ],
            "SELECT t0.a_id AS x0, t0.a_v AS x1, s.b_id AS x2, s.b_v AS x3, s.c_id AS x4, \
             s.c_v AS x5 FROM t0 AS t0 LEFT JOIN \
             (SELECT t1.b_id AS b_id, t1.b_v AS b_v, t2.c_id AS c_id, t2.c_v AS c_v \
             FROM t1 AS t1 INNER JOIN t2 AS t2 ON t1.b_id = t2.c_id) AS s ON t0.a_id = s.c_id",
            vec![fan(1000), fan(1001), no_partner(2, 6), no_partner(3, 6)],
        ),
        // `t0 JOIN (t1 LEFT JOIN t2)`
        (
            &tables,
            vec![
                edge(0, 2, "a_id", "c_id", Inner),
                edge(1, 2, "b_id", "c_id", Left),
            ],
            "SELECT t0.a_id AS x0, t0.a_v AS x1, s.b_id AS x2, s.b_v AS x3, s.c_id AS x4, \
             s.c_v AS x5 FROM t0 AS t0 INNER JOIN \
             (SELECT t1.b_id AS b_id, t1.b_v AS b_v, t2.c_id AS c_id, t2.c_v AS c_v \
             FROM t1 AS t1 LEFT JOIN t2 AS t2 ON t1.b_id = t2.c_id) AS s ON t0.a_id = s.c_id",
            vec![fan(1000), fan(1001)],
        ),
        // `t0 LEFT JOIN (t1 JOIN t2 JOIN t3)`, where `t0` and `t1` both join `t3`.
        (
            &four,
            vec![
                edge(1, 2, "b_id", "c_id", Inner),
                edge(1, 3, "b_id", "d_id", Inner),
                edge(0, 3, "a_id", "d_id", Left),
            ],
            "SELECT t0.a_id AS x0, t0.a_v AS x1, s.b_v AS x2, s.c_v AS x3, s.d_v AS x4 \
             FROM t0 AS t0 LEFT JOIN \
             (SELECT t1.b_v AS b_v, t2.c_v AS c_v, t3.a_id AS d_id, t3.a_v AS d_v \
             FROM t1 AS t1 INNER JOIN t2 AS t2 ON t1.b_id = t2.c_id \
             INNER JOIN t0 AS t3 ON t1.b_id = t3.a_id) AS s ON t0.a_id = s.d_id",
            vec![
                vec![Some(1), Some(10), Some(100), Some(1000), Some(10)],
                vec![Some(1), Some(10), Some(100), Some(1001), Some(10)],
                no_partner(2, 5),
                no_partner(3, 5),
            ],
        ),
        // `(t0 JOIN t1) RIGHT JOIN t2`
        (
            &tables,
            vec![
                edge(0, 1, "a_id", "b_id", Inner),
                edge(2, 0, "c_id", "a_id", Left),
            ],
            "SELECT t0.a_id AS x0, t0.a_v AS x1, t1.b_id AS x2, t1.b_v AS x3, t2.c_id AS x4, \
             t2.c_v AS x5 FROM t0 AS t0 INNER JOIN t1 AS t1 ON t0.a_id = t1.b_id \
             RIGHT JOIN t2 AS t2 ON t0.a_id = t2.c_id",
            vec![
                fan(1000),
                fan(1001),
                right_only(3, 3000),
                right_only(9, 9000),
                right_only(9, 9001),
            ],
        ),
    ];
    for (n, (tables, edges, sql, expected)) in nested.iter().enumerate() {
        let reversed: Vec<JoinEdge> = edges.iter().rev().cloned().collect();
        for edges in [edges, &reversed] {
            let plan = CostBasedJoinOptimizer::optimize(tables, edges);
            assert!(plan.is_none(), "{sql}\n{}", plan.unwrap().format_explain());
        }
        assert_eq!(&nullable_ints(&db, sql), expected, "{sql}");
        for k in 1..=expected.len() + 1 {
            let limited = format!("{sql} LIMIT {k}");
            assert_eq!(nullable_ints(&db, &limited), first(expected, k), "{limited}");

            // The same statement as a stored view and as the subquery of a `DELETE`.
            db.query(&format!("CREATE VIEW nested_{n}_{k} AS {limited}")).unwrap();
            let view = nullable_ints(&db, &format!("SELECT * FROM nested_{n}_{k}"));
            assert_eq!(view, first(expected, k), "view of {limited}");
            let kept = format!("kept_{n}_{k}");
            db.query(&format!(
                "CREATE TABLE {kept} (p Int64) ENGINE = MergeTree ORDER BY p"
            ))
            .unwrap();
            db.query(&format!("INSERT INTO {kept} VALUES (10), (20), (30)"))
                .unwrap();
            db.query(&format!(
                "DELETE FROM {kept} WHERE p IN (SELECT q.x1 FROM ({limited}) AS q)"
            ))
            .unwrap();
            let deleted: Vec<Option<i64>> = first(expected, k).iter().map(|r| r[1]).collect();
            let want: Rows = [10, 20, 30]
                .into_iter()
                .filter(|p| !deleted.contains(&Some(*p)))
                .map(|p| vec![Some(p)])
                .collect();
            let got = nullable_ints(&db, &format!("SELECT p FROM {kept} ORDER BY p"));
            assert_eq!(got, want, "DELETE by {limited}");
        }
    }

    // More graphs without a flat list.
    let rejected: Vec<(&str, Vec<JoinEdge>)> = vec![
        (
            "inner and left keys in one join after an inner join",
            vec![
                edge(0, 1, "a_id", "b_id", Inner),
                edge(0, 2, "a_id", "c_id", Left),
                edge(1, 2, "b_id", "c_id", Inner),
            ],
        ),
        (
            "left and anti in one join",
            vec![
                edge(0, 2, "a_id", "c_id", Left),
                edge(1, 2, "b_id", "c_id", Anti),
            ],
        ),
        (
            "left and semi in one join",
            vec![
                edge(0, 2, "a_id", "c_id", Left),
                edge(1, 2, "b_id", "c_id", Semi),
            ],
        ),
        (
            "both sides preserved",
            vec![
                edge(0, 2, "a_id", "c_id", Left),
                edge(2, 0, "c_id", "a_id", Left),
            ],
        ),
        ("right anti join", vec![edge(2, 0, "c_id", "a_id", Anti)]),
        ("unknown relation", vec![edge(0, 3, "a_id", "x", Inner)]),
        ("self join key", vec![edge(1, 1, "b_id", "b_v", Inner)]),
    ];
    for (graph, edges) in &rejected {
        assert!(CostBasedJoinOptimizer::optimize(&tables, edges).is_none(), "{graph}");
        assert!(build_written_order_plan(&tables, edges).is_none(), "{graph}");
    }
    assert!(CostBasedJoinOptimizer::optimize(&tables[..1], &[]).is_some());
    assert!(CostBasedJoinOptimizer::optimize(&[], &[]).is_some());
}

/// A live view with a multi-way inner join under an unordered `LIMIT` keeps the rows that every
/// earlier release returns for it, also past the planning limits of direct reads (64 relations,
/// 256 join keys). A cancelled read returns those rows or an error, never other rows.
#[test]
fn live_view_join_limit_keeps_its_rows_past_planning_limits_and_when_cancelled() {
    let dir = TempDirGuard::new("live_view_join_limit");
    let db = open_uncached(dir.path());
    // `j3` and `j9` fan out. Above 12 relations the planner joins the smaller `j9` first.
    for i in 0..14i64 {
        let fanout = match i {
            3 => 3,
            9 => 2,
            _ => 1,
        };
        let unmatched = if i == 3 { 6 } else { 2 };
        let values: Vec<String> = (0..fanout)
            .map(|n| format!("(1, {})", i * 10 + n))
            .chain((0..unmatched).map(|n| format!("({}, 0)", 1_000 + i * 10 + n)))
            .collect();
        db.query(&format!(
            "CREATE TABLE j{i} (k Int64, v Int64) ENGINE = MergeTree ORDER BY k"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO j{i} VALUES {}", values.join(", ")))
            .unwrap();
    }
    db.query("CREATE TABLE one (o_id Int64) ENGINE = MergeTree ORDER BY o_id")
        .unwrap();
    db.query("INSERT INTO one VALUES (1)").unwrap();
    // Relations past the fourteenth read `j1` and `j2` again, which adds no rows.
    let source = |relations: usize, keys_per_join: usize| -> String {
        let mut sql = String::from("SELECT a3.v AS x, a9.v AS y FROM (SELECT k, v FROM j0) AS a0");
        for r in 1..relations {
            let table = if r < 14 { r } else { 1 + (r % 2) };
            let on = vec![format!("a0.k = a{r}.k"); keys_per_join].join(" AND ");
            sql.push_str(&format!(" INNER JOIN j{table} AS a{r} ON {on}"));
        }
        format!("{sql} LIMIT 3")
    };
    let pairs = |rows: &[[i64; 2]]| -> Vec<Vec<Option<i64>>> {
        rows.iter().map(|r| r.map(Some).to_vec()).collect()
    };
    let written_order = pairs(&[[30, 90], [30, 91], [31, 90]]);
    let j9_first = pairs(&[[30, 90], [31, 90], [32, 90]]);
    let over_relations = source(66, 1);
    let cases = [
        ("ten relations", source(10, 1), &written_order),
        ("fourteen relations", source(14, 1), &j9_first),
        ("over the relation limit", over_relations.clone(), &j9_first),
        ("over the join key limit", source(14, 20), &j9_first),
    ];
    for (n, (case, sql, expected)) in cases.iter().enumerate() {
        for ddl in [
            format!("CREATE VIEW lv{n} AS {sql}"),
            format!("CREATE VIEW named{n} (p, q) AS {sql}"),
            format!("CREATE VIEW over{n} AS SELECT x, y FROM lv{n}"),
        ] {
            db.query(&ddl).unwrap();
        }
        let reads = [
            format!("SELECT x, y FROM lv{n}"),
            format!("SELECT p, q FROM named{n}"),
            format!("SELECT x, y FROM over{n}"),
            format!("SELECT s.x, s.y FROM (SELECT x, y FROM lv{n}) AS s"),
            format!("SELECT v.x, v.y FROM one AS o CROSS JOIN lv{n} AS v"),
        ];
        for read in &reads {
            let started = std::time::Instant::now();
            assert_eq!(&nullable_ints(&db, read), *expected, "{case}: {read}");
            let elapsed = started.elapsed();

            // Cancelled before the read, then (for the plain read) at points spread over its run
            // time.
            let cancelled =
                db.query_with_cancel(read, None, "", Some(Arc::new(AtomicBool::new(true))));
            assert!(
                matches!(cancelled, Err(DbError::QueryCancelled(_))),
                "{case}: {read}: {cancelled:?}"
            );
            let steps = if read == &reads[0] { 8u32 } else { 0 };
            for step in 0..steps {
                let cancel = Arc::new(AtomicBool::new(false));
                let flag = Arc::clone(&cancel);
                let canceller = thread::spawn(move || {
                    thread::sleep(elapsed * step / steps);
                    flag.store(true, Ordering::Relaxed);
                });
                let got = db.query_with_cancel(read, None, "", Some(cancel));
                canceller.join().unwrap();
                match got {
                    Ok(res) => {
                        let rows: Vec<Vec<Option<i64>>> = res
                            .rows
                            .iter()
                            .map(|r| r.iter().map(JsonValue::as_i64).collect())
                            .collect();
                        assert_eq!(&rows, *expected, "{case}: {read}: step {step}");
                    }
                    Err(e) => assert!(
                        matches!(e, DbError::QueryCancelled(_)),
                        "{case}: {read}: step {step}: {e}"
                    ),
                }
            }
            // The scope ends with the view: the same statement as a direct read is over the
            // relation limit and keeps its written order.
            assert_eq!(nullable_ints(&db, &over_relations), written_order, "{case}: {read}");
        }
    }
}

// ============================================================================
// 11. Dotted attribute & JSON paths on ClickHouse Native TCP wire
// ============================================================================

#[test]
fn dotted_attribute_and_json_paths_preserve_string_wire_types_on_native_tcp() {
    let dir = TempDirGuard::new("dotted_native");
    let db = open_uncached(dir.path());

    // Span 1 has NULL attributes.version (null-leading block test); Span 2 has "1.2.3".
    let sp1 = Span {
        trace_id: trace_id_from_u64(1),
        span_id: span_id_from_u64(1),
        name: "null_lead".into(),
        start_ns: 1_750_000_000_000_000_000,
        end_ns: 1_750_000_000_005_000_000,
        ..Default::default()
    };
    let mut sp2 = Span {
        trace_id: trace_id_from_u64(2),
        span_id: span_id_from_u64(2),
        name: "with_version".into(),
        start_ns: 1_750_000_000_010_000_000,
        end_ns: 1_750_000_000_020_000_000,
        ..Default::default()
    };
    sp2.attributes
        .insert("version".into(), JsonValue::String("1.2.3".into()));
    sp2.attributes
        .insert("status".into(), JsonValue::String("failed".into()));
    db.ingest_spans(vec![sp1, sp2]).unwrap();

    db.query("CREATE TABLE payloads (id Int64, payload JSON) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(r#"INSERT INTO payloads VALUES (1, '{"status": "failed"}')"#)
        .unwrap();

    let tcp_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let addr = tcp_srv.addr();

    // Non-null dotted attribute path alongside numeric column must announce String/Nullable(String),
    // never a numeric built-in version type.
    let single = native_tcp_query(
        addr,
        "SELECT attributes.version, spans.duration_ms FROM spans WHERE name = 'with_version'",
    )
    .unwrap();
    assert!(
        single.columns[0].1 == "String" || single.columns[0].1 == "Nullable(String)",
        "expected string wire type for attributes.version, got {}",
        single.columns[0].1
    );
    assert_eq!(single.rows[0][0], NativeVal::Str("1.2.3".into()));

    // Aliased dotted attribute path and null-leading multi-row block.
    let null_lead = native_tcp_query(
        addr,
        "SELECT attributes.version AS ver, duration_ms FROM spans ORDER BY start_ns ASC",
    )
    .unwrap();
    assert_eq!(null_lead.columns[0].0, "ver");
    assert_eq!(null_lead.columns[0].1, "Nullable(String)");
    assert_eq!(null_lead.rows[0][0], NativeVal::Null);
    assert_eq!(null_lead.rows[1][0], NativeVal::Str("1.2.3".into()));

    // Empty result block does not mis-announce numeric wire type for attributes.version.
    let empty = native_tcp_query(
        addr,
        "SELECT attributes.version, duration_ms FROM spans WHERE name = 'missing'",
    )
    .unwrap();
    assert!(empty.rows.is_empty());
    if !empty.columns.is_empty() {
        assert!(
            !empty.columns[0].1.contains("Int") && !empty.columns[0].1.contains("Float"),
            "empty block must not announce numeric type for attributes.version, got {}",
            empty.columns[0].1
        );
    }

    // JSON column path payload.status alongside numeric id.
    let json_res = native_tcp_query(addr, "SELECT id, payload.status FROM payloads").unwrap();
    assert_eq!(json_res.columns[0].1, "Int64");
    assert!(
        json_res.columns[1].1 == "String" || json_res.columns[1].1 == "Nullable(String)",
        "expected string wire type for payload.status, got {}",
        json_res.columns[1].1
    );
    assert_eq!(json_res.rows[0][1], NativeVal::Str("failed".into()));
}

// ============================================================================
// 12. Signed i128 read ordering & extrema for distant DateTime64 / Date32
// ============================================================================

#[test]
fn distant_datetime64_and_date32_read_ordering_and_extrema_before_and_after_flush() {
    let dir = TempDirGuard::new("distant_dt64");
    let db = open_uncached(dir.path());

    db.query("CREATE TABLE dt_events (id Int64, ts DateTime64(3)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO dt_events VALUES \
         (1, '2024-06-01 00:00:00.000'), \
         (2, '2025-01-15 12:00:00.500'), \
         (3, '9999-12-31 23:59:59.999')",
    )
    .unwrap();

    db.query("CREATE TABLE dt_neg (id Int64, ts Nullable(DateTime64(3))) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO dt_neg VALUES \
         (1, '1965-05-10 08:30:00.000'), \
         (2, '2025-01-01 02:00:00+02:00'), \
         (3, '2025-01-01 01:00:00Z'), \
         (4, '9999-12-31 23:59:59.999'), \
         (5, NULL)",
    )
    .unwrap();

    db.query("CREATE TABLE d32_events (id Int64, d Date32) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO d32_events VALUES (1, '1950-01-01'), (2, '2025-06-15'), (3, '2299-12-31')")
        .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }

        let mm = db
            .query("SELECT min(ts), max(ts) FROM dt_events")
            .unwrap();
        let min_s = mm.rows[0][0].as_str().unwrap_or_default();
        let max_s = mm.rows[0][1].as_str().unwrap_or_default();
        assert!(
            min_s.starts_with("2024-06-01"),
            "{phase}: expected min 2024-06-01, got {:?}",
            mm.rows[0][0]
        );
        assert!(
            max_s.starts_with("9999-12-31"),
            "{phase}: expected max 9999-12-31, got {:?}",
            mm.rows[0][1]
        );

        let top1 = db
            .query("SELECT id FROM dt_events ORDER BY ts DESC LIMIT 1")
            .unwrap();
        assert_eq!(top1.rows, vec![vec![JsonValue::Int(3)]], "{phase} DESC LIMIT 1");

        let argmax = db
            .query("SELECT argMax(id, ts), argMin(id, ts) FROM dt_events")
            .unwrap();
        assert_eq!(
            argmax.rows,
            vec![vec![JsonValue::Int(3), JsonValue::Int(1)]],
            "{phase} argMax/argMin"
        );

        // Pre-1970 negative instant, timezone offset comparison (02:00+02:00 == 00:00Z < 01:00Z),
        // distant 9999, and NULL handling.
        let neg_order = db
            .query("SELECT id FROM dt_neg WHERE ts IS NOT NULL ORDER BY ts ASC")
            .unwrap();
        assert_eq!(
            neg_order.rows,
            vec![
                vec![JsonValue::Int(1)],
                vec![JsonValue::Int(2)],
                vec![JsonValue::Int(3)],
                vec![JsonValue::Int(4)],
            ],
            "{phase} pre-1970 + offset + 9999 ordering"
        );

        // Date32 beyond 2262 and before 1970.
        let d32_top = db
            .query("SELECT id FROM d32_events ORDER BY d DESC LIMIT 1")
            .unwrap();
        assert_eq!(d32_top.rows, vec![vec![JsonValue::Int(3)]], "{phase} Date32 DESC");
        let d32_min = db
            .query("SELECT argMin(id, d), argMax(id, d) FROM d32_events")
            .unwrap();
        assert_eq!(
            d32_min.rows,
            vec![vec![JsonValue::Int(1), JsonValue::Int(3)]],
            "{phase} Date32 argMin/argMax"
        );
    }

    // Retain DateTime64(9) nanosecond range validation on INSERT.
    db.query("CREATE TABLE dt_ns (id Int64, ts DateTime64(9)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let p9_reject = db.query("INSERT INTO dt_ns VALUES (1, '9999-12-31 23:59:59.999999999')");
    assert!(
        p9_reject.is_err(),
        "DateTime64(9) out-of-range insert must remain rejected"
    );
}

// ============================================================================
// 13. Single-pass heterogeneous temporal conditionals
// ============================================================================

#[test]
fn heterogeneous_temporal_conditionals_evaluate_linearly_and_short_circuit() {
    let dir = TempDirGuard::new("temporal_cond");
    let db = open_uncached(dir.path());

    db.query(
        "CREATE TABLE tc (id Int64, d0 Nullable(DateTime), d3 Nullable(DateTime64(3))) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO tc VALUES \
         (1, '2025-03-10 12:00:00', NULL), \
         (2, NULL, '2025-03-10 12:00:00.250'), \
         (3, NULL, NULL)",
    )
    .unwrap();

    // Build deeply nested alternating-precision ifNull chain of depth 22.
    let mut expr = String::from("d3");
    for i in 0..22 {
        let fallback = if i % 2 == 0 { "d0" } else { "d3" };
        expr = format!("ifNull({expr}, {fallback})");
    }

    let steps_before = temporal_cond_eval_step_count();
    let res = db
        .query(&format!("SELECT id, {expr} FROM tc ORDER BY id"))
        .unwrap();
    let steps_delta = temporal_cond_eval_step_count().saturating_sub(steps_before);

    // 3 rows * ~22 levels must stay O(rows * depth), far below exponential 2^22!
    assert!(
        steps_delta < 10_000,
        "nested heterogeneous temporal ifNull must be linear, got {steps_delta} steps"
    );
    assert_eq!(res.rows.len(), 3);
    assert_ne!(res.rows[0][1], JsonValue::Null, "row 1 winner d0 must be non-null");
    assert_ne!(res.rows[1][1], JsonValue::Null, "row 2 winner d3 must be non-null");
    assert_eq!(res.rows[2][1], JsonValue::Null, "row 3 all-null control must remain NULL");

    // Exact instant equality across heterogeneous branches (no double-scaling).
    let cmp = db
        .query(
            "SELECT id, ifNull(d3, d0) = toDateTime64('2025-03-10 12:00:00.000', 3) AS eq0, \
                    ifNull(d3, d0) = toDateTime64('2025-03-10 12:00:00.250', 3) AS eq3 \
             FROM tc WHERE id IN (1, 2) ORDER BY id",
        )
        .unwrap();
    assert_eq!(
        cmp.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Bool(true), JsonValue::Bool(false)],
            vec![JsonValue::Int(2), JsonValue::Bool(false), JsonValue::Bool(true)],
        ]
    );

    // Dead error arms are NOT evaluated when the winning branch is non-null.
    let sc_ifnull = db
        .query("SELECT id, ifNull(d0, toDateTime64('not-a-timestamp', 3)) FROM tc WHERE id = 1")
        .unwrap();
    assert_eq!(sc_ifnull.rows.len(), 1);
    assert_ne!(sc_ifnull.rows[0][1], JsonValue::Null);

    let sc_case = db
        .query(
            "SELECT id, CASE WHEN id = 2 THEN d3 ELSE toDateTime64('bad-date', 3) END \
             FROM tc WHERE id = 2",
        )
        .unwrap();
    assert_eq!(sc_case.rows.len(), 1);
    assert_ne!(sc_case.rows[0][1], JsonValue::Null);

    // Cancellation stops cleanly.
    let cancel = Arc::new(AtomicBool::new(true));
    assert!(
        db.query_with_cancel(
            &format!("SELECT id, {expr} FROM tc"),
            None,
            "tc-cancel",
            Some(cancel),
        )
        .is_err()
    );
}

// ============================================================================
// 14. Bounded trace-scoped score reads for traces & entity rollups
// ============================================================================

#[test]
fn traces_and_entity_rollups_decode_only_surviving_trace_scores() {
    let dir_big = TempDirGuard::new("entity_scores_big");
    let dir_ctrl = TempDirGuard::new("entity_scores_ctrl");

    let target_tid = trace_id_from_u64(9999);
    let target_hex = target_tid.to_hex();

    let make_target_spans = || {
        let mut s1 = Span {
            trace_id: target_tid,
            span_id: span_id_from_u64(1),
            name: "root".into(),
            user_id: "alice".into(),
            conversation_id: "conv_alice".into(),
            start_ns: 1_750_000_000_000_000_000,
            end_ns: 1_750_000_000_002_000_000,
            ..Default::default()
        };
        s1.attributes
            .insert("project_id".into(), JsonValue::String("proj_a".into()));
        let mut s2 = Span {
            trace_id: target_tid,
            span_id: span_id_from_u64(2),
            name: "child".into(),
            user_id: "alice".into(),
            conversation_id: "conv_alice".into(),
            start_ns: 1_750_000_000_002_000_000,
            end_ns: 1_750_000_000_005_000_000,
            ..Default::default()
        };
        s2.attributes
            .insert("project_id".into(), JsonValue::String("proj_a".into()));
        vec![s1, s2]
    };

    let target_scores = vec![
        make_score("sc_t1", target_tid, "accuracy", 0.9, "good", 1_750_000_000_010),
        make_score("sc_t2", target_tid, "faithfulness", 0.7, "ok", 1_750_000_000_020),
    ];

    // Control store with only the target trace and its 2 scores.
    let ctrl_db = open_uncached(dir_ctrl.path());
    ctrl_db.ingest_spans(make_target_spans()).unwrap();
    for sc in &target_scores {
        ctrl_db.put_score(sc.clone()).unwrap();
    }
    ctrl_db.flush().unwrap();

    // Large store with 600 unrelated scores across 300 unrelated traces + the target trace.
    {
        let db = open_uncached(dir_big.path());
        db.ingest_spans(make_target_spans()).unwrap();
        for sc in &target_scores {
            db.put_score(sc.clone()).unwrap();
        }
        for i in 1..=300u64 {
            let other_tid = trace_id_from_u64(i);
            db.put_score(make_score(
                &format!("noise_a_{i}"),
                other_tid,
                "noise",
                0.2,
                "unrelated score payload",
                1_750_000_000_000 + i,
            ))
            .unwrap();
            db.put_score(make_score(
                &format!("noise_b_{i}"),
                other_tid,
                "noise2",
                0.3,
                "unrelated score payload 2",
                1_750_000_000_500 + i,
            ))
            .unwrap();
        }
        // Hidden trace for RLS verification.
        let mut hidden = Span {
            trace_id: trace_id_from_u64(8888),
            span_id: span_id_from_u64(88),
            name: "hidden".into(),
            user_id: "bob".into(),
            conversation_id: "conv_bob".into(),
            start_ns: 1_750_000_000_000_000_000,
            end_ns: 1_750_000_000_001_000_000,
            ..Default::default()
        };
        hidden
            .attributes
            .insert("project_id".into(), JsonValue::String("proj_b".into()));
        db.ingest_span(hidden).unwrap();
        db.put_score(make_score(
            "sc_hidden",
            trace_id_from_u64(8888),
            "secret",
            0.1,
            "hidden",
            1_750_000_000_999,
        ))
        .unwrap();
        db.flush().unwrap();
    }

    // Reopen fresh so hot score cache is cold!
    let db = open_uncached(dir_big.path());
    let sql = format!("SELECT * FROM traces WHERE trace_id = '{target_hex}'");
    let ctrl_res = ctrl_db.query(&sql).unwrap();

    for stage in ["cold", "warm"] {
        reset_score_rows_decoded_or_cloned_on_this_thread();
        let res = db.query(&sql).unwrap();
        let decoded = score_rows_decoded_or_cloned_on_this_thread();
        assert_eq!(res.columns, ctrl_res.columns, "{stage} columns parity");
        assert_eq!(res.rows, ctrl_res.rows, "{stage} rows parity");
        assert!(
            decoded <= 16,
            "{stage}: SELECT * FROM traces for 1 trace decoded {decoded} scores (expected <= 16, store has 603)"
        );
    }

    // Conversations & users rollups match control on target entities.
    let conv_sql = "SELECT conversation_id, avg_score, score_count FROM conversations WHERE conversation_id = 'conv_alice'";
    assert_eq!(db.query(conv_sql).unwrap().rows, ctrl_db.query(conv_sql).unwrap().rows);
    let user_sql = "SELECT user_id, avg_score, score_count FROM users WHERE user_id = 'alice'";
    assert_eq!(db.query(user_sql).unwrap().rows, ctrl_db.query(user_sql).unwrap().rows);

    // RLS visibility excludes hidden tenant traces and scores.
    db.query("CREATE ROLE r_proj_a").unwrap();
    db.query("GRANT SELECT ON spans TO r_proj_a").unwrap();
    db.query("GRANT SELECT ON traces TO r_proj_a").unwrap();
    db.query("CREATE POLICY pol_proj_a ON spans FOR r_proj_a USING (project_id = 'proj_a')")
        .unwrap();
    let rls_rows = db
        .query_as_role("SELECT trace_id, avg_score FROM traces", Some("r_proj_a"))
        .unwrap();
    assert_eq!(rls_rows.rows.len(), 1);
    assert_eq!(rls_rows.rows[0][0], JsonValue::String(target_hex));

    // Concurrent score writer makes progress while traces read runs.
    let db_w = db.clone();
    let writer = thread::spawn(move || {
        for i in 1..=25u64 {
            db_w.put_score(make_score(
                &format!("conc_{i}"),
                trace_id_from_u64(5000 + i),
                "conc",
                0.5,
                "concurrent write",
                1_750_000_001_000 + i,
            ))
            .unwrap();
        }
    });
    for _ in 0..10 {
        let r = db.query(&sql).unwrap();
        assert_eq!(r.rows.len(), 1);
    }
    writer.join().unwrap();

    // Cancellation stops promptly.
    let cancel = Arc::new(AtomicBool::new(true));
    assert!(db.query_with_cancel(&sql, None, "tr-cancel", Some(cancel)).is_err());
}

#[test]
fn score_reads_fit_a_query_budget_smaller_than_the_score_memtable() {
    const BUDGET: usize = 512 * 1024;
    const NOISE: u64 = 400;
    let dir = TempDirGuard::new("score_memtable_budget");
    let target_tid = trace_id_from_u64(9999);
    let target_hex = target_tid.to_hex();
    let other_hex = trace_id_from_u64(1).to_hex();
    let pad = "n".repeat(4096);
    let open = || {
        let mut cfg = DbConfig::new(dir.path());
        cfg.enable_query_cache = false;
        cfg.max_query_memory_bytes = BUDGET;
        cfg.eval_lsm_flush_bytes = 64 * 1024 * 1024;
        TrajectDb::open(cfg).unwrap()
    };

    // About 1.6 MiB of unflushed scores against a 512 KiB query budget. Only two of the 401
    // scored traces have spans.
    let db = open();
    for (tid, user) in [(target_tid, "alice"), (trace_id_from_u64(1), "bob")] {
        db.ingest_span(Span {
            trace_id: tid,
            span_id: span_id_from_u64(1),
            name: "root".into(),
            user_id: user.into(),
            conversation_id: format!("conv_{user}"),
            start_ns: 1_750_000_000_000_000_000,
            end_ns: 1_750_000_000_002_000_000,
            ..Default::default()
        })
        .unwrap();
    }
    let mut scores = vec![
        make_score("sc_t1", target_tid, "accuracy", 0.5, "good", 1_750_000_000_010),
        make_score("sc_t2", target_tid, "faithfulness", 1.0, "ok", 1_750_000_000_020),
    ];
    scores.extend((1..=NOISE).map(|i| {
        let tid = trace_id_from_u64(i);
        make_score(&format!("n_{i}"), tid, "noise", 0.25, &pad, 1_750_000_000_100 + i)
    }));
    db.put_scores(scores).unwrap();
    db.query("CREATE ROLE r_alice").unwrap();
    db.query("GRANT SELECT ON spans TO r_alice").unwrap();
    db.query("GRANT SELECT ON traces TO r_alice").unwrap();
    db.query("CREATE POLICY pol_alice ON spans FOR r_alice USING (user_id = 'alice')")
        .unwrap();

    let num = JsonValue::Float;
    let text = |s: &str| JsonValue::String(s.to_string());
    // Each query with its rows and the number of scores it may decode or clone.
    let queries = [
        (
            format!(
                "SELECT scores.accuracy, scores.faithfulness FROM traces \
                 WHERE trace_id = '{target_hex}'"
            ),
            vec![vec![num(0.5), num(1.0)]],
            2,
        ),
        (
            format!(
                "SELECT scores.noise, scores.accuracy FROM traces \
                 WHERE trace_id IN ('{target_hex}', '{other_hex}') ORDER BY trace_id"
            ),
            vec![
                vec![num(0.25), JsonValue::Null],
                vec![JsonValue::Null, num(0.5)],
            ],
            3,
        ),
        (
            "SELECT user_id, avg_score FROM users ORDER BY user_id".to_string(),
            vec![
                vec![text("alice"), num(0.75)],
                vec![text("bob"), num(0.25)],
            ],
            3,
        ),
        (
            "SELECT conversation_id, avg_score FROM conversations ORDER BY conversation_id"
                .to_string(),
            vec![
                vec![text("conv_alice"), num(0.75)],
                vec![text("conv_bob"), num(0.25)],
            ],
            3,
        ),
        (
            format!("SELECT score_id FROM scores WHERE trace_id = '{target_hex}' ORDER BY score_id"),
            vec![vec![text("sc_t1")], vec![text("sc_t2")]],
            2,
        ),
        (
            "SELECT score_id FROM scores WHERE comment LIKE '%good%'".to_string(),
            vec![vec![text("sc_t1")]],
            NOISE + 2,
        ),
    ];
    let check = |db: &TrajectDb, stage: &str| {
        for (sql, expected, max_scores) in &queries {
            reset_score_rows_decoded_or_cloned_on_this_thread();
            let res = db.query(sql).unwrap();
            let read = score_rows_decoded_or_cloned_on_this_thread();
            assert_eq!(&res.rows, expected, "{stage}: {sql}");
            assert!(read <= *max_scores, "{stage}: {sql} read {read} scores");
        }
        // Rows that the query itself retains still count against its budget.
        match db.query("SELECT score_id, comment FROM scores") {
            Err(DbError::ResourceExhausted(msg)) => {
                assert!(msg.contains("max_query_memory_bytes"), "{stage}: {msg}");
            }
            other => panic!("{stage}: expected the memory budget to refuse: {other:?}"),
        }
        // A role reads the scores of its own trace and nothing of the other user's trace.
        let as_role = |tid: &str| {
            let sql = format!("SELECT scores.accuracy FROM traces WHERE trace_id = '{tid}'");
            db.query_as_role(&sql, Some("r_alice")).unwrap().rows
        };
        assert_eq!(as_role(&target_hex), vec![vec![num(0.5)]], "{stage}");
        assert!(as_role(&other_hex).is_empty(), "{stage}");
    };
    check(&db, "memtable");
    db.flush().unwrap();
    drop(db);
    check(&open(), "flushed");
}

// ============================================================================
// 15. Scalar arrayJoin in WHERE, GROUP BY, HAVING, and ORDER BY
// ============================================================================

#[test]
fn scalar_array_join_works_in_where_aliases_group_by_having_and_order_by() {
    let dir = TempDirGuard::new("scalar_aj");
    let db = open_uncached(dir.path());

    db.query(
        "CREATE TABLE tagged (id Int64, tags Array(String), nums Array(Int64)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO tagged VALUES \
         (1, ['a', 'b'], [10, 20]), \
         (2, ['b', 'c'], [30]), \
         (3, [], [40])",
    )
    .unwrap();

    // Direct WHERE arrayJoin(tags) = 'b' -> ids 1 and 2 (empty array row 3 excluded).
    let direct = db
        .query("SELECT id FROM tagged WHERE arrayJoin(tags) = 'b' ORDER BY id")
        .unwrap();
    assert_eq!(
        direct.rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]
    );

    // Aliased WHERE via SELECT alias -> ids 1 and 2.
    let aliased = db
        .query("SELECT id, arrayJoin(tags) AS t FROM tagged WHERE t = 'b' ORDER BY id")
        .unwrap();
    assert_eq!(
        aliased.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("b".into())],
            vec![JsonValue::Int(2), JsonValue::String("b".into())],
        ]
    );

    // Duplicate alias reference shares one expansion slot (not Cartesian product).
    let dup_ref = db
        .query(
            "SELECT id, arrayJoin(tags) AS t FROM tagged WHERE t = 'b' AND t != 'c' ORDER BY id",
        )
        .unwrap();
    assert_eq!(dup_ref.rows, aliased.rows);

    // Non-projected GROUP BY arrayJoin(tags) -> counts 1, 1, 2.
    let grouped = db
        .query("SELECT count() AS c FROM tagged GROUP BY arrayJoin(tags) ORDER BY c ASC")
        .unwrap();
    assert_eq!(
        grouped.rows,
        vec![
            vec![JsonValue::Int(1)],
            vec![JsonValue::Int(1)],
            vec![JsonValue::Int(2)],
        ]
    );

    // HAVING on non-projected GROUP BY arrayJoin.
    let having = db
        .query(
            "SELECT count() AS c FROM tagged GROUP BY arrayJoin(tags) HAVING count() > 1",
        )
        .unwrap();
    assert_eq!(having.rows, vec![vec![JsonValue::Int(2)]]);

    // Independent two-array expansion produces Cartesian product on row 1.
    let cart = db
        .query(
            "SELECT arrayJoin(tags) AS t, arrayJoin(nums) AS n \
             FROM tagged WHERE id = 1 ORDER BY t ASC, n ASC",
        )
        .unwrap();
    assert_eq!(
        cart.rows,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::Int(10)],
            vec![JsonValue::String("a".into()), JsonValue::Int(20)],
            vec![JsonValue::String("b".into()), JsonValue::Int(10)],
            vec![JsonValue::String("b".into()), JsonValue::Int(20)],
        ]
    );

    // ORDER BY arrayJoin + LIMIT.
    let ordered_lim = db
        .query("SELECT id, arrayJoin(tags) AS t FROM tagged ORDER BY t DESC, id ASC LIMIT 2")
        .unwrap();
    assert_eq!(
        ordered_lim.rows,
        vec![
            vec![JsonValue::Int(2), JsonValue::String("c".into())],
            vec![JsonValue::Int(1), JsonValue::String("b".into())],
        ]
    );

    // Constrained memory budget rejects oversized scalar arrayJoin expansion cleanly.
    let dir_tight = TempDirGuard::new("scalar_aj_tight");
    let tight_db = open_uncached_with_mem(dir_tight.path(), 64 * 1024);
    let over_mem = tight_db.query("SELECT arrayJoin(range(50000)) AS x");
    assert!(over_mem.is_err(), "oversized arrayJoin under 64 KiB budget must fail");
}

// ============================================================================
// 16. Off-lock bounded scores scan & conversion
// ============================================================================

#[test]
fn scores_scan_converts_off_lock_bounds_memory_and_stops_early_on_limit() {
    let dir = TempDirGuard::new("scores_offlock");
    let pad = "r".repeat(4096);

    // Populate 180 long-rationale scores across flushed SSTs and active memtable.
    {
        let db = open_uncached(dir.path());
        for i in 1..=180u64 {
            let body = if i % 20 == 0 {
                format!("needle_match_{i:03}_{pad}")
            } else {
                format!("plain_entry_{i:03}_{pad}")
            };
            db.put_score(make_score(
                &format!("sc_{i:04}"),
                trace_id_from_u64(i),
                "quality",
                0.8,
                &body,
                1_750_000_000_000 + i,
            ))
            .unwrap();
            if i == 80 || i == 150 {
                db.flush().unwrap();
            }
        }
    }

    // Open fresh with a tight 384 KiB memory budget: full 180 * ~9 KiB RowMaps (> 1.6 MiB)
    // must fail cleanly, while streaming non-pushable `comment LIKE '%needle_match_%' LIMIT 3`
    // only retains 3 rows and succeeds cleanly on the cold path.
    {
        let tight_db = open_uncached_with_mem(dir.path(), 384 * 1024);

        // Cold full scan over all 180 wide scores hits memory budget cleanly.
        let full_over = tight_db.query("SELECT score_id, comment FROM scores");
        assert!(
            full_over.is_err(),
            "unbounded wide scores scan must reject under 384 KiB budget"
        );

        // Non-pushable comment LIKE with small LIMIT succeeds on cold path and returns 3 matches.
        let cold_lim = tight_db
            .query("SELECT score_id FROM scores WHERE comment LIKE '%needle_match_%' LIMIT 3")
            .unwrap();
        assert_eq!(cold_lim.rows.len(), 3);

        // Cancellation stops conversion promptly, and memory returns to baseline so follow-up works.
        let cancel = Arc::new(AtomicBool::new(true));
        assert!(
            tight_db
                .query_with_cancel(
                    "SELECT score_id, comment FROM scores WHERE comment LIKE '%needle_match_%'",
                    None,
                    "sc-cancel",
                    Some(cancel),
                )
                .is_err()
        );
        let follow_up = tight_db
            .query("SELECT score_id FROM scores WHERE comment LIKE '%needle_match_%' LIMIT 2")
            .unwrap();
        assert_eq!(follow_up.rows.len(), 2);
    }

    // Reopen unconstrained DB to check exact hot vs cold parity against full scan and
    // snapshot consistency under concurrent writes.
    let open_db = open_uncached(dir.path());
    let cold_all = open_db
        .query("SELECT score_id FROM scores WHERE comment LIKE '%needle_match_%' ORDER BY score_id")
        .unwrap();
    assert_eq!(cold_all.rows.len(), 9);
    let warm_all = open_db
        .query("SELECT score_id FROM scores WHERE comment LIKE '%needle_match_%' ORDER BY score_id")
        .unwrap();
    assert_eq!(cold_all.rows, warm_all.rows);

    // Concurrent writes do not corrupt snapshot consistency or deadlock the reader.
    let db_w = open_db.clone();
    let writer = thread::spawn(move || {
        for i in 181..=210u64 {
            db_w.put_score(make_score(
                &format!("sc_{i:04}"),
                trace_id_from_u64(i),
                "quality",
                0.9,
                &format!("concurrent_{i}_{pad}"),
                1_750_000_000_000 + i,
            ))
            .unwrap();
        }
    });
    for _ in 0..8 {
        let r = open_db
            .query("SELECT score_id FROM scores WHERE comment LIKE '%needle_match_%' ORDER BY score_id")
            .unwrap();
        assert_eq!(r.rows.len(), 9);
    }
    writer.join().unwrap();
}

// ============================================================================
// 17. Span WHERE alias normalization before scan planning
// ============================================================================

#[test]
fn span_where_select_aliases_normalize_before_scan_across_limit_flush_lww_and_rls() {
    let dir = TempDirGuard::new("span_where_alias");
    let db = open_uncached(dir.path());

    let mk_span = |id: u64, dur_ms: u64, proj: &str, out: &str, ver: u64| {
        let mut sp = Span {
            trace_id: trace_id_from_u64(id),
            span_id: span_id_from_u64(id),
            name: format!("sp_{id}"),
            start_ns: 1_750_000_000_000_000_000 + id * 10_000_000_000,
            end_ns: 1_750_000_000_000_000_000 + id * 10_000_000_000 + dur_ms * 1_000_000,
            output_text: out.to_string(),
            ..Default::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String(proj.into()));
        sp.attributes
            .insert("_version".into(), JsonValue::Int(ver as i64));
        sp
    };

    db.ingest_spans_lww(vec![
        mk_span(1, 500, "A", "short_a", 100),
        mk_span(2, 1500, "A", "mid_a", 100),
        mk_span(3, 2500, "B", "long_b", 100),
    ])
    .unwrap();

    db.query("CREATE ROLE r_alias_a").unwrap();
    db.query("GRANT SELECT ON spans TO r_alias_a").unwrap();
    db.query("CREATE POLICY pol_alias_a ON spans FOR r_alias_a USING (project_id = 'A')")
        .unwrap();

    for phase in ["memtable", "flushed", "after_lww"] {
        if phase == "flushed" {
            db.flush().unwrap();
        } else if phase == "after_lww" {
            // Update span 1 from 500ms -> 2200ms via LWW so it now matches `secs > 1`.
            db.ingest_spans_lww(vec![mk_span(1, 2200, "A", "updated_a", 200)])
                .unwrap();
        }

        for limit_clause in ["", " LIMIT 10", " LIMIT 1"] {
            let alias_sql = format!(
                "SELECT duration_ms / 1000.0 AS secs, output_text FROM spans \
                 WHERE secs > 1 ORDER BY output_text ASC{limit_clause}"
            );
            let direct_sql = format!(
                "SELECT duration_ms / 1000.0 AS secs, output_text FROM spans \
                 WHERE duration_ms / 1000.0 > 1 ORDER BY output_text ASC{limit_clause}"
            );
            assert_eq!(
                db.query(&alias_sql).unwrap().rows,
                db.query(&direct_sql).unwrap().rows,
                "{phase} {limit_clause}: alias WHERE must match direct expression"
            );

            // RLS role sees only project_id = 'A' spans matching secs > 1.
            let rls_alias = db.query_as_role(&alias_sql, Some("r_alias_a")).unwrap();
            let rls_direct = db.query_as_role(&direct_sql, Some("r_alias_a")).unwrap();
            assert_eq!(
                rls_alias.rows, rls_direct.rows,
                "{phase} {limit_clause} RLS parity"
            );
            for row in &rls_alias.rows {
                assert_ne!(
                    row[1],
                    JsonValue::String("long_b".into()),
                    "{phase}: RLS must exclude project B span"
                );
            }
        }

        // Unordered streaming LIMIT path (no ORDER BY) must also return matching rows.
        let stream_alias = db
            .query(
                "SELECT duration_ms / 1000.0 AS secs, output_text FROM spans \
                 WHERE secs > 1 LIMIT 10",
            )
            .unwrap();
        let stream_direct = db
            .query(
                "SELECT duration_ms / 1000.0 AS secs, output_text FROM spans \
                 WHERE duration_ms / 1000.0 > 1 LIMIT 10",
            )
            .unwrap();
        assert_eq!(
            stream_alias.rows.len(),
            stream_direct.rows.len(),
            "{phase}: unordered streaming LIMIT must match direct expression row count"
        );
        assert!(
            !stream_alias.rows.is_empty(),
            "{phase}: unordered streaming LIMIT must not return empty set"
        );

        // Alias shadowing a real span column (`duration_ms`) keeps real source column authoritative in WHERE.
        let shadow_sql =
            "SELECT duration_ms + 5000 AS duration_ms, name FROM spans WHERE duration_ms < 2000 ORDER BY name";
        let expected_names = if phase == "after_lww" {
            vec![vec![JsonValue::Float(6500.0), JsonValue::String("sp_2".into())]]
        } else {
            vec![
                vec![JsonValue::Float(5500.0), JsonValue::String("sp_1".into())],
                vec![JsonValue::Float(6500.0), JsonValue::String("sp_2".into())],
            ]
        };
        assert_eq!(
            db.query(shadow_sql).unwrap().rows,
            expected_names,
            "{phase}: real span column duration_ms must stay authoritative over shadowing alias"
        );
    }
}
