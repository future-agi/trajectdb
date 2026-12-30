//! Hardening Regression Suite — Query Engine, SQL Parser/Lexer, Expr VM, CBO, Spill & RBAC/RLS.
//!
//! Covers all 27 verified Hardening bugs across `src/query/*`:
//!   1. UTF-8 char-boundary panic & ANSI literal backslash in `extract_pure_like_prefix`
//!   2. Unbounded recursion stack overflow + O(N^2) alloc in nested `CREATE [MATERIALIZED] VIEW`
//!   3. `i64` overflow in ISO-8601 timezone offset parsing (`value_to_unix_ns`)
//!   4. Aliased CTE/View `INNER`/`LEFT` JOIN on integer `id` (semi-join pushdown skip)
//!   5. `LEFT/RIGHT SEMI`/`ANTI` JOIN execution & rejecting `ANY`/`ASOF` JOIN modifiers
//!   6. Same-side equality conjunct in `ON` (`a.id = b.id AND a.x = a.y`)
//!   7. `expr_vm` integer literal / `CAST` division (`1 / 2 = 0.5`, 10-row vs 300-row parity)
//!   8. `BETWEEN` / `NOT BETWEEN` 3VL `NULL` semantics (10-row vs 300-row parity)
//!   9. Array-literal `[NOT] IN [...]` 3VL `NULL` & case-sensitivity
//!  10. `to_group_key` Int/Float & `-0.0`/`+0.0` normalization (`1 IN (SELECT 1.0)`, `DISTINCT`)
//!  11. `COUNT(DISTINCT)` tiny floats (`hll_insert_canonical_json`) & no HLL spill downgrade
//!  12. `HAVING` without `GROUP BY`/projected agg & `GROUP BY ... WITH ROLLUP` `HAVING`
//!  13. `unwrap_vec_pred_lit` (`start_ns < toDateTime(1700000000)`) & `startsWith` `_`/`%` escaping
//!  14. `mv_rewrite` `literal_to_timestamp_ns` verbatim integer nanoseconds
//!  15. CBO non-associative `(A LEFT JOIN B) INNER JOIN C` & no keyless `CROSS JOIN` predicate drop
//!  16. Signed overflow on `i64::MIN` in `toDateTime`/`toDateTime64`/`toStartOfInterval`
//!  17. `expr_vm` `Inf`/`NaN` -> `NULL` parity with `eval_arithmetic`
//!  18. Lexer negative scientific notation (`-1e5`, `-1.5e3`)
//!  19. Spans self-join across different `project_id`s (no unsound left-alias `project_id` propagation)
//!  20. Window functions: `COUNT(col)`, `MIN`/`MAX OVER ()`, `SUM(NULL)`, `LAG`/`LEAD` offset `0`
//!  21. `ExternalHashAggregator::flush_partitions` >64 MiB multi-frame chunked spill
//!  22. `CreateClickHouseMv` RBAC/RLS checks, `rls_filters`, unscoped MV denial, `Scores`/`Custom` POPULATE
//!  23. Legacy `UserTable` `DROP TABLE` / `TRUNCATE TABLE` requires admin/superuser
//!  24. `CreateDictionary` & `ReloadDictionary` enforce `allowed_tables` + table RLS
//!  25. Custom table reads/joins, `SHOW TABLES`, `SHOW DICTIONARIES`, `DESCRIBE` owner isolation
//!  26. `enforce_statement_privileges` requires `is_superuser` (not `can_admin`) for IAM/RLS DDL
//!  27. `BACKUP TO`, `RESTORE PITR`, `ARCHIVE TO TAPE`, `RESTORE FROM TAPE` path & root hardening

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::ast::{BinOp, Expr};
use trajectdb::query::cbo::{
    CboJoinType, CostBasedJoinOptimizer, JoinEdge, JoinPlanNode, TableStats,
};
use trajectdb::query::expr_vm::{compile_expr, VmColumnBatch, VmType};
use trajectdb::query::parser::parse_query;
use trajectdb::query::spill::{ExternalHashAggregator, SpillAcc, SpillGroupKey};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::materialized_views::{
    MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
    TimeBucketGranularity,
};

fn temp_test_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_rt_v180_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(
    trace_id: TraceId,
    name: &str,
    model: &str,
    start_ns: u64,
    cost_usd: f64,
    project_id: Option<&str>,
) -> Span {
    let mut sp = Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        model: model.to_string(),
        start_ns,
        end_ns: start_ns.saturating_add(1_000_000),
        cost_usd,
        status: SpanStatus::Ok,
        ..Span::default()
    };
    if let Some(pid) = project_id {
        sp.attributes
            .insert("project_id".to_string(), JsonValue::String(pid.to_string()));
    }
    sp
}

// =========================================================================
// Bug 1: UTF-8 char-boundary panic & literal backslash in LIKE prefix
// =========================================================================

#[test]
fn like_utf8_backslash_prefix_safe_and_literal() {
    let dir = temp_test_dir("sec_like");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    let base = 1_700_000_000_000_000_000u64;
    db.ingest_spans(vec![
        make_span(tid, "\\éhello", "m1", base, 0.01, None),
        make_span(tid, "éhello", "m1", base + 1, 0.01, None),
        make_span(tid, "a\\b_hit", "m1", base + 2, 0.01, None),
        make_span(tid, "ab_miss", "m1", base + 3, 0.01, None),
    ])
    .unwrap();
    db.flush().unwrap();

    // Must NOT panic on non-ASCII char after backslash in `LIKE '\é%'` and must treat `\` literally!
    let r_utf8 = db
        .query("SELECT name FROM spans WHERE name LIKE '\\é%' ORDER BY name")
        .unwrap();
    assert_eq!(
        r_utf8.rows,
        vec![vec![JsonValue::String("\\éhello".into())]],
        "LIKE '\\é%' must match literal backslash + é without panicking"
    );

    let r_bs = db
        .query("SELECT name FROM spans WHERE name LIKE 'a\\b%' ORDER BY name")
        .unwrap();
    assert_eq!(
        r_bs.rows,
        vec![vec![JsonValue::String("a\\b_hit".into())]],
        "LIKE 'a\\b%' must treat backslash as literal ANSI character, not escape"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 2: Unbounded recursion stack overflow + O(N^2) alloc in CREATE VIEW
// =========================================================================

#[test]
fn nested_create_view_rejected_without_stack_overflow() {
    let mut nested_view = String::new();
    for i in 0..200 {
        nested_view.push_str(&format!("CREATE VIEW v{i} AS "));
    }
    nested_view.push_str("SELECT 1");
    let err = parse_query(&nested_view).expect_err("200-deep nested CREATE VIEW must fail");
    assert!(
        matches!(err, DbError::QueryParse(_)),
        "expected QueryParse error, got {err:?}"
    );

    let mut nested_mv = String::new();
    for i in 0..200 {
        nested_mv.push_str(&format!("CREATE MATERIALIZED VIEW mv{i} AS "));
    }
    nested_mv.push_str("SELECT 1");
    let err_mv =
        parse_query(&nested_mv).expect_err("200-deep nested CREATE MATERIALIZED VIEW must fail");
    assert!(
        matches!(err_mv, DbError::QueryParse(_)),
        "expected QueryParse error for nested MV, got {err_mv:?}"
    );
}

// =========================================================================
// Bug 3: i64 overflow in ISO-8601 timezone offset parsing
// =========================================================================

#[test]
fn iso8601_timezone_overflow_returns_null_no_panic() {
    let dir = temp_test_dir("sec_iso_tz");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    for bad in [
        "SELECT toDateTime64('2025-01-01T00:00:00+999999999999999999:00')",
        "SELECT toDateTime64('2025-01-01T00:00:00+25:00')",
        "SELECT toDateTime64('2025-01-01T00:00:00-05:99')",
        "SELECT toDateTime64('2025-01-01T00:00:00+1:00')",
        "SELECT toDateTime64('2025-01-01T00:00:00+0560')",
    ] {
        let r = db.query(bad).unwrap();
        assert_eq!(
            r.rows[0][0],
            JsonValue::Null,
            "invalid/overflow tz in `{bad}` must yield NULL"
        );
    }

    let valid = db
        .query("SELECT toDateTime64('2025-01-01T01:30:00+01:30') = toDateTime64('2025-01-01T00:00:00Z')")
        .unwrap();
    assert_eq!(valid.rows[0][0], JsonValue::Bool(true));

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 4: Aliased CTE/View INNER/LEFT JOIN on integer `id`
// =========================================================================

#[test]
fn aliased_cte_and_view_int_id_join_returns_rows() {
    let dir = temp_test_dir("sec_cte_view_join");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE TABLE base_l (id Int64, lv String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO base_l VALUES (1, 'L1'), (3, 'L3')")
        .unwrap();
    db.query("CREATE TABLE base_r (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO base_r VALUES (1, 'one'), (2, 'two')")
        .unwrap();
    db.query("CREATE VIEW v_right_int AS SELECT id, label FROM base_r")
        .unwrap();

    let inner = db
        .query(
            "WITH l AS (SELECT id, lv FROM base_l) \
             SELECT a.id, a.lv, b.label FROM l AS a INNER JOIN v_right_int AS b ON a.id = b.id ORDER BY a.id",
        )
        .unwrap();
    assert_eq!(
        inner.rows,
        vec![vec![
            JsonValue::Int(1),
            JsonValue::String("L1".into()),
            JsonValue::String("one".into()),
        ]]
    );

    let left = db
        .query(
            "WITH l AS (SELECT id, lv FROM base_l) \
             SELECT a.id, a.lv, b.label FROM l AS a LEFT JOIN v_right_int AS b ON a.id = b.id ORDER BY a.id",
        )
        .unwrap();
    assert_eq!(
        left.rows,
        vec![
            vec![
                JsonValue::Int(1),
                JsonValue::String("L1".into()),
                JsonValue::String("one".into()),
            ],
            vec![
                JsonValue::Int(3),
                JsonValue::String("L3".into()),
                JsonValue::Null,
            ],
        ]
    );

    let cte_cte = db
        .query(
            "WITH a_cte AS (SELECT 10 AS id, 'A' AS tag), \
                  b_cte AS (SELECT 10 AS id, 'B' AS tag) \
             SELECT a.id, a.tag AS a_tag, b.tag AS b_tag FROM a_cte AS a INNER JOIN b_cte AS b ON a.id = b.id",
        )
        .unwrap();
    assert_eq!(
        cte_cte.rows,
        vec![vec![
            JsonValue::Int(10),
            JsonValue::String("A".into()),
            JsonValue::String("B".into()),
        ]]
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 5: SEMI / ANTI / ANY / ASOF JOIN modifiers
// =========================================================================

#[test]
fn semi_anti_join_execution_and_any_asof_rejected() {
    let dir = temp_test_dir("sec_semi_anti");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE TABLE j_left (id Int64, lval String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE j_right (id Int64, rval String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO j_left VALUES (1, 'L1'), (2, 'L2'), (3, 'L3')")
        .unwrap();
    // Duplicate key 1 in right, plus unmatched key 4
    db.query("INSERT INTO j_right VALUES (1, 'R1a'), (1, 'R1b'), (4, 'R4')")
        .unwrap();

    let ls = db
        .query("SELECT a.id, a.lval FROM j_left AS a LEFT SEMI JOIN j_right AS b ON a.id = b.id ORDER BY a.id")
        .unwrap();
    assert_eq!(
        ls.rows,
        vec![vec![JsonValue::Int(1), JsonValue::String("L1".into())]],
        "LEFT SEMI JOIN must emit matching left row ONCE even with duplicate right matches"
    );

    let la = db
        .query("SELECT a.id, a.lval FROM j_left AS a LEFT ANTI JOIN j_right AS b ON a.id = b.id ORDER BY a.id")
        .unwrap();
    assert_eq!(
        la.rows,
        vec![
            vec![JsonValue::Int(2), JsonValue::String("L2".into())],
            vec![JsonValue::Int(3), JsonValue::String("L3".into())],
        ],
        "LEFT ANTI JOIN must emit ONLY unmatched left rows"
    );

    let rs = db
        .query("SELECT b.id, b.rval FROM j_left AS a RIGHT SEMI JOIN j_right AS b ON a.id = b.id ORDER BY b.rval")
        .unwrap();
    assert_eq!(
        rs.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("R1a".into())],
            vec![JsonValue::Int(1), JsonValue::String("R1b".into())],
        ],
        "RIGHT SEMI JOIN must emit matching right rows"
    );

    let ra = db
        .query("SELECT b.id, b.rval FROM j_left AS a RIGHT ANTI JOIN j_right AS b ON a.id = b.id ORDER BY b.id")
        .unwrap();
    assert_eq!(
        ra.rows,
        vec![vec![JsonValue::Int(4), JsonValue::String("R4".into())]],
        "RIGHT ANTI JOIN must emit ONLY unmatched right rows"
    );

    // ANY LEFT / ANY INNER JOIN MUST deduplicate matches (at most 1 right row per left row, NOT discarded!)
    let any_left = db
        .query(
            "SELECT a.id, b.rval FROM j_left a ANY LEFT JOIN j_right b ON a.id = b.id ORDER BY a.id",
        )
        .unwrap();
    assert_eq!(
        any_left.rows.len(),
        3,
        "ANY LEFT JOIN must emit exactly 1 row per left row (not duplicate id=1!), got: {:?}",
        any_left.rows
    );
    assert_eq!(any_left.rows[0][0], JsonValue::Int(1));
    assert!(
        matches!(&any_left.rows[0][1], JsonValue::String(s) if s == "R1a" || s == "R1b"),
        "matched id=1 must carry one of R1a/R1b, got {:?}",
        any_left.rows[0]
    );
    assert_eq!(any_left.rows[1], vec![JsonValue::Int(2), JsonValue::Null]);
    assert_eq!(any_left.rows[2], vec![JsonValue::Int(3), JsonValue::Null]);

    let any_inner = db
        .query(
            "SELECT a.id FROM j_left a LEFT ANY JOIN j_right b ON a.id = b.id ORDER BY a.id",
        )
        .unwrap();
    assert_eq!(any_inner.rows.len(), 3);

    let any_only_inner = db
        .query("SELECT a.id FROM j_left a ANY JOIN j_right b ON a.id = b.id ORDER BY a.id")
        .unwrap();
    assert_eq!(
        any_only_inner.rows,
        vec![vec![JsonValue::Int(1)]],
        "ANY INNER JOIN must emit matching id=1 ONCE (not twice for R1a & R1b!)"
    );

    // ASOF modifiers (and ANY FULL / ANY CROSS) MUST return QueryParse error instead of being silently discarded!
    for unsupported in [
        "SELECT * FROM j_left a ASOF LEFT JOIN j_right b ON a.id = b.id",
        "SELECT * FROM j_left a LEFT ASOF JOIN j_right b ON a.id = b.id",
        "SELECT * FROM j_left a ASOF JOIN j_right b ON a.id = b.id",
        "SELECT * FROM j_left a ANY FULL JOIN j_right b ON a.id = b.id",
        "SELECT * FROM j_left a ANY CROSS JOIN j_right b",
    ] {
        let err = parse_query(unsupported)
            .expect_err(&format!("unsupported join modifier must error: {unsupported}"));
        assert!(
            matches!(err, DbError::QueryParse(_)),
            "expected QueryParse for `{unsupported}`, got {err:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 6: Same-side equality conjunct in ON (`a.id = b.id AND a.x = a.y`)
// =========================================================================

#[test]
fn join_same_side_equality_conjunct_in_on() {
    let dir = temp_test_dir("sec_same_side_on");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE TABLE s_a (id Int64, x Int64, y Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE s_b (id Int64, p Int64, q Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO s_a VALUES (1, 10, 10), (2, 10, 20), (3, 30, 30)")
        .unwrap();
    db.query("INSERT INTO s_b VALUES (1, 5, 5, 'ok1'), (2, 5, 5, 'bad_a'), (3, 5, 9, 'bad_b')")
        .unwrap();

    let r1 = db
        .query(
            "SELECT a.id, b.label FROM s_a AS a INNER JOIN s_b AS b \
             ON a.id = b.id AND a.x = a.y ORDER BY a.id",
        )
        .unwrap();
    assert_eq!(
        r1.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("ok1".into())],
            vec![JsonValue::Int(3), JsonValue::String("bad_b".into())],
        ]
    );

    let r2 = db
        .query(
            "SELECT a.id, b.label FROM s_a AS a INNER JOIN s_b AS b \
             ON a.id = b.id AND a.x = a.y AND b.p = b.q ORDER BY a.id",
        )
        .unwrap();
    assert_eq!(
        r2.rows,
        vec![vec![JsonValue::Int(1), JsonValue::String("ok1".into())]]
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bugs 7, 8, 17: expr_vm integer division, BETWEEN 3VL, and Inf/NaN -> NULL
// parity across 10 rows (scalar) vs 300 rows (expr_vm)
// =========================================================================

#[test]
fn test_17_expr_vm_div_between_3vl_and_inf_null_parity() {
    let dir = temp_test_dir("sec_08_17_vm_parity");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE TABLE t10 (id Int64, v Int64, f Float64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE t300 (id Int64, v Int64, f Float64) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    let mut vals10 = Vec::new();
    for i in 1..=10i64 {
        vals10.push(format!("({i}, {i}, 1e308)"));
    }
    db.query(&format!("INSERT INTO t10 VALUES {}", vals10.join(",")))
        .unwrap();

    let mut vals300 = Vec::new();
    for i in 1..=300i64 {
        vals300.push(format!("({i}, {i}, 1e308)"));
    }
    db.query(&format!("INSERT INTO t300 VALUES {}", vals300.join(",")))
        .unwrap();

    // Bug 7: `1 / 2` and `CAST(3 AS INT) / CAST(2 AS INT)` and `v / 2` parity at 10 vs 300 rows!
    for tbl in ["t10", "t300"] {
        let r = db
            .query(&format!(
                "SELECT 1 / 2 AS lit_div, CAST(3 AS INT) / CAST(2 AS INT) AS cast_div, \
                        v / 2 AS col_div FROM {tbl} WHERE id = 1"
            ))
            .unwrap();
        assert_eq!(r.rows.len(), 1, "expected 1 row from {tbl}");
        assert!(
            (r.rows[0][0].as_f64().unwrap() - 0.5).abs() < 1e-12,
            "{tbl}: 1 / 2 must be 0.5, got {:?}",
            r.rows[0][0]
        );
        assert!(
            (r.rows[0][1].as_f64().unwrap() - 1.5).abs() < 1e-12,
            "{tbl}: CAST(3 AS INT) / CAST(2 AS INT) must be 1.5, got {:?}",
            r.rows[0][1]
        );
        assert!(
            (r.rows[0][2].as_f64().unwrap() - 0.5).abs() < 1e-12,
            "{tbl}: v / 2 must be 0.5, got {:?}",
            r.rows[0][2]
        );
    }

    // Bug 8: BETWEEN / NOT BETWEEN 3VL NULL parity at 10 rows vs 300 rows!
    for tbl in ["t10", "t300"] {
        let r = db
            .query(&format!(
                "SELECT (5 BETWEEN 10 AND NULL) AS b1, \
                        (5 NOT BETWEEN 10 AND NULL) AS b2, \
                        (5 BETWEEN NULL AND 3) AS b3, \
                        (5 NOT BETWEEN NULL AND 3) AS b4, \
                        (5 BETWEEN 1 AND NULL) AS b5, \
                        (5 NOT BETWEEN 1 AND NULL) AS b6 \
                 FROM {tbl} WHERE id = 1"
            ))
            .unwrap();
        assert_eq!(
            r.rows[0],
            vec![
                JsonValue::Bool(false),
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Bool(true),
                JsonValue::Null,
                JsonValue::Null,
            ],
            "BETWEEN 3VL mismatch on {tbl}"
        );
    }

    // Bug 17: Inf/NaN -> NULL in expr_vm AND SQL parity on 10 vs 300 rows!
    for tbl in ["t10", "t300"] {
        let r = db
            .query(&format!("SELECT f * 10.0 AS inf_mul, f + f AS inf_add FROM {tbl} WHERE id = 1"))
            .unwrap();
        assert_eq!(r.rows[0][0], JsonValue::Null, "{tbl}: 1e308 * 10.0 must be NULL");
        assert_eq!(r.rows[0][1], JsonValue::Null, "{tbl}: 1e308 + 1e308 must be NULL");
    }

    // Direct expr_vm check: 1 / 2 -> 0.5 AND Inf/NaN -> validity bit cleared (NULL)
    let mut batch = VmColumnBatch::new(3);
    batch.add_f64_col("x", vec![1e308, 1e308, f64::NAN], None);
    batch.add_f64_col("y", vec![10.0, 1e-308, 2.0], None);
    batch.add_i64_col("a", vec![1, 3, 5], None);
    batch.add_i64_col("b", vec![2, 2, 2], None);
    let schema = vec![
        ("x".into(), VmType::F64),
        ("y".into(), VmType::F64),
        ("a".into(), VmType::I64),
        ("b".into(), VmType::I64),
    ];
    let mul_inf = Expr::Binary {
        left: Box::new(Expr::Column("x".into())),
        op: BinOp::Mul,
        right: Box::new(Expr::Column("y".into())),
    };
    let (_, valid_mul) = compile_expr(&mul_inf, &schema).unwrap().eval_f64(&batch);
    assert_eq!(valid_mul[0] & 1, 0, "1e308 * 10.0 must clear validity bit");
    assert_eq!((valid_mul[0] >> 2) & 1, 0, "NaN * 2.0 must clear validity bit");

    let div_inf = Expr::Binary {
        left: Box::new(Expr::Column("x".into())),
        op: BinOp::Div,
        right: Box::new(Expr::Column("y".into())),
    };
    let (_, valid_div) = compile_expr(&div_inf, &schema).unwrap().eval_f64(&batch);
    assert_eq!((valid_div[0] >> 1) & 1, 0, "1e308 / 1e-308 -> Inf must clear validity bit");

    let int_div = Expr::Binary {
        left: Box::new(Expr::Column("a".into())),
        op: BinOp::Div,
        right: Box::new(Expr::Column("b".into())),
    };
    let prog = compile_expr(&int_div, &schema).unwrap();
    assert_eq!(prog.result_type, VmType::F64);
    let (vals, valid) = prog.eval_f64(&batch);
    assert_eq!(valid[0] & 0b111, 0b111);
    assert!((vals[0] - 0.5).abs() < 1e-12);
    assert!((vals[1] - 1.5).abs() < 1e-12);
    assert!((vals[2] - 2.5).abs() < 1e-12);

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 9: Array-literal `[NOT] IN [...]` 3VL NULL & case-sensitivity
// =========================================================================

#[test]
fn bracket_in_list_3vl_null_and_case_sensitive() {
    let dir = temp_test_dir("sec_bracket_in");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let r = db
        .query(
            "SELECT (1 IN [2, NULL]) AS in_null, \
                    (1 NOT IN [2, NULL]) AS not_in_null, \
                    (2 IN [2, NULL]) AS in_hit, \
                    (2 NOT IN [2, NULL]) AS not_in_hit, \
                    ('ABC' IN ['abc']) AS case_miss, \
                    ('abc' IN ['abc']) AS case_hit, \
                    (1 NOT IN [1 + 1, NULL]) AS expr_not_in_null",
        )
        .unwrap();
    assert_eq!(
        r.rows[0],
        vec![
            JsonValue::Null,
            JsonValue::Null,
            JsonValue::Bool(true),
            JsonValue::Bool(false),
            JsonValue::Bool(false),
            JsonValue::Bool(true),
            JsonValue::Null,
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 10: `to_group_key` Int/Float & `-0.0`/`+0.0` normalization
// =========================================================================

#[test]
fn group_key_int_float_and_signed_zero_normalization() {
    let dir = temp_test_dir("sec_group_key");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let r_in = db.query("SELECT 1 IN (SELECT 1.0)").unwrap();
    assert_eq!(r_in.rows[0][0], JsonValue::Bool(true));

    let r_zero = db
        .query("SELECT DISTINCT x FROM (SELECT 0.0 AS x UNION ALL SELECT -0.0 AS x UNION ALL SELECT 0 AS x)")
        .unwrap();
    assert_eq!(
        r_zero.rows.len(),
        1,
        "0.0, -0.0, and 0 must deduplicate to 1 DISTINCT row, got {:?}",
        r_zero.rows
    );

    let r_int_flt = db
        .query("SELECT DISTINCT x FROM (SELECT 42 AS x UNION ALL SELECT 42.0 AS x)")
        .unwrap();
    assert_eq!(r_int_flt.rows.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 11: COUNT(DISTINCT) tiny floats & exact count under spill
// =========================================================================

#[test]
fn count_distinct_tiny_floats_and_no_spill_hll_downgrade() {
    let dir = temp_test_dir("sec_count_distinct");
    let mut cfg = DbConfig::new(&dir);
    // Low spill threshold so GROUP BY spill triggers even on modest cardinality!
    cfg.query_spill_threshold_bytes = Some(4 * 1024);
    let db = TrajectDb::open(cfg).unwrap();

    let tid = TraceId::new_random();
    let base = 1_700_000_000_000_000_000u64;
    let mut spans = Vec::new();
    // 5 distinct tiny floats < 1e-4 (previously all formatted to "0.0000"!)
    for (idx, cost) in [0.00001, 0.00002, 0.00003, 0.00004, 0.00005]
        .iter()
        .enumerate()
    {
        spans.push(make_span(tid, "tiny", "m1", base + idx as u64, *cost, None));
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let r_tiny = db
        .query("SELECT COUNT(DISTINCT cost_usd) AS cd FROM spans")
        .unwrap();
    assert_eq!(
        r_tiny.rows[0][0].as_i64(),
        Some(5),
        "COUNT(DISTINCT cost_usd) on tiny floats must NOT collapse to 1"
    );

    // Exact COUNT(DISTINCT) on a custom table with enough rows to exceed 4 KiB spill budget!
    db.query("CREATE TABLE cd_spill (grp String, v Int64) ENGINE = MergeTree ORDER BY grp")
        .unwrap();
    let mut vals = Vec::new();
    for i in 0..300i64 {
        let g = format!("g{}", i % 3);
        // 100 distinct values per group (repeated twice = 600 rows total)
        let v = i / 3;
        vals.push(format!("('{g}', {v})"));
        vals.push(format!("('{g}', {v})"));
    }
    db.query(&format!("INSERT INTO cd_spill VALUES {}", vals.join(",")))
        .unwrap();
    let r_sp = db
        .query("SELECT grp, COUNT(DISTINCT v) AS exact_cd FROM cd_spill GROUP BY grp ORDER BY grp")
        .unwrap();
    assert_eq!(r_sp.rows.len(), 3);
    for row in &r_sp.rows {
        assert_eq!(
            row[1].as_i64(),
            Some(100),
            "exact COUNT(DISTINCT) must NEVER be downgraded to approximate HLL on spill"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 12: HAVING without GROUP BY / projected agg & WITH ROLLUP HAVING
// =========================================================================

#[test]
fn having_without_group_by_and_with_rollup() {
    let dir = temp_test_dir("sec_having");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE TABLE h_tbl (dept String, amt Int64) ENGINE = MergeTree ORDER BY dept")
        .unwrap();
    db.query("INSERT INTO h_tbl VALUES ('eng', 10), ('eng', 20), ('sales', 5)")
        .unwrap();

    // HAVING without GROUP BY and without any projected aggregate
    let h_false = db
        .query("SELECT 1 AS ok FROM h_tbl HAVING COUNT(*) > 10")
        .unwrap();
    assert!(
        h_false.rows.is_empty(),
        "HAVING COUNT(*) > 10 on 3-row table must return 0 rows, got {:?}",
        h_false.rows
    );

    let h_true = db
        .query("SELECT 1 AS ok FROM h_tbl HAVING COUNT(*) = 3")
        .unwrap();
    assert_eq!(h_true.rows, vec![vec![JsonValue::Int(1)]]);

    // GROUP BY ... WITH ROLLUP + HAVING: total is 35, eng is 30, sales is 5
    let r_gt100 = db
        .query("SELECT dept, SUM(amt) AS s FROM h_tbl GROUP BY dept WITH ROLLUP HAVING SUM(amt) > 100")
        .unwrap();
    assert!(
        r_gt100.rows.is_empty(),
        "WITH ROLLUP grand total (35) must be filtered out by HAVING SUM(amt) > 100, got {:?}",
        r_gt100.rows
    );

    let r_gt32 = db
        .query("SELECT dept, SUM(amt) AS s FROM h_tbl GROUP BY dept WITH ROLLUP HAVING SUM(amt) > 32")
        .unwrap();
    assert_eq!(
        r_gt32.rows,
        vec![vec![JsonValue::Null, JsonValue::Int(35)]],
        "ONLY the grand total (35) passes HAVING SUM(amt) > 32"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 13: unwrap_vec_pred_lit (`start_ns < toDateTime(1700000000)`) & startsWith `_`/`%`
// =========================================================================

#[test]
fn vec_pred_todatetime_and_startswith_wildcards() {
    let dir = temp_test_dir("sec_vec_pred");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(tid, "a_b_match", "m1", 1_699_000_000_000_000_000, 0.01, None),
        make_span(tid, "axb_nomatch", "m1", 1_701_000_000_000_000_000, 0.01, None),
        make_span(tid, "a%b_pct", "m1", 1_702_000_000_000_000_000, 0.01, None),
    ])
    .unwrap();
    db.flush().unwrap();

    // `toDateTime(1700000000)` is 1_700_000_000_000_000_000 ns (NOT 1_700_000_000 ns!)
    let r_dt = db
        .query("SELECT name FROM spans WHERE start_ns < toDateTime(1700000000)")
        .unwrap();
    assert_eq!(
        r_dt.rows,
        vec![vec![JsonValue::String("a_b_match".into())]],
        "start_ns < toDateTime(1700000000) must evaluate toDateTime instead of stripping it"
    );

    // `startsWith(name, 'a_b')` must NOT treat `_` as LIKE wildcard!
    let r_sw = db
        .query("SELECT name FROM spans WHERE startsWith(name, 'a_b')")
        .unwrap();
    assert_eq!(
        r_sw.rows,
        vec![vec![JsonValue::String("a_b_match".into())]],
        "startsWith(name, 'a_b') must NOT match 'axb_nomatch'"
    );

    let r_sw_pct = db
        .query("SELECT name FROM spans WHERE startsWith(name, 'a%b')")
        .unwrap();
    assert_eq!(
        r_sw_pct.rows,
        vec![vec![JsonValue::String("a%b_pct".into())]],
        "startsWith(name, 'a%b') must NOT treat '%' as wildcard"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 14: mv_rewrite `literal_to_timestamp_ns` verbatim integer nanoseconds
// =========================================================================

#[test]
fn mv_rewrite_integer_nanoseconds_not_rescaled() {
    let dir = temp_test_dir("sec_mv_ts");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let mv = MaterializedViewDef::new(
        "mv_hourly_ts",
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::TimeBucket {
            column: "start_ns".into(),
            granularity: TimeBucketGranularity::Hour,
            alias: "hr".into(),
        }],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
    );
    db.mv_catalog().create_mv(mv, false).unwrap();

    let tid = TraceId::new_random();
    // 2023-11-14T22:00:00Z = 1_699_999_200_000_000_000 ns (exact hour boundary!)
    // +1 hour = 1_700_002_800_000_000_000 ns
    let h0 = 1_699_999_200_000_000_000u64;
    let h1 = h0 + 3_600_000_000_000u64;
    db.ingest_spans(vec![make_span(tid, "modern", "m1", h0 + 1000, 0.01, None)])
        .unwrap();
    db.flush().unwrap();

    // Passing epoch SECONDS (`1699999200` / `1700002800`) as raw integer nanosecond bounds MUST NOT
    // be silently rescaled * 1e9 by MV rewrite into matching the 2023 span!
    let res_sec = db
        .query(&format!(
            "SELECT COUNT(*) AS cnt FROM spans WHERE start_ns >= {} AND start_ns < {}",
            h0 / 1_000_000_000,
            h1 / 1_000_000_000
        ))
        .unwrap();
    assert_eq!(
        res_sec.rows[0][0].as_i64(),
        Some(0),
        "raw integer seconds must NOT be rescaled * 1e9 by mv_rewrite::literal_to_timestamp_ns"
    );

    // Passing exact nanosecond integer bounds MUST match the 2023 span via MV rewrite (0 segments scanned)!
    let res_ns = db
        .query(&format!(
            "SELECT COUNT(*) AS cnt FROM spans WHERE start_ns >= {h0} AND start_ns < {h1}"
        ))
        .unwrap();
    assert_eq!(res_ns.rows[0][0].as_i64(), Some(1));
    assert_eq!(
        res_ns.segments_scanned, 0,
        "exact nanosecond hour-aligned query should still be served by MV rewrite"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 15: CBO illegal non-associative reordering of (A LEFT JOIN B) INNER JOIN C
// =========================================================================

#[test]
fn cbo_preserves_left_join_boundary_and_never_drops_predicates() {
    let mk = |name: &str, rows: u64, ndv: u64| TableStats {
        name: name.to_string(),
        row_count: rows,
        avg_row_bytes: 64,
        column_ndv: HashMap::from([("id".into(), ndv), ("cid".into(), ndv)]),
        selectivity: 1.0,
    };

    // `(A LEFT JOIN B ON a.id = b.id) INNER JOIN C ON b.cid = c.id`
    // Even though B (100 rows) + C (10 rows) are tiny compared to A (1,000,000 rows),
    // joining B INNER JOIN C *below* A LEFT JOIN is semantically illegal!
    let tables = vec![
        mk("A", 1_000_000, 10_000),
        mk("B", 100, 100),
        mk("C", 10, 10),
    ];
    let edges = vec![
        JoinEdge {
            left_rel: 0,
            right_rel: 1,
            left_col: "id".into(),
            right_col: "id".into(),
            join_type: CboJoinType::Left,
        },
        JoinEdge {
            left_rel: 1,
            right_rel: 2,
            left_col: "cid".into(),
            right_col: "id".into(),
            join_type: CboJoinType::Inner,
        },
    ];
    let plan = CostBasedJoinOptimizer::optimize(&tables, &edges).expect("flat join list");

    // Root MUST be the outer `Inner` join with `C` on one side and `(A LEFT JOIN B)` on the other!
    match &plan {
        JoinPlanNode::HashJoin {
            build,
            probe,
            join_type,
            join_keys,
            ..
        } => {
            assert_eq!(
                *join_type,
                CboJoinType::Inner,
                "root must be outer INNER JOIN, not rewritten to LEFT JOIN:\n{}",
                plan.format_explain()
            );
            assert!(
                !join_keys.is_empty(),
                "root INNER JOIN must preserve join keys (never keyless CROSS JOIN)"
            );
            let has_inner_left = matches!(
                build.as_ref(),
                JoinPlanNode::HashJoin {
                    join_type: CboJoinType::Left,
                    ..
                }
            ) || matches!(
                probe.as_ref(),
                JoinPlanNode::HashJoin {
                    join_type: CboJoinType::Left,
                    ..
                }
            );
            assert!(
                has_inner_left,
                "(A LEFT JOIN B) must remain intact beneath outer INNER JOIN:\n{}",
                plan.format_explain()
            );
        }
        _ => panic!("expected HashJoin plan"),
    }

    // Mixed non-Inner edges (Left + Anti) must NEVER drop join predicates into a keyless CROSS JOIN
    let tables4 = vec![
        mk("T0", 10_000, 1_000),
        mk("T1", 100, 100),
        mk("T2", 50, 50),
        mk("T3", 20, 20),
    ];
    let mixed_edges = vec![
        JoinEdge {
            left_rel: 0,
            right_rel: 1,
            left_col: "id".into(),
            right_col: "id".into(),
            join_type: CboJoinType::Left,
        },
        JoinEdge {
            left_rel: 1,
            right_rel: 2,
            left_col: "cid".into(),
            right_col: "id".into(),
            join_type: CboJoinType::Semi,
        },
        JoinEdge {
            left_rel: 0,
            right_rel: 3,
            left_col: "cid".into(),
            right_col: "id".into(),
            join_type: CboJoinType::Anti,
        },
    ];
    let mixed_plan =
        CostBasedJoinOptimizer::optimize(&tables4, &mixed_edges).expect("flat join list");
    assert!(
        !mixed_plan.format_explain().contains("CROSS"),
        "connected mixed-join plan must NEVER drop predicates into CROSS:\n{}",
        mixed_plan.format_explain()
    );
}

// =========================================================================
// Bug 16: Signed overflow in `div_euclid(step) * step` on `i64::MIN`
// =========================================================================

#[test]
fn i64_min_datetime_floor_no_overflow_panic() {
    let dir = temp_test_dir("sec_i64_min");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    for sql in [
        "SELECT toDateTime(-9223372036854775808)",
        "SELECT toDateTime64(-9223372036854775808, 3)",
        "SELECT toStartOfInterval(-9223372036854775808, INTERVAL 5 MINUTE)",
        "SELECT parseDateTime64BestEffort('-9223372036854775808', 3)",
    ] {
        let r = db.query(sql).unwrap();
        assert_eq!(r.rows.len(), 1, "query must not panic: {sql}");
    }

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 18: Negative scientific notation in lexer (`-1e5`, `-1.5e3`)
// =========================================================================

#[test]
fn lexer_negative_scientific_notation() {
    let dir = temp_test_dir("sec_neg_sci");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let r = db
        .query("SELECT -1e5 AS a, -1.5e3 AS b, -2.5e-2 AS c, 10 - 1e2 AS d")
        .unwrap();
    assert!((r.rows[0][0].as_f64().unwrap() - (-100_000.0)).abs() < 1e-9);
    assert!((r.rows[0][1].as_f64().unwrap() - (-1_500.0)).abs() < 1e-9);
    assert!((r.rows[0][2].as_f64().unwrap() - (-0.025)).abs() < 1e-12);
    assert!((r.rows[0][3].as_f64().unwrap() - (-90.0)).abs() < 1e-9);

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 19: Spans self-join across different `project_id`s
// =========================================================================

#[test]
fn spans_self_join_different_project_ids_not_pruned() {
    let dir = temp_test_dir("sec_self_join");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let shared_tid = TraceId::new_random();
    let base = 1_700_000_000_000_000_000u64;

    // Flush into separate segments so project_bloom would have falsely pruned p2!
    db.ingest_spans(vec![make_span(
        shared_tid,
        "span_p1",
        "m1",
        base,
        0.01,
        Some("proj_one"),
    )])
    .unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![make_span(
        shared_tid,
        "span_p2",
        "m2",
        base + 10,
        0.02,
        Some("proj_two"),
    )])
    .unwrap();
    db.flush().unwrap();

    let res = db
        .query(
            "SELECT a.name AS a_name, b.name AS b_name FROM spans AS a INNER JOIN spans AS b \
             ON a.trace_id = b.trace_id \
             WHERE a.project_id = 'proj_one' AND b.project_id = 'proj_two'",
        )
        .unwrap();
    assert_eq!(
        res.rows,
        vec![vec![
            JsonValue::String("span_p1".into()),
            JsonValue::String("span_p2".into()),
        ]],
        "spans self-join across distinct project_ids must NOT propagate left project_id onto right"
    );

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 20: Window functions (`COUNT(col)`, `MIN/MAX OVER ()`, `SUM(NULL)`, `LAG/LEAD(..., 0)`)
// =========================================================================

#[test]
fn window_function_correctness() {
    let dir = temp_test_dir("sec_window");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE TABLE w_tbl (id Int64, grp String, x Nullable(Int64)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO w_tbl VALUES \
         (1, 'g1', 30), \
         (2, 'g1', NULL), \
         (3, 'g1', 10), \
         (4, 'g2', NULL), \
         (5, 'g2', NULL)",
    )
    .unwrap();

    // COUNT(x) OVER () counts only non-nulls (2 in g1, 0 in g2); COUNT(*) OVER () counts all rows (3 in g1, 2 in g2)
    // MIN(x) OVER () / MAX(x) OVER () without ORDER BY returns full-partition min/max (10 / 30 on EVERY g1 row!)
    // SUM(x) OVER () returns NULL when all values in partition are NULL (g2)!
    let r = db
        .query(
            "SELECT id, \
                    COUNT(x) OVER (PARTITION BY grp) AS cnt_x, \
                    COUNT(*) OVER (PARTITION BY grp) AS cnt_all, \
                    MIN(x) OVER (PARTITION BY grp) AS min_x, \
                    MAX(x) OVER (PARTITION BY grp) AS max_x, \
                    SUM(x) OVER (PARTITION BY grp) AS sum_x, \
                    LAG(x, 0) OVER (PARTITION BY grp ORDER BY id) AS lag0, \
                    LEAD(x, 0) OVER (PARTITION BY grp ORDER BY id) AS lead0 \
             FROM w_tbl ORDER BY id",
        )
        .unwrap();

    assert_eq!(r.rows.len(), 5);
    // Row id=1 (g1, x=30): full-partition min MUST be 10 (NOT 30!), max=30, cnt_x=2, cnt_all=3, lag0=30, lead0=30
    assert_eq!(r.rows[0][1].as_i64(), Some(2));
    assert_eq!(r.rows[0][2].as_i64(), Some(3));
    assert_eq!(r.rows[0][3].as_i64(), Some(10));
    assert_eq!(r.rows[0][4].as_i64(), Some(30));
    assert_eq!(r.rows[0][5].as_f64(), Some(40.0));
    assert_eq!(r.rows[0][6].as_i64(), Some(30));
    assert_eq!(r.rows[0][7].as_i64(), Some(30));

    // Row id=4 (g2, x=NULL): all values NULL -> cnt_x=0, cnt_all=2, min=NULL, max=NULL, sum=NULL (NOT 0.0!)
    assert_eq!(r.rows[3][1].as_i64(), Some(0));
    assert_eq!(r.rows[3][2].as_i64(), Some(2));
    assert_eq!(r.rows[3][3], JsonValue::Null);
    assert_eq!(r.rows[3][4], JsonValue::Null);
    assert_eq!(r.rows[3][5], JsonValue::Null);
    assert_eq!(r.rows[3][6], JsonValue::Null);
    assert_eq!(r.rows[3][7], JsonValue::Null);

    // Running COUNT(x) OVER (ORDER BY id) & running SUM(x) OVER (ORDER BY id) on g2 (all NULL)
    let r_run = db
        .query(
            "SELECT id, \
                    COUNT(x) OVER (PARTITION BY grp ORDER BY id) AS r_cnt_x, \
                    SUM(x) OVER (PARTITION BY grp ORDER BY id) AS r_sum_x \
             FROM w_tbl ORDER BY id",
        )
        .unwrap();
    // g1: id=1 (x=30) -> cnt=1, id=2 (NULL) -> cnt=1, id=3 (x=10) -> cnt=2
    assert_eq!(r_run.rows[0][1].as_i64(), Some(1));
    assert_eq!(r_run.rows[1][1].as_i64(), Some(1));
    assert_eq!(r_run.rows[2][1].as_i64(), Some(2));
    // g2: all NULL -> running SUM must be NULL
    assert_eq!(r_run.rows[3][1].as_i64(), Some(0));
    assert_eq!(r_run.rows[3][2], JsonValue::Null);
    assert_eq!(r_run.rows[4][2], JsonValue::Null);

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bug 21: `ExternalHashAggregator::flush_partitions` >64 MiB multi-frame spill
// =========================================================================

#[test]
fn external_hash_aggregator_over_64mib_partition_multi_frame_spill() {
    let dir = temp_test_dir("sec_spill_64mb");
    // 2 partitions, huge budget so ALL groups accumulate in memory and flush in ONE single
    // `flush_partitions()` call where each partition holds ~36-40 MiB -> push ~140 MiB across
    // 2 partitions (~70 MiB per partition > 64 MiB MAX_SPILL_FRAME_BYTES!)
    let mut agg = ExternalHashAggregator::with_partitions(&dir, 140 * 1024 * 1024, 2);
    let payload = "x".repeat(512 * 1024); // 512 KiB string per group
    let n_groups = 280usize; // ~140 MiB total (~70 MiB per partition)
    for i in 0..n_groups {
        agg.merge_group(
            vec![SpillGroupKey::Int(i as i64)],
            vec![
                SpillAcc::Count(1),
                SpillAcc::AnyVal(Some(JsonValue::String(payload.clone())), false),
            ],
        )
        .unwrap();
    }
    assert!(
        agg.spill_flushes() >= 1,
        "expected at least 1 spill flush once working set crossed 140 MiB"
    );

    let mut seen = 0usize;
    let mut total_cnt = 0u64;
    agg.finalize_each(|k, accs| {
        assert_eq!(k.len(), 1);
        if let SpillAcc::Count(c) = accs[0] {
            total_cnt += c;
        }
        seen += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, n_groups);
    assert_eq!(total_cnt, n_groups as u64);

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Bugs 22-27: RBAC / RLS / Path Security Hardening in `executor.rs`
// =========================================================================

#[test]
fn create_clickhouse_mv_rbac_rls_and_populate_filtering() {
    let dir = temp_test_dir("sec_mv_rbac");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE ROLE admin_su SUPERUSER WRITE API_KEY 'k_su'")
        .unwrap();
    db.query("CREATE ROLE tenant_a WRITE API_KEY 'k_ta'")
        .unwrap();
    db.query("GRANT WRITE ON * TO tenant_a").unwrap();
    db.query("CREATE ROLE tenant_b WRITE API_KEY 'k_tb'")
        .unwrap();
    db.query("GRANT WRITE ON * TO tenant_b").unwrap();
    db.query("CREATE ROLE unscoped_writer WRITE API_KEY 'k_uw'")
        .unwrap();
    db.query("GRANT WRITE ON * TO unscoped_writer").unwrap();
    db.query("CREATE ROLE spans_only_writer WRITE API_KEY 'k_so'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO spans_only_writer")
        .unwrap();

    db.query("CREATE POLICY pol_ta_spans ON spans FOR tenant_a USING project_id = 'proj_a'")
        .unwrap();
    db.query("CREATE POLICY pol_tb_spans ON spans FOR tenant_b USING project_id = 'proj_b'")
        .unwrap();
    db.query("CREATE POLICY pol_ta_scores ON scores FOR tenant_a USING name = 'allowed_metric'")
        .unwrap();

    // tenant_a creates a private custom table with rows; tenant_b MUST NOT create an MV over it (even WITHOUT POPULATE!)
    db.query_as_role(
        "CREATE TABLE ta_priv_src (id Int64, region String, amt Float64) ENGINE = MergeTree ORDER BY id",
        Some("tenant_a"),
    )
    .unwrap();
    assert!(
        db.query_as_role(
            "CREATE MATERIALIZED VIEW tb_steal_mv ENGINE = AggregatingMergeTree ORDER BY region AS \
             SELECT region, sumState(amt) AS s FROM ta_priv_src GROUP BY region",
            Some("tenant_b"),
        )
        .is_err(),
        "tenant_b MUST be denied creating MV over tenant_a's private table even without POPULATE"
    );

    // Role restricted to `allowed_tables = [spans]` MUST NOT create MV over `scores` (even without POPULATE!)
    assert!(
        db.query_as_role(
            "CREATE MATERIALIZED VIEW so_scores_mv ENGINE = AggregatingMergeTree ORDER BY name AS \
             SELECT name, countState() AS c FROM scores GROUP BY name",
            Some("spans_only_writer"),
        )
        .is_err(),
        "spans_only_writer MUST be denied creating MV over forbidden `scores` table"
    );

    // Non-admin WITHOUT RLS/tenant_scope in a multi-tenant DB MUST NOT create unscoped MV over `spans`
    assert!(
        db.query_as_role(
            "CREATE MATERIALIZED VIEW uw_global_mv ENGINE = AggregatingMergeTree ORDER BY model AS \
             SELECT model, countState() AS c FROM spans GROUP BY model",
            Some("unscoped_writer"),
        )
        .is_err(),
        "unscoped non-admin must be denied creating unscoped MV in a multi-tenant DB"
    );

    // tenant_a creating MV over `spans` populates `def.rls_filters`!
    db.query_as_role(
        "CREATE MATERIALIZED VIEW ta_spans_mv ENGINE = AggregatingMergeTree ORDER BY model AS \
         SELECT model, countState() AS c FROM spans GROUP BY model",
        Some("tenant_a"),
    )
    .unwrap();
    let mv_def = db.mv_catalog().get_mv("ta_spans_mv").unwrap().unwrap();
    assert_eq!(
        mv_def.rls_filters,
        vec![("project_id".to_string(), "proj_a".to_string())],
        "MV must record creator's resolved RLS filters"
    );

    // Scores POPULATE must enforce ALL `rls_policies` on `scores` (not only tenant_scope)!
    let tid = TraceId::new_random();
    let mk_score = |id: &str, name: &str, proj: &str| EvalScore {
        score_id: id.into(),
        trace_id: tid,
        span_id: None,
        name: name.into(),
        value_num: Some(1.0),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: format!("{{\"project_id\":\"{proj}\"}}"),
        experiment_id: "exp1".into(),
        dataset_item_id: String::new(),
        created_ns: 1_700_000_000_000_000_000,
        version_ns: 1_700_000_000_000_000_000,
    };
    db.put_score(mk_score("s1", "allowed_metric", "proj_a")).unwrap();
    db.put_score(mk_score("s2", "secret_metric", "proj_a")).unwrap();
    db.put_score(mk_score("s3", "allowed_metric", "proj_b")).unwrap();

    db.query_as_role(
        "CREATE MATERIALIZED VIEW ta_scores_mv ENGINE = AggregatingMergeTree ORDER BY name POPULATE AS \
         SELECT name, countState() AS c FROM scores GROUP BY name",
        Some("tenant_a"),
    )
    .unwrap();
    let sc_rows = db
        .query_as_role(
            "SELECT name, countMerge(c) FROM ta_scores_mv GROUP BY name",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(
        sc_rows.rows,
        vec![vec![JsonValue::String("allowed_metric".into()), JsonValue::Int(1)]],
        "scores POPULATE MV must enforce BOTH tenant_scope AND all scores RLS policies"
    );

    // Custom table POPULATE must enforce the custom table's OWN RLS policies (not span_rls)!
    db.query("CREATE POLICY pol_ta_custom ON ta_priv_src FOR tenant_a USING region = 'us'")
        .unwrap();
    db.query_as_role(
        "INSERT INTO ta_priv_src VALUES (1, 'us', 100.0), (2, 'eu', 999.0)",
        Some("admin_su"),
    )
    .unwrap();
    db.query_as_role(
        "CREATE MATERIALIZED VIEW ta_custom_mv ENGINE = AggregatingMergeTree ORDER BY region POPULATE AS \
         SELECT region, sumState(amt) AS s FROM ta_priv_src GROUP BY region",
        Some("tenant_a"),
    )
    .unwrap();
    let cust_mv = db
        .query_as_role(
            "SELECT region, sumMerge(s) FROM ta_custom_mv GROUP BY region",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(
        cust_mv.rows,
        vec![vec![JsonValue::String("us".into()), JsonValue::Float(100.0)]],
        "custom-table POPULATE MV must enforce the custom table's RLS policy (region = 'us')"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_user_table_drop_and_truncate_require_admin() {
    let dir = temp_test_dir("sec_legacy_ut");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE ROLE admin_su SUPERUSER WRITE API_KEY 'k_su'")
        .unwrap();
    db.query("CREATE ROLE writer_role WRITE API_KEY 'k_wr'")
        .unwrap();

    // Legacy UserTable (ANSI `CREATE TABLE` without `ENGINE = ...`)
    db.query("CREATE TABLE legacy_shared (id INT, note TEXT)")
        .unwrap();
    db.query("INSERT INTO legacy_shared (id, note) VALUES (1, 'important')")
        .unwrap();

    assert!(
        db.query_as_role("TRUNCATE TABLE legacy_shared", Some("writer_role"))
            .is_err(),
        "non-admin writer must NOT TRUNCATE shared legacy UserTable"
    );
    assert!(
        db.query_as_role("DROP TABLE legacy_shared", Some("writer_role"))
            .is_err(),
        "non-admin writer must NOT DROP shared legacy UserTable"
    );

    // Data remains completely intact!
    let check = db.query("SELECT COUNT(*) FROM legacy_shared").unwrap();
    assert_eq!(check.rows[0][0].as_i64(), Some(1));

    // Admin CAN truncate & drop legacy UserTable
    db.query_as_role("TRUNCATE TABLE legacy_shared", Some("admin_su"))
        .unwrap();
    db.query_as_role("DROP TABLE legacy_shared", Some("admin_su"))
        .unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dictionary_create_and_reload_enforce_allowed_tables_and_rls() {
    let dir = temp_test_dir("sec_dict_rls");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query("CREATE ROLE admin_su SUPERUSER WRITE API_KEY 'k_su'")
        .unwrap();
    db.query("CREATE ROLE restricted_w WRITE API_KEY 'k_rw'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO restricted_w").unwrap();
    db.query("CREATE ROLE rls_owner WRITE API_KEY 'k_ro'")
        .unwrap();
    db.query("GRANT WRITE ON * TO rls_owner").unwrap();

    // `rls_owner` owns `ro_src`, with an RLS policy `region = 'us'` on `ro_src`
    db.query_as_role(
        "CREATE TABLE ro_src (id String, region String, label String) ENGINE = MergeTree ORDER BY id",
        Some("rls_owner"),
    )
    .unwrap();
    db.query_as_role(
        "INSERT INTO ro_src VALUES ('k1', 'us', 'ok'), ('k2', 'eu', 'blocked')",
        Some("admin_su"),
    )
    .unwrap();
    db.query("CREATE POLICY pol_ro_region ON ro_src FOR rls_owner USING region = 'us'")
        .unwrap();

    // `restricted_w` lacks `ro_src` in `allowed_tables` -> CREATE DICTIONARY MUST fail!
    assert!(
        db.query_as_role(
            "CREATE DICTIONARY steal_dict (id String, label String DEFAULT '') \
             PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'ro_src')) LAYOUT(HASHED()) LIFETIME(60)",
            Some("restricted_w"),
        )
        .is_err(),
        "role lacking table grant MUST be denied CREATE DICTIONARY over that table"
    );

    // `rls_owner` creates dictionary over `ro_src` -> ONLY 'us' rows loaded (k1), NOT 'eu' (k2)!
    db.query_as_role(
        "CREATE DICTIONARY ro_dict (id String, region String DEFAULT '', label String DEFAULT 'MISS') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'ro_src')) LAYOUT(HASHED()) LIFETIME(60)",
        Some("rls_owner"),
    )
    .unwrap();
    assert_eq!(db.dictionaries().entry_count("ro_dict").unwrap(), 1);
    let q = db
        .query_as_role(
            "SELECT dictGet('ro_dict', 'label', 'k1'), dictGetOrDefault('ro_dict', 'label', 'k2', 'MISS')",
            Some("rls_owner"),
        )
        .unwrap();
    assert_eq!(q.rows[0][0], JsonValue::String("ok".into()));
    assert_eq!(q.rows[0][1], JsonValue::String("MISS".into()));

    // Insert another 'eu' row and RELOAD DICTIONARY as `rls_owner` -> still ONLY 1 'us' row!
    db.query_as_role(
        "INSERT INTO ro_src VALUES ('k3', 'eu', 'blocked2')",
        Some("admin_su"),
    )
    .unwrap();
    db.query_as_role("RELOAD DICTIONARY ro_dict", Some("rls_owner"))
        .unwrap();
    assert_eq!(db.dictionaries().entry_count("ro_dict").unwrap(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn owner_isolation_reads_joins_show_tables_show_dicts_describe() {
    let dir = temp_test_dir("sec_owner_iso");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Two non-admin roles WITHOUT any `tenant_scope` (no spans project_id policy!)
    db.query("CREATE ROLE role_a WRITE API_KEY 'k_a'").unwrap();
    db.query("GRANT WRITE ON * TO role_a").unwrap();
    db.query("CREATE ROLE role_b WRITE API_KEY 'k_b'").unwrap();
    db.query("GRANT WRITE ON * TO role_b").unwrap();

    // Shared admin table for join tests
    db.query("CREATE TABLE pub_join_l (id Int64, tag String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO pub_join_l VALUES (1, 'p1')").unwrap();
    db.custom_tables().flush_table("pub_join_l").unwrap();

    // `role_a` creates private table, private dictionary, and private MV (owner_role=Some("role_a"), tenant_scope=None!)
    db.query_as_role(
        "CREATE TABLE ra_priv (id Int64, secret String) ENGINE = MergeTree ORDER BY id",
        Some("role_a"),
    )
    .unwrap();
    db.query_as_role("INSERT INTO ra_priv VALUES (1, 'classified')", Some("role_a"))
        .unwrap();
    db.custom_tables().flush_table("ra_priv").unwrap();

    db.query_as_role(
        "CREATE DICTIONARY ra_dict (id Int64, secret String DEFAULT '') \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'ra_priv')) LAYOUT(HASHED()) LIFETIME(60)",
        Some("role_a"),
    )
    .unwrap();
    db.query_as_role(
        "CREATE MATERIALIZED VIEW ra_mv ENGINE = AggregatingMergeTree ORDER BY id AS \
         SELECT id, countState() AS c FROM ra_priv GROUP BY id",
        Some("role_a"),
    )
    .unwrap();

    // 1. Custom table SELECT denied to role_b even though tenant_scope is None!
    assert!(
        db.query_as_role("SELECT * FROM ra_priv", Some("role_b")).is_err(),
        "role_b must be denied SELECT on role_a's private table"
    );

    // 2. Direct custom-table JOIN & vectorized ctseg JOIN agg denied to role_b!
    assert!(
        db.query_as_role(
            "SELECT l.id, r.secret FROM pub_join_l AS l INNER JOIN ra_priv AS r ON l.id = r.id",
            Some("role_b"),
        )
        .is_err(),
        "role_b must be denied direct custom-table JOIN against role_a's private table"
    );
    assert!(
        db.query_as_role(
            "SELECT l.tag, COUNT(*) FROM pub_join_l AS l INNER JOIN ra_priv AS r ON l.id = r.id GROUP BY l.tag",
            Some("role_b"),
        )
        .is_err(),
        "role_b must be denied vectorized ctseg JOIN against role_a's private table"
    );

    // 3. SHOW TABLES hides role_a's private table & MV from role_b!
    let tb_tables = db.query_as_role("SHOW TABLES", Some("role_b")).unwrap();
    let tb_names: Vec<String> = tb_tables
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(|s| s.to_string()))
        .collect();
    assert!(!tb_names.contains(&"ra_priv".to_string()), "SHOW TABLES leaked ra_priv: {tb_names:?}");
    assert!(!tb_names.contains(&"ra_mv".to_string()), "SHOW TABLES leaked ra_mv: {tb_names:?}");

    // 4. SHOW DICTIONARIES hides role_a's private dictionary from role_b!
    let tb_dicts = db
        .query_as_role("SHOW DICTIONARIES", Some("role_b"))
        .unwrap();
    assert!(
        tb_dicts.rows.is_empty(),
        "SHOW DICTIONARIES leaked role_a's dictionary to role_b: {:?}",
        tb_dicts.rows
    );
    // Owner role_a DOES see its own dictionary!
    let ta_dicts = db
        .query_as_role("SHOW DICTIONARIES", Some("role_a"))
        .unwrap();
    assert_eq!(ta_dicts.rows.len(), 1);
    assert_eq!(ta_dicts.rows[0][0], JsonValue::String("ra_dict".into()));

    // 5. DESCRIBE denies role_b on role_a's private table and MV, while allowing role_a!
    assert!(db.query_as_role("DESCRIBE ra_priv", Some("role_b")).is_err());
    assert!(db.query_as_role("DESCRIBE ra_mv", Some("role_b")).is_err());
    db.query_as_role("DESCRIBE ra_priv", Some("role_a")).unwrap();
    db.query_as_role("DESCRIBE ra_mv", Some("role_a")).unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn can_admin_non_superuser_denied_iam_and_rls_ddl() {
    let dir = temp_test_dir("sec_superuser_ddl");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.create_role(RoleDef {
        role_name: "su_admin".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::new(),
        api_key: Some("k_su".into()),
        created_ns: 1,
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "ops_can_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("k_ops".into()),
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_ops".into(),
        table_name: "spans".into(),
        role_name: "ops_can_admin".into(),
        filter_column: "project_id".into(),
        filter_value: "acme".into(),
        created_ns: 1,
    })
    .unwrap();

    for forbidden in [
        "DROP POLICY pol_ops",
        "CREATE POLICY pol_evil ON spans FOR ops_can_admin USING project_id = 'other'",
        "CREATE ROLE sneaky WRITE",
        "DROP ROLE su_admin",
        "GRANT SELECT ON spans TO ops_can_admin",
        "SET ROLE su_admin",
    ] {
        let err = db
            .query_as_role(forbidden, Some("ops_can_admin"))
            .expect_err(&format!("non-superuser can_admin MUST be denied: {forbidden}"));
        assert!(
            matches!(err, DbError::PermissionDenied(_)),
            "expected PermissionDenied for `{forbidden}`, got {err:?}"
        );
    }

    // Superuser CAN execute IAM & RLS DDL
    db.query_as_role("CREATE ROLE legit_user", Some("su_admin"))
        .unwrap();
    db.query_as_role("GRANT SELECT ON spans TO legit_user", Some("su_admin"))
        .unwrap();
    db.query_as_role("DROP POLICY pol_ops", Some("su_admin"))
        .unwrap();
    db.query_as_role("DROP ROLE legit_user", Some("su_admin"))
        .unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn admin_path_traversal_copy_dir_sandbox_and_pitr_root_protection() {
    let dir = temp_test_dir("sec_admin_paths");
    let db_dir = dir.join("db_root");
    let allowed_dir = dir.join("allowed_exports");
    let outside_dir = dir.join("outside");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let mut cfg = DbConfig::new(&db_dir);
    cfg.copy_allowed_dir = Some(allowed_dir.clone());
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Path traversal `..` rejected across ALL 4 statements!
    for bad_sql in [
        format!("BACKUP TO '{}/../escape_bkp'", allowed_dir.display()),
        format!("ARCHIVE TO TAPE '{}/../escape.ttape'", allowed_dir.display()),
        format!("RESTORE FROM TAPE '{}/../escape.ttape'", allowed_dir.display()),
        format!(
            "RESTORE PITR '{}/../src' TO '{}/dst' LSN 1",
            allowed_dir.display(),
            allowed_dir.display()
        ),
        format!(
            "RESTORE PITR '{}/src' TO '{}/../dst' LSN 1",
            allowed_dir.display(),
            allowed_dir.display()
        ),
    ] {
        assert!(
            db.query(&bad_sql).is_err(),
            "path traversal MUST be rejected: {bad_sql}"
        );
    }

    // 2. Paths outside configured `copy_allowed_dir` rejected!
    for outside_sql in [
        format!("BACKUP TO '{}/bkp'", outside_dir.display()),
        format!("ARCHIVE TO TAPE '{}/a.ttape'", outside_dir.display()),
        format!("RESTORE FROM TAPE '{}/a.ttape'", outside_dir.display()),
        format!(
            "RESTORE PITR '{}/src' TO '{}/dst' LSN 1",
            outside_dir.display(),
            allowed_dir.display()
        ),
    ] {
        assert!(
            db.query(&outside_sql).is_err(),
            "path outside copy_allowed_dir MUST be rejected: {outside_sql}"
        );
    }

    // 3. Even WITHOUT `copy_allowed_dir`, RESTORE PITR targeting the active DB storage root MUST be rejected!
    let dir2 = temp_test_dir("sec_pitr_root");
    let db2_root = dir2.join("live_db");
    let fake_src = dir2.join("bkp_src");
    fs::create_dir_all(&fake_src).unwrap();
    let db2 = TrajectDb::open(DbConfig::new(&db2_root)).unwrap();
    let err_pitr = db2
        .query(&format!(
            "RESTORE PITR '{}' TO '{}' LSN 1",
            fake_src.display(),
            db2_root.display()
        ))
        .expect_err("RESTORE PITR targeting active storage_root MUST be rejected");
    assert!(
        matches!(err_pitr, DbError::InvalidArgument(_)),
        "expected InvalidArgument, got {err_pitr:?}"
    );
    let err_bkp = db2
        .query(&format!("BACKUP TO '{}'", db2_root.display()))
        .expect_err("BACKUP TO targeting active storage_root MUST be rejected");
    assert!(
        matches!(err_bkp, DbError::InvalidArgument(_)),
        "expected InvalidArgument, got {err_bkp:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}
