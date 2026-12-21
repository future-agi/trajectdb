//! Regression tests covering:
//! 1. Strict SQL three-valued logic (3VL) for multi-column tuple `IN` / `NOT IN` subqueries
//!    (including ClickHouse `SELECT (g, k)` and `SELECT tuple(g, k)` spellings, correlated
//!    subqueries, `UPDATE`, `ALTER TABLE ... DELETE`, `DELETE`, `spans`, and literal tuple lists)
//!    on MergeTree and relational tables, plus scalar `NOT IN` NULL controls.
//! 2. Unprojected window functions (and expressions wrapping window functions) in `ORDER BY`,
//!    preserving exact PostgreSQL ordering with `ASC`/`DESC`, `NULLS FIRST`/`LAST`, `LIMIT`/`OFFSET`,
//!    and `GROUP BY`, rejecting `SELECT DISTINCT ... ORDER BY <unprojected window>`, and stripping
//!    hidden sort columns.
//! 3. `DOUBLE PRECISION` as a canonical `Float64` alias in relational and MergeTree `CREATE TABLE`,
//!    `Nullable(...)`, `Array(...)`, `Map(...)`, `ALTER TABLE ADD/MODIFY COLUMN`, and `CAST`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::query::parser::parse_query;
use trajectdb::{DbConfig, TrajectDb};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn col_ints(db: &TrajectDb, sql: &str) -> Vec<i64> {
    let res = db
        .query(sql)
        .unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"));
    res.rows
        .iter()
        .map(|r| match &r[0] {
            JsonValue::Int(i) => *i,
            other => panic!("expected Int from {sql}, got {other:?}"),
        })
        .collect()
}

fn col_strings(db: &TrajectDb, sql: &str) -> Vec<String> {
    let res = db
        .query(sql)
        .unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"));
    res.rows
        .iter()
        .map(|r| {
            r[0].as_str()
                .unwrap_or_else(|| panic!("expected String from {sql}, got {:?}", r[0]))
                .to_string()
        })
        .collect()
}

fn seed_tuple_3vl_tables(db: &TrajectDb, merge_tree: bool, tag: &str) {
    let t = format!("t_3vl_{tag}");
    let u_mixed = format!("u_mixed_{tag}");
    let u_non_null = format!("u_nn_{tag}");
    let u_empty = format!("u_empty_{tag}");
    let t_nn = format!("t_nn_{tag}");
    let u_ctrl = format!("u_ctrl_{tag}");

    if merge_tree {
        db.query(&format!(
            "CREATE TABLE {t} (id Int64, g Nullable(Int64), k Nullable(Int64)) \
             ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE {u_mixed} (g Nullable(Int64), k Nullable(Int64)) \
             ENGINE = MergeTree ORDER BY tuple()"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE {u_non_null} (g Int64, k Int64) ENGINE = MergeTree ORDER BY (g, k)"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE {u_empty} (g Nullable(Int64), k Nullable(Int64)) \
             ENGINE = MergeTree ORDER BY tuple()"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE {t_nn} (id Int64, g Int64, k Int64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE {u_ctrl} (g Int64, k Int64) ENGINE = MergeTree ORDER BY (g, k)"
        ))
        .unwrap();
    } else {
        db.query(&format!("CREATE TABLE {t} (id INT, g INT, k INT)"))
            .unwrap();
        db.query(&format!("CREATE TABLE {u_mixed} (g INT, k INT)"))
            .unwrap();
        db.query(&format!(
            "CREATE TABLE {u_non_null} (g INT NOT NULL, k INT NOT NULL)"
        ))
        .unwrap();
        db.query(&format!("CREATE TABLE {u_empty} (g INT, k INT)"))
            .unwrap();
        db.query(&format!(
            "CREATE TABLE {t_nn} (id INT NOT NULL, g INT NOT NULL, k INT NOT NULL)"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE {u_ctrl} (g INT NOT NULL, k INT NOT NULL)"
        ))
        .unwrap();
    }

    // Outer rows covering every NULL position combination:
    // 1: (1, 10)      - exact match in u_mixed & u_non_null
    // 2: (1, 20)      - matches g=1 of (1, NULL) in u_mixed -> UNKNOWN; FALSE in u_non_null
    // 3: (1, NULL)    - matches g=1 of (1, 10) -> UNKNOWN in both u_mixed and u_non_null
    // 4: (NULL, 10)   - matches k=10 of (1, 10) -> UNKNOWN in both u_mixed and u_non_null
    // 5: (3, 30)      - differs in non-NULL pos from every row in u_mixed & u_non_null -> FALSE
    // 6: (3, 40)      - matches k=40 of (NULL, 40) in u_mixed -> UNKNOWN; FALSE in u_non_null
    // 7: (3, NULL)    - vs (NULL, 40) in u_mixed -> UNKNOWN; differs in pos 0 vs u_non_null -> FALSE
    // 8: (NULL, NULL) - UNKNOWN against any non-empty subquery
    // 9: (NULL, 99)   - vs (1, NULL) in u_mixed -> UNKNOWN; differs in pos 1 vs u_non_null -> FALSE
    db.query(&format!(
        "INSERT INTO {t} VALUES \
         (1, 1, 10), (2, 1, 20), (3, 1, NULL), (4, NULL, 10), \
         (5, 3, 30), (6, 3, 40), (7, 3, NULL), (8, NULL, NULL), (9, NULL, 99)"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO {u_mixed} VALUES (1, 10), (1, NULL), (2, 30), (NULL, 40)"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO {u_non_null} VALUES (1, 10), (2, 30)"
    ))
    .unwrap();
    db.query(&format!(
        "INSERT INTO {t_nn} VALUES (1, 1, 10), (2, 1, 20), (3, 2, 30), (4, 3, 40)"
    ))
    .unwrap();
    db.query(&format!("INSERT INTO {u_ctrl} VALUES (1, 10), (2, 30)"))
        .unwrap();
}

fn expected_mixed_3vl_rows() -> Vec<Vec<JsonValue>> {
    vec![
        vec![JsonValue::Int(1), JsonValue::Bool(true), JsonValue::Bool(false)],
        vec![JsonValue::Int(2), JsonValue::Null, JsonValue::Null],
        vec![JsonValue::Int(3), JsonValue::Null, JsonValue::Null],
        vec![JsonValue::Int(4), JsonValue::Null, JsonValue::Null],
        vec![JsonValue::Int(5), JsonValue::Bool(false), JsonValue::Bool(true)],
        vec![JsonValue::Int(6), JsonValue::Null, JsonValue::Null],
        vec![JsonValue::Int(7), JsonValue::Null, JsonValue::Null],
        vec![JsonValue::Int(8), JsonValue::Null, JsonValue::Null],
        vec![JsonValue::Int(9), JsonValue::Null, JsonValue::Null],
    ]
}

fn run_tuple_in_3vl_select_and_delete(db: &TrajectDb, merge_tree: bool) {
    let tag = if merge_tree { "mt" } else { "rel" };
    seed_tuple_3vl_tables(db, merge_tree, tag);
    let t = format!("t_3vl_{tag}");
    let u_mixed = format!("u_mixed_{tag}");
    let u_non_null = format!("u_nn_{tag}");
    let u_empty = format!("u_empty_{tag}");
    let t_nn = format!("t_nn_{tag}");
    let u_ctrl = format!("u_ctrl_{tag}");
    let expected_mixed = expected_mixed_3vl_rows();

    // 1. SELECT projection 3VL against u_mixed
    let proj_mixed = db
        .query(&format!(
            "SELECT id, \
                    (g, k) IN (SELECT g, k FROM {u_mixed}), \
                    (g, k) NOT IN (SELECT g, k FROM {u_mixed}) \
             FROM {t} ORDER BY id"
        ))
        .unwrap();
    assert_eq!(proj_mixed.rows, expected_mixed, "[{tag}] projection vs u_mixed");

    // 2. SELECT WHERE against u_mixed
    assert_eq!(
        col_ints(
            db,
            &format!("SELECT id FROM {t} WHERE (g, k) IN (SELECT g, k FROM {u_mixed}) ORDER BY id")
        ),
        vec![1]
    );
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {t} WHERE (g, k) NOT IN (SELECT g, k FROM {u_mixed}) ORDER BY id"
            )
        ),
        vec![5]
    );
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {t} WHERE NOT ((g, k) IN (SELECT g, k FROM {u_mixed})) ORDER BY id"
            )
        ),
        vec![5]
    );

    // 3. SELECT projection & WHERE against u_non_null (NULLs on LHS only)
    let proj_nn = db
        .query(&format!(
            "SELECT id, \
                    (g, k) IN (SELECT g, k FROM {u_non_null}), \
                    (g, k) NOT IN (SELECT g, k FROM {u_non_null}) \
             FROM {t} ORDER BY id"
        ))
        .unwrap();
    assert_eq!(
        proj_nn.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Bool(true), JsonValue::Bool(false)],
            vec![JsonValue::Int(2), JsonValue::Bool(false), JsonValue::Bool(true)],
            vec![JsonValue::Int(3), JsonValue::Null, JsonValue::Null],
            vec![JsonValue::Int(4), JsonValue::Null, JsonValue::Null],
            vec![JsonValue::Int(5), JsonValue::Bool(false), JsonValue::Bool(true)],
            vec![JsonValue::Int(6), JsonValue::Bool(false), JsonValue::Bool(true)],
            vec![JsonValue::Int(7), JsonValue::Bool(false), JsonValue::Bool(true)],
            vec![JsonValue::Int(8), JsonValue::Null, JsonValue::Null],
            vec![JsonValue::Int(9), JsonValue::Bool(false), JsonValue::Bool(true)],
        ]
    );
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {t} WHERE (g, k) NOT IN (SELECT g, k FROM {u_non_null}) ORDER BY id"
            )
        ),
        vec![2, 5, 6, 7, 9]
    );

    // 4. Empty subquery: IN = FALSE, NOT IN = TRUE (even for NULL tuples)
    let proj_empty = db
        .query(&format!(
            "SELECT id, \
                    (g, k) IN (SELECT g, k FROM {u_empty}), \
                    (g, k) NOT IN (SELECT g, k FROM {u_empty}) \
             FROM {t} ORDER BY id"
        ))
        .unwrap();
    for (idx, row) in proj_empty.rows.iter().enumerate() {
        assert_eq!(
            row,
            &vec![
                JsonValue::Int((idx + 1) as i64),
                JsonValue::Bool(false),
                JsonValue::Bool(true),
            ]
        );
    }
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {t} WHERE (g, k) NOT IN (SELECT g, k FROM {u_empty}) ORDER BY id"
            )
        ),
        vec![1, 2, 3, 4, 5, 6, 7, 8, 9]
    );

    // 5. Non-Nullable positive control
    db.query(&format!(
        "DELETE FROM {t_nn} WHERE (g, k) NOT IN (SELECT g, k FROM {u_ctrl})"
    ))
    .unwrap();
    assert_eq!(
        col_ints(db, &format!("SELECT id FROM {t_nn} ORDER BY id")),
        vec![1, 3]
    );

    // 6. DELETE with tuple NOT IN must preserve all UNKNOWN rows and only delete definite TRUE row 5
    db.query(&format!(
        "DELETE FROM {t} WHERE (g, k) NOT IN (SELECT g, k FROM {u_mixed})"
    ))
    .unwrap();
    assert_eq!(
        col_ints(db, &format!("SELECT id FROM {t} ORDER BY id")),
        vec![1, 2, 3, 4, 6, 7, 8, 9]
    );

    // 7. Scalar x NOT IN (SELECT ...) with NULLs sibling control
    let s_t = format!("s_t_{tag}");
    let s_u = format!("s_u_{tag}");
    if merge_tree {
        db.query(&format!(
            "CREATE TABLE {s_t} (id Int64, x Nullable(Int64)) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE TABLE {s_u} (x Nullable(Int64)) ENGINE = MergeTree ORDER BY tuple()"
        ))
        .unwrap();
    } else {
        db.query(&format!("CREATE TABLE {s_t} (id INT, x INT)"))
            .unwrap();
        db.query(&format!("CREATE TABLE {s_u} (x INT)")).unwrap();
    }
    db.query(&format!(
        "INSERT INTO {s_t} VALUES (1, 10), (2, 20), (3, NULL)"
    ))
    .unwrap();
    db.query(&format!("INSERT INTO {s_u} VALUES (10), (NULL)"))
        .unwrap();
    let scalar_proj = db
        .query(&format!(
            "SELECT id, x IN (SELECT x FROM {s_u}), x NOT IN (SELECT x FROM {s_u}) \
             FROM {s_t} ORDER BY id"
        ))
        .unwrap();
    assert_eq!(
        scalar_proj.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Bool(true), JsonValue::Bool(false)],
            vec![JsonValue::Int(2), JsonValue::Null, JsonValue::Null],
            vec![JsonValue::Int(3), JsonValue::Null, JsonValue::Null],
        ]
    );
    db.query(&format!(
        "DELETE FROM {s_t} WHERE x NOT IN (SELECT x FROM {s_u})"
    ))
    .unwrap();
    assert_eq!(
        col_ints(db, &format!("SELECT id FROM {s_t} ORDER BY id")),
        vec![1, 2, 3]
    );
}

#[test]
fn tuple_in_subquery_3vl_select_and_delete() {
    let tmp = TempDirGuard::new("sql_tuple_in_3vl");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    run_tuple_in_3vl_select_and_delete(&db, true);
    run_tuple_in_3vl_select_and_delete(&db, false);
}

#[test]
fn tuple_in_clickhouse_tuple_subquery_spellings() {
    let tmp = TempDirGuard::new("sql_tuple_ch_spellings");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    let expected_mixed = expected_mixed_3vl_rows();

    for merge_tree in [true, false] {
        for (spell_idx, sub_proj) in ["(g, k)", "tuple(g, k)"].iter().enumerate() {
            let tag = format!(
                "{}_{spell_idx}",
                if merge_tree { "mt" } else { "rel" }
            );
            seed_tuple_3vl_tables(&db, merge_tree, &tag);
            let t = format!("t_3vl_{tag}");
            let u_mixed = format!("u_mixed_{tag}");

            let proj = db
                .query(&format!(
                    "SELECT id, \
                            (g, k) IN (SELECT {sub_proj} FROM {u_mixed}), \
                            (g, k) NOT IN (SELECT {sub_proj} FROM {u_mixed}) \
                     FROM {t} ORDER BY id"
                ))
                .unwrap();
            assert_eq!(
                proj.rows, expected_mixed,
                "[{tag}] SELECT projection for `SELECT {sub_proj}` spelling"
            );
            assert_eq!(
                col_ints(
                    &db,
                    &format!(
                        "SELECT id FROM {t} WHERE (g, k) IN (SELECT {sub_proj} FROM {u_mixed}) ORDER BY id"
                    )
                ),
                vec![1],
                "[{tag}] WHERE IN for `SELECT {sub_proj}` spelling"
            );
            assert_eq!(
                col_ints(
                    &db,
                    &format!(
                        "SELECT id FROM {t} WHERE (g, k) NOT IN (SELECT {sub_proj} FROM {u_mixed}) ORDER BY id"
                    )
                ),
                vec![5],
                "[{tag}] WHERE NOT IN for `SELECT {sub_proj}` spelling"
            );

            // DELETE with ClickHouse tuple-subquery spelling must NOT wipe matched or UNKNOWN rows!
            db.query(&format!(
                "DELETE FROM {t} WHERE (g, k) NOT IN (SELECT {sub_proj} FROM {u_mixed})"
            ))
            .unwrap();
            assert_eq!(
                col_ints(&db, &format!("SELECT id FROM {t} ORDER BY id")),
                vec![1, 2, 3, 4, 6, 7, 8, 9],
                "[{tag}] DELETE WHERE (g, k) NOT IN (SELECT {sub_proj} ...) must only delete row 5"
            );
        }
    }
}

#[test]
fn tuple_in_update_alter_delete_correlated_and_spans() {
    let tmp = TempDirGuard::new("sql_tuple_dml_corr_spans");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // 1. UPDATE and ALTER TABLE ... DELETE WHERE with tuple NOT IN on MergeTree
    db.query(
        "CREATE TABLE mt_dml (id Int64, g Nullable(Int64), k Nullable(Int64), tag String) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO mt_dml VALUES \
         (1, 1, 10, 'orig'), (2, 1, 20, 'orig'), (3, 1, NULL, 'orig'), \
         (4, 3, 30, 'orig'), (5, NULL, 40, 'orig')",
    )
    .unwrap();
    db.query(
        "CREATE TABLE keep_dml (g Nullable(Int64), k Nullable(Int64)) \
         ENGINE = MergeTree ORDER BY tuple()",
    )
    .unwrap();
    db.query("INSERT INTO keep_dml VALUES (1, 10), (1, NULL), (NULL, 40)")
        .unwrap();

    db.query(
        "UPDATE mt_dml SET tag = 'upd' WHERE (g, k) NOT IN (SELECT g, k FROM keep_dml)",
    )
    .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT id FROM mt_dml WHERE tag = 'upd' ORDER BY id"),
        vec![4],
        "UPDATE WHERE (g, k) NOT IN must only update definite TRUE row 4"
    );

    db.query(
        "ALTER TABLE mt_dml DELETE WHERE (g, k) NOT IN (SELECT (g, k) FROM keep_dml)",
    )
    .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT id FROM mt_dml ORDER BY id"),
        vec![1, 2, 3, 5],
        "ALTER TABLE DELETE WHERE (g, k) NOT IN must preserve UNKNOWN rows"
    );

    // 2. Correlated tuple IN / NOT IN (both `SELECT u.g, u.k` and `SELECT (u.g, u.k)`)
    db.query(
        "CREATE TABLE corr_outer (id Int64, grp Int64, g Nullable(Int64), k Nullable(Int64)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO corr_outer VALUES \
         (1, 1, 1, 10), (2, 1, 1, 20), (3, 1, 2, 30), \
         (4, 2, 1, 20), (5, 2, 2, 30)",
    )
    .unwrap();
    db.query(
        "CREATE TABLE corr_inner (grp Int64, g Nullable(Int64), k Nullable(Int64)) \
         ENGINE = MergeTree ORDER BY grp",
    )
    .unwrap();
    // grp=1 has (1, 10) and (1, NULL) -> row 2 (1, 20) is UNKNOWN, row 3 (2, 30) is TRUE for NOT IN.
    // grp=2 has (1, 10) only          -> row 4 (1, 20) and row 5 (2, 30) are TRUE for NOT IN.
    db.query("INSERT INTO corr_inner VALUES (1, 1, 10), (1, 1, NULL), (2, 1, 10)")
        .unwrap();

    assert_eq!(
        col_ints(
            &db,
            "SELECT id FROM corr_outer o \
             WHERE (o.g, o.k) NOT IN (SELECT i.g, i.k FROM corr_inner i WHERE i.grp = o.grp) \
             ORDER BY id"
        ),
        vec![3, 4, 5],
        "correlated tuple NOT IN (SELECT i.g, i.k ...) must respect 3VL per outer group"
    );
    assert_eq!(
        col_ints(
            &db,
            "SELECT id FROM corr_outer o \
             WHERE (o.g, o.k) NOT IN (SELECT (i.g, i.k) FROM corr_inner i WHERE i.grp = o.grp) \
             ORDER BY id"
        ),
        vec![3, 4, 5],
        "correlated tuple NOT IN (SELECT (i.g, i.k) ...) must respect 3VL per outer group"
    );

    // 3. Literal tuple list `IN ((...), ...)` / `NOT IN ((...), ...)` and tuple `=` / `<>`
    let list_res = db
        .query(
            "SELECT (1, 2) IN ((1, NULL), (1, 2)), \
                    (1, 2) NOT IN ((1, NULL), (2, 3)), \
                    (1, NULL) NOT IN ((2, 3), (2, NULL)), \
                    (1, NULL) = (1, NULL), \
                    (1, NULL) = (1, 2), \
                    (1, NULL) = (2, 2), \
                    (1, NULL) <> (2, 2), \
                    (1, NULL) <> (1, 2)",
        )
        .unwrap();
    assert_eq!(
        list_res.rows,
        vec![vec![
            JsonValue::Bool(true),
            JsonValue::Null,
            JsonValue::Bool(true),
            JsonValue::Null,
            JsonValue::Null,
            JsonValue::Bool(false),
            JsonValue::Bool(true),
            JsonValue::Null,
        ]]
    );

    // 4. Built-in `spans` table tuple NOT IN subquery with String keys AND OTel `(trace_id, span_id)`
    let tid1 = TraceId::from_hex("550e8400e29b41d4a716446655440000").unwrap();
    let tid2 = TraceId::from_hex("660e8400e29b41d4a716446655440000").unwrap();
    let sp1 = SpanId::from_hex("0102030405060708").unwrap();
    let sp2 = SpanId::from_hex("1112131415161718").unwrap();
    let sp3 = SpanId::from_hex("2122232425262728").unwrap();
    let mk_span = |tid: TraceId, sid: SpanId, name: &str, svc: &str, uid: &str, ts: u64| Span {
        trace_id: tid,
        span_id: sid,
        name: name.to_string(),
        agent_name: svc.to_string(),
        user_id: uid.to_string(),
        start_ns: ts,
        end_ns: ts + 1_000,
        ..Span::default()
    };
    db.ingest_spans(vec![
        mk_span(tid1, sp1, "s1", "api", "u1", 1_000),
        mk_span(tid1, sp2, "s2", "api", "u2", 2_000),
        mk_span(tid2, sp3, "s3", "worker", "u3", 3_000),
    ])
    .unwrap();
    db.query(
        "CREATE TABLE keep_spans (svc Nullable(String), uid Nullable(String)) \
         ENGINE = MergeTree ORDER BY tuple()",
    )
    .unwrap();
    db.query("INSERT INTO keep_spans VALUES ('api', 'u1'), ('api', NULL)")
        .unwrap();
    assert_eq!(
        col_strings(
            &db,
            "SELECT name FROM spans \
             WHERE (agent_name, user_id) NOT IN (SELECT svc, uid FROM keep_spans) \
             ORDER BY name"
        ),
        vec!["s3"],
        "spans tuple NOT IN must exclude UNKNOWN ('api', 'u2') and keep only definite ('worker', 'u3')"
    );

    // OTel trace_id normalization (dashed uppercase vs canonical lowercase hex) + 3VL NULL on spans:
    // keep_tids holds (tid1 dashed-upper, sp1) and (tid1 dashed-upper, NULL).
    // - s1 (tid1, sp1): exact normalized match -> NOT IN = FALSE
    // - s2 (tid1, sp2): matches tid1 of (tid1, NULL) -> NOT IN = UNKNOWN (excluded!)
    // - s3 (tid2, sp3): tid2 != tid1 -> NOT IN = TRUE (selected!)
    db.query(
        "CREATE TABLE keep_tids (tid Nullable(String), sid Nullable(String)) \
         ENGINE = MergeTree ORDER BY tuple()",
    )
    .unwrap();
    db.query(
        "INSERT INTO keep_tids VALUES \
         ('550E8400-E29B-41D4-A716-446655440000', '0102030405060708'), \
         ('550E8400-E29B-41D4-A716-446655440000', NULL)",
    )
    .unwrap();
    assert_eq!(
        col_strings(
            &db,
            "SELECT name FROM spans \
             WHERE (trace_id, span_id) NOT IN (SELECT tid, sid FROM keep_tids) \
             ORDER BY name"
        ),
        vec!["s3"],
        "spans (trace_id, span_id) NOT IN must preserve OTel trace_id normalization and 3VL NULLs"
    );
}

#[test]
fn tuple_in_uncorrelated_select_and_dml_respect_cancel_and_deadline() {
    let tmp = TempDirGuard::new("sql_tuple_in_cancel_deadline");
    {
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query(
            "CREATE TABLE ct_t (id Int64, g Nullable(Int64), k Nullable(Int64), tag String) \
             ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "CREATE TABLE ct_u (g Nullable(Int64), k Nullable(Int64)) \
             ENGINE = MergeTree ORDER BY tuple()",
        )
        .unwrap();
        // 3,000 x 3,000 NULL-containing tuples = 9,000,000 inner fallback comparisons so the
        // outer scan stays in flight long enough for mid-scan cancellation to interrupt it
        // cleanly (never tripping the entry check because `cancel` starts `false`).
        for chunk in 0..6i64 {
            let mut t_vals = Vec::with_capacity(500);
            let mut u_vals = Vec::with_capacity(500);
            for j in 1..=500i64 {
                let i = chunk * 500 + j;
                t_vals.push(format!("({i}, {i}, {}, 'orig')", i * 10));
                u_vals.push(format!("({}, NULL)", i + 100_000));
            }
            db.query(&format!("INSERT INTO ct_t VALUES {}", t_vals.join(", ")))
                .unwrap();
            db.query(&format!("INSERT INTO ct_u VALUES {}", u_vals.join(", ")))
                .unwrap();
        }

        let run_mid_scan_cancel = |sql: &str| {
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_bg = Arc::clone(&cancel);
            let flipper = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(25));
                cancel_bg.store(true, Ordering::Relaxed);
            });
            let t0 = Instant::now();
            let res = db.query_with_cancel(sql, None, "default", Some(cancel));
            let _ = flipper.join();
            (res, t0.elapsed())
        };

        let (sel_res, sel_elapsed) =
            run_mid_scan_cancel("SELECT id FROM ct_t WHERE (g, k) NOT IN (SELECT g, k FROM ct_u)");
        assert!(
            sel_res.is_err(),
            "mid-scan cancel must abort uncorrelated SELECT tuple NOT IN"
        );
        assert!(
            sel_elapsed < Duration::from_secs(5),
            "cancelled SELECT must stop promptly mid-scan (took {sel_elapsed:?})"
        );

        let (del_res, del_elapsed) =
            run_mid_scan_cancel("DELETE FROM ct_t WHERE (g, k) NOT IN (SELECT g, k FROM ct_u)");
        assert!(
            del_res.is_err(),
            "mid-scan cancel must abort DELETE tuple NOT IN"
        );
        assert!(
            del_elapsed < Duration::from_secs(5),
            "cancelled DELETE must stop promptly mid-scan (took {del_elapsed:?})"
        );

        let (upd_res, upd_elapsed) = run_mid_scan_cancel(
            "UPDATE ct_t SET tag = 'upd' WHERE (g, k) NOT IN (SELECT g, k FROM ct_u)",
        );
        assert!(
            upd_res.is_err(),
            "mid-scan cancel must abort UPDATE tuple NOT IN"
        );
        assert!(
            upd_elapsed < Duration::from_secs(5),
            "cancelled UPDATE must stop promptly mid-scan (took {upd_elapsed:?})"
        );

        assert_eq!(
            col_ints(&db, "SELECT count(*) FROM ct_t"),
            vec![3_000],
            "cancelled DELETE must leave all 3,000 rows intact (zero partial deletes)"
        );
        assert_eq!(
            col_ints(&db, "SELECT count(*) FROM ct_t WHERE tag = 'upd'"),
            vec![0],
            "cancelled UPDATE must mutate 0 rows"
        );
    }

    // Reopen with a 50ms deadline (ample time for the 3,000-row subquery precompute, far shorter
    // than 9,000,000 tuple comparisons) so both SELECT and DELETE time out mid-scan.
    let mut tight_cfg = DbConfig::new(&tmp.0);
    tight_cfg.max_query_ms = Some(50);
    let db_tight = TrajectDb::open(tight_cfg).unwrap();
    assert!(
        db_tight
            .query("SELECT id FROM ct_t WHERE (g, k) NOT IN (SELECT g, k FROM ct_u)")
            .is_err(),
        "deadline-exceeded uncorrelated SELECT tuple NOT IN must fail"
    );
    assert!(
        db_tight
            .query("DELETE FROM ct_t WHERE (g, k) NOT IN (SELECT g, k FROM ct_u)")
            .is_err(),
        "deadline-exceeded DELETE tuple NOT IN must fail"
    );
}

fn run_unprojected_orderby_window_suite(db: &TrajectDb, merge_tree: bool) {
    let tag = if merge_tree { "mt" } else { "rel" };
    let w = format!("w_ord_{tag}");
    if merge_tree {
        db.query(&format!(
            "CREATE TABLE {w} (id Int64, g String, v Int64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
    } else {
        db.query(&format!("CREATE TABLE {w} (id INT, g TEXT, v INT)"))
            .unwrap();
    }
    db.query(&format!(
        "INSERT INTO {w} VALUES \
         (1, 'a', 10), (2, 'a', 30), (3, 'a', 30), \
         (4, 'b', 5),  (5, 'b', 20), (6, 'b', 15)"
    ))
    .unwrap();

    // 1. row_number() OVER (PARTITION BY g ORDER BY v DESC, id ASC), id — unprojected
    let rn_res = db
        .query(&format!(
            "SELECT id FROM {w} \
             ORDER BY row_number() OVER (PARTITION BY g ORDER BY v DESC, id ASC), id"
        ))
        .unwrap();
    assert_eq!(
        rn_res.columns,
        vec!["id"],
        "[{tag}] hidden window sort column must be stripped from output columns"
    );
    assert_eq!(
        rn_res
            .rows
            .iter()
            .map(|r| (r.len(), r[0].as_i64().unwrap()))
            .collect::<Vec<_>>(),
        vec![(1, 2), (1, 5), (1, 3), (1, 6), (1, 1), (1, 4)]
    );

    // 2. rank() OVER (ORDER BY v DESC) with LIMIT and LIMIT/OFFSET
    assert_eq!(
        col_ints(
            db,
            &format!("SELECT id FROM {w} ORDER BY rank() OVER (ORDER BY v DESC), id LIMIT 2")
        ),
        vec![2, 3]
    );
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {w} ORDER BY rank() OVER (ORDER BY v DESC), id LIMIT 3 OFFSET 1"
            )
        ),
        vec![3, 5, 6]
    );

    // 3. dense_rank() DESC with tie-breaker
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {w} ORDER BY dense_rank() OVER (ORDER BY v DESC) DESC, id ASC"
            )
        ),
        vec![4, 1, 6, 5, 2, 3]
    );

    // 4. sum(v) OVER (PARTITION BY g) DESC and ASC
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {w} ORDER BY sum(v) OVER (PARTITION BY g) DESC, v DESC, id ASC"
            )
        ),
        vec![2, 3, 1, 5, 6, 4]
    );
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {w} ORDER BY sum(v) OVER (PARTITION BY g) ASC, v ASC, id ASC"
            )
        ),
        vec![4, 6, 5, 1, 2, 3]
    );

    // 5. Expressions wrapping window functions in ORDER BY
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {w} \
                 ORDER BY -row_number() OVER (PARTITION BY g ORDER BY v DESC, id ASC), id"
            )
        ),
        vec![1, 4, 3, 6, 2, 5]
    );
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {w} ORDER BY sum(v) OVER (PARTITION BY g) + id DESC"
            )
        ),
        vec![3, 2, 1, 6, 5, 4]
    );

    // 6. NULLS FIRST / NULLS LAST on unprojected lag() OVER (...)
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {w} \
                 ORDER BY lag(v) OVER (PARTITION BY g ORDER BY id) ASC NULLS FIRST, id ASC"
            )
        ),
        vec![1, 4, 5, 2, 6, 3]
    );
    assert_eq!(
        col_ints(
            db,
            &format!(
                "SELECT id FROM {w} \
                 ORDER BY lag(v) OVER (PARTITION BY g ORDER BY id) ASC NULLS LAST, id ASC"
            )
        ),
        vec![5, 2, 6, 3, 1, 4]
    );

    // 7. GROUP BY + unprojected window function over aggregate in ORDER BY
    assert_eq!(
        col_strings(
            db,
            &format!(
                "SELECT g FROM {w} GROUP BY g ORDER BY rank() OVER (ORDER BY sum(v) ASC), g"
            )
        ),
        vec!["b", "a"]
    );
    assert_eq!(
        col_strings(
            db,
            &format!(
                "SELECT g FROM {w} GROUP BY g ORDER BY rank() OVER (ORDER BY sum(v) DESC), g"
            )
        ),
        vec!["a", "b"]
    );
}

#[test]
fn unprojected_window_functions_in_order_by() {
    let tmp = TempDirGuard::new("sql_orderby_window");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    run_unprojected_orderby_window_suite(&db, true);
    run_unprojected_orderby_window_suite(&db, false);
}

#[test]
fn select_distinct_rejects_unprojected_window_in_order_by() {
    let tmp = TempDirGuard::new("sql_distinct_orderby_window");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query("CREATE TABLE wd (id Int64, g String, v Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO wd VALUES (1, 'a', 10), (2, 'a', 20), (3, 'b', 5)")
        .unwrap();

    let err = db
        .query("SELECT DISTINCT g FROM wd ORDER BY row_number() OVER (ORDER BY v DESC)")
        .expect_err("SELECT DISTINCT with unprojected window in ORDER BY must fail");
    assert!(
        err.to_string()
            .contains("for SELECT DISTINCT, ORDER BY expressions must appear in select list"),
        "unexpected error message: {err}"
    );

    // Positive control: when the window expression IS projected, SELECT DISTINCT succeeds.
    let ok = db
        .query(
            "SELECT DISTINCT g, sum(v) OVER (PARTITION BY g) \
             FROM wd ORDER BY sum(v) OVER (PARTITION BY g) DESC",
        )
        .unwrap();
    assert_eq!(
        ok.rows,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::Int(30)],
            vec![JsonValue::String("b".into()), JsonValue::Int(5)],
        ]
    );
}

#[test]
fn double_precision_alias_parser_and_e2e() {
    // 1. Parser acceptance across all DDL and CAST forms (bare + wrappers, case-insensitive)
    for sql in [
        "CREATE TABLE p_rel (id INT, x DOUBLE PRECISION, y double precision NOT NULL)",
        "CREATE TABLE p_mt (id Int64, x DOUBLE PRECISION, n Nullable(DOUBLE PRECISION), \
         a Array(double precision), m Map(String, Double Precision)) ENGINE = MergeTree ORDER BY id",
        "ALTER TABLE p_rel ADD COLUMN z DOUBLE PRECISION",
        "ALTER TABLE p_mt ADD COLUMN z DOUBLE PRECISION DEFAULT 1.25",
        "ALTER TABLE p_mt ADD COLUMN zn Nullable(DOUBLE PRECISION)",
        "ALTER TABLE p_mt MODIFY COLUMN z DOUBLE PRECISION",
        "SELECT CAST(x AS DOUBLE PRECISION), x::double precision FROM p_rel",
    ] {
        parse_query(sql).unwrap_or_else(|e| panic!("parser rejected valid SQL `{sql}`: {e}"));
    }

    let tmp = TempDirGuard::new("sql_double_precision");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // 2. Relational CREATE TABLE + ALTER TABLE ADD COLUMN + INSERT/SELECT
    db.query("CREATE TABLE rel_dp (id INT, x DOUBLE PRECISION, y double precision NOT NULL)")
        .unwrap();
    db.query("INSERT INTO rel_dp VALUES (1, 1.5, 2.25), (2, NULL, 3.75)")
        .unwrap();
    let rel_res = db
        .query("SELECT id, x, y FROM rel_dp WHERE y > 2.0 ORDER BY id")
        .unwrap();
    assert_eq!(
        rel_res.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Float(1.5), JsonValue::Float(2.25)],
            vec![JsonValue::Int(2), JsonValue::Null, JsonValue::Float(3.75)],
        ]
    );
    db.query("ALTER TABLE rel_dp ADD COLUMN z DOUBLE PRECISION")
        .unwrap();
    db.query("INSERT INTO rel_dp VALUES (3, 0.5, 4.0, 9.25)")
        .unwrap();
    let rel_added = db
        .query("SELECT id, z FROM rel_dp ORDER BY id")
        .unwrap();
    assert_eq!(
        rel_added.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Null],
            vec![JsonValue::Int(2), JsonValue::Null],
            vec![JsonValue::Int(3), JsonValue::Float(9.25)],
        ]
    );

    // 3. MergeTree CREATE TABLE with bare DOUBLE PRECISION + Nullable/Array/Map + DESCRIBE + ALTER
    db.query(
        "CREATE TABLE mt_dp (\
            id Int64, \
            x DOUBLE PRECISION, \
            n Nullable(DOUBLE PRECISION), \
            a Array(double precision), \
            m Map(String, Double Precision)\
         ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO mt_dp VALUES \
         (1, 1.5, 2.5, [1.25, 2.75], map('k', 3.5)), \
         (2, -0.5, NULL, [4.0], map('k', 0.25))",
    )
    .unwrap();

    let desc = db.query("DESCRIBE TABLE mt_dp").unwrap();
    let col_type = |name: &str| {
        desc.rows
            .iter()
            .find(|r| r.first().and_then(|v| v.as_str()) == Some(name))
            .and_then(|r| r.get(1).and_then(|v| v.as_str()))
            .map(str::to_string)
    };
    assert_eq!(col_type("x").as_deref(), Some("Float64"));
    assert_eq!(col_type("n").as_deref(), Some("Nullable(Float64)"));
    assert_eq!(col_type("a").as_deref(), Some("Array(Float64)"));
    assert_eq!(col_type("m").as_deref(), Some("Map(String, Float64)"));

    let mt_res = db
        .query("SELECT id, x, n, length(a), m['k'] FROM mt_dp ORDER BY id")
        .unwrap();
    assert_eq!(
        mt_res.rows,
        vec![
            vec![
                JsonValue::Int(1),
                JsonValue::Float(1.5),
                JsonValue::Float(2.5),
                JsonValue::Int(2),
                JsonValue::Float(3.5),
            ],
            vec![
                JsonValue::Int(2),
                JsonValue::Float(-0.5),
                JsonValue::Null,
                JsonValue::Int(1),
                JsonValue::Float(0.25),
            ],
        ]
    );

    db.query("ALTER TABLE mt_dp ADD COLUMN z DOUBLE PRECISION DEFAULT 0.5")
        .unwrap();
    db.query("ALTER TABLE mt_dp ADD COLUMN zn Nullable(DOUBLE PRECISION)")
        .unwrap();
    db.query(
        "INSERT INTO mt_dp VALUES (3, 7.25, 8.5, [0.5], map('k', 1.0), 6.75, NULL)",
    )
    .unwrap();
    let mt_altered = db
        .query("SELECT id, z, zn FROM mt_dp ORDER BY id")
        .unwrap();
    assert_eq!(
        mt_altered.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Float(0.5), JsonValue::Null],
            vec![JsonValue::Int(2), JsonValue::Float(0.5), JsonValue::Null],
            vec![JsonValue::Int(3), JsonValue::Float(6.75), JsonValue::Null],
        ]
    );

    // 4. CAST and :: forms
    let cast_res = db
        .query(
            "SELECT CAST('4.75' AS DOUBLE PRECISION), \
                    '9.5'::double precision, \
                    CAST(NULL AS Nullable(DOUBLE PRECISION))",
        )
        .unwrap();
    assert_eq!(
        cast_res.rows,
        vec![vec![
            JsonValue::Float(4.75),
            JsonValue::Float(9.5),
            JsonValue::Null,
        ]]
    );
}
