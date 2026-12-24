//! Regression tests for dialect-aware resolution of SELECT aliases that shadow source columns
//! across ClickHouse (`clickhouse_dialect`) and PostgreSQL (`pg_dialect`) endpoints.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_alias_dialect_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Positive control: non-shadowing SELECT aliases work in WHERE, GROUP BY, HAVING, and later
/// projections across both dialects.
#[test]
fn non_shadowing_select_alias_positive_control() {
    let g = DirGuard(temp_dir("pos"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE items (term String, c Int64) ENGINE = MergeTree ORDER BY term")
        .unwrap();
    db.query("INSERT INTO items VALUES ('a', 1), ('b', 2), ('c', 5)")
        .unwrap();

    let ch = db
        .query_as_role_clickhouse_dialect(
            "SELECT term, c * 10 AS scaled FROM items WHERE scaled >= 20 ORDER BY term",
            None,
        )
        .unwrap();
    assert_eq!(ch.rows.len(), 2);
    assert_eq!(ch.rows[0][0], JsonValue::String("b".into()));
    assert_eq!(ch.rows[0][1].as_i64(), Some(20));

    let pg = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT term, c * 10 AS scaled FROM items GROUP BY term, scaled ORDER BY term",
            None,
            None,
            None,
            "s_pos",
            true,
        )
        .unwrap();
    assert_eq!(pg.rows.len(), 3);
}

/// ClickHouse dialect (`prefer_column_name_to_alias = 0`): a SELECT alias that shadows a source
/// column substitutes the alias expression in `WHERE`, inside `HAVING` aggregate arguments, and in
/// subsequent projections.
#[test]
fn clickhouse_dialect_shadowing_alias_where_having_and_projections() {
    let g = DirGuard(temp_dir("ch"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE t (term String, c Int64) ENGINE = MergeTree ORDER BY term")
        .unwrap();
    db.query("INSERT INTO t VALUES ('a', 1), ('b', 2), ('c', 3), ('d', 5)")
        .unwrap();

    // 1. HAVING aggregate argument referencing shadowed alias `c` (`c * 10 AS c`):
    //    `max(c * 10)` is 10, 20, 30, 50 -> all 4 rows pass `> 4`.
    let having_res = db
        .query_as_role_clickhouse_dialect(
            "SELECT term, c * 10 AS c FROM t GROUP BY term, c HAVING max(c) > 4 ORDER BY term",
            None,
        )
        .unwrap();
    assert_eq!(
        having_res.rows.len(),
        4,
        "ClickHouse HAVING max(c) must evaluate shadowed alias c*10 (4 rows), got {:?}",
        having_res.rows
    );
    assert_eq!(having_res.rows[0][1].as_i64(), Some(10));
    assert_eq!(having_res.rows[3][1].as_i64(), Some(50));

    // 2. Subsequent projection referencing shadowed alias `c`: `d = (c * 10) + 1`.
    let proj_res = db
        .query_as_role_clickhouse_dialect(
            "SELECT c * 10 AS c, c + 1 AS d FROM t ORDER BY c",
            None,
        )
        .unwrap();
    assert_eq!(proj_res.rows.len(), 4);
    assert_eq!(proj_res.rows[0][0].as_i64(), Some(10));
    assert_eq!(
        proj_res.rows[0][1].as_i64(),
        Some(11),
        "ClickHouse later projection must see shadowed alias c=10 -> d=11, got {:?}",
        proj_res.rows
    );

    // 3. WHERE referencing shadowed alias `toStartOfHour(ts) AS ts`:
    //    both 10:05 and 10:40 truncate to 10:00 < 10:30 -> 0 rows.
    db.query("CREATE TABLE ev (id Int64, ts DateTime) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO ev VALUES (1, '2026-01-01 10:05:00'), (2, '2026-01-01 10:40:00')",
    )
    .unwrap();
    let where_res = db
        .query_as_role_clickhouse_dialect(
            "SELECT toStartOfHour(ts) AS ts FROM ev WHERE ts >= '2026-01-01 10:30:00'",
            None,
        )
        .unwrap();
    assert_eq!(
        where_res.rows.len(),
        0,
        "ClickHouse WHERE ts must evaluate shadowed alias toStartOfHour(ts) (0 rows), got {:?}",
        where_res.rows
    );
}

/// PostgreSQL dialect (`pg_dialect = true`): `GROUP BY` resolves a bare name to the source input
/// column before considering a shadowing SELECT alias, and `WHERE` / aggregate arguments also read
/// the base input column.
#[test]
fn postgres_dialect_shadowing_alias_resolves_group_by_to_input_column() {
    let g = DirGuard(temp_dir("pg"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE ev (id Int64, ts DateTime) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO ev VALUES (1, '2026-01-01 10:05:00'), (2, '2026-01-01 10:40:00')",
    )
    .unwrap();

    // PostgreSQL resolves `GROUP BY ts` to the input column `ev.ts` (2 distinct timestamps -> 2 rows
    // with count 1), rather than the shadowing `date_trunc('hour', ts) AS ts` alias (1 row, count 2).
    let gb_res = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT date_trunc('hour', ts) AS ts, count(*) AS cnt FROM ev GROUP BY ts",
            None,
            None,
            None,
            "s_pg_gb",
            true,
        )
        .unwrap();
    assert_eq!(
        gb_res.rows.len(),
        2,
        "PostgreSQL GROUP BY ts must resolve to input column ts (2 rows with count 1), got {:?}",
        gb_res.rows
    );
    assert_eq!(gb_res.rows[0][1].as_i64(), Some(1));
    assert_eq!(gb_res.rows[1][1].as_i64(), Some(1));

    // PostgreSQL WHERE filters on raw input column `ts` (10:40 passes `>= 10:30`).
    let where_res = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT date_trunc('hour', ts) AS ts FROM ev WHERE ts >= '2026-01-01 10:30:00'",
            None,
            None,
            None,
            "s_pg_where",
            true,
        )
        .unwrap();
    assert_eq!(where_res.rows.len(), 1);

    // PostgreSQL HAVING max(c) evaluates base column `c` (only 'd' with c=5 passes `> 4`).
    db.query("CREATE TABLE t (term String, c Int64) ENGINE = MergeTree ORDER BY term")
        .unwrap();
    db.query("INSERT INTO t VALUES ('a', 1), ('b', 2), ('c', 3), ('d', 5)")
        .unwrap();
    let having_res = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT term, c * 10 AS c FROM t GROUP BY term, c HAVING max(c) > 4 ORDER BY term",
            None,
            None,
            None,
            "s_pg_having",
            true,
        )
        .unwrap();
    assert_eq!(having_res.rows.len(), 1);
    assert_eq!(having_res.rows[0][0], JsonValue::String("d".into()));
    assert_eq!(having_res.rows[0][1].as_i64(), Some(50));

    // PostgreSQL bare HAVING `c > 4` also checks input column `c` before shadowed alias `c * 10`.
    let bare_having = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT term, c * 10 AS c FROM t GROUP BY term, c HAVING c > 4 ORDER BY term",
            None,
            None,
            None,
            "s_pg_bare_having",
            true,
        )
        .unwrap();
    assert_eq!(bare_having.rows.len(), 1);
    assert_eq!(bare_having.rows[0][0], JsonValue::String("d".into()));
}

/// Rolling-upgrade compatibility: at apply level 2, replicated apply preserves the pre-level-3
/// mixed alias resolution rules on both dialects so mixed-version clusters never diverge before
/// level 3 adoption.
#[test]
fn alias_shadowing_apply_level_2_preserves_legacy_rules() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    let g = DirGuard(temp_dir("lvl2_compat"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query("CREATE TABLE t (term String, c Int64) ENGINE = MergeTree ORDER BY term")
        .unwrap();
    db.query("INSERT INTO t VALUES ('a', 1), ('b', 2), ('c', 3), ('d', 5)")
        .unwrap();
    db.query("CREATE TABLE ev (id Int64, ts DateTime) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO ev VALUES (1, '2026-01-01 10:05:00'), (2, '2026-01-01 10:40:00')",
    )
    .unwrap();

    let _lvl = ApplyLevelScope::enter(2);
    let ch = db
        .query_as_role_clickhouse_dialect(
            "SELECT term, c * 10 AS c FROM t GROUP BY term, c HAVING max(c) > 4 ORDER BY term",
            None,
        )
        .unwrap();
    assert_eq!(ch.rows.len(), 1);
    let pg = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT date_trunc('hour', ts) AS ts, count(*) AS cnt FROM ev GROUP BY ts",
            None,
            None,
            None,
            "s_pg_l2",
            true,
        )
        .unwrap();
    assert_eq!(pg.rows.len(), 1);
    assert_eq!(pg.rows[0][1].as_i64(), Some(2));
}

/// Spilled PostgreSQL aggregation must match in-memory evaluation when `HAVING` references a
/// column shadowed by a SELECT alias (`c * 10 AS c`): input column `c` resolves before the alias.
#[test]
fn postgres_spilled_aggregation_having_resolves_input_column_before_shadowing_alias() {
    let g = DirGuard(temp_dir("pg_spill"));
    let mut cfg = DbConfig::new(&g.0);
    cfg.query_spill_threshold_bytes = Some(64);
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE t (term String, c Int64) ENGINE = MergeTree ORDER BY term")
        .unwrap();
    db.query("INSERT INTO t VALUES ('a', 1), ('b', 2), ('c', 3), ('d', 5)")
        .unwrap();

    let pg_spilled = db
        .execute_sql_in_database_as_role_with_pg_dialect(
            "SELECT term, c * 10 AS c FROM t GROUP BY term, c HAVING c > 4 ORDER BY term",
            None,
            None,
            None,
            "s_pg_spill",
            true,
        )
        .unwrap();
    assert_eq!(
        pg_spilled.rows.len(),
        1,
        "spilled PostgreSQL HAVING c > 4 must check input column c (1 row), got {:?}",
        pg_spilled.rows
    );
    assert_eq!(pg_spilled.rows[0][0], JsonValue::String("d".into()));
    assert_eq!(pg_spilled.rows[0][1].as_i64(), Some(50));

    let ch_spilled = db
        .query_as_role_clickhouse_dialect(
            "SELECT term, c * 10 AS c FROM t GROUP BY term, c HAVING c > 4 ORDER BY term",
            None,
        )
        .unwrap();
    assert_eq!(
        ch_spilled.rows.len(),
        4,
        "spilled ClickHouse HAVING c > 4 must evaluate shadowed alias c*10 (4 rows), got {:?}",
        ch_spilled.rows
    );
}

/// ClickHouse dialect (`prefer_column_name_to_alias = 0`): `GROUP BY` resolves shadowing aliases,
/// compound expressions (`GROUP BY c + 1`), chained aliases (`c * 10 AS c, c + 1 AS d`), and
/// `GROUP BY` ordinals pointing to chained aliases, and `HAVING` expands shadowed aliases inside
/// `IN (SELECT ...)` subqueries.
#[test]
fn clickhouse_dialect_shadowing_alias_group_by_and_subquery() {
    let g = DirGuard(temp_dir("ch_gb"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE ev (id Int64, ts DateTime) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO ev VALUES (1, '2026-01-01 10:05:00'), (2, '2026-01-01 10:40:00')",
    )
    .unwrap();
    let gb_ts = db
        .query_as_role_clickhouse_dialect(
            "SELECT toStartOfHour(ts) AS ts, count() AS cnt FROM ev GROUP BY ts",
            None,
        )
        .unwrap();
    assert_eq!(
        gb_ts.rows.len(),
        1,
        "ClickHouse GROUP BY ts must use shadowed alias toStartOfHour(ts) (1 row), got {:?}",
        gb_ts.rows
    );
    assert_eq!(gb_ts.rows[0][1].as_i64(), Some(2));

    db.query("CREATE TABLE nums (id Int64, c Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO nums VALUES (1, 1), (2, 2), (3, 11), (4, 12)")
        .unwrap();

    // Compound GROUP BY expression referencing shadowed alias `c` (`intDiv(c, 10) AS c`):
    // `c + 1` groups into {1, 2} (2 rows of count 2) instead of {2, 3, 12, 13} (4 rows).
    let gb_expr = db
        .query_as_role_clickhouse_dialect(
            "SELECT intDiv(c, 10) AS c, count() AS cnt FROM nums GROUP BY c + 1 ORDER BY c",
            None,
        )
        .unwrap();
    assert_eq!(
        gb_expr.rows.len(),
        2,
        "ClickHouse GROUP BY c + 1 must substitute shadowed alias intDiv(c, 10), got {:?}",
        gb_expr.rows
    );
    assert_eq!(gb_expr.rows[0][1].as_i64(), Some(2));
    assert_eq!(gb_expr.rows[1][1].as_i64(), Some(2));

    // Chained alias in GROUP BY by name and by ordinal (`GROUP BY d` and `GROUP BY 2`).
    let gb_chain = db
        .query_as_role_clickhouse_dialect(
            "SELECT intDiv(c, 10) AS c, c + 1 AS d, count() AS cnt FROM nums GROUP BY d ORDER BY d",
            None,
        )
        .unwrap();
    assert_eq!(gb_chain.rows.len(), 2, "got {:?}", gb_chain.rows);
    assert_eq!(gb_chain.rows[0][1].as_i64(), Some(1));
    assert_eq!(gb_chain.rows[0][2].as_i64(), Some(2));
    assert_eq!(gb_chain.rows[1][1].as_i64(), Some(2));
    assert_eq!(gb_chain.rows[1][2].as_i64(), Some(2));

    let gb_ord = db
        .query_as_role_clickhouse_dialect(
            "SELECT intDiv(c, 10) AS c, c + 1 AS d, count() AS cnt FROM nums GROUP BY 2 ORDER BY d",
            None,
        )
        .unwrap();
    assert_eq!(gb_ord.rows, gb_chain.rows);

    // HAVING aggregate inside IN (SELECT ...) subquery must also substitute shadowed alias `c`.
    db.query("CREATE TABLE t (term String, c Int64) ENGINE = MergeTree ORDER BY term")
        .unwrap();
    db.query("INSERT INTO t VALUES ('a', 1), ('b', 2), ('c', 3), ('d', 5)")
        .unwrap();
    db.query("CREATE TABLE allowed (v Int64) ENGINE = MergeTree ORDER BY v")
        .unwrap();
    db.query("INSERT INTO allowed VALUES (10), (20)").unwrap();
    let in_sub = db
        .query_as_role_clickhouse_dialect(
            "SELECT term, c * 10 AS c FROM t GROUP BY term, c \
             HAVING max(c) IN (SELECT v FROM allowed) ORDER BY term",
            None,
        )
        .unwrap();
    assert_eq!(
        in_sub.rows.len(),
        2,
        "ClickHouse HAVING max(c) IN (SELECT ...) must evaluate shadowed c*10 (2 rows), got {:?}",
        in_sub.rows
    );
    assert_eq!(in_sub.rows[0][0], JsonValue::String("a".into()));
    assert_eq!(in_sub.rows[1][0], JsonValue::String("b".into()));
}
