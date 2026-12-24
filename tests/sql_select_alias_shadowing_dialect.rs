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
