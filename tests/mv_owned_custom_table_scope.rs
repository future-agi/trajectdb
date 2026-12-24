//! Regression tests verifying that a tenant-scoped role's materialized view over its own custom
//! table without a `project_id`/`tenant_id` column receives both `POPULATE` backfill rows and live
//! incremental inserts, while still enforcing explicit tenant columns and custom-table RLS policies.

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
    let dir = std::env::temp_dir().join(format!("trajectdb_mv_owned_ct_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Positive control: a tenant-owned custom table that includes a matching `project_id` column
/// populates and increments the tenant's materialized view.
#[test]
fn mv_over_owned_custom_table_with_tenant_col_positive_control() {
    let g = DirGuard(temp_dir("pos"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE ROLE tenant_a WRITE API_KEY 'k_ta'").unwrap();
    db.query("GRANT WRITE ON * TO tenant_a").unwrap();
    db.query("CREATE POLICY p_spans ON spans FOR tenant_a USING project_id = 'proj_a'")
        .unwrap();

    db.query_as_role(
        "CREATE TABLE orders_scoped (id Int64, project_id String, region String, amt Float64) ENGINE = MergeTree ORDER BY id",
        Some("tenant_a"),
    )
    .unwrap();
    db.query(
        "INSERT INTO orders_scoped VALUES (1, 'proj_a', 'us', 10.0), (2, 'proj_b', 'us', 99.0)",
    )
    .unwrap();
    db.query_as_role(
        "CREATE MATERIALIZED VIEW orders_scoped_mv ENGINE = AggregatingMergeTree() ORDER BY region POPULATE AS \
         SELECT region, sumState(amt) AS s FROM orders_scoped GROUP BY region",
        Some("tenant_a"),
    )
    .unwrap();

    let res = db
        .query_as_role(
            "SELECT region, sumMerge(s) FROM orders_scoped_mv GROUP BY region",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0], JsonValue::String("us".into()));
    assert!((res.rows[0][1].as_f64().unwrap() - 10.0).abs() < 1e-6);
}

/// A tenant-scoped role creating a materialized view over its own custom table that has no
/// project/tenant column must receive both `POPULATE` backfill rows and live incremental inserts.
#[test]
fn mv_over_owned_custom_table_without_tenant_col_populates_and_updates() {
    let g = DirGuard(temp_dir("no_tcol"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE ROLE tenant_a WRITE API_KEY 'k_ta'").unwrap();
    db.query("GRANT WRITE ON * TO tenant_a").unwrap();
    db.query("CREATE POLICY p_spans ON spans FOR tenant_a USING project_id = 'proj_a'")
        .unwrap();

    db.query_as_role(
        "CREATE TABLE orders (id Int64, region String, amt Float64) ENGINE = MergeTree ORDER BY id",
        Some("tenant_a"),
    )
    .unwrap();
    db.query_as_role(
        "INSERT INTO orders VALUES (1, 'us', 10.0)",
        Some("tenant_a"),
    )
    .unwrap();
    db.query_as_role(
        "CREATE MATERIALIZED VIEW orders_mv ENGINE = AggregatingMergeTree() ORDER BY region POPULATE AS \
         SELECT region, sumState(amt) AS s FROM orders GROUP BY region",
        Some("tenant_a"),
    )
    .unwrap();

    let after_pop = db
        .query_as_role(
            "SELECT region, sumMerge(s) FROM orders_mv GROUP BY region ORDER BY region",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(
        after_pop.rows.len(),
        1,
        "POPULATE must include rows from tenant_a's own tenant-column-free custom table; got {:?}",
        after_pop.rows
    );
    assert_eq!(after_pop.rows[0][0], JsonValue::String("us".into()));
    assert!((after_pop.rows[0][1].as_f64().unwrap() - 10.0).abs() < 1e-6);

    // Subsequent live inserts must also flow into orders_mv.
    db.query_as_role(
        "INSERT INTO orders VALUES (2, 'us', 25.0), (3, 'eu', 5.0)",
        Some("tenant_a"),
    )
    .unwrap();
    let after_live = db
        .query_as_role(
            "SELECT region, sumMerge(s) FROM orders_mv GROUP BY region ORDER BY region",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(after_live.rows.len(), 2, "got {:?}", after_live.rows);
    assert_eq!(after_live.rows[0][0], JsonValue::String("eu".into()));
    assert!((after_live.rows[0][1].as_f64().unwrap() - 5.0).abs() < 1e-6);
    assert_eq!(after_live.rows[1][0], JsonValue::String("us".into()));
    assert!((after_live.rows[1][1].as_f64().unwrap() - 35.0).abs() < 1e-6);
}

/// Negative control: explicit RLS policies on the owned custom table are still enforced during
/// both `POPULATE` and live incremental inserts.
#[test]
fn mv_over_owned_custom_table_still_enforces_explicit_custom_rls() {
    let g = DirGuard(temp_dir("custom_rls"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE ROLE tenant_a WRITE API_KEY 'k_ta'").unwrap();
    db.query("GRANT WRITE ON * TO tenant_a").unwrap();
    db.query("CREATE POLICY p_spans ON spans FOR tenant_a USING project_id = 'proj_a'")
        .unwrap();

    db.query_as_role(
        "CREATE TABLE regional_orders (id Int64, region String, amt Float64) ENGINE = MergeTree ORDER BY id",
        Some("tenant_a"),
    )
    .unwrap();
    db.query("CREATE POLICY p_orders ON regional_orders FOR tenant_a USING region = 'us'")
        .unwrap();
    db.query("INSERT INTO regional_orders VALUES (1, 'us', 10.0), (2, 'eu', 99.0)")
        .unwrap();

    db.query_as_role(
        "CREATE MATERIALIZED VIEW regional_mv ENGINE = AggregatingMergeTree() ORDER BY region POPULATE AS \
         SELECT region, sumState(amt) AS s FROM regional_orders GROUP BY region",
        Some("tenant_a"),
    )
    .unwrap();
    db.query("INSERT INTO regional_orders VALUES (3, 'us', 5.0), (4, 'eu', 50.0)")
        .unwrap();

    let res = db
        .query_as_role(
            "SELECT region, sumMerge(s) FROM regional_mv GROUP BY region ORDER BY region",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(res.rows.len(), 1, "eu rows must stay excluded: {:?}", res.rows);
    assert_eq!(res.rows[0][0], JsonValue::String("us".into()));
    assert!((res.rows[0][1].as_f64().unwrap() - 15.0).abs() < 1e-6);
}

/// Source-table ownership must stay bound dynamically and to the original table's unique ID across
/// `DROP TABLE` and `RENAME TABLE`: if another tenant recreates a custom table with the same name,
/// its rows must never flow into the original owner's materialized view.
#[test]
fn owned_custom_mv_rejects_rows_after_drop_or_rename_and_other_tenant_recreate() {
    let g = DirGuard(temp_dir("drop_rename_recreate"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE ROLE tenant_a WRITE API_KEY 'k_ta'").unwrap();
    db.query("GRANT WRITE ON * TO tenant_a").unwrap();
    db.query("CREATE POLICY p_a ON spans FOR tenant_a USING project_id = 'proj_a'")
        .unwrap();

    db.query("CREATE ROLE tenant_b WRITE API_KEY 'k_tb'").unwrap();
    db.query("GRANT WRITE ON * TO tenant_b").unwrap();
    db.query("CREATE POLICY p_b ON spans FOR tenant_b USING project_id = 'proj_b'")
        .unwrap();

    // Subcase A: DROP TABLE by tenant_a, then tenant_b creates a new table with the same name.
    db.query_as_role(
        "CREATE TABLE metrics_a (id Int64, region String, amt Float64) ENGINE = MergeTree ORDER BY id",
        Some("tenant_a"),
    )
    .unwrap();
    db.query_as_role(
        "INSERT INTO metrics_a VALUES (1, 'us', 10.0)",
        Some("tenant_a"),
    )
    .unwrap();
    db.query_as_role(
        "CREATE MATERIALIZED VIEW mv_a ENGINE = AggregatingMergeTree() ORDER BY region POPULATE AS \
         SELECT region, sumState(amt) AS s FROM metrics_a GROUP BY region",
        Some("tenant_a"),
    )
    .unwrap();

    db.query_as_role("DROP TABLE metrics_a", Some("tenant_a"))
        .unwrap();
    db.query_as_role(
        "CREATE TABLE metrics_a (id Int64, region String, amt Float64) ENGINE = MergeTree ORDER BY id",
        Some("tenant_b"),
    )
    .unwrap();
    db.query_as_role(
        "INSERT INTO metrics_a VALUES (2, 'us', 999.0), (3, 'eu', 500.0)",
        Some("tenant_b"),
    )
    .unwrap();

    let after_drop = db
        .query_as_role(
            "SELECT region, sumMerge(s) FROM mv_a GROUP BY region ORDER BY region",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(
        after_drop.rows.len(),
        1,
        "tenant_b rows after DROP+recreate must never flow into tenant_a's mv_a: {:?}",
        after_drop.rows
    );
    assert_eq!(after_drop.rows[0][0], JsonValue::String("us".into()));
    assert!((after_drop.rows[0][1].as_f64().unwrap() - 10.0).abs() < 1e-6);

    // Subcase B: RENAME TABLE by tenant_a, then tenant_b creates a new table under the old name.
    db.query_as_role(
        "CREATE TABLE metrics_r (id Int64, region String, amt Float64) ENGINE = MergeTree ORDER BY id",
        Some("tenant_a"),
    )
    .unwrap();
    db.query_as_role(
        "INSERT INTO metrics_r VALUES (1, 'ap', 25.0)",
        Some("tenant_a"),
    )
    .unwrap();
    db.query_as_role(
        "CREATE MATERIALIZED VIEW mv_r ENGINE = AggregatingMergeTree() ORDER BY region POPULATE AS \
         SELECT region, sumState(amt) AS s FROM metrics_r GROUP BY region",
        Some("tenant_a"),
    )
    .unwrap();

    db.query_as_role(
        "RENAME TABLE metrics_r TO metrics_r_archived",
        Some("tenant_a"),
    )
    .unwrap();
    db.query_as_role(
        "CREATE TABLE metrics_r (id Int64, region String, amt Float64) ENGINE = MergeTree ORDER BY id",
        Some("tenant_b"),
    )
    .unwrap();
    db.query_as_role(
        "INSERT INTO metrics_r VALUES (2, 'ap', 777.0), (3, 'eu', 888.0)",
        Some("tenant_b"),
    )
    .unwrap();

    let after_rename = db
        .query_as_role(
            "SELECT region, sumMerge(s) FROM mv_r GROUP BY region ORDER BY region",
            Some("tenant_a"),
        )
        .unwrap();
    assert_eq!(
        after_rename.rows.len(),
        1,
        "tenant_b rows after RENAME+recreate must never flow into tenant_a's mv_r: {:?}",
        after_rename.rows
    );
    assert_eq!(after_rename.rows[0][0], JsonValue::String("ap".into()));
    assert!((after_rename.rows[0][1].as_f64().unwrap() - 25.0).abs() < 1e-6);
}
