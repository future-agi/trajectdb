//! Custom tables: reads give the same answer before and after a flush, a schema change continues
//! after a restart, and a flush keeps every stored row.

use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::error::DbError;
use trajectdb::model::ids::SpanId;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::{DbConfig, TrajectDb};

/// Temporary database directory, removed when the test ends.
struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_ct_reads_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create test directory");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    /// Open with the query cache off, so that a query repeated after `flush_table` reads the
    /// table again: a flush through the table store does not invalidate cached results.
    fn open(&self) -> TrajectDb {
        let mut cfg = DbConfig::new(self.path());
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).expect("open database")
    }

    /// Open the same data with a given `max_query_memory_bytes`.
    fn open_with_query_memory(&self, bytes: usize) -> TrajectDb {
        let mut cfg = DbConfig::new(self.path());
        cfg.enable_query_cache = false;
        cfg.max_query_memory_bytes = bytes;
        TrajectDb::open(cfg).expect("open database with a query memory limit")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A `DEFAULT` with `toUnixTimestamp64*` uses the function's argument and the arithmetic around
/// the call; directly around `now64()` it is the clock.
#[test]
fn to_unix_timestamp64_default_evaluates_its_argument() {
    use trajectdb::model::ids::now_unix_nanos;

    let dir = TestDir::new("ts64_default");
    let db = dir.open();
    db.query(
        "CREATE TABLE d (id Int64, \
         a Int64 DEFAULT toUnixTimestamp64Nano('2020-01-01 00:00:00'), \
         m Int64 DEFAULT toUnixTimestamp64Micro('2020-01-01 00:00:00'), \
         b Int64 DEFAULT toUnixTimestamp64Milli(now64()) + 86400000, \
         c Int64 DEFAULT toUnixTimestamp64Nano(now64(9, 'UTC'))) \
         ENGINE = MergeTree ORDER BY id",
    )
    .expect("create d");
    let before_ns = now_unix_nanos() as i64;
    db.query("INSERT INTO d (id) VALUES (1)").expect("insert of id only");
    let after_ns = now_unix_nanos() as i64;

    let rows = db.query("SELECT a, m, b, c FROM d").expect("read d").rows;
    assert_eq!(rows.len(), 1);
    // 2020-01-01 00:00:00 UTC is 1,577,836,800 seconds after the epoch.
    assert_eq!(rows[0][0], JsonValue::Int(1_577_836_800_000_000_000));
    assert_eq!(rows[0][1], JsonValue::Int(1_577_836_800_000_000));
    let one_day_ms = 86_400_000;
    let b = rows[0][2].as_i64().expect("b is an integer");
    assert!(
        (before_ns / 1_000_000 + one_day_ms..=after_ns / 1_000_000 + one_day_ms).contains(&b),
        "b = {b} is not one day after the insert"
    );
    let c = rows[0][3].as_i64().expect("c is an integer");
    assert!((before_ns..=after_ns).contains(&c), "c = {c} is not the time of the insert");
}

/// A `DEFAULT` that reads another column cannot fill a row: an `INSERT` that leaves the column
/// out is refused and stores nothing, and one that supplies it works.
#[test]
fn default_with_column_argument_is_refused_on_insert() {
    let dir = TestDir::new("column_default");
    let db = dir.open();
    db.query(
        "CREATE TABLE e (id Int64, ts DateTime64(9), n Int64 DEFAULT toUnixTimestamp64Nano(ts)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .expect("create e");
    let count = || db.query("SELECT count() FROM e").expect("count e").rows;

    match db.query("INSERT INTO e (id, ts) VALUES (1, '2020-01-01 00:00:00')") {
        Err(trajectdb::DbError::InvalidArgument(msg)) => {
            assert!(msg.contains("column 'n'"), "{msg}");
        }
        other => panic!("expected InvalidArgument, got {other:?}"),
    }
    assert_eq!(count(), vec![vec![JsonValue::Int(0)]]);

    db.query("INSERT INTO e (id, ts, n) VALUES (1, '2020-01-01 00:00:00', 5)")
        .expect("insert with n");
    assert_eq!(count(), vec![vec![JsonValue::Int(1)]]);
}

/// `(id, step)` of one row; the JSON document has no path for a key that is `None`.
type JsonKeyRow = (Option<i64>, Option<i64>);

/// Table `jt` with one flushed segment per entry of `segments`; each entry lists its rows.
fn two_json_key_db(label: &str, segments: &[Vec<JsonKeyRow>]) -> (TestDir, TrajectDb) {
    let dir = TestDir::new(label);
    let db = dir.open();
    db.query("CREATE TABLE jt (k Int64, data JSON) ENGINE = MergeTree() ORDER BY k")
        .expect("create table");
    let mut k = 0i64;
    for segment in segments {
        let values: Vec<String> = segment
            .iter()
            .map(|&(id, step)| {
                let fields: Vec<String> = [("id", id), ("step", step)]
                    .into_iter()
                    .filter_map(|(key, value)| value.map(|v| format!(r#""{key}":{v}"#)))
                    .collect();
                let value = format!("({k}, '{{{}}}')", fields.join(","));
                k += 1;
                value
            })
            .collect();
        db.query(&format!("INSERT INTO jt VALUES {}", values.join(",")))
            .expect("insert rows");
        db.custom_tables().flush_table("jt").expect("flush table");
    }
    (dir, db)
}

/// Run the two-key count over `jt` with the two-pass engine lowered to 1,000 rows, and check that
/// a columnar engine answered it.
fn two_json_key_top_10(db: &TrajectDb) -> Vec<Vec<JsonValue>> {
    use trajectdb::storage::custom_tables::{
        columnar_accel_hits, with_ct_2pass_dup_min_rows_for_test,
    };

    let sql = "SELECT data.id, data.step, COUNT(*) AS c FROM jt GROUP BY 1, 2 \
               ORDER BY 3 DESC LIMIT 10";
    let hits_before = columnar_accel_hits();
    let rows = with_ct_2pass_dup_min_rows_for_test(1_000, || db.query(sql).expect("query").rows);
    assert!(columnar_accel_hits() > hits_before, "fast path must run");
    rows
}

#[test]
fn two_pass_topk_counts_group_across_segment_without_json_path() {
    let first: Vec<JsonKeyRow> = (0..1_000)
        .map(|k| (Some(k), (k < 990).then_some(k * 7)))
        .collect();
    let second: Vec<JsonKeyRow> = (990..1_000).map(|id| (Some(id), None)).collect();
    let (_dir, db) = two_json_key_db("two_pass_missing_path", &[first, second]);

    let mut rows = two_json_key_top_10(&db);
    let mut counts: Vec<JsonValue> = rows.iter().map(|row| row[2].clone()).collect();
    rows.sort_by_key(|row| row[0].as_i64());
    let expected: Vec<Vec<JsonValue>> = (990..1_000)
        .map(|id| vec![JsonValue::Int(id), JsonValue::Null, JsonValue::Int(2)])
        .collect();
    assert_eq!(rows, expected);

    let over_copy = db
        .query(
            "WITH j AS (SELECT * FROM jt) \
             SELECT data.id, data.step, COUNT(*) AS c FROM j GROUP BY 1, 2 \
             ORDER BY 3 DESC LIMIT 10",
        )
        .expect("query over a copy")
        .rows;
    let mut copy_counts: Vec<JsonValue> = over_copy.iter().map(|row| row[2].clone()).collect();
    counts.sort_by_key(JsonValue::as_i64);
    copy_counts.sort_by_key(JsonValue::as_i64);
    assert_eq!(counts, copy_counts);
}

#[test]
fn two_pass_topk_counts_group_across_segment_without_first_json_path() {
    // The last ten rows of the first segment have no id; the second segment repeats them.
    let first: Vec<JsonKeyRow> = (0..1_000)
        .map(|k| ((k < 990).then_some(k), Some(k * 7)))
        .collect();
    let second: Vec<JsonKeyRow> = (990..1_000).map(|k| (None, Some(k * 7))).collect();
    let (_dir, db) = two_json_key_db("two_pass_missing_first_path", &[first, second]);

    let mut rows = two_json_key_top_10(&db);
    rows.sort_by_key(|row| row[1].as_i64());
    let expected: Vec<Vec<JsonValue>> = (6_930..=6_993)
        .step_by(7)
        .map(|step| vec![JsonValue::Null, JsonValue::Int(step), JsonValue::Int(2)])
        .collect();
    assert_eq!(rows, expected);
}

#[test]
fn two_pass_topk_fill_does_not_repeat_group_from_segment_without_json_path() {
    let first: Vec<JsonKeyRow> = (0..1_000).chain([5]).map(|id| (Some(id), None)).collect();
    let second: Vec<JsonKeyRow> = (5_000..6_000).map(|id| (Some(id), Some(id * 7))).collect();
    let (_dir, db) = two_json_key_db("two_pass_missing_path_fill", &[first, second]);

    let rows = two_json_key_top_10(&db);
    assert_eq!(rows.len(), 10);
    assert_eq!(
        rows[0],
        vec![JsonValue::Int(5), JsonValue::Null, JsonValue::Int(2)]
    );
    for (i, row) in rows.iter().enumerate().skip(1) {
        assert_eq!(row[2], JsonValue::Int(1), "{row:?}");
        assert!(
            rows[..i].iter().all(|seen| seen[..2] != row[..2]),
            "group {row:?} is returned twice"
        );
    }
}

/// One flushed segment with 10,000 strings that hold the value 5 and one string, `zz_null`, that
/// holds only NULL. The strings spread over all 64 partitions of the MIN/MAX group-by.
fn minmax_radix_null_group_db(label: &str) -> (TestDir, TrajectDb) {
    use trajectdb::storage::custom_tables::CustomRow;

    let dir = TestDir::new(label);
    let db = dir.open();
    db.query("CREATE TABLE t (s String, v Nullable(Int64)) ENGINE = MergeTree ORDER BY s")
        .expect("create table");
    let mut rows: Vec<CustomRow> = (0..10_000)
        .map(|i| {
            CustomRow::from([
                ("s".to_string(), JsonValue::String(format!("g{i}"))),
                ("v".to_string(), JsonValue::Int(5)),
            ])
        })
        .collect();
    rows.push(CustomRow::from([
        ("s".to_string(), JsonValue::String("zz_null".into())),
        ("v".to_string(), JsonValue::Null),
    ]));
    db.custom_tables().insert_rows("t", rows).expect("insert rows");
    db.custom_tables().flush_table("t").expect("flush table");
    (dir, db)
}

/// Run a `LIMIT 1` query that the MIN/MAX group-by engine must answer, and return its row.
fn minmax_radix_single_row(db: &TrajectDb, sql: &str) -> Vec<JsonValue> {
    use trajectdb::storage::custom_tables::columnar_accel_hits;

    let hits_before = columnar_accel_hits();
    let mut rows = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
    assert!(columnar_accel_hits() > hits_before, "fast path must run: {sql}");
    assert_eq!(rows.len(), 1, "{sql}");
    rows.remove(0)
}

#[test]
fn minmax_radix_topk_asc_keeps_all_null_group() {
    let (_dir, db) = minmax_radix_null_group_db("minmax_null_group");
    for agg in ["min(v)", "max(v)"] {
        let asc = format!("SELECT s, {agg} FROM t GROUP BY s ORDER BY {agg} ASC LIMIT 1");
        assert_eq!(
            minmax_radix_single_row(&db, &asc),
            vec![JsonValue::String("zz_null".into()), JsonValue::Null],
            "NULL sorts first in ascending order: {asc}"
        );
        let desc = format!("SELECT s, {agg} FROM t GROUP BY s ORDER BY {agg} DESC LIMIT 1");
        let row = minmax_radix_single_row(&db, &desc);
        assert_eq!(row[1], JsonValue::Int(5), "NULL sorts last in descending order: {desc}");
    }
}

#[test]
fn minmax_radix_span_topk_asc_keeps_all_null_group() {
    let (_dir, db) = minmax_radix_null_group_db("minmax_null_span");
    let sql = |direction: &str| {
        format!(
            "SELECT s, date_diff('milliseconds', min(fromUnixTimestamp64Micro(v)), \
             max(fromUnixTimestamp64Micro(v))) AS d \
             FROM t GROUP BY s ORDER BY d {direction} LIMIT 1"
        )
    };
    assert_eq!(
        minmax_radix_single_row(&db, &sql("ASC")),
        vec![JsonValue::String("zz_null".into()), JsonValue::Null]
    );
    let row = minmax_radix_single_row(&db, &sql("DESC"));
    assert_eq!(row[1], JsonValue::Int(0));
}

#[test]
fn minmax_radix_topk_null_order_unchanged_in_replicated_apply() {
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;

    let (_dir, db) = minmax_radix_null_group_db("minmax_null_apply");
    let row = with_ct_int_expr_legacy_for_test(true, || {
        minmax_radix_single_row(
            &db,
            "SELECT s, min(v) FROM t GROUP BY s ORDER BY min(v) ASC LIMIT 1",
        )
    });
    assert_eq!(row[1], JsonValue::Int(5));
}

/// `(hour, rows)` groups of a `SELECT <hour>, count(*) ... GROUP BY <hour>` result, sorted by hour
/// with the NULL group first.
fn sorted_hour_groups(rows: &[Vec<JsonValue>]) -> Vec<(Option<i64>, i64)> {
    let mut groups: Vec<(Option<i64>, i64)> = rows
        .iter()
        .map(|row| match row.as_slice() {
            [JsonValue::Null, JsonValue::Int(n)] => (None, *n),
            [JsonValue::Int(hour), JsonValue::Int(n)] => (Some(*hour), *n),
            other => panic!("unexpected hour group {other:?}"),
        })
        .collect();
    groups.sort_unstable();
    groups
}

/// The same groups, read directly from the columnar GROUP BY engine of the store.
fn columnar_hour_groups(db: &TrajectDb, table: &str, col: &str) -> Vec<(Option<i64>, i64)> {
    use trajectdb::storage::custom_tables::{CustomFastAgg, CustomGroupKey};

    let groups = db
        .custom_tables()
        .aggregate_columnar_fast_keys_topk(
            table,
            false,
            &[],
            &[CustomGroupKey::ExtractHour(col.into())],
            &[CustomFastAgg::CountStar],
            None,
        )
        .expect("columnar GROUP BY hour")
        .expect("the columnar engine groups text by hour");
    let rows: Vec<Vec<JsonValue>> = groups
        .into_iter()
        .map(|(keys, aggs)| keys.into_iter().chain(aggs).collect())
        .collect();
    sorted_hour_groups(&rows)
}

/// Table `t` with an offset, a malformed text, a date without a time, and UTC text with a fraction.
fn open_hour_text_table(dir: &TestDir) -> TrajectDb {
    let db = dir.open();
    db.query("CREATE TABLE t (id Int64, ts String) ENGINE = MergeTree() ORDER BY id")
        .expect("create table");
    db.query(
        "INSERT INTO t VALUES (1, '2026-01-01T01:02:03+02:00'), (2, 'xxxx-01-01T12:99:99'), \
         (3, '2026-01-01'), (4, '2026-01-01 05:06:07.123Z')",
    )
    .expect("insert rows");
    db
}

#[test]
fn group_by_extract_hour_applies_offset_and_rejects_malformed() {
    let dir = TestDir::new("hour_offset");
    let db = open_hour_text_table(&dir);
    let expected = vec![(None, 1), (Some(0), 1), (Some(5), 1), (Some(23), 1)];

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("t").expect("flush table");
        }
        for sql in [
            "SELECT EXTRACT(HOUR FROM ts) AS h, count(*) FROM t GROUP BY h",
            "SELECT toHour(ts) AS h, count(*) FROM t GROUP BY h",
        ] {
            let rows = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
            assert_eq!(sorted_hour_groups(&rows), expected, "flushed={flushed}: {sql}");
        }
        assert_eq!(
            columnar_hour_groups(&db, "t", "ts"),
            expected,
            "flushed={flushed}: columnar engine"
        );
        assert_eq!(
            db.query("SELECT id, EXTRACT(HOUR FROM ts) FROM t ORDER BY id")
                .expect("select the hour of each row")
                .rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(23)],
                vec![JsonValue::Int(2), JsonValue::Null],
                vec![JsonValue::Int(3), JsonValue::Int(0)],
                vec![JsonValue::Int(4), JsonValue::Int(5)],
            ],
            "flushed={flushed}: the row evaluator gives the same hours"
        );
    }
}

#[test]
fn extract_hour_text_rule_is_frozen_in_replicated_apply() {
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;

    let dir = TestDir::new("hour_apply");
    let db = open_hour_text_table(&dir);

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("t").expect("flush table");
        }
        let groups =
            with_ct_int_expr_legacy_for_test(true, || columnar_hour_groups(&db, "t", "ts"));
        assert_eq!(
            groups,
            vec![(None, 1), (Some(1), 1), (Some(5), 1), (Some(12), 1)],
            "flushed={flushed}: a replicated statement groups by the written hour"
        );
    }
}

#[test]
fn group_by_extract_hour_keeps_far_utc_dates() {
    let dir = TestDir::new("hour_far_dates");
    let db = dir.open();
    db.query("CREATE TABLE f (id Int64, ts String) ENGINE = MergeTree() ORDER BY id")
        .expect("create table");
    db.query("INSERT INTO f VALUES (1, '9999-12-31 23:59:59'), (2, '9999-02-30 11:00:00')")
        .expect("insert rows");
    let expected = vec![(None, 1), (Some(23), 1)];

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("f").expect("flush table");
        }
        let rows = db
            .query("SELECT toHour(ts) AS h, count(*) FROM f GROUP BY h")
            .expect("group by hour")
            .rows;
        assert_eq!(sorted_hour_groups(&rows), expected, "flushed={flushed}");
        assert_eq!(
            columnar_hour_groups(&db, "f", "ts"),
            expected,
            "flushed={flushed}: columnar engine"
        );
    }
}

#[test]
fn group_by_extract_hour_keeps_far_dates_with_zero_offset() {
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;

    let dir = TestDir::new("hour_zero_offset");
    let db = dir.open();
    db.query("CREATE TABLE z (id Int64, ts String) ENGINE = MergeTree() ORDER BY id")
        .expect("create table");
    // A zero offset is UTC. The last row has two zone markers, so it is not a timestamp.
    db.query(
        "INSERT INTO z VALUES (1, '9999-12-31T23:59:59+00:00'), (2, '0001-01-01T00:00:00+00:00'), \
         (3, '9999-12-31 23:59:59+00'), (4, '2026-01-01 07:08:09.5-0000'), \
         (5, '9999-12-31T22:00:00Z+00:00')",
    )
    .expect("insert rows");
    let expected = vec![(None, 1), (Some(0), 1), (Some(7), 1), (Some(23), 2)];
    let written = vec![(Some(0), 1), (Some(7), 1), (Some(22), 1), (Some(23), 2)];

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("z").expect("flush table");
        }
        let rows = db
            .query("SELECT toHour(ts) AS h, count(*) FROM z GROUP BY h")
            .expect("group by hour")
            .rows;
        assert_eq!(sorted_hour_groups(&rows), expected, "flushed={flushed}");
        assert_eq!(
            columnar_hour_groups(&db, "z", "ts"),
            expected,
            "flushed={flushed}: columnar engine"
        );
        assert_eq!(
            with_ct_int_expr_legacy_for_test(true, || columnar_hour_groups(&db, "z", "ts")),
            written,
            "flushed={flushed}: a replicated statement groups by the written hour"
        );
    }
}

/// Open the database without the query result cache. Flushing one table stores no new rows, so with
/// the cache a statement repeated after the flush is answered from the run before it.
fn open_without_result_cache(dir: &TestDir) -> TrajectDb {
    let mut cfg = DbConfig::new(dir.path());
    cfg.enable_query_cache = false;
    TrajectDb::open(cfg).expect("open database without the query cache")
}

/// Table `t` with one JSON row whose keys differ only in letter case.
fn create_table_with_case_variant_keys(db: &TrajectDb) {
    db.query("CREATE TABLE t (id Int64, data JSON) ENGINE = MergeTree ORDER BY id")
        .expect("create t");
    db.query(r#"INSERT INTO t VALUES (1, '{"Cost":10,"cost":3,"Status":"a","status":"b"}')"#)
        .expect("insert into t");
}

/// Flush `t` and check that every key is stored as its own typed column, which is what the
/// columnar aggregate path reads.
fn flush_case_variant_keys(db: &TrajectDb) {
    let store = db.custom_tables();
    store.flush_table("t").expect("flush t");
    for key in ["Cost", "cost", "Status", "status"] {
        assert!(
            store.resolve_json_subcol("t", "data", key).is_some(),
            "data.{key} must be a typed column after the flush"
        );
    }
}

#[test]
fn json_subcols_that_differ_only_in_case_stay_separate_after_flush() {
    use trajectdb::storage::custom_tables::CustomFastAgg;

    let dir = TestDir::new("json_key_case");
    let db = open_without_result_cache(&dir);
    create_table_with_case_variant_keys(&db);

    let text = |s: &str| JsonValue::String(s.into());
    let cases = [
        (
            "SELECT sum(data.Cost), sum(data.cost) FROM t",
            vec![vec![JsonValue::Int(10), JsonValue::Int(3)]],
        ),
        (
            "SELECT data.Status, data.status, count(*) FROM t GROUP BY data.Status, data.status",
            vec![vec![text("a"), text("b"), JsonValue::Int(1)]],
        ),
        (
            "SELECT count(*) FROM t WHERE data.Status = 'a' AND data.status = 'b'",
            vec![vec![JsonValue::Int(1)]],
        ),
    ];
    let check = |phase: &str| {
        for (sql, expected) in &cases {
            let res = db.query(sql);
            let rows = res.unwrap_or_else(|e| panic!("{phase}: {sql}: {e}")).rows;
            assert_eq!(&rows, expected, "{phase}: {sql}");
        }
    };
    check("before the flush");
    flush_case_variant_keys(&db);
    check("after the flush");

    // The row path gives the same answers, so also ask the columnar reader itself, for both keys
    // together and for one key alone.
    let store = db.custom_tables();
    let sum_of = |key: &str| {
        let sub = store.resolve_json_subcol("t", "data", key).expect("typed column");
        CustomFastAgg::SumCol(sub.virtual_col_name)
    };
    for (aggs, sums) in [
        (vec![sum_of("Cost"), sum_of("cost")], vec![JsonValue::Int(10), JsonValue::Int(3)]),
        (vec![sum_of("Cost")], vec![JsonValue::Int(10)]),
        (vec![sum_of("cost")], vec![JsonValue::Int(3)]),
    ] {
        let groups = store
            .aggregate_columnar_fast_multi_topk("t", false, &[], &[], &aggs, None)
            .expect("columnar sums");
        assert_eq!(groups, Some(vec![(Vec::new(), sums)]), "columnar reader: {aggs:?}");
    }
}

/// A replicated entry reads the sub-columns by the plain path, as every build of the same apply
/// level does: both keys give the values of the first one.
#[test]
fn json_subcol_case_fix_is_off_in_replicated_apply() {
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;

    let dir = TestDir::new("json_key_case_apply");
    let db = dir.open();
    create_table_with_case_variant_keys(&db);
    flush_case_variant_keys(&db);

    let res = with_ct_int_expr_legacy_for_test(true, || {
        db.query("SELECT sum(data.Cost), sum(data.cost) FROM t")
    })
    .expect("sum both keys");
    assert_eq!(res.rows, vec![vec![JsonValue::Int(10), JsonValue::Int(10)]]);
}

/// Add a role that may read every table and sees only the rows of `tenant` in `table`.
fn create_tenant_reader(db: &TrajectDb, table: &str, role: &str, tenant: &str) {
    use trajectdb::security::{RlsPolicy, RoleDef};

    db.create_role(RoleDef {
        role_name: role.into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["*".into()]),
        api_key: None,
        created_ns: 1,
    })
    .expect("create role");
    db.create_policy(RlsPolicy {
        policy_name: format!("{role}_{table}"),
        table_name: table.into(),
        role_name: role.into(),
        filter_column: "tenant_id".into(),
        filter_value: tenant.into(),
        created_ns: 1,
    })
    .expect("create policy");
}

/// Rows of `sql`, read as `role` (`None` is an administrator).
fn rows_as_role(db: &TrajectDb, role: Option<&str>, sql: &str) -> Vec<Vec<JsonValue>> {
    let res = match role {
        Some(_) => db.query_as_role(sql, role),
        None => db.query(sql),
    };
    res.unwrap_or_else(|e| panic!("{role:?}: {sql}: {e}")).rows
}

#[test]
fn summing_final_applies_row_policy_before_merge() {
    let dir = TestDir::new("summing_final_policy");
    let db = open_without_result_cache(&dir);
    for sql in [
        "CREATE TABLE usage (day String, tenant_id String, tokens UInt64) \
         ENGINE = SummingMergeTree(tokens) ORDER BY day",
        "CREATE TABLE days (day String) ENGINE = MergeTree ORDER BY day",
        "INSERT INTO usage VALUES ('2026-12-01', 'acme', 10)",
        "INSERT INTO usage VALUES ('2026-12-01', 'globex', 1000)",
        "INSERT INTO days VALUES ('2026-12-01')",
    ] {
        db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    create_tenant_reader(&db, "usage", "acme_reader", "acme");
    create_tenant_reader(&db, "usage", "globex_reader", "globex");

    let text = |s: &str| JsonValue::String(s.into());
    let check = |phase: &str| {
        // A merged row keeps the columns of its first row, so an administrator sees `acme`.
        for (role, tenant, tokens) in [
            (Some("acme_reader"), "acme", 10),
            (Some("globex_reader"), "globex", 1000),
            (None, "acme", 1010),
        ] {
            assert_eq!(
                rows_as_role(&db, role, "SELECT day, tenant_id, tokens FROM usage FINAL"),
                [vec![text("2026-12-01"), text(tenant), JsonValue::Int(tokens)]],
                "{phase}: {role:?} reads the table"
            );
            assert_eq!(
                rows_as_role(
                    &db,
                    role,
                    "SELECT d.day, u.tokens FROM days AS d JOIN usage AS u FINAL ON d.day = u.day",
                ),
                [vec![text("2026-12-01"), JsonValue::Int(tokens)]],
                "{phase}: {role:?} reads the table on the right side of a join"
            );
        }
    };
    check("memtable");
    db.custom_tables().flush_table("usage").expect("flush usage");
    check("segment");
}

#[test]
fn collapsing_and_replacing_final_row_policy_order() {
    let dir = TestDir::new("collapsing_final_policy");
    let db = open_without_result_cache(&dir);
    for (table, engine) in [
        ("visits", "CollapsingMergeTree(sign)"),
        ("visits_versioned", "VersionedCollapsingMergeTree(sign, ver)"),
    ] {
        for sql in [
            format!(
                "CREATE TABLE {table} (day String, tenant_id String, sign Int8, ver UInt64) \
                 ENGINE = {engine} ORDER BY day"
            ),
            format!("INSERT INTO {table} VALUES ('d1', 'acme', 1, 1)"),
            format!("INSERT INTO {table} VALUES ('d1', 'globex', -1, 1)"),
        ] {
            db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
        create_tenant_reader(&db, table, &format!("{table}_reader"), "acme");
    }
    for sql in [
        "CREATE TABLE accounts (id Int64, tenant_id String, ver UInt64) \
         ENGINE = ReplacingMergeTree(ver) ORDER BY id",
        "INSERT INTO accounts VALUES (1, 'acme', 1)",
        "INSERT INTO accounts VALUES (1, 'globex', 2)",
    ] {
        db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
    create_tenant_reader(&db, "accounts", "accounts_reader", "acme");

    let text = |s: &str| JsonValue::String(s.into());
    let check = |phase: &str| {
        // The row of another tenant must not cancel the visible one.
        for table in ["visits", "visits_versioned"] {
            let role = format!("{table}_reader");
            let sql = format!("SELECT day, tenant_id, sign FROM {table} FINAL");
            assert_eq!(
                rows_as_role(&db, Some(&role), &sql),
                [vec![text("d1"), text("acme"), JsonValue::Int(1)]],
                "{phase}: {table}"
            );
        }
        // The newest version belongs to another tenant, so the older one is not current.
        let sql = "SELECT id, tenant_id, ver FROM accounts FINAL";
        let rows = rows_as_role(&db, Some("accounts_reader"), sql);
        assert!(rows.is_empty(), "{phase}: accounts returned {rows:?}");
    };
    check("memtable");
    for table in ["visits", "visits_versioned", "accounts"] {
        db.custom_tables().flush_table(table).expect("flush table");
    }
    check("segment");
}

/// Check `SELECT count() FROM <table> WHERE <condition>` for every `(condition, count)`.
fn assert_counts(db: &TrajectDb, phase: &str, table: &str, counts: &[(&str, i64)]) {
    for (condition, count) in counts {
        let sql = format!("SELECT count() FROM {table} WHERE {condition}");
        let rows = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
        assert_eq!(rows, vec![vec![JsonValue::Int(*count)]], "{phase}: {sql}");
    }
}

/// Number of rows the table scan itself keeps for `left > right`, without the SQL layer.
fn scanned_rows_greater(db: &TrajectDb, table: &str, left: &str, right: &str) -> usize {
    use trajectdb::storage::custom_tables::{CtColCmpOp, CtColPred};

    let pred = CtColPred::ColCmp {
        left_col: left.into(),
        op: CtColCmpOp::Gt,
        right_col: right.into(),
    };
    db.custom_tables()
        .read_rows_filtered(table, &[pred], None, None)
        .expect("scan with a column comparison")
        .len()
}

#[test]
fn uint64_column_comparison_is_numeric() {
    let dir = TestDir::new("uint64_col_cmp");
    let db = dir.open();
    db.query("CREATE TABLE t (a UInt64, b UInt64) ENGINE = MergeTree ORDER BY a")
        .expect("create table");
    db.query(
        "INSERT INTO t VALUES (10000000000000000000, 9223372036854775808), \
         (18446744073709551615, 2)",
    )
    .expect("insert rows");

    for phase in ["memtable", "flushed", "optimized"] {
        match phase {
            "flushed" => {
                db.custom_tables().flush_table("t").expect("flush table");
            }
            "optimized" => {
                db.query("OPTIMIZE TABLE t FINAL").expect("optimize table");
            }
            _ => {}
        }
        assert_counts(
            &db,
            phase,
            "t",
            &[
                ("a > b", 2),
                ("a < b", 0),
                ("a >= b", 2),
                ("a <= b", 0),
                ("a = b", 0),
                ("a != b", 2),
                ("b < a", 2),
                ("a > b OR b > a", 2),
            ],
        );
        assert_eq!(scanned_rows_greater(&db, "t", "a", "b"), 2, "{phase}");
    }
}

#[test]
fn uint64_text_form_and_float_column_compare_as_numbers() {
    let dir = TestDir::new("uint64_text_and_float");
    let db = dir.open();
    for ddl in [
        "CREATE TABLE j (a UInt64, b UInt64) ENGINE = MergeTree ORDER BY a",
        "CREATE TABLE f (a UInt64, x Float64) ENGINE = MergeTree ORDER BY a",
        "CREATE TABLE g (a UInt64, x Float64) ENGINE = MergeTree ORDER BY a",
        "CREATE TABLE d (id Int64, a UInt64, b UInt64) ENGINE = MergeTree ORDER BY id",
    ] {
        db.query(ddl).unwrap_or_else(|e| panic!("{ddl}: {e}"));
    }
    // A quoted JSONEachRow value reaches the table as text, and stays text above `i64::MAX`.
    let text = |v: u64| JsonValue::String(v.to_string());
    let row = |cells: Vec<(&str, JsonValue)>| {
        cells.into_iter().map(|(name, v)| (name.to_string(), v)).collect()
    };
    let store = db.custom_tables();
    store
        .insert_rows(
            "j",
            vec![row(vec![
                ("a", text(10_000_000_000_000_000_000)),
                ("b", text(9_223_372_036_854_775_808)),
            ])],
        )
        .expect("insert text cells");
    let stored = store.scan_rows("j", false).expect("read j");
    assert_eq!(stored[0].get("a"), Some(&text(10_000_000_000_000_000_000)));
    assert_eq!(stored[0].get("b"), Some(&text(9_223_372_036_854_775_808)));

    // `f` holds the number form next to a float, `g` the text form.
    db.query("INSERT INTO f VALUES (18446744073709551615, 2.5)").expect("insert into f");
    store
        .insert_rows(
            "g",
            vec![row(vec![("a", text(u64::MAX)), ("x", JsonValue::Float(2.5))])],
        )
        .expect("insert into g");

    // Few distinct text values, so that both columns of the segment are dictionaries. Byte order
    // and numeric order differ in the first two pairs.
    let pairs: [(usize, u64, u64); 3] = [
        (300, 10_000_000_000_000_000_000, 9_223_372_036_854_775_808),
        (200, 9_300_000_000_000_000_000, 10_000_000_000_000_000_000),
        (100, 9_223_372_036_854_775_808, 9_223_372_036_854_775_808),
    ];
    let mut dict_rows = Vec::new();
    for (count, a, b) in pairs {
        for _ in 0..count {
            let id = JsonValue::Int(dict_rows.len() as i64);
            dict_rows.push(row(vec![("id", id), ("a", text(a)), ("b", text(b))]));
        }
    }
    store.insert_rows("d", dict_rows).expect("insert repeated text cells");

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            for table in ["j", "f", "g", "d"] {
                store.flush_table(table).expect("flush table");
            }
        }
        assert_counts(&db, phase, "j", &[("a > b", 1), ("a < b", 0)]);
        assert_counts(&db, phase, "f", &[("a > x", 1), ("a < x", 0), ("x < a", 1)]);
        assert_counts(&db, phase, "g", &[("a > x", 1), ("a < x", 0), ("x < a", 1)]);
        assert_counts(
            &db,
            phase,
            "d",
            &[("a > b", 300), ("a < b", 200), ("a = b", 100), ("a != b", 500)],
        );
        assert_eq!(scanned_rows_greater(&db, "j", "a", "b"), 1, "{phase}");
        assert_eq!(scanned_rows_greater(&db, "g", "a", "x"), 1, "{phase}");
        assert_eq!(scanned_rows_greater(&db, "d", "a", "b"), 300, "{phase}");
    }
}

fn custom_row(cells: &[(&str, JsonValue)]) -> CustomRow {
    cells.iter().map(|(name, v)| (name.to_string(), v.clone())).collect()
}

/// `SELECT id` results as integers, in id order.
fn selected_ids(db: &TrajectDb, sql: &str) -> Vec<i64> {
    let rows = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
    let mut ids: Vec<i64> = rows.iter().map(|r| r[0].as_i64().expect("integer id")).collect();
    ids.sort_unstable();
    ids
}

/// Create table `name` with `id`, `hit` and `columns`, and insert `rows` with their cells as given.
fn create_parity_table(db: &TrajectDb, name: &str, columns: &str, rows: &[CustomRow], flush: bool) {
    db.query(&format!(
        "CREATE TABLE {name} (id Int64, hit Int64, {columns}) ENGINE = MergeTree ORDER BY id"
    ))
    .unwrap_or_else(|e| panic!("create {name}: {e}"));
    let rows = rows
        .iter()
        .map(|row| {
            let mut row = row.clone();
            row.insert("hit".into(), JsonValue::Int(0));
            row
        })
        .collect();
    db.custom_tables().insert_rows(name, rows).expect("insert rows");
    if flush {
        db.custom_tables().flush_table(name).expect("flush table");
    }
}

/// For each `(condition, ids)`, check that every kind of statement matches exactly the rows `ids`:
/// reads through the scan, reads that filter after the scan, and every form of DELETE and UPDATE.
/// Each statement runs on rows in the memtable and on rows in a segment.
fn assert_statements_match_ids(
    label: &str,
    columns: &str,
    rows: &[CustomRow],
    conditions: &[(&str, &[i64])],
) {
    let dir = TestDir::new(label);
    let db = dir.open();
    let all: Vec<i64> = rows.iter().map(|r| r["id"].as_i64().expect("integer id")).collect();
    // A condition on a function result is not pushed into the scan.
    let not_pushed = "length(toString(id)) = 1";
    let mut tables = 0;
    let mut new_table = |flush: bool| {
        tables += 1;
        let name = format!("t{tables}");
        create_parity_table(&db, &name, columns, rows, flush);
        name
    };
    for flush in [false, true] {
        let t = new_table(flush);
        for (condition, want) in conditions {
            for sql in [
                format!("SELECT id FROM {t} WHERE {condition}"),
                format!("SELECT id FROM {t} WHERE {condition} AND {not_pushed}"),
                format!("WITH c AS (SELECT * FROM {t}) SELECT id FROM c WHERE {condition}"),
                format!(
                    "WITH c AS (SELECT * FROM {t} ORDER BY id LIMIT 100) \
                     SELECT id FROM c WHERE {condition}"
                ),
                format!(
                    "SELECT id FROM (SELECT * FROM {t} ORDER BY id LIMIT 100) q WHERE {condition}"
                ),
            ] {
                assert_eq!(selected_ids(&db, &sql), *want, "{label} flush={flush}: {sql}");
            }

            let kept: Vec<i64> = all.iter().copied().filter(|id| !want.contains(id)).collect();
            for (statement, suffix) in [
                ("DELETE FROM {t} WHERE ", ""),
                ("DELETE FROM {t} WHERE ", not_pushed),
                ("ALTER TABLE {t} DELETE WHERE ", ""),
                ("UPDATE {t} SET hit = 1 WHERE ", ""),
                ("UPDATE {t} SET hit = 1 WHERE ", not_pushed),
                ("ALTER TABLE {t} UPDATE hit = 1 WHERE ", ""),
            ] {
                let t = new_table(flush);
                let mut sql = format!("{}{condition}", statement.replace("{t}", &t));
                if !suffix.is_empty() {
                    sql = format!("{sql} AND {suffix}");
                }
                db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
                let left = selected_ids(&db, &format!("SELECT id FROM {t}"));
                let hit = selected_ids(&db, &format!("SELECT id FROM {t} WHERE hit = 1"));
                if statement.contains("DELETE") {
                    assert_eq!(left, kept, "{label} flush={flush}: {sql}");
                } else {
                    assert_eq!(left, all, "{label} flush={flush}: {sql}");
                    assert_eq!(hit, *want, "{label} flush={flush}: {sql}");
                }
            }
        }
    }
}

/// `(id, left, right)`. Text order is the reverse of the numeric order in rows 1, 2, 4 and 5.
/// Row 8 looks like seconds against nanoseconds, and would be greater after a unit conversion.
const WIDE_PAIRS: [(i64, u64, u64); 8] = [
    (1, 10_000_000_000_000_000_000, 9_223_372_036_854_775_808),
    (2, 18_446_744_073_709_551_615, 2),
    (3, 12_000_000_000_000_000_000, 11_000_000_000_000_000_000),
    (4, 9_223_372_036_854_775_808, 10_000_000_000_000_000_000),
    (5, 3, 18_446_744_073_709_551_615),
    (6, 12_000_000_000_000_000_000, 12_000_000_000_000_000_000),
    (7, 3, 5),
    (8, 1_767_225_601, 1_767_225_600_000_000_000),
];

/// Run the parity checks on [`WIDE_PAIRS`] in two `UInt64` columns, with the cells of the left and
/// of the right column inserted as text or as numbers.
fn assert_wide_pairs_match(label: &str, left: &str, right: &str, forms: [bool; 2]) {
    let cell = |v: u64, as_text: bool| match (as_text, i64::try_from(v)) {
        (true, _) => JsonValue::String(v.to_string()),
        (false, Ok(v)) => JsonValue::Int(v),
        (false, Err(_)) => JsonValue::UInt(v),
    };
    let rows: Vec<CustomRow> = WIDE_PAIRS
        .iter()
        .map(|(id, l, r)| {
            let (l, r) = (cell(*l, forms[0]), cell(*r, forms[1]));
            custom_row(&[("id", JsonValue::Int(*id)), (left, l), (right, r)])
        })
        .collect();
    assert_statements_match_ids(
        label,
        &format!("{left} UInt64, {right} UInt64"),
        &rows,
        &[
            (&format!("{left} < {right}"), &[4, 5, 7, 8]),
            (&format!("{left} > {right}"), &[1, 2, 3]),
            (&format!("{left} = {right}"), &[6]),
        ],
    );
}

#[test]
fn uint64_text_cells_match_the_same_rows_in_every_statement() {
    assert_wide_pairs_match("wide_text", "a", "b", [true, true]);
}

#[test]
fn uint64_number_cells_match_the_same_rows_in_every_statement() {
    assert_wide_pairs_match("wide_number", "a", "b", [false, false]);
}

#[test]
fn uint64_mixed_cells_match_the_same_rows_in_every_statement() {
    assert_wide_pairs_match("wide_mixed", "a", "b", [true, false]);
}

/// A `UInt64` column named like a timestamp is still a plain number.
#[test]
fn uint64_timestamp_names_match_the_same_rows_in_every_statement() {
    assert_wide_pairs_match("wide_ts_names_text", "version_ns", "created_ns", [true, true]);
    assert_wide_pairs_match("wide_ts_names_number", "version_ns", "created_ns", [false, false]);
}

/// Digit text in a `String` column compares its bytes in a DELETE and UPDATE, as in a SELECT.
#[test]
fn string_digits_compare_as_bytes_in_every_statement() {
    let text = |v: &str| JsonValue::String(v.into());
    let rows: Vec<CustomRow> = [
        (1, "10000000000000000000", "9223372036854775808"),
        (2, "010000000000000000000", "1"),
        (3, "7", "10000000000000000000"),
    ]
    .iter()
    .map(|(id, s, r)| custom_row(&[("id", JsonValue::Int(*id)), ("s", text(s)), ("r", text(r))]))
    .collect();
    assert_statements_match_ids(
        "string_digits",
        "s String, r String",
        &rows,
        &[
            ("s >= '5'", &[3]),
            ("'5' <= s", &[3]),
            ("s = '10000000000000000000'", &[1]),
            ("s IN ('10000000000000000000')", &[1]),
            ("s > r", &[3]),
            ("s < r", &[1, 2]),
        ],
    );
}

/// A `UInt64` column in nanoseconds or milliseconds against a `DateTime` in seconds and a `Date` in
/// days compares the instants. Row 1 is one second older than its `seen_at`.
#[test]
fn uint64_against_datetime_and_date_converts_units() {
    let row = |id: i64, ver: i64, seen_at: i64, day: i64| {
        custom_row(&[
            ("id", JsonValue::Int(id)),
            ("ver_ns", JsonValue::Int(ver)),
            ("seen_at", JsonValue::Int(seen_at)),
            ("day", JsonValue::Int(day)),
        ])
    };
    let columns = "ver_ns UInt64, seen_at DateTime, day Date";
    // Day 20454 is 2026-01-01, 1767225600 seconds.
    let older = row(1, 1_767_225_600_000_000_000, 1_767_225_601, 20_455);

    let dir = TestDir::new("uint64_datetime_form");
    let db = dir.open();
    for (name, flush) in [("m", false), ("f", true)] {
        create_parity_table(&db, name, columns, std::slice::from_ref(&older), flush);
        let stored = db.custom_tables().scan_rows(name, false).expect("read rows");
        assert_eq!(stored[0].get("seen_at"), Some(&JsonValue::Int(1_767_225_601)), "{name}");
        assert_eq!(stored[0].get("day"), Some(&JsonValue::Int(20_455)), "{name}");
    }

    assert_statements_match_ids(
        "uint64_datetime_one_row",
        columns,
        std::slice::from_ref(&older),
        &[("ver_ns < seen_at", &[1]), ("ver_ns > seen_at", &[])],
    );
    let rows = [
        older,
        row(2, 1_767_225_602_000_000_000, 1_767_225_601, 20_454),
        row(3, 1_767_225_600_500, 1_767_225_601, 20_454),
    ];
    assert_statements_match_ids(
        "uint64_datetime",
        columns,
        &rows,
        &[
            ("ver_ns < seen_at", &[1, 3]),
            ("ver_ns > seen_at", &[2]),
            ("seen_at < ver_ns", &[2]),
            ("ver_ns < day", &[1]),
            ("ver_ns > day", &[2, 3]),
        ],
    );
}

/// A replicated DELETE keeps the order it had when it was logged: text cells by their bytes.
#[test]
fn uint64_delete_in_replicated_apply_keeps_the_old_order() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let text = |v: u64| JsonValue::String(v.to_string());
    let rows: Vec<CustomRow> = WIDE_PAIRS
        .iter()
        .map(|(id, a, b)| custom_row(&[("id", JsonValue::Int(*id)), ("a", text(*a)), ("b", text(*b))]))
        .collect();
    let dir = TestDir::new("uint64_delete_apply");
    let db = dir.open();
    for level in 1..=3 {
        let t = format!("t{level}");
        create_parity_table(&db, &t, "a UInt64, b UInt64", &rows[..1], false);
        let delete = format!("DELETE FROM {t} WHERE a > b");
        {
            let _level = ApplyLevelScope::enter(level);
            db.query(&delete).expect("replicated delete");
        }
        assert_eq!(selected_ids(&db, &format!("SELECT id FROM {t}")), [1], "level {level}");
        db.query(&delete).expect("direct delete");
        assert!(selected_ids(&db, &format!("SELECT id FROM {t}")).is_empty(), "level {level}");
    }
}

/// A wildcard that matches 70,000 distinct tokens can be counted with little query memory, while a
/// BM25 ranking over all of these tokens is refused above the query memory limit.
#[test]
fn wildcard_sql_counts_pass_and_bm25_wildcard_is_limited() {
    const ROWS: i64 = 70_000;
    let dir = TestDir::new("wildcard_terms");
    {
        let db = dir.open();
        db.custom_tables().set_memtable_max_rows(100_000);
        db.query(
            "CREATE TABLE logs (
                id Int64,
                Body String,
                INDEX idx_body(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body))
            ) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        let rows: Vec<CustomRow> = (0..ROWS)
            .map(|i| {
                let mut row = CustomRow::new();
                row.insert("id".into(), JsonValue::Int(i));
                row.insert("Body".into(), JsonValue::String(format!("common id{i:06}")));
                row
            })
            .collect();
        db.custom_tables().insert_rows("logs", rows).unwrap();
        db.custom_tables().flush_table("logs").unwrap();
    }

    let db = dir.open_with_query_memory(4 << 20);
    let stats = db.custom_tables().table_disk_stats("logs").unwrap();
    assert_eq!(stats.segment_count, 1, "one dictionary must hold all tokens");

    let any_token = "arrayExists(x -> match(x, '.*'), tokens(lower(Body)))";
    for sql in [
        format!("SELECT count() FROM logs WHERE {any_token}"),
        format!("SELECT count() FROM logs WHERE {any_token} AND position(lower(Body), 'common') > 0"),
    ] {
        db.custom_tables().reset_table_ctidx_io_stats("logs").unwrap();
        let rows = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
        assert_eq!(rows, [[JsonValue::Int(ROWS)]], "{sql}");
        let io = db.custom_tables().table_ctidx_io_stats("logs").unwrap();
        assert!(io.range_gets > 0, "{sql} must read the text index");
    }

    // Ten terms fit in the limit; equal scores are ranked by row.
    let top_id = |query: &str| {
        db.query(&format!(
            "SELECT id, BM25_SCORE(Body, '{query}') AS s FROM logs ORDER BY s DESC LIMIT 1"
        ))
    };
    let rows = top_id("id00000*").unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], JsonValue::Int(0));
    // 70,000 terms take about 5 MB.
    let err = top_id("id*").expect_err("the term list must not fit in the query memory limit");
    assert!(matches!(err, DbError::ResourceExhausted(_)), "got {err:?}");
}

/// Table manifests: `manifest.json` carries a checksum of its own fields, and a segment is listed
/// at most once. A manifest that fails either check is refused before any file is touched.
mod table_manifest_checks {
    use super::*;
    use std::collections::BTreeMap;
    use trajectdb::DbError;
    use trajectdb::codec::json;
    use trajectdb::storage::custom_tables::{
        CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema, CustomTableStore,
    };

    fn insert(store: &CustomTableStore, ids: &[i64]) {
        let rows = ids
            .iter()
            .map(|&id| BTreeMap::from([("id".to_string(), JsonValue::Int(id))]))
            .collect();
        assert_eq!(store.insert_rows("t", rows).unwrap(), ids.len());
    }

    /// New store in `dir` with an empty table `t (id Int64)`.
    fn create_t(dir: &TestDir) -> CustomTableStore {
        let store = CustomTableStore::open(dir.path()).unwrap();
        let schema = CustomTableSchema::new(
            "t",
            vec![CustomColDef::new("id", CustomColType::Int64)],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();
        store
    }

    /// Store in `dir` whose table `t` holds ids 1, 2 and 3, each in its own segment.
    fn three_segments(dir: &TestDir) -> CustomTableStore {
        let store = create_t(dir);
        for id in 1..=3 {
            insert(&store, &[id]);
            store.flush_table("t").unwrap();
        }
        store
    }

    fn table_file(dir: &TestDir, name: &str) -> PathBuf {
        dir.path().join("custom_tables").join("t").join(name)
    }

    fn read_manifest(dir: &TestDir) -> String {
        fs::read_to_string(table_file(dir, "manifest.json")).unwrap()
    }

    /// `text` with its only occurrence of `from` replaced by `to`.
    fn with_change(text: &str, from: &str, to: &str) -> String {
        assert_eq!(text.matches(from).count(), 1, "{from} in {text}");
        text.replace(from, to)
    }

    /// The manifest an earlier release would have written: the same fields without a checksum.
    fn without_checksum(text: &str) -> String {
        let JsonValue::Object(mut fields) = json::parse(text).unwrap() else {
            panic!("manifest.json must be an object: {text}");
        };
        assert!(
            matches!(fields.remove("payload_crc32c"), Some(JsonValue::Int(_))),
            "a written manifest carries an integer checksum: {text}"
        );
        JsonValue::Object(fields).to_canonical_string()
    }

    fn assert_open_reports_corruption(dir: &TestDir, what: &str) {
        match CustomTableStore::open(dir.path()) {
            Ok(_) => panic!("{what}: the store must not open"),
            Err(DbError::Corruption(msg)) => {
                assert!(msg.contains("manifest.json"), "{what}: {msg}");
            }
            Err(other) => panic!("{what}: expected a corruption error, got {other}"),
        }
    }

    fn count(dir: &TestDir) -> usize {
        let store = CustomTableStore::open(dir.path()).unwrap();
        store.scan_rows("t", false).unwrap().len()
    }

    #[test]
    fn manifest_bit_flip_in_active_seg_ids_is_refused_and_keeps_segments() {
        let dir = TestDir::new("manifest_bit_flip");
        drop(three_segments(&dir));
        let path = table_file(&dir, "manifest.json");
        let original = read_manifest(&dir);
        let changed = with_change(
            &original,
            r#""active_seg_ids":[1,2,3]"#,
            r#""active_seg_ids":[1,2,2]"#,
        );

        for (what, text) in [
            ("checksum kept", changed.clone()),
            ("checksum removed", without_checksum(&changed)),
        ] {
            fs::write(&path, &text).unwrap();
            assert_open_reports_corruption(&dir, what);
            for seg in ["seg_000001.ctseg", "seg_000002.ctseg", "seg_000003.ctseg"] {
                assert!(table_file(&dir, seg).exists(), "{what}: {seg} must stay in place");
            }
            assert_eq!(read_manifest(&dir), text, "{what}: the manifest must stay as it is");
        }

        fs::write(&path, &original).unwrap();
        let rows = dir.open().query("SELECT id FROM t ORDER BY id").unwrap().rows;
        assert_eq!(rows, [[JsonValue::Int(1)], [JsonValue::Int(2)], [JsonValue::Int(3)]]);
    }

    #[test]
    fn manifest_raised_flushed_through_seq_is_refused() {
        let dir = TestDir::new("manifest_raised_seq");
        {
            let store = create_t(&dir);
            insert(&store, &[1, 2, 3]);
            store.flush_table("t").unwrap();
            // Rows 4 and 5 get the sequences 4 and 5 and are only in the table's WAL.
            insert(&store, &[4, 5]);
        }
        let path = table_file(&dir, "manifest.json");
        let original = read_manifest(&dir);
        let changed =
            with_change(&original, r#""flushed_through_seq":4"#, r#""flushed_through_seq":6"#);
        fs::write(&path, changed).unwrap();
        assert_open_reports_corruption(&dir, "raised sequence");

        fs::write(&path, &original).unwrap();
        assert_eq!(count(&dir), 5);
    }

    #[test]
    fn legacy_manifest_without_checksum_opens_and_check_table_sees_duplicates() {
        // A manifest without the field opens, and the next flush writes one with it.
        let dir = TestDir::new("manifest_legacy");
        drop(three_segments(&dir));
        let legacy = without_checksum(&read_manifest(&dir));
        fs::write(table_file(&dir, "manifest.json"), &legacy).unwrap();
        assert_eq!(count(&dir), 3);
        {
            let store = CustomTableStore::open(dir.path()).unwrap();
            assert_eq!(read_manifest(&dir), legacy, "opening does not rewrite the manifest");
            insert(&store, &[4]);
            store.flush_table("t").unwrap();
        }
        assert!(read_manifest(&dir).contains(r#""payload_crc32c":"#));
        assert_eq!(count(&dir), 4);

        // CHECK TABLE reads the file again while the store is open.
        let dir = TestDir::new("manifest_check_table");
        drop(three_segments(&dir));
        let store = CustomTableStore::open(dir.path()).unwrap();
        let manifest_passed = || {
            let parts = store.check_table("t").unwrap();
            let part = parts.iter().find(|p| p.part_name == "manifest.json");
            part.expect("CHECK TABLE reports the manifest").passed
        };
        assert!(manifest_passed(), "the untouched manifest passes");
        let original = read_manifest(&dir);
        let changed = with_change(
            &original,
            r#""active_seg_ids":[1,2,3]"#,
            r#""active_seg_ids":[1,2,2]"#,
        );
        for (what, text) in [
            ("checksum kept", changed.clone()),
            ("checksum removed", without_checksum(&changed)),
        ] {
            fs::write(table_file(&dir, "manifest.json"), text).unwrap();
            assert!(!manifest_passed(), "{what}: a repeated segment must not pass");
        }
        fs::write(table_file(&dir, "manifest.json"), &original).unwrap();
        assert!(manifest_passed(), "the restored manifest passes again");
    }
}

/// Table `t (id Int64, f Float64)` sorted by `id`.
fn create_float_table(db: &TrajectDb) {
    db.query("CREATE TABLE t (id Int64, f Float64) ENGINE = MergeTree ORDER BY id")
        .expect("create table");
}

fn load_json_rows(db: &TrajectDb, ndjson: &str, count: usize) {
    let loaded = db
        .custom_tables()
        .insert_json_each_row_columnar("t", ndjson.as_bytes())
        .expect("load JSONEachRow");
    assert_eq!(loaded, Some(count));
}

/// Ids that the Top-K scan of the table itself keeps for `ORDER BY f [DESC], id LIMIT <limit>`.
fn topk_scan_ids(db: &TrajectDb, desc: bool, limit: usize) -> Vec<JsonValue> {
    let order_by = [("f".to_string(), desc, None), ("id".to_string(), false, None)];
    db.custom_tables()
        .read_rows_filtered_topk_multi("t", false, &[], None, &order_by, limit)
        .expect("Top-K scan")
        .into_iter()
        .map(|row| row["id"].clone())
        .collect()
}

fn ids(db: &TrajectDb, sql: &str) -> Vec<JsonValue> {
    let rows = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
    rows.into_iter().flatten().collect()
}

#[test]
fn topk_float_order_treats_signed_zero_as_equal() {
    let dir = TestDir::new("topk_signed_zero");
    let db = dir.open();
    create_float_table(&db);
    load_json_rows(&db, "{\"id\":2,\"f\":-0.0}\n{\"id\":1,\"f\":0.0}\n", 2);

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("t").expect("flush table");
        }
        for (sql, expected) in [
            ("SELECT id FROM t ORDER BY f, id", vec![1, 2]),
            ("SELECT id FROM t ORDER BY f, id LIMIT 1", vec![1]),
            ("SELECT id FROM t ORDER BY f, id LIMIT 1 OFFSET 1", vec![2]),
        ] {
            let expected: Vec<JsonValue> = expected.into_iter().map(JsonValue::Int).collect();
            assert_eq!(ids(&db, sql), expected, "flushed={flushed}: {sql}");
        }
        assert_eq!(topk_scan_ids(&db, false, 1), vec![JsonValue::Int(1)], "flushed={flushed}");

        // Only the sort key is normalised: the stored value keeps its sign.
        let rows = db.query("SELECT f FROM t WHERE id = 2").expect("read the value").rows;
        assert!(
            matches!(rows[0][0], JsonValue::Float(f) if f == 0.0 && f.is_sign_negative()),
            "flushed={flushed}: {rows:?}"
        );
    }
}

#[test]
fn topk_float_desc_does_not_prune_segment_tied_on_zero() {
    let dir = TestDir::new("topk_zero_segments");
    let db = dir.open();
    create_float_table(&db);
    for line in ["{\"id\":1,\"f\":-0.0}", "{\"id\":2,\"f\":0.0}"] {
        load_json_rows(&db, line, 1);
        db.custom_tables().flush_table("t").expect("flush table");
    }
    let stats = db.custom_tables().table_disk_stats("t").expect("table statistics");
    assert_eq!((stats.segment_count, stats.memtable_rows), (2, 0));

    assert_eq!(
        ids(&db, "SELECT id FROM t ORDER BY f DESC, id LIMIT 1"),
        vec![JsonValue::Int(1)]
    );
    assert_eq!(topk_scan_ids(&db, true, 1), vec![JsonValue::Int(1)]);
}

#[test]
fn topk_float_order_in_replicated_apply_keeps_old_result() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::storage::custom_tables::with_ct_int_expr_legacy_for_test;

    let dir = TestDir::new("topk_zero_apply");
    let db = dir.open();
    create_float_table(&db);
    load_json_rows(&db, "{\"id\":2,\"f\":-0.0}\n{\"id\":1,\"f\":0.0}\n", 2);
    db.custom_tables().flush_table("t").expect("flush table");

    let sql = "SELECT id FROM t ORDER BY f, id LIMIT 1";
    for level in 1..=3 {
        for legacy_scan in [true, false] {
            with_ct_int_expr_legacy_for_test(legacy_scan, || {
                let _level = ApplyLevelScope::enter(level);
                let context = format!("level {level}, legacy_scan={legacy_scan}");
                assert_eq!(ids(&db, sql), vec![JsonValue::Int(2)], "{context}");
                assert_eq!(topk_scan_ids(&db, false, 1), vec![JsonValue::Int(2)], "{context}");
            });
        }
    }
    // The same query run directly breaks the tie by `id`.
    assert_eq!(ids(&db, sql), vec![JsonValue::Int(1)]);
}

const TOP_10_URLS: &str =
    "SELECT url, count(*) AS c FROM t GROUP BY url ORDER BY c DESC, url LIMIT 10";

/// Table `t (id Int64, url String)` with one segment per entry of `segments`, closed again so
/// that a test can open it with its own memory limit.
fn url_segments(label: &str, segments: Vec<Vec<String>>) -> TestDir {
    use trajectdb::storage::custom_tables::BulkColumnInput;

    let dir = TestDir::new(label);
    let db = dir.open();
    db.query("CREATE TABLE t (id Int64, url String) ENGINE = MergeTree ORDER BY id")
        .expect("create table");
    let n_segments = segments.len();
    for urls in segments {
        let n = urls.len();
        let columns = vec![
            (
                "id".to_string(),
                BulkColumnInput::Int64 {
                    values: (0..n as i64).collect(),
                    null_bm: None,
                },
            ),
            (
                "url".to_string(),
                BulkColumnInput::Str {
                    values: urls,
                    null_bm: None,
                },
            ),
        ];
        db.custom_tables()
            .ingest_columnar_segment_no_wal("t", n, columns)
            .expect("load segment");
    }
    let n_files = fs::read_dir(dir.path().join("custom_tables").join("t"))
        .expect("read table directory")
        .flatten()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "ctseg"))
        .count();
    assert_eq!(n_files, n_segments, "one file per segment");
    drop(db);
    dir
}

/// The Top-K query must fail with `ResourceExhausted` under `low` bytes, and return `expected`
/// from the columnar Top-K engine under `high` bytes.
fn assert_top_urls_obey_query_memory(
    dir: &TestDir,
    low: usize,
    high: usize,
    expected: &[Vec<JsonValue>],
) {
    use trajectdb::storage::custom_tables::columnar_accel_hits;

    {
        let db = dir.open_with_query_memory(low);
        let result = db.query(TOP_10_URLS);
        assert!(
            matches!(result, Err(trajectdb::DbError::ResourceExhausted(_))),
            "{low} bytes: {:?}",
            result.map(|r| r.rows)
        );
    }
    let db = dir.open_with_query_memory(high);
    let hits_before = columnar_accel_hits();
    let rows = db.query(TOP_10_URLS).expect("query within the limit").rows;
    assert!(columnar_accel_hits() > hits_before, "Top-K engine must run");
    assert_eq!(rows, expected);
}

#[test]
fn topk_mixed_segments_obey_max_query_memory() {
    // Three small segments with 12 urls, 10 to 120 rows each, and a large one in which every url
    // is different.
    let hot: Vec<String> = (0..12usize)
        .flat_map(|i| vec![format!("https://hot.example.org/{i:02}"); 10 * (i + 1)])
        .collect();
    let tail: Vec<String> = (0..40_000)
        .map(|i| format!("https://tail.example.org/items/{i:069}"))
        .collect();
    assert_eq!(tail[0].len(), 100);
    let segments = vec![hot.clone(), hot.clone(), hot, tail];

    let mut counts = std::collections::BTreeMap::<&str, i64>::new();
    for url in segments.iter().flatten() {
        *counts.entry(url.as_str()).or_insert(0) += 1;
    }
    let mut top: Vec<(&str, i64)> = counts.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let expected: Vec<Vec<JsonValue>> = top
        .iter()
        .take(10)
        .map(|&(url, c)| vec![JsonValue::String(url.to_string()), JsonValue::Int(c)])
        .collect();
    assert_eq!(expected[0][1], JsonValue::Int(360));
    assert_eq!(expected[9][1], JsonValue::Int(90));

    let dir = url_segments("topk_mixed_memory", segments);
    assert_top_urls_obey_query_memory(&dir, 1024 * 1024, 64 * 1024 * 1024, &expected);
}

#[test]
fn topk_count_min_pass_b_obeys_max_query_memory() {
    // Four dictionary segments send the query to the count-min variant. The large segment has
    // about 32 different urls per sketch counter, above the heavy limit of 80 / 5 = 16, so its
    // second pass has to count nearly all of them.
    let hot: Vec<String> = (0..20usize)
        .flat_map(|i| vec![format!("https://hot.example.org/{i:02}"); 20])
        .collect();
    let tail: Vec<String> = (0..262_144)
        .map(|i| format!("https://tail.example.org/items/{i:09}"))
        .collect();
    assert_eq!(tail[0].len(), 40);
    let dir = url_segments(
        "topk_count_min_memory",
        vec![hot.clone(), hot.clone(), hot.clone(), hot, tail],
    );
    let expected: Vec<Vec<JsonValue>> = (0..10)
        .map(|i| {
            vec![
                JsonValue::String(format!("https://hot.example.org/{i:02}")),
                JsonValue::Int(80),
            ]
        })
        .collect();
    assert_top_urls_obey_query_memory(&dir, 4 * 1024 * 1024, 256 * 1024 * 1024, &expected);
}

/// Put a directory that is not empty where the manifest of `table` belongs, so that every flush
/// of the table fails after its segment files. Returns the path of the manifest.
fn block_manifest(custom_tables_dir: &Path, table: &str) -> PathBuf {
    let manifest = custom_tables_dir.join(table).join("manifest.json");
    let _ = fs::remove_file(&manifest);
    fs::create_dir_all(&manifest).expect("create the blocking directory");
    fs::write(manifest.join("in_the_way"), b"x").expect("write the blocking file");
    manifest
}

fn segment_file_count(table_dir: &Path) -> usize {
    fs::read_dir(table_dir)
        .expect("list the table directory")
        .map(|entry| entry.expect("directory entry").file_name())
        .filter(|name| {
            let name = name.to_string_lossy();
            name.starts_with("seg_") && name.ends_with(".ctseg")
        })
        .count()
}

/// The rows of an INSERT are in the table WAL and visible before the size-triggered flush runs,
/// so a failure of that flush does not fail the INSERT, and an attached view sees every row
/// once. An explicit flush still returns the error, and the next INSERT retries the flush.
#[test]
fn insert_returns_ok_when_size_triggered_flush_fails() {
    let dir = TestDir::new("size_flush_fails");
    let db = dir.open();
    db.query("CREATE TABLE t (k String, id Int64) ENGINE = MergeTree ORDER BY id")
        .expect("create table");
    db.query(
        "CREATE MATERIALIZED VIEW mv_t ENGINE = AggregatingMergeTree ORDER BY k AS \
         SELECT k, countState() AS c FROM t GROUP BY k",
    )
    .expect("create view");
    let counts = |db: &TrajectDb| {
        ["SELECT count() FROM t", "SELECT countMerge(c) FROM mv_t"]
            .map(|sql| db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows[0][0].as_u64())
    };
    db.custom_tables().set_memtable_max_rows(4);
    let table_dir = dir.path().join("custom_tables").join("t");
    let manifest = block_manifest(&dir.path().join("custom_tables"), "t");

    // The flush is due from the fourth row on.
    for id in 1..=5 {
        db.query(&format!("INSERT INTO t VALUES ('a', {id})"))
            .unwrap_or_else(|e| panic!("insert {id}: {e}"));
    }
    assert_eq!(counts(&db), [Some(5), Some(5)]);
    assert!(db.custom_tables().flush_table("t").is_err());
    assert_eq!(segment_file_count(&table_dir), 0);

    fs::remove_dir_all(&manifest).expect("remove the blocking directory");
    db.query("INSERT INTO t VALUES ('a', 6)").expect("insert 6");
    assert!(manifest.is_file());
    assert!(segment_file_count(&table_dir) >= 1);
    assert_eq!(counts(&db), [Some(6), Some(6)]);

    drop(db);
    let db = dir.open();
    assert_eq!(counts(&db), [Some(6), Some(6)]);
}

/// On a shard with one voter the proposer applies the entry itself. The INSERT is stored and
/// acknowledged although the flush after it fails, and the shard goes on applying entries.
#[test]
fn single_voter_shard_insert_is_acked_when_auto_flush_fails() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig};
    use trajectdb::cluster::raft::RaftRole;

    let dir = TestDir::new("single_voter_flush_fails");
    let db_dir = dir.path().join("db");
    let mut cfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", dir.path().join("node"));
    cfg.heartbeat_ms = 35;
    cfg.election_timeout_ms = 260;
    let node = MultiRaftClusterNode::spawn(cfg).expect("spawn node");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open database"));
    node.add_shard(0, HashMap::new(), db.clone(), None)
        .expect("add shard 0");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !node
        .shard_status(0)
        .is_ok_and(|st| st.role == RaftRole::Leader)
    {
        assert!(Instant::now() < deadline, "shard 0 elected no leader");
        std::thread::sleep(Duration::from_millis(25));
    }

    let group = node.shard_group(0).expect("shard 0");
    let propose = |cmd: MultiRaftCmd| {
        let (index, term, _) = group
            .propose_cmd_local(cmd, None)
            .expect("propose")
            .expect("shard 0 leads");
        group
            .wait_for_commit(index, term, 1, Duration::from_secs(10))
            .expect("commit");
    };
    propose(MultiRaftCmd::execute_ddl(
        0,
        "CREATE TABLE ev (id Int64) ENGINE = MergeTree ORDER BY id".into(),
        None,
    ));
    db.custom_tables().set_memtable_max_rows(1);
    block_manifest(&db_dir.join("custom_tables"), "ev");

    for id in 1..=2u64 {
        propose(MultiRaftCmd::insert_custom_rows(
            0,
            "ev".into(),
            format!("[{{\"id\":{id}}}]"),
            None,
        ));
        let rows = db.query("SELECT count() FROM ev").expect("count").rows;
        assert_eq!(rows[0][0].as_u64(), Some(id));
        assert!(!db.is_multi_raft_apply_halted());
    }
    assert!(
        db.custom_tables().flush_table("ev").is_err(),
        "the flush of this table must still fail"
    );
    node.stop();
}

/// Run `sql` with the rows in the memtable, flush `table`, run it again, and compare both results
/// with `expected`.
fn assert_same_before_and_after_flush(
    db: &TrajectDb,
    table: &str,
    sql: &str,
    expected: &[Vec<JsonValue>],
) {
    let before = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
    assert_eq!(before, expected, "before the flush: {sql}");
    db.custom_tables().flush_table(table).expect("flush table");
    let after = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
    assert_eq!(after, expected, "after the flush: {sql}");
}

/// A columnar bulk load stores the same values in the columns it leaves out as a plain `INSERT`:
/// the declared `DEFAULT`, `NULL` for a `Nullable` column, and the type's default value otherwise.
#[test]
fn bulk_ingest_omitted_columns_match_insert_type_defaults() {
    use std::collections::BTreeMap;
    use trajectdb::storage::custom_tables::BulkColumnInput;

    let dir = TestDir::new("bulk_omitted");
    let db = dir.open();
    db.query(
        "CREATE TABLE t (id Int64, name String, n UInt64, d Date, u UUID, b Bool, f Float64, \
         arr Array(Int64), m Map(String, Int64), opt Nullable(String), dn Int64 DEFAULT 7, \
         ad Array(Int64) DEFAULT [1, 2], md Map(String, Int64) DEFAULT map('k', 1)) \
         ENGINE = MergeTree ORDER BY id",
    )
    .expect("create t");
    db.custom_tables()
        .ingest_columnar_segment(
            "t",
            1,
            vec![("id".into(), BulkColumnInput::Int64 { values: vec![1], null_bm: None })],
        )
        .expect("bulk load of id only");
    db.query("INSERT INTO t (id) VALUES (2)").expect("insert of id only");
    let stats = db.custom_tables().table_disk_stats("t").expect("stats");
    assert_eq!((stats.disk_rows, stats.memtable_rows), (1, 1), "one row from each write path");

    let expected: Vec<Vec<JsonValue>> = [1, 2]
        .into_iter()
        .map(|id| {
            vec![
                JsonValue::Int(id),
                JsonValue::String(String::new()),
                JsonValue::Int(0),
                JsonValue::String("1970-01-01".into()),
                JsonValue::String("00000000-0000-0000-0000-000000000000".into()),
                JsonValue::Bool(false),
                JsonValue::Float(0.0),
                JsonValue::Array(Vec::new()),
                JsonValue::Object(BTreeMap::new()),
                JsonValue::Null,
                JsonValue::Int(7),
                JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2)]),
                JsonValue::Object(BTreeMap::from([("k".to_string(), JsonValue::Int(1))])),
            ]
        })
        .collect();
    let check = |phase: &str| {
        let rows = |sql: &str| db.query(sql).unwrap_or_else(|e| panic!("{phase}: {sql}: {e}")).rows;
        assert_eq!(
            rows("SELECT id, name, n, d, u, b, f, arr, m, opt, dn, ad, md FROM t ORDER BY id"),
            expected,
            "{phase}"
        );
        assert_eq!(
            rows("SELECT count(name), sum(n) FROM t"),
            vec![vec![JsonValue::Int(2), JsonValue::Int(0)]],
            "{phase}"
        );
        assert_eq!(
            rows("SELECT count() FROM t WHERE name = ''"),
            vec![vec![JsonValue::Int(2)]],
            "{phase}"
        );
    };
    check("before OPTIMIZE");
    db.query("OPTIMIZE TABLE t FINAL").expect("optimize t");
    let stats = db.custom_tables().table_disk_stats("t").expect("stats");
    assert_eq!((stats.disk_rows, stats.memtable_rows), (2, 0), "both rows are in segments");
    check("after OPTIMIZE");
    let parts = db.custom_tables().check_table("t").expect("check table t");
    assert!(!parts.is_empty() && parts.iter().all(|p| p.passed), "{parts:?}");
}

/// The NDJSON bulk loader fills the columns next to its JSON column like a plain `INSERT`.
#[test]
fn ndjson_ingest_omitted_columns_match_insert_type_defaults() {
    let dir = TestDir::new("ndjson_omitted");
    let db = dir.open();
    db.query(
        "CREATE TABLE j (data JSON, name String, n UInt64, d Date, arr Array(Int64), \
         opt Nullable(String), dn Int64 DEFAULT 7) ENGINE = MergeTree",
    )
    .expect("create j");
    let line: &[u8] = br#"{"a":1}"#;
    db.ingest_ndjson_json_column_no_wal("j", "data", &[line])
        .expect("NDJSON load of one line");
    db.query(r#"INSERT INTO j (data) VALUES ('{"a":2}')"#).expect("insert of data only");
    let stats = db.custom_tables().table_disk_stats("j").expect("stats");
    assert_eq!((stats.disk_rows, stats.memtable_rows), (1, 1), "one row from each write path");

    let filled = vec![
        JsonValue::String(String::new()),
        JsonValue::Int(0),
        JsonValue::String("1970-01-01".into()),
        JsonValue::Array(Vec::new()),
        JsonValue::Null,
        JsonValue::Int(7),
    ];
    assert_same_before_and_after_flush(
        &db,
        "j",
        "SELECT name, n, d, arr, opt, dn FROM j",
        &[filled.clone(), filled],
    );
    assert_same_before_and_after_flush(
        &db,
        "j",
        "SELECT count(name), count(n) FROM j WHERE name = ''",
        &[vec![JsonValue::Int(2), JsonValue::Int(2)]],
    );
}

/// `COPY ... FORMAT PARQUET` fills columns that the file does not have with the type's default
/// value, whether it writes segments directly or goes through the row pipeline.
#[cfg(feature = "full")]
#[test]
fn copy_parquet_omitted_non_nullable_columns_get_type_defaults() {
    use std::sync::Arc;

    use arrow_array::{Int64Array, RecordBatch};
    use arrow_schema::{DataType, Field, Schema};
    use parquet::arrow::ArrowWriter;

    let dir = TestDir::new("copy_omitted");
    let copy_dir = dir.path().join("imports");
    fs::create_dir_all(&copy_dir).expect("create import directory");
    let file = copy_dir.join("ids.parquet");
    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![Arc::new(Int64Array::from(vec![1, 2, 3]))],
    )
    .expect("record batch");
    let mut writer = ArrowWriter::try_new(
        fs::File::create(&file).expect("create Parquet file"),
        schema,
        None,
    )
    .expect("Parquet writer");
    writer.write(&batch).expect("write Parquet rows");
    writer.close().expect("close Parquet file");

    let mut cfg = DbConfig::new(dir.path());
    cfg.copy_allowed_dir = Some(copy_dir);
    let db = TrajectDb::open(cfg).expect("open database");
    for table in ["t", "t2"] {
        db.query(&format!(
            "CREATE TABLE {table} (id Int64, name String, n UInt64, d Date) \
             ENGINE = MergeTree ORDER BY id"
        ))
        .expect("create table");
    }
    // A table with an incremental materialized view is loaded through the row pipeline.
    db.query(
        "CREATE MATERIALIZED VIEW mv_t2 ENGINE = AggregatingMergeTree ORDER BY id \
         AS SELECT id, count() AS c FROM t2 GROUP BY id",
    )
    .expect("create view on t2");

    // (table, segments, memtable rows) right after the COPY show which path stored the rows.
    for (table, segments, memtable_rows) in [("t", 1, 0), ("t2", 0, 3)] {
        db.query(&format!("COPY {table} FROM '{}' FORMAT PARQUET", file.display()))
            .unwrap_or_else(|e| panic!("COPY {table}: {e}"));
        let stats = db.custom_tables().table_disk_stats(table).expect("stats");
        assert_eq!(
            (stats.segment_count, stats.memtable_rows),
            (segments, memtable_rows),
            "{table}"
        );

        let rows = |sql: String| db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
        assert_eq!(
            rows(format!(
                "SELECT countIf(name IS NULL), countIf(n IS NULL), countIf(d IS NULL), \
                 count(name), sum(n) FROM {table}"
            )),
            vec![[0, 0, 0, 3, 0].map(JsonValue::Int).to_vec()],
            "{table}"
        );
        assert_eq!(
            rows(format!("SELECT count() FROM {table} WHERE name = ''")),
            vec![vec![JsonValue::Int(3)]],
            "{table}"
        );
        assert_eq!(
            rows(format!("SELECT id, name, n, d FROM {table} ORDER BY id")),
            (1..=3)
                .map(|id| vec![
                    JsonValue::Int(id),
                    JsonValue::String(String::new()),
                    JsonValue::Int(0),
                    JsonValue::String("1970-01-01".into()),
                ])
                .collect::<Vec<_>>(),
            "{table}"
        );
    }
}
