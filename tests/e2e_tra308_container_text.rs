//! TRA-308: an `Array`, `Tuple` or `Map` column never silently stores a string that is not
//! JSON text of the column's shape. Such strings fail with a type error on `INSERT` and on
//! `ALTER TABLE ... UPDATE` / `UPDATE ... SET`, and the table is left unchanged. JSON text of
//! the right shape still decodes, and `String` / `JSON` columns keep their behaviour. Statements
//! run as schema migrations follow the same rule for `UPDATE` as for `INSERT`.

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

fn temp_dir(tag: &str) -> DirGuard {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra308_{tag}_{}_{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    DirGuard(dir)
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query(sql)
        .unwrap_or_else(|e| panic!("`{sql}` failed: {e}"))
        .rows
}

fn single_i64(db: &TrajectDb, sql: &str) -> i64 {
    let r = rows(db, sql);
    assert_eq!(r.len(), 1, "`{sql}` must return one row, got {r:?}");
    r[0][0]
        .as_i64()
        .unwrap_or_else(|| panic!("`{sql}` returned a non-integer {:?}", r[0][0]))
}

fn expect_type_error(db: &TrajectDb, sql: &str) {
    let err = match db.query(sql) {
        Ok(res) => panic!("`{sql}` must fail with a type error, but it succeeded: {:?}", res.rows),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("cannot store this string value"),
        "`{sql}` failed, but not with the container type error: {err}"
    );
}

#[test]
fn tra308_insert_rejects_undecodable_container_strings_and_keeps_controls() {
    let g = temp_dir("insert");
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query(
        "CREATE TABLE features (id Int64, vals Array(Float32), pair Tuple(Int64, String), \
         kv Map(String, Float64), s String, j JSON) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    // Positive controls: SQL array/map literals, and JSON text of the right shape.
    db.query(
        "INSERT INTO features VALUES (1, [1, 2], '[7,\"x\"]', map('a', 1), '[1,2]', '{\"a\":1}')",
    )
    .unwrap();
    db.query(
        "INSERT INTO features VALUES (2, '[1,2]', '[8,\"y\"]', '{\"a\":2}', 'abc', '{\"b\":2}')",
    )
    .unwrap();

    let r = rows(
        &db,
        "SELECT id, length(vals), length(s), kv['a'] FROM features ORDER BY id",
    );
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!(r[0][1].as_i64(), Some(2), "SQL array literal: {r:?}");
    assert_eq!(r[1][1].as_i64(), Some(2), "JSON array text decodes to 2 elements: {r:?}");
    // A String column keeps '[1,2]' as text (5 bytes): real strings are never decoded.
    assert_eq!(r[0][2].as_i64(), Some(5), "String column must keep the text: {r:?}");
    assert_eq!(r[0][3].as_f64(), Some(1.0), "{r:?}");
    assert_eq!(r[1][3].as_f64(), Some(2.0), "JSON object text decodes for Map: {r:?}");

    let r = rows(&db, "SELECT vals, pair, kv, j, s FROM features WHERE id = 2");
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(matches!(r[0][0], JsonValue::Array(_)), "Array column: {r:?}");
    assert!(matches!(r[0][1], JsonValue::Array(_)), "Tuple column: {r:?}");
    assert!(matches!(r[0][2], JsonValue::Object(_)), "Map column: {r:?}");
    assert!(matches!(r[0][3], JsonValue::Object(_)), "JSON column: {r:?}");
    assert_eq!(r[0][4], JsonValue::String("abc".into()), "String column: {r:?}");

    // Strings that are not JSON text of the column's shape fail with a type error.
    let ok_pair = "'[9,\"z\"]'";
    let ok_kv = "map('a', 3)";
    let bad_vals = ["'abc'", "'[1,2'", "'[''a'',''b'']'", "''", "'{\"a\":1}'"];
    for bad in bad_vals {
        expect_type_error(
            &db,
            &format!("INSERT INTO features VALUES (9, {bad}, {ok_pair}, {ok_kv}, 's', '{{}}')"),
        );
    }
    let bad_pairs = ["'abc'", "'(7, ''x'')'", "'{\"a\":1}'"];
    for bad in bad_pairs {
        expect_type_error(
            &db,
            &format!("INSERT INTO features VALUES (9, [1], {bad}, {ok_kv}, 's', '{{}}')"),
        );
    }
    let bad_kvs = ["'abc'", "'[1,2]'", "'{\"a\":'"];
    for bad in bad_kvs {
        expect_type_error(
            &db,
            &format!("INSERT INTO features VALUES (9, [1], {ok_pair}, {bad}, 's', '{{}}')"),
        );
    }
    // A batch with one bad row stores nothing.
    expect_type_error(
        &db,
        &format!(
            "INSERT INTO features VALUES (10, [1], {ok_pair}, {ok_kv}, 's', '{{}}'), \
             (11, 'abc', {ok_pair}, {ok_kv}, 's', '{{}}')"
        ),
    );
    assert_eq!(
        single_i64(&db, "SELECT count() FROM features"),
        2,
        "rejected inserts must not store any row"
    );

    // Nested and Nullable containers.
    db.query(
        "CREATE TABLE nest (id Int64, grid Array(Array(Int64)), tags Nullable(Array(String))) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO nest VALUES (1, ['[1,2]', '[3]'], NULL)")
        .unwrap();
    assert_eq!(single_i64(&db, "SELECT length(grid) FROM nest WHERE id = 1"), 2);
    expect_type_error(&db, "INSERT INTO nest VALUES (2, ['[1,2]', 'abc'], NULL)");
    expect_type_error(&db, "INSERT INTO nest VALUES (3, [[1]], 'abc')");
    assert_eq!(single_i64(&db, "SELECT count() FROM nest"), 1);
}

#[test]
fn tra308_update_rejects_undecodable_container_strings_on_merge_and_replacing_trees() {
    let g = temp_dir("update");
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // MergeTree: the update rewrites flushed `.ctseg` segments.
    db.query(
        "CREATE TABLE feats (id Int64, vals Array(Float32), kv Map(String, Float64), note String) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO feats VALUES (1, [1, 2], map('a', 1), 'n1'), (2, [3], map(), 'n2')")
        .unwrap();
    db.custom_tables().flush_table("feats").unwrap();

    expect_type_error(&db, "ALTER TABLE feats UPDATE vals = 'abc' WHERE id = 1");
    expect_type_error(&db, "ALTER TABLE feats UPDATE vals = '[1,2' WHERE id >= 1");
    expect_type_error(&db, "UPDATE feats SET kv = '[1]' WHERE id = 2");
    assert_eq!(
        single_i64(&db, "SELECT length(vals) FROM feats WHERE id = 1"),
        2,
        "a rejected update must leave the row unchanged"
    );
    assert_eq!(single_i64(&db, "SELECT length(vals) FROM feats WHERE id = 2"), 1);

    // Positive controls: JSON text of the right shape decodes, and other columns update.
    db.query("ALTER TABLE feats UPDATE vals = '[3,4,5]' WHERE id = 1")
        .unwrap();
    assert_eq!(single_i64(&db, "SELECT length(vals) FROM feats WHERE id = 1"), 3);
    db.query("UPDATE feats SET kv = '{\"b\":4}', note = 'changed' WHERE id = 2")
        .unwrap();
    let r = rows(&db, "SELECT kv['b'], note FROM feats WHERE id = 2");
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0][0].as_f64(), Some(4.0), "{r:?}");
    assert_eq!(r[0][1], JsonValue::String("changed".into()), "{r:?}");

    // ReplacingMergeTree: the update rewrites the resolved live rows.
    db.query(
        "CREATE TABLE rmt (id Int64, ver Int64, tags Array(String)) \
         ENGINE = ReplacingMergeTree(ver) ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO rmt VALUES (1, 1, ['a'])").unwrap();
    expect_type_error(&db, "ALTER TABLE rmt UPDATE tags = 'abc' WHERE id = 1");
    assert_eq!(single_i64(&db, "SELECT length(tags) FROM rmt FINAL WHERE id = 1"), 1);
    db.query("ALTER TABLE rmt UPDATE tags = '[\"b\",\"c\"]' WHERE id = 1")
        .unwrap();
    assert_eq!(single_i64(&db, "SELECT length(tags) FROM rmt FINAL WHERE id = 1"), 2);
}

#[test]
fn tra308_migration_update_rejects_undecodable_container_strings_like_insert() {
    // Migration statements run under the replicated-apply guard but are not Raft log entries,
    // so an UPDATE in a migration must refuse undecodable container text exactly as an INSERT
    // in a migration (and a direct UPDATE) does, instead of storing the string.
    let g = temp_dir("migration");
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query(
        "CREATE TABLE mig_feats (id Int64, vals Array(Float32), kv Map(String, Float64), \
         note String) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO mig_feats VALUES (1, [1, 2], map('a', 1), 'n1')")
        .unwrap();
    db.custom_tables().flush_table("mig_feats").unwrap();

    let mig_dir = g.0.join("migrations");
    std::fs::create_dir_all(&mig_dir).unwrap();
    let expect_migration_type_error = |file: &str, sql: &str| {
        let path = mig_dir.join(file);
        std::fs::write(&path, sql).unwrap();
        let err = match db.apply_migrations_dir(&mig_dir, None) {
            Ok(applied) => panic!(
                "migration `{sql}` must fail with a type error, but it applied {} migration(s)",
                applied.len()
            ),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("cannot store this string value"),
            "migration `{sql}` failed, but not with the container type error: {err}"
        );
        // A failed migration is not recorded, so its file can be removed before the next case.
        std::fs::remove_file(&path).unwrap();
    };

    expect_migration_type_error(
        "0001_update_vals.sql",
        "ALTER TABLE mig_feats UPDATE vals = 'abc' WHERE id = 1;\n",
    );
    expect_migration_type_error(
        "0002_update_vals_truncated.sql",
        "ALTER TABLE mig_feats UPDATE vals = '[1,2' WHERE id = 1;\n",
    );
    expect_migration_type_error(
        "0003_update_kv.sql",
        "UPDATE mig_feats SET kv = '[1]' WHERE id = 1;\n",
    );
    // Parity control: the same text in a migration INSERT is refused as well.
    expect_migration_type_error(
        "0004_insert_vals.sql",
        "INSERT INTO mig_feats VALUES (2, 'abc', map('a', 2), 'n2');\n",
    );

    assert_eq!(
        single_i64(&db, "SELECT count() FROM mig_feats"),
        1,
        "rejected migrations must not store any row"
    );
    assert_eq!(
        single_i64(&db, "SELECT length(vals) FROM mig_feats WHERE id = 1"),
        2,
        "a rejected migration UPDATE must leave the Array column unchanged"
    );
    let r = rows(&db, "SELECT kv['a'], note FROM mig_feats WHERE id = 1");
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0][0].as_f64(), Some(1.0), "Map column must be unchanged: {r:?}");
    assert_eq!(r[0][1], JsonValue::String("n1".into()), "{r:?}");

    // Positive control: JSON text of the right shape still decodes in a migration UPDATE.
    std::fs::write(
        mig_dir.join("0005_update_ok.sql"),
        "ALTER TABLE mig_feats UPDATE vals = '[3,4,5]' WHERE id = 1;\n\
         UPDATE mig_feats SET kv = '{\"b\":4}', note = 'changed' WHERE id = 1;\n",
    )
    .unwrap();
    let applied = db
        .apply_migrations_dir(&mig_dir, None)
        .expect("a migration UPDATE with JSON text of the right shape must apply");
    assert_eq!(applied.len(), 1, "exactly the valid migration must be recorded");
    assert_eq!(single_i64(&db, "SELECT length(vals) FROM mig_feats WHERE id = 1"), 3);
    let r = rows(&db, "SELECT kv['b'], note FROM mig_feats WHERE id = 1");
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0][0].as_f64(), Some(4.0), "{r:?}");
    assert_eq!(r[0][1], JsonValue::String("changed".into()), "{r:?}");
}
