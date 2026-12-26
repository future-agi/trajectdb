//! Measure metadata bytes per DDL, excluding initial provisioning and data files.
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use trajectdb::{
    DbConfig, TrajectDb,
    cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup},
    codec::json::JsonValue,
    crypto::aead::{KeyRing, is_aead_envelope},
    model::ids::SpanId,
    storage::{
        custom_tables::{CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema},
        materialized_views::{
            MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
        },
    },
};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn seed(dir: &Path, n: usize, ring: Option<&KeyRing>) -> Result {
    // Create old-format catalog fixtures directly to avoid quadratic setup
    // writes on an unpatched binary. The measured actions all use SQL.
    let tables = (1..=n)
        .map(|i| {
            CustomTableSchema::new(
                format!("t_{i}"),
                vec![
                    CustomColDef::new("id", CustomColType::UInt64),
                    CustomColDef::new("v", CustomColType::String),
                ],
                CustomTableEngine::MergeTree,
                vec!["id".into()],
            )
            .to_json()
        })
        .collect();
    let views = (1..=n)
        .map(|i| {
            MaterializedViewDef::new(
                format!("view_{i}"),
                MvSourceTable::Spans,
                None,
                vec![MvGroupKey::Column("model".into())],
                None,
                vec![MvAggregateSpec::new("n", MvAggregateFunc::Count, "")],
            )
            .to_json()
        })
        .collect();
    fs::create_dir_all(dir.join("custom_tables"))?;
    for (path, version, key, entries, aad) in [
        (
            "custom_tables/catalog.json",
            2,
            "tables",
            tables,
            b"ct:catalog:v1".as_slice(),
        ),
        (
            "mv_catalog.json",
            1,
            "views",
            views,
            b"trajectdb:mv:catalog".as_slice(),
        ),
    ] {
        let data = JsonValue::Object(
            [
                ("version".into(), JsonValue::Int(version)),
                (key.into(), JsonValue::Array(entries)),
            ]
            .into(),
        )
        .to_canonical_string()
        .into_bytes();
        let bytes = if let Some(kr) = ring {
            kr.encrypt(aad, &data)?
        } else {
            data
        };
        fs::write(dir.join(path), bytes)?;
    }
    Ok(())
}
#[path = "support/file_id.rs"]
mod file_id;
fn identity(path: &Path, bytes: Vec<u8>) -> Result<(Vec<u8>, u64)> {
    Ok((bytes, file_id::file_id(path)?))
}
fn metadata(dir: &Path, encrypted: bool) -> Result<BTreeMap<PathBuf, (Vec<u8>, u64)>> {
    let mut out = BTreeMap::new();
    if !dir.exists() {
        return Ok(out);
    }
    for file in fs::read_dir(dir)? {
        let p = file?.path();
        if p.is_dir() {
            out.extend(metadata(&p, encrypted)?);
        } else if p.extension().is_some_and(|e| e == "ddl" || e == "json") {
            let bytes = fs::read(&p)?;
            if encrypted {
                assert!(is_aead_envelope(&bytes), "plaintext {p:?}");
            }
            out.insert(p.clone(), identity(&p, bytes)?);
        }
    }
    Ok(out)
}
fn sample(n: usize, tde: bool) -> Result<Vec<usize>> {
    let path = Dir(std::env::temp_dir().join(format!("ddl_{}", SpanId::new_random().to_hex())));
    let ring = tde.then(|| KeyRing::new(1, [79; 32]));
    seed(&path.0, n, ring.as_ref())?;
    let open = || {
        let mut cfg = DbConfig::new(&path.0);
        cfg.key_ring = ring.clone();
        TrajectDb::open(cfg)
    };
    let db = open()?;
    assert_eq!(db.custom_tables().list_tables()?.len(), n);
    assert_eq!(db.mv_catalog().list_mvs()?.len(), n);
    db.query("CREATE TABLE r (id UInt64, v String) ENGINE = ReplacingMergeTree ORDER BY id")?;
    db.query("INSERT INTO r VALUES (1, 'a')")?;
    db.query("INSERT INTO t_2 VALUES (2, 'kept')")?;
    db.query("FLUSH")?;
    let snapshot = || -> Result<BTreeMap<PathBuf, (Vec<u8>, u64)>> {
        let mut all = metadata(&path.0.join("custom_tables"), tde)?;
        all.extend(metadata(&path.0.join("mv_states"), tde)?);
        let p = path.0.join("mv_catalog.json");
        let bytes = fs::read(&p)?;
        if tde {
            assert!(is_aead_envelope(&bytes));
        }
        all.insert(p.clone(), identity(&p, bytes)?);
        Ok(all)
    };
    let mut sizes = vec![];
    let mut prev = snapshot()?;
    for stmt in [
        "CREATE TABLE newest (id UInt64) ENGINE = MergeTree ORDER BY id",
        "ALTER TABLE t_1 ADD COLUMN w String",
        "DROP TABLE newest",
        "RENAME TABLE t_2 TO renamed",
        "TRUNCATE TABLE t_3",
        "ALTER TABLE t_4 MODIFY TTL id + INTERVAL 30 DAY DELETE",
        "UPDATE r SET v = 'b' WHERE id = 1",
        "CREATE MATERIALIZED VIEW sample_view ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model,countState() AS n FROM spans GROUP BY model",
        "DROP MATERIALIZED VIEW sample_view",
    ] {
        db.query(stmt)?;
        let after = snapshot()?;
        let changed = after
            .iter()
            .filter(|(p, b)| prev.get(*p) != Some(*b))
            .map(|(_, b)| b.0.len())
            .sum::<usize>();
        println!("n={n} tde={tde} bytes={changed} sql={stmt}");
        assert!(changed > 0, "unmeasured write: {stmt}");
        sizes.push(changed);
        prev = after;
    }
    let names = db.custom_tables().list_tables()?;
    let defs = db.mv_catalog().list_mvs()?;
    drop(db);
    let db = open()?;
    assert_eq!(db.custom_tables().list_tables()?, names);
    assert_eq!(db.mv_catalog().list_mvs()?, defs);
    assert_eq!(defs.len(), n);
    assert_eq!(names.len(), n + 1);
    assert!(
        db.custom_tables()
            .describe_table("t_1")?
            .columns
            .iter()
            .any(|c| c.name == "w")
    );
    for name in ["newest", "t_2"] {
        assert!(db.custom_tables().describe_table(name).is_err());
    }
    for (table, value) in [("renamed", "kept"), ("r", "b")] {
        let rows = db.query(&format!("SELECT v FROM {table}"))?.rows;
        assert_eq!(rows, vec![vec![JsonValue::String(value.into())]]);
    }
    Ok(sizes)
}
fn compare(encrypted: bool) -> Result {
    let small = sample(10, encrypted)?;
    let big = sample(2000, encrypted)?;
    assert!(
        small.iter().zip(&big).all(|(a, b)| *b <= 2 * a),
        "10={small:?} 2000={big:?}"
    );
    Ok(())
}
#[test]
fn plaintext() -> Result {
    compare(false)
}
#[test]
fn encrypted() -> Result {
    compare(true)
}

#[test]
fn committed_catalog_deltas_reject_plaintext_and_torn_temps_are_ignored() -> Result {
    let path = Dir(std::env::temp_dir().join(format!("ddl_{}", SpanId::new_random().to_hex())));
    let open = || {
        let mut cfg = DbConfig::new(&path.0);
        cfg.key_ring = Some(KeyRing::new(1, [17; 32]));
        TrajectDb::open(cfg)
    };
    {
        let db = open()?;
        for i in 0..3 {
            db.query(&format!(
                "CREATE TABLE tab_{i} (id UInt64) ENGINE = MergeTree ORDER BY id"
            ))?;
            db.query(&format!("CREATE MATERIALIZED VIEW mvc_{i} ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model,countState() AS n FROM spans GROUP BY model"))?;
        }
    }
    for area in ["custom_tables", "mv_states"] {
        let dir = path.0.join(area);
        let entries = fs::read_dir(&dir)?
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "ddl"))
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 2);
        let a = fs::read(&entries[0])?;
        let b = fs::read(&entries[1])?;
        assert!(is_aead_envelope(&a) && is_aead_envelope(&b));
        fs::write(&entries[0], b"{}")?;
        assert!(open().is_err());
        fs::write(&entries[0], &b)?;
        assert!(open().is_err());
        fs::write(&entries[0], &a)?;
        fs::write(dir.join(".views-999.ddl.tmp.1.2"), b"{")?;
        let db = open()?;
        assert_eq!(db.custom_tables().list_tables()?.len(), 3);
        assert_eq!(db.mv_catalog().list_mvs()?.len(), 3);
    }
    Ok(())
}

fn temp_path() -> Dir {
    Dir(std::env::temp_dir().join(format!("ddl_{}", SpanId::new_random().to_hex())))
}

fn ddl_count(dir: &Path) -> Result<usize> {
    let mut n = 0;
    for entry in fs::read_dir(dir)? {
        if entry?.path().extension().is_some_and(|e| e == "ddl") {
            n += 1;
        }
    }
    Ok(n)
}

fn catalog_seq(dir: &Path, ring: Option<&KeyRing>) -> Result<u64> {
    let raw = fs::read(dir.join("custom_tables").join("catalog.json"))?;
    let bytes = match ring {
        Some(kr) => kr.decrypt(b"ct:catalog:v1", &raw)?,
        None => raw,
    };
    let root = trajectdb::codec::json::parse(std::str::from_utf8(&bytes)?)?;
    Ok(root
        .get("catalog_seq")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0))
}

/// Every statement family that appends a table catalog delta must reach the periodic
/// checkpoint, so a workload of only ALTER / TTL / DELETE-to-empty / TRUNCATE / OPTIMIZE
/// statements keeps the `.ddl` count bounded by max(64, table count), and the store reopens
/// from the checkpoint. With 3 tables the threshold is 64: each family's statement is run as
/// the 64th pending delta, so it alone must run the checkpoint.
fn deltas_stay_bounded(ring: Option<KeyRing>) -> Result {
    let path = temp_path();
    let open = || {
        let mut cfg = DbConfig::new(&path.0);
        cfg.key_ring = ring.clone();
        TrajectDb::open(cfg)
    };
    let ct_dir = path.0.join("custom_tables");
    // (setup statement, statement whose catalog delta must run the checkpoint)
    let families: [(Option<&str>, &str); 14] = [
        (None, "ALTER TABLE b_1 MODIFY SETTING index_granularity = 2048"),
        (None, "ALTER TABLE b_1 ADD COLUMN w String"),
        (None, "ALTER TABLE b_1 MODIFY COLUMN w Nullable(String)"),
        (None, "ALTER TABLE b_1 RENAME COLUMN w TO w2"),
        (None, "ALTER TABLE b_1 CLEAR COLUMN w2"),
        (None, "ALTER TABLE b_1 DROP COLUMN w2"),
        (None, "ALTER TABLE b_1 ADD INDEX idx_id id TYPE minmax() GRANULARITY 1"),
        (None, "ALTER TABLE b_1 DROP INDEX idx_id"),
        (None, "ALTER TABLE b_1 MODIFY TTL id + INTERVAL 30 DAY DELETE"),
        (None, "ALTER TABLE b_1 REMOVE TTL"),
        (Some("INSERT INTO b_2 VALUES (5, 'x')"), "DELETE FROM b_2 WHERE id = 5"),
        (Some("INSERT INTO b_2 VALUES (6, 'y')"), "TRUNCATE TABLE b_2"),
        // A TTL DELETE rule sends OPTIMIZE through the row path, and an empty result
        // appends a catalog delta.
        (
            Some("ALTER TABLE b_2 MODIFY TTL id + INTERVAL 30 DAY DELETE"),
            "OPTIMIZE TABLE b_2 FINAL",
        ),
        (None, "ALTER TABLE b_1 MODIFY COMMENT 'last'"),
    ];
    {
        let db = open()?;
        for i in 0..3 {
            db.query(&format!(
                "CREATE TABLE b_{i} (id UInt64, v String) ENGINE = MergeTree ORDER BY id"
            ))?;
        }
        db.query("INSERT INTO b_0 VALUES (1, 'kept')")?;
        db.query("FLUSH")?;
        let mut fill = 0usize;
        for (setup, trigger) in families {
            if let Some(sql) = setup {
                db.query(sql)?;
            }
            while ddl_count(&ct_dir)? < 63 {
                db.query(&format!("ALTER TABLE b_0 MODIFY COMMENT 'fill{fill}'"))?;
                fill += 1;
            }
            assert_eq!(ddl_count(&ct_dir)?, 63, "pending deltas before `{trigger}`");
            let seq_before = catalog_seq(&path.0, ring.as_ref())?;
            db.query(trigger)?;
            let seq_after = catalog_seq(&path.0, ring.as_ref())?;
            assert!(
                seq_after > seq_before,
                "`{trigger}` did not run the catalog checkpoint (catalog_seq {seq_before})"
            );
            assert_eq!(ddl_count(&ct_dir)?, 0, "`{trigger}` left pending deltas");
        }
    }
    let db = open()?;
    let names: Vec<String> = db
        .custom_tables()
        .list_tables()?
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["b_0", "b_1", "b_2"]);
    let b1 = db.custom_tables().describe_table("b_1")?;
    assert_eq!(b1.comment.as_deref(), Some("last"));
    assert_eq!(b1.ttl, None);
    assert!(b1.indexes.is_empty());
    let cols: Vec<&str> = b1.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(cols, ["id", "v"]);
    assert!(db.custom_tables().describe_table("b_2")?.ttl.is_some());
    assert_eq!(
        db.query("SELECT v FROM b_0")?.rows,
        vec![vec![JsonValue::String("kept".into())]]
    );
    assert_eq!(
        db.query("SELECT count() FROM b_2")?.rows[0][0].as_i64(),
        Some(0)
    );
    Ok(())
}

#[test]
fn plaintext_catalog_deltas_stay_bounded_and_reopen_after_checkpoint() -> Result {
    deltas_stay_bounded(None)
}

#[test]
fn encrypted_catalog_deltas_stay_bounded_and_reopen_after_checkpoint() -> Result {
    deltas_stay_bounded(Some(KeyRing::new(1, [23; 32])))
}

/// `OPTIMIZE TABLE` flushes the MV catalog, but it must rewrite `mv_catalog.json` only while
/// MV catalog records are pending, never on every call once the records are folded in.
#[test]
fn optimize_leaves_mv_catalog_unchanged_without_pending_records() -> Result {
    let path = temp_path();
    let open = || TrajectDb::open(DbConfig::new(&path.0));
    let catalog = path.0.join("mv_catalog.json");
    let create_mv = |name: &str| {
        format!("CREATE MATERIALIZED VIEW {name} ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model,countState() AS n FROM spans GROUP BY model")
    };
    {
        let db = open()?;
        db.query("CREATE TABLE o (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
        db.query("INSERT INTO o VALUES (1, 'a'), (2, 'b')")?;
        for i in 0..3 {
            db.query(&create_mv(&format!("mvo_{i}")))?;
        }
        // The first OPTIMIZE folds the pending CREATE records into mv_catalog.json.
        db.query("OPTIMIZE TABLE o FINAL")?;
        let settled = identity(&catalog, fs::read(&catalog)?)?;
        for _ in 0..3 {
            db.query("OPTIMIZE TABLE o FINAL")?;
            assert!(
                identity(&catalog, fs::read(&catalog)?)? == settled,
                "OPTIMIZE rewrote mv_catalog.json with no pending MV catalog record"
            );
        }
        // A new record is pending again, so the next OPTIMIZE folds it in.
        db.query(&create_mv("mvo_new"))?;
        db.query("OPTIMIZE TABLE o FINAL")?;
        assert!(identity(&catalog, fs::read(&catalog)?)? != settled);
    }
    let db = open()?;
    assert_eq!(db.mv_catalog().list_mvs()?.len(), 4);
    Ok(())
}

/// CREATE, DROP, RENAME and a ReplacingMergeTree UPDATE commit their catalog delta before the
/// periodic checkpoint. While the checkpoint keeps failing, a statement applied from a replicated
/// log must still succeed: its delta is durable, and the checkpoint runs on a later statement.
/// Outside replicated apply the same checkpoint error is returned to the caller.
#[test]
fn replicated_ddl_succeeds_when_the_catalog_checkpoint_fails() -> Result {
    let path = temp_path();
    let open = || TrajectDb::open(DbConfig::new(&path.0));
    let ct_dir = path.0.join("custom_tables");
    let catalog = ct_dir.join("catalog.json");
    {
        let db = open()?;
        for sql in [
            "CREATE TABLE keep (id UInt64, v String) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE gone (id UInt64, v String) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE old (id UInt64, v String) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE r (id UInt64, v String) ENGINE = ReplacingMergeTree ORDER BY id",
            "INSERT INTO old VALUES (1, 'o')",
            "INSERT INTO r VALUES (1, 'a')",
            "FLUSH",
        ] {
            db.query(sql)?;
        }
        let mut fill = 0usize;
        while ddl_count(&ct_dir)? < 63 {
            db.query(&format!("ALTER TABLE keep MODIFY COMMENT 'fill{fill}'"))?;
            fill += 1;
        }
        assert_eq!(ddl_count(&ct_dir)?, 63, "pending deltas before the failing checkpoint");
        // A directory at catalog.json makes the checkpoint's atomic rename fail.
        let saved = fs::read(&catalog)?;
        fs::remove_file(&catalog)?;
        fs::create_dir_all(catalog.join("blocker"))?;

        assert!(
            db.query("ALTER TABLE keep MODIFY COMMENT 'direct'").is_err(),
            "outside replicated apply the failed checkpoint must be returned"
        );
        for sql in [
            "CREATE TABLE fresh (id UInt64) ENGINE = MergeTree ORDER BY id",
            "DROP TABLE gone",
            "RENAME TABLE old TO renamed",
            "UPDATE r SET v = 'b' WHERE id = 1",
        ] {
            let before = ddl_count(&ct_dir)?;
            db.query_as_role_replicated_apply(sql, None)
                .unwrap_or_else(|e| panic!("replicated `{sql}` failed on the checkpoint: {e}"));
            assert!(
                ddl_count(&ct_dir)? > before,
                "replicated `{sql}` must leave its catalog delta pending"
            );
        }
        assert!(catalog.is_dir(), "no checkpoint may have replaced the blocker");

        // Once the checkpoint can run again, the next statement folds every pending delta in.
        fs::remove_dir_all(&catalog)?;
        fs::write(&catalog, &saved)?;
        let seq_before = catalog_seq(&path.0, None)?;
        db.query("ALTER TABLE keep MODIFY COMMENT 'after'")?;
        assert!(catalog_seq(&path.0, None)? > seq_before, "the checkpoint did not run");
        assert_eq!(ddl_count(&ct_dir)?, 0, "the checkpoint left pending deltas");
    }
    let db = open()?;
    let names: Vec<String> = db
        .custom_tables()
        .list_tables()?
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["fresh", "keep", "r", "renamed"]);
    assert_eq!(
        db.custom_tables().describe_table("keep")?.comment.as_deref(),
        Some("after")
    );
    for (table, value) in [("renamed", "o"), ("r", "b")] {
        assert_eq!(
            db.query(&format!("SELECT v FROM {table}"))?.rows,
            vec![vec![JsonValue::String(value.into())]],
            "{table}"
        );
    }
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> Result {
    if from.is_dir() {
        fs::create_dir_all(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            copy_tree(&entry.path(), &to.join(entry.file_name()))?;
        }
    } else if from.exists() {
        fs::copy(from, to)?;
    }
    Ok(())
}

/// DROP TABLE commits its catalog record before it removes the table's files. A crash after
/// the record and before the removals leaves the directory, WAL and snap on disk: the
/// dropped table must stay dropped on reopen, and a new table with the same name starts empty.
#[test]
fn dropped_table_stays_dropped_when_a_crash_leaves_its_files() -> Result {
    let path = temp_path();
    let open = || TrajectDb::open(DbConfig::new(&path.0));
    let ct_dir = path.0.join("custom_tables");
    let saved_dir = temp_path();
    let saved = saved_dir.0.clone();
    let files = ["gone", "gone.wal", "gone.snap"];
    {
        let db = open()?;
        db.query("CREATE TABLE keep (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
        db.query("CREATE TABLE gone (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
        db.query("INSERT INTO keep VALUES (1, 'k')")?;
        db.query("INSERT INTO gone VALUES (1, 'old'), (2, 'old')")?;
        db.query("FLUSH")?;
        db.query("INSERT INTO gone VALUES (3, 'wal')")?;
        fs::create_dir_all(&saved)?;
        for f in files {
            copy_tree(&ct_dir.join(f), &saved.join(f))?;
        }
        db.query("DROP TABLE gone")?;
    }
    // Put the dropped table's files back, as a crash right after the DROP record would leave them.
    for f in files {
        copy_tree(&saved.join(f), &ct_dir.join(f))?;
    }
    assert!(ct_dir.join("gone").is_dir());
    let db = open()?;
    let names: Vec<String> = db
        .custom_tables()
        .list_tables()?
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["keep"]);
    assert!(db.custom_tables().describe_table("gone").is_err());
    assert_eq!(
        db.query("SELECT v FROM keep")?.rows,
        vec![vec![JsonValue::String("k".into())]]
    );
    db.query("CREATE TABLE gone (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
    assert_eq!(
        db.query("SELECT count() FROM gone")?.rows[0][0].as_i64(),
        Some(0)
    );
    drop(db);
    let db = open()?;
    assert_eq!(
        db.query("SELECT count() FROM gone")?.rows[0][0].as_i64(),
        Some(0)
    );
    Ok(())
}

const RENAME_CHILD_DIR_ENV: &str = "TDB_RENAME_CRASH_CHILD_DIR";
const RENAME_CHILD_TDE_ENV: &str = "TDB_RENAME_CRASH_CHILD_TDE";

fn open_rename_store(dir: &Path, tde: bool) -> Result<TrajectDb> {
    let mut cfg = DbConfig::new(dir);
    if tde {
        cfg.key_ring = Some(KeyRing::new(1, [61; 32]));
    }
    Ok(TrajectDb::open(cfg)?)
}

/// Every file under `dir` with its bytes.
fn file_bytes(dir: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut out = BTreeMap::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_dir() {
            out.extend(file_bytes(&p)?);
        } else {
            out.insert(p.clone(), fs::read(&p)?);
        }
    }
    Ok(out)
}

/// Rows of `src` written by [`seed_rename_source`]: two flushed into a segment, one in the WAL.
fn renamed_rows() -> Vec<Vec<JsonValue>> {
    ["a", "b", "w"]
        .iter()
        .map(|v| vec![JsonValue::String((*v).into())])
        .collect()
}

fn seed_rename_source(dir: &Path, tde: bool) -> Result {
    let db = open_rename_store(dir, tde)?;
    db.query("CREATE TABLE src (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
    db.query("INSERT INTO src VALUES (1, 'a'), (2, 'b')")?;
    db.query("FLUSH")?;
    db.query("INSERT INTO src VALUES (3, 'w')")?;
    Ok(())
}

/// Child process of [`run_rename_until_crash`]: renames `src` to `dst` with one crash point
/// armed. Run directly by the test harness, it does nothing.
#[test]
fn rename_crash_child() -> Result {
    let Some(dir) = std::env::var_os(RENAME_CHILD_DIR_ENV) else {
        return Ok(());
    };
    let tde = std::env::var(RENAME_CHILD_TDE_ENV).as_deref() == Ok("1");
    let db = open_rename_store(Path::new(&dir), tde)?;
    db.query("RENAME TABLE src TO dst")?;
    Err("the armed crash point was not reached".into())
}

/// Run `RENAME TABLE src TO dst` in a child process that aborts at crash point `point`.
fn run_rename_until_crash(dir: &Path, point: &str, tde: bool) -> Result {
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::rename_crash_child"),
        None => "rename_crash_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(RENAME_CHILD_DIR_ENV, dir)
        .env(RENAME_CHILD_TDE_ENV, if tde { "1" } else { "0" })
        .env(trajectdb::fault_hooks::ABORT_AT_ENV, point)
        .output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
        "the child must abort at '{point}' (tde={tde}); status {:?}, stderr: {stderr}",
        out.status
    );
    Ok(())
}

/// A crash at `point` inside RENAME TABLE: every reopen shows all rows under the new name and
/// none under the old one, and a retried RENAME fails without touching any file.
fn rename_survives_crash_at(point: &str, tde: bool) -> Result {
    let path = temp_path();
    seed_rename_source(&path.0, tde)?;
    run_rename_until_crash(&path.0, point, tde)?;
    for reopen in 0..3 {
        let db = open_rename_store(&path.0, tde)?;
        assert_eq!(
            db.query("SELECT v FROM dst ORDER BY id")?.rows,
            renamed_rows(),
            "rows under the new name after a crash at '{point}' (tde={tde}, reopen {reopen})"
        );
        assert!(
            db.query("SELECT count() FROM src").is_err(),
            "the old name must be gone after a crash at '{point}' (tde={tde})"
        );
    }
    let ct_dir = path.0.join("custom_tables");
    for leftover in ["src", "src.wal", "src.snap", ".rename-dst"] {
        assert!(
            !ct_dir.join(leftover).exists(),
            "'{leftover}' must not remain after a crash at '{point}' (tde={tde})"
        );
    }
    let db = open_rename_store(&path.0, tde)?;
    let before = file_bytes(&ct_dir)?;
    assert!(db.query("RENAME TABLE src TO dst").is_err());
    assert_eq!(
        file_bytes(&ct_dir)?,
        before,
        "a retried RENAME after a crash at '{point}' must not touch any file (tde={tde})"
    );
    assert_eq!(db.query("SELECT v FROM dst ORDER BY id")?.rows, renamed_rows());
    Ok(())
}

#[test]
fn plaintext_rename_is_finished_after_a_crash_at_every_point() -> Result {
    for point in [
        "rename_after_commit",
        "rename_after_dir_move",
        "rename_after_wal_move",
        "rename_after_moves",
    ] {
        rename_survives_crash_at(point, false)?;
    }
    Ok(())
}

#[test]
fn encrypted_rename_is_finished_after_a_crash_at_every_point() -> Result {
    for point in [
        "rename_after_commit",
        "rename_after_old_files_removed",
        "rename_after_moves",
    ] {
        rename_survives_crash_at(point, true)?;
    }
    Ok(())
}

/// An encrypted `RENAME TABLE` that crashes before its catalog record commits leaves an
/// uncommitted `.rename-<target>` staging directory on disk. Even when earlier pending rename
/// records in the catalog log touched `<target>`, reopen must clean up the uncommitted staging
/// directory rather than promoting it over live data.
#[test]
fn encrypted_rename_crash_before_commit_cleans_up_uncommitted_staging_dir() -> Result {
    let path = temp_path();
    let ct_dir = path.0.join("custom_tables");
    {
        let db = open_rename_store(&path.0, true)?;
        db.query("CREATE TABLE a (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
        db.query("INSERT INTO a VALUES (1, 'orig')")?;
        db.query("FLUSH")?;
        db.query("RENAME TABLE a TO dst")?;
        db.query("RENAME TABLE dst TO live_c")?;
        db.query("CREATE TABLE src (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
        db.query("INSERT INTO src VALUES (1, 'a'), (2, 'b')")?;
        db.query("FLUSH")?;
        db.query("INSERT INTO src VALUES (3, 'w')")?;
    }
    // Crash `RENAME TABLE src TO dst` after staging `.rename-dst` and before catalog commit.
    run_rename_until_crash(&path.0, "rename_before_commit", true)?;
    assert!(
        ct_dir.join(".rename-dst").is_dir(),
        "pre-commit crash must have left .rename-dst on disk"
    );
    for reopen in 0..2 {
        let db = open_rename_store(&path.0, true)?;
        assert!(
            !ct_dir.join(".rename-dst").exists(),
            "reopen {reopen}: uncommitted .rename-dst must be removed"
        );
        assert!(
            !ct_dir.join("dst").exists(),
            "reopen {reopen}: uncommitted .rename-dst must not be promoted to dst"
        );
        assert_eq!(
            db.query("SELECT v FROM live_c ORDER BY id")?.rows,
            vec![vec![JsonValue::String("orig".into())]],
            "reopen {reopen}: live_c must remain intact"
        );
        assert_eq!(
            db.query("SELECT v FROM src ORDER BY id")?.rows,
            renamed_rows(),
            "reopen {reopen}: src must keep all rows"
        );
        assert!(db.query("SELECT count() FROM dst").is_err());
    }
    Ok(())
}

/// Files at the new name's paths with no catalog entry can be the moved files of an
/// interrupted rename: RENAME fails closed, names the path and leaves the files untouched.
#[test]
fn rename_onto_unreferenced_files_fails_closed_and_keeps_them() -> Result {
    let path = temp_path();
    let db = TrajectDb::open(DbConfig::new(&path.0))?;
    db.query("CREATE TABLE a (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
    db.query("INSERT INTO a VALUES (1, 'x')")?;
    let ct_dir = path.0.join("custom_tables");
    let rows_a = vec![vec![JsonValue::String("x".into())]];

    fs::create_dir_all(ct_dir.join("b"))?;
    fs::write(ct_dir.join("b").join("rows.bin"), b"interrupted rename")?;
    let err = db
        .query("RENAME TABLE a TO b")
        .expect_err("a RENAME onto an unreferenced directory must fail closed");
    assert!(err.to_string().contains("left untouched"), "{err}");
    assert_eq!(fs::read(ct_dir.join("b").join("rows.bin"))?, b"interrupted rename");
    assert_eq!(db.query("SELECT v FROM a")?.rows, rows_a);

    fs::remove_dir_all(ct_dir.join("b"))?;
    fs::write(ct_dir.join("b.wal"), b"wal bytes")?;
    let err = db
        .query("RENAME TABLE a TO b")
        .expect_err("a RENAME onto an unreferenced WAL must fail closed");
    assert!(err.to_string().contains("b.wal"), "{err}");
    assert_eq!(fs::read(ct_dir.join("b.wal"))?, b"wal bytes");
    assert_eq!(db.query("SELECT v FROM a")?.rows, rows_a);

    fs::remove_file(ct_dir.join("b.wal"))?;
    db.query("RENAME TABLE a TO b")?;
    assert_eq!(db.query("SELECT v FROM b")?.rows, rows_a);
    Ok(())
}

/// A crash after the commit, then files under the new name too (as an older release that opened
/// the directory would write them): the open holds the table unavailable and moves or deletes
/// nothing. Once the extra directory is moved away, the next open finishes the rename.
#[test]
fn files_under_both_names_hold_the_table_until_resolved() -> Result {
    let path = temp_path();
    seed_rename_source(&path.0, false)?;
    run_rename_until_crash(&path.0, "rename_after_commit", false)?;
    let ct_dir = path.0.join("custom_tables");
    fs::create_dir_all(ct_dir.join("dst"))?;
    fs::write(ct_dir.join("dst").join("foreign.bin"), b"written under the new name")?;
    let before = file_bytes(&ct_dir)?;
    for _ in 0..2 {
        let db = open_rename_store(&path.0, false)?;
        let err = db
            .query("SELECT count() FROM dst")
            .expect_err("the table must be held unavailable");
        let msg = err.to_string();
        assert!(msg.contains("unavailable") && msg.contains("RENAME TABLE"), "{msg}");
        // `src`'s paths still hold the rows, and no catalog entry names `src`: creating it
        // (which clears its paths) or renaming onto it must be refused.
        for sql in [
            "CREATE TABLE src (id UInt64, v String) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE IF NOT EXISTS src (id UInt64, v String) ENGINE = MergeTree ORDER BY id",
        ] {
            let err = db.query(sql).expect_err("CREATE TABLE onto the held old name must fail");
            assert!(err.to_string().contains("table 'dst'"), "{sql}: {err}");
        }
        db.query("CREATE TABLE other (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
        let err = db
            .query("RENAME TABLE other TO src")
            .expect_err("RENAME TABLE onto the held old name must fail");
        assert!(err.to_string().contains("table 'dst'"), "{err}");
        db.query("DROP TABLE other")?;
        drop(db);
        let after = file_bytes(&ct_dir)?;
        for (p, bytes) in &before {
            let rel = p.strip_prefix(&ct_dir)?.to_string_lossy().into_owned();
            if rel.starts_with("src") || rel.starts_with("dst") {
                assert_eq!(after.get(p), Some(bytes), "{} must be untouched", p.display());
            }
        }
    }
    fs::remove_dir_all(ct_dir.join("dst"))?;
    let db = open_rename_store(&path.0, false)?;
    assert_eq!(db.query("SELECT v FROM dst ORDER BY id")?.rows, renamed_rows());
    assert!(db.query("SELECT count() FROM src").is_err());
    Ok(())
}

/// Open `db_dir` as the only voter of Multi-Raft shard 0 (log under `raft_dir`) and elect it.
fn open_raft_replica(
    db_dir: &Path,
    raft_dir: &Path,
) -> Result<(Arc<TrajectDb>, Arc<ShardRaftGroup>)> {
    let db = Arc::new(TrajectDb::open(DbConfig::new(db_dir))?);
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        raft_dir,
        db.clone(),
    ))?;
    let _ = group.trigger_election()?;
    Ok((db, group))
}

/// Propose `sql` as an `ExecuteDdl` log entry and wait until it is applied; returns its index.
fn propose_ddl(group: &ShardRaftGroup, sql: &str) -> Result<u64> {
    let (idx, term, _) = group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.into(), None), None)?
        .map_err(|_| "the only voter must be the leader")?;
    group.wait_for_commit(idx, term, 1, Duration::from_secs(10))?;
    Ok(idx)
}

/// A Multi-Raft replica stops after the RENAME TABLE entry's catalog record and before its
/// file moves, then restarts and replays the entry. Crash points never fire inside replicated
/// apply, so the test builds that on-disk state directly: the table's files go back under the
/// old name and the shard's applied index goes back below the entry.
/// - The open finishes the moves, and the replayed entry is absorbed as already applied: the
///   rows stay under the new name and apply moves past the entry.
/// - With files under the new name too (`both_names`), the open holds the table, the replayed
///   entry halts apply on this replica with the unavailable-table error, no file under either
///   name changes, and the old name cannot be created. Once the extra path is removed, the next
///   open finishes the rename and the replay completes.
fn raft_replay_after_crash_between_commit_and_moves(both_names: bool) -> Result {
    let path = temp_path();
    let db_dir = path.0.join("db");
    let raft_dir = path.0.join("raft");
    let ct_dir = db_dir.join("custom_tables");
    let rename_idx;
    {
        let (db, group) = open_raft_replica(&db_dir, &raft_dir)?;
        propose_ddl(&group, "CREATE TABLE src (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
        propose_ddl(&group, "INSERT INTO src VALUES (1, 'a'), (2, 'b'), (3, 'w')")?;
        rename_idx = propose_ddl(&group, "RENAME TABLE src TO dst")?;
        assert_eq!(db.query("SELECT v FROM dst ORDER BY id")?.rows, renamed_rows());
    }
    for (moved, original) in [("dst", "src"), ("dst.wal", "src.wal"), ("dst.snap", "src.snap")] {
        if ct_dir.join(moved).exists() {
            fs::rename(ct_dir.join(moved), ct_dir.join(original))?;
        }
    }
    assert!(ct_dir.join("src").is_dir(), "the table directory must be back under the old name");
    let applied_state = raft_dir.join("multi_raft").join("shard_0").join("applied_index.state");
    fs::write(&applied_state, format!("applied_index={}\n", rename_idx - 1))?;

    if both_names {
        fs::create_dir_all(ct_dir.join("dst"))?;
        fs::write(ct_dir.join("dst").join("foreign.bin"), b"written under the new name")?;
        let before = file_bytes(&ct_dir)?;
        for _ in 0..2 {
            let (db, group) = open_raft_replica(&db_dir, &raft_dir)?;
            let err = group
                .apply_committed()
                .expect_err("replaying the RENAME of a held table must halt apply on this replica");
            let msg = err.to_string();
            assert!(msg.contains("unavailable") && msg.contains("RENAME TABLE"), "{msg}");
            assert_eq!(group.last_applied_index(), rename_idx - 1);
            assert!(db.query("SELECT count() FROM dst").is_err());
            assert!(
                db.query("CREATE TABLE src (id UInt64, v String) ENGINE = MergeTree ORDER BY id")
                    .is_err(),
                "the held table's old name must not be created"
            );
        }
        let after = file_bytes(&ct_dir)?;
        for (p, bytes) in &before {
            let rel = p.strip_prefix(&ct_dir)?.to_string_lossy().into_owned();
            if rel.starts_with("src") || rel.starts_with("dst") {
                assert_eq!(after.get(p), Some(bytes), "{} must be untouched", p.display());
            }
        }
        fs::remove_dir_all(ct_dir.join("dst"))?;
    }

    let (db, group) = open_raft_replica(&db_dir, &raft_dir)?;
    group.apply_committed()?;
    assert!(
        group.last_applied_index() >= rename_idx,
        "apply must move past the replayed RENAME entry (both_names={both_names})"
    );
    assert_eq!(db.query("SELECT v FROM dst ORDER BY id")?.rows, renamed_rows());
    assert!(db.query("SELECT count() FROM src").is_err());
    for leftover in ["src", "src.wal", "src.snap"] {
        assert!(
            !ct_dir.join(leftover).exists(),
            "'{leftover}' must not remain (both_names={both_names})"
        );
    }
    Ok(())
}

#[test]
fn raft_replica_finishes_a_rename_interrupted_before_its_moves_and_absorbs_the_replay() -> Result {
    raft_replay_after_crash_between_commit_and_moves(false)
}

#[test]
fn raft_replay_of_a_held_rename_halts_apply_until_the_paths_are_resolved() -> Result {
    raft_replay_after_crash_between_commit_and_moves(true)
}

/// Paths under `dir` whose file name starts with `prefix`.
fn paths_starting_with(dir: &Path, prefix: &str) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(|n| n.starts_with(prefix)) {
            out.push(entry.path());
        }
    }
    Ok(out)
}

/// A migration statement runs on the replicated apply path but is not a log entry: a RENAME
/// onto unreferenced files fails closed as a direct statement does, and moves nothing aside.
#[test]
fn migration_rename_onto_unreferenced_files_fails_closed() -> Result {
    let path = temp_path();
    let db = TrajectDb::open(DbConfig::new(&path.0))?;
    db.query("CREATE TABLE a (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
    db.query("INSERT INTO a VALUES (1, 'x')")?;
    let ct_dir = path.0.join("custom_tables");
    fs::create_dir_all(ct_dir.join("b"))?;
    fs::write(ct_dir.join("b").join("rows.bin"), b"interrupted rename")?;
    let err = db
        .query_as_role_replicated_apply("RENAME TABLE a TO b", None)
        .expect_err("a migration RENAME onto an unreferenced directory must fail closed");
    assert!(err.to_string().contains("left untouched"), "{err}");
    assert_eq!(fs::read(ct_dir.join("b").join("rows.bin"))?, b"interrupted rename");
    assert!(paths_starting_with(&ct_dir, "b.orphan.")?.is_empty());
    assert_eq!(
        db.query("SELECT v FROM a")?.rows,
        vec![vec![JsonValue::String("x".into())]]
    );
    Ok(())
}

/// The same RENAME applied from a committed Multi-Raft entry moves the unreferenced files aside
/// to `<path>.orphan.<unix-ns>` (never deleting them), so every voter applies the entry alike.
#[test]
fn raft_applied_rename_moves_unreferenced_target_files_aside() -> Result {
    let path = temp_path();
    let db_dir = path.0.join("db");
    let raft_dir = path.0.join("raft");
    let ct_dir = db_dir.join("custom_tables");
    let (db, group) = open_raft_replica(&db_dir, &raft_dir)?;
    propose_ddl(&group, "CREATE TABLE a (id UInt64, v String) ENGINE = MergeTree ORDER BY id")?;
    propose_ddl(&group, "INSERT INTO a VALUES (1, 'x')")?;
    fs::create_dir_all(ct_dir.join("b"))?;
    fs::write(ct_dir.join("b").join("rows.bin"), b"interrupted rename")?;
    propose_ddl(&group, "RENAME TABLE a TO b")?;
    assert_eq!(
        db.query("SELECT v FROM b")?.rows,
        vec![vec![JsonValue::String("x".into())]]
    );
    let aside = paths_starting_with(&ct_dir, "b.orphan.")?;
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_eq!(fs::read(aside[0].join("rows.bin"))?, b"interrupted rename");
    Ok(())
}
