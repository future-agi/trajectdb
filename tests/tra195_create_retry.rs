//! TRA-195: repeated onboarding migrations through the public catalog and SQL APIs.
//! `CREATE ... IF NOT EXISTS` is a no-op only in the original creation scope (database,
//! owner role and tenant). Concurrent creators install one definition, and only the
//! creator that installed a POPULATE view reports backfilled rows.
//! `e2e_v10_sql_schema_evolution.rs` covers the same rules over HTTP.
use std::fs;
use std::sync::{Arc, Barrier};
use trajectdb::{DbConfig, TrajectDb, codec::json::JsonValue, error::DbError, model::ids::SpanId};

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

struct Fixture(std::path::PathBuf);

impl Fixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("tra195_{}", SpanId::new_random().to_hex())))
    }

    fn open(&self) -> TrajectDb {
        TrajectDb::open(DbConfig::new(&self.0)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const CREATE: &str = "CREATE TABLE IF NOT EXISTS eval_runs (project_id String, run_id String, score Float64) ENGINE = MergeTree ORDER BY run_id";

fn setup(db: &TrajectDb) -> Result {
    for sql in [
        "CREATE ROLE first_writer WRITE",
        "CREATE ROLE second_writer WRITE",
        "CREATE POLICY first_scope ON spans FOR first_writer USING (project_id = 'tenant_one')",
        "CREATE POLICY second_scope ON spans FOR second_writer USING (project_id = 'tenant_two')",
        "GRANT ALL ON eval_runs TO first_writer",
        "GRANT ALL ON eval_runs TO second_writer",
        "CREATE DATABASE reports",
    ] {
        db.query(sql)?;
    }
    Ok(())
}

#[test]
fn table_retry_preserves_schema_rows_and_database() -> Result {
    let f = Fixture::new();
    let db = f.open();
    setup(&db)?;
    let role = Some("first_writer");
    db.query_as_role(CREATE, role)?;
    db.query_as_role("INSERT INTO eval_runs VALUES ('tenant_one','r1',0.5)", role)?;
    let prior = db.custom_tables().describe_table("eval_runs")?;
    // A retry with a different column list keeps the original schema.
    db.query_as_role(&CREATE.replace("score Float64", "notes String"), role)?;
    assert_eq!(db.custom_tables().describe_table("eval_runs")?, prior);
    assert!(matches!(
        db.query_as_role(&CREATE.replace("IF NOT EXISTS ", ""), role),
        Err(DbError::InvalidArgument(_))
    ));
    let err = db
        .query_as_role(&CREATE.replace("eval_runs", "reports.eval_runs"), role)
        .expect_err("table name is bound to its original database");
    assert!(
        matches!(&err, DbError::InvalidArgument(msg) if msg.contains("another database")),
        "{err}"
    );
    db.query_as_role("INSERT INTO eval_runs VALUES ('tenant_one','r2',0.75)", role)?;
    assert_eq!(
        db.query_as_role("SELECT run_id FROM eval_runs ORDER BY run_id", role)?
            .rows,
        vec![
            vec![JsonValue::String("r1".into())],
            vec![JsonValue::String("r2".into())]
        ]
    );
    assert_eq!(
        db.query("SELECT name, database FROM system.tables WHERE name='eval_runs'")?
            .rows,
        vec![vec![
            JsonValue::String("eval_runs".into()),
            JsonValue::String("default".into())
        ]]
    );
    Ok(())
}

#[test]
fn onboarding_requires_matching_creation_scope() -> Result {
    let f = Fixture::new();
    let db = f.open();
    setup(&db)?;
    db.query_as_role(CREATE, Some("first_writer"))?;
    let expected = db.custom_tables().describe_table("eval_runs")?;
    for sql in [
        CREATE.to_string(),
        CREATE.replace("IF NOT EXISTS ", ""),
        CREATE.replace("eval_runs", "reports.eval_runs"),
    ] {
        let err = db
            .query_as_role(&sql, Some("second_writer"))
            .expect_err("different onboarding scope");
        assert!(matches!(&err, DbError::PermissionDenied(_)), "{sql} {err}");
        let msg = err.to_string();
        assert!(!msg.contains("first_writer") && !msg.contains("tenant_one"), "{msg}");
    }
    // An administrator cannot adopt a role-owned table with IF NOT EXISTS.
    assert!(matches!(
        db.query(CREATE),
        Err(DbError::PermissionDenied(_))
    ));
    // The same role in a different tenant is a different creation scope.
    db.query("DROP POLICY first_scope")?;
    db.query(
        "CREATE POLICY first_scope_moved ON spans FOR first_writer USING (project_id = 'tenant_two')",
    )?;
    assert!(matches!(
        db.query_as_role(CREATE, Some("first_writer")),
        Err(DbError::PermissionDenied(_))
    ));
    assert_eq!(db.custom_tables().describe_table("eval_runs")?, expected);
    Ok(())
}

#[test]
fn shared_table_retry_requires_grant_and_keeps_unowned_definition() -> Result {
    let f = Fixture::new();
    let db = f.open();
    db.query(CREATE)?;
    db.query("INSERT INTO eval_runs VALUES ('tenant_one','r1',0.5)")?;
    let expected = db.custom_tables().describe_table("eval_runs")?;
    db.query("CREATE ROLE migrator WRITE")?;
    let migrator = Some("migrator");
    // WRITE alone permits creating new tables, not reusing a shared one.
    assert!(matches!(
        db.query_as_role(CREATE, migrator),
        Err(DbError::PermissionDenied(_))
    ));
    db.query("GRANT ALL ON eval_runs TO migrator")?;
    db.query_as_role(CREATE, migrator)?;
    // The grant covers only the IF NOT EXISTS no-op.
    assert!(matches!(
        db.query_as_role(&CREATE.replace("IF NOT EXISTS ", ""), migrator),
        Err(DbError::PermissionDenied(_))
    ));
    assert_eq!(db.custom_tables().describe_table("eval_runs")?, expected);
    db.query_as_role("INSERT INTO eval_runs VALUES ('tenant_two','r2',1.0)", migrator)?;
    assert_eq!(
        db.query_as_role("SELECT count() FROM eval_runs", migrator)?.rows[0][0].as_u64(),
        Some(2)
    );
    Ok(())
}

#[test]
fn other_ddl_retries_are_scoped() -> Result {
    let f = Fixture::new();
    let db = f.open();
    for sql in [
        "CREATE ROLE writer1 WRITE",
        "CREATE ROLE writer2 WRITE",
        "GRANT WRITE ON * TO writer1",
        "GRANT WRITE ON * TO writer2",
    ] {
        db.query(sql)?;
    }
    let mut failures = Vec::new();
    for ddl in [
        "CREATE TABLE IF NOT EXISTS traces (id String) ENGINE = MergeTree ORDER BY id",
        "CREATE MATERIALIZED VIEW IF NOT EXISTS live_events ENGINE = AggregatingMergeTree AS SELECT model,countState() AS c FROM spans GROUP BY model",
        "CREATE MATERIALIZED VIEW IF NOT EXISTS backfill TO backfill_t POPULATE AS SELECT model,countState() AS c FROM spans GROUP BY model",
        "CREATE VIEW IF NOT EXISTS projects AS SELECT project_id FROM spans",
        "CREATE DICTIONARY IF NOT EXISTS labels (id UInt64, label String) PRIMARY KEY id LAYOUT(HASHED())",
    ] {
        db.query_as_role(ddl, Some("writer1"))?;
        db.query_as_role(ddl, Some("writer1"))?;
        // Another role and an administrator are both outside the creation scope.
        for caller in [Some("writer2"), None] {
            for sql in [ddl.to_owned(), ddl.replace("IF NOT EXISTS ", "")] {
                if !matches!(
                    db.query_as_role(&sql, caller),
                    Err(DbError::PermissionDenied(_))
                ) {
                    failures.push(format!("{caller:?}: {sql}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
    Ok(())
}

#[test]
fn concurrent_populate_installs_one_view_and_preserves_its_rows() -> Result {
    let f = Fixture::new();
    let db = Arc::new(f.open());
    db.query("CREATE TABLE events (k Int64) ENGINE=MergeTree ORDER BY k")?;
    db.query("INSERT INTO events VALUES (1),(1),(2)")?;
    let start = Arc::new(Barrier::new(6));
    let mut joins = Vec::new();
    for _ in 0..6 {
        let db = Arc::clone(&db);
        let start = Arc::clone(&start);
        joins.push(std::thread::spawn(move || {
            start.wait();
            db.query("CREATE MATERIALIZED VIEW IF NOT EXISTS agg TO agg_t POPULATE AS SELECT k,countState() AS c FROM events GROUP BY k")
        }));
    }
    // Every retry succeeds, and only the creator reports the three backfilled rows.
    let mut total = 0;
    for job in joins {
        total += job.join().unwrap()?.rows[0][2].as_u64().unwrap();
    }
    assert_eq!(total, 3);
    db.query("INSERT INTO events VALUES (3)")?;
    assert_eq!(
        db.query("SELECT countMerge(c) FROM agg_t")?.rows[0][0].as_u64(),
        Some(4)
    );
    Ok(())
}

#[test]
fn competing_custom_migrations_report_only_the_winning_scope() -> Result {
    let f = Fixture::new();
    let db = Arc::new(f.open());
    setup(&db)?;
    let start = Arc::new(Barrier::new(2));
    let jobs: Vec<_> = ["first_writer", "second_writer"]
        .into_iter()
        .map(|role| {
            let db = Arc::clone(&db);
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                (role, db.query_as_role(CREATE, Some(role)))
            })
        })
        .collect();
    let outcomes: Vec<_> = jobs.into_iter().map(|job| job.join().unwrap()).collect();
    let owner = db
        .custom_tables()
        .describe_table("eval_runs")?
        .owner_role
        .unwrap();
    for (role, result) in outcomes {
        if owner == role {
            result?;
        } else {
            assert!(matches!(result, Err(DbError::PermissionDenied(_))));
        }
    }
    Ok(())
}

#[test]
fn local_companion_conversion_surfaces_the_table_conflict() -> Result {
    use trajectdb::storage::bulk_convert::{BulkConvertConfig, CompanionTableInput, bulk_convert};
    use trajectdb::streaming::pg_cdc::{LocalTrajectDbSink, PgCdcSink};

    let f = Fixture::new();
    let ddl = |name: &str| {
        format!("CREATE TABLE IF NOT EXISTS {name} (id String) ENGINE = MergeTree ORDER BY id")
    };
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(f.0.join("shard_0")))?);
        db.query("CREATE DATABASE reports")?;
        db.query(&ddl("reports.trajectory_items"))?;
        db.query("CREATE ROLE writer WRITE")?;
        db.query_as_role(&ddl("tracer_trace"), Some("writer"))?;
        let sink = LocalTrajectDbSink::new(Arc::clone(&db));
        sink.execute_ddl(&ddl("traces"))?;
        sink.execute_ddl(&ddl("traces"))?;
        assert!(matches!(
            sink.execute_ddl(&ddl("trajectory_items")),
            Err(DbError::InvalidArgument(_))
        ));
        assert!(matches!(
            sink.execute_ddl(&ddl("tracer_trace")),
            Err(DbError::PermissionDenied(_))
        ));
    }
    let path = f.0.join("companions.jsonl");
    let convert = |table: &str| {
        bulk_convert(&BulkConvertConfig {
            companion_files: vec![CompanionTableInput {
                table: table.into(),
                path: path.clone(),
            }],
            num_shards: 2,
            parse_batch_lines: 1,
            out_dir: Some(f.0.clone()),
            ..BulkConvertConfig::default()
        })
    };
    fs::write(&path, b"")?;
    convert("traces")?;
    // Force multiple sends to the worker so the original catalog error is
    // returned even if a subsequent batch finds the channel closed.
    fs::write(&path, "{}\n".repeat(8))?;
    let err = convert("trajectory_items").expect_err("database conflict");
    assert!(
        matches!(&err, DbError::InvalidArgument(msg) if msg.contains("another database")),
        "{err}"
    );
    let err = convert("tracer_trace").expect_err("owner conflict");
    assert!(
        matches!(&err, DbError::PermissionDenied(msg) if msg.contains("tracer_trace")),
        "{err}"
    );
    Ok(())
}

#[test]
fn concurrent_dictionary_retry_preserves_first_definition() -> Result {
    let f = Fixture::new();
    let db = Arc::new(f.open());
    let start = Arc::new(Barrier::new(6));
    let jobs: Vec<_> = (0..6)
        .map(|idx| {
            let db = Arc::clone(&db);
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                db.query(&format!(
                    "CREATE DICTIONARY IF NOT EXISTS labels (id UInt64, label_{idx} String) PRIMARY KEY id LAYOUT(HASHED())"
                ))
            })
        })
        .collect();
    for job in jobs {
        job.join().unwrap()?;
    }
    let winner = db.dictionaries().get_dictionary("labels")?.unwrap();
    db.query(
        "CREATE DICTIONARY IF NOT EXISTS labels (id UInt64, changed String) PRIMARY KEY id LAYOUT(HASHED())",
    )?;
    assert_eq!(db.dictionaries().get_dictionary("labels")?, Some(winner));
    Ok(())
}
