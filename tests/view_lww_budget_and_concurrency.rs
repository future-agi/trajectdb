use trajectdb::{DbConfig, TrajectDb, codec::json};
use super::view_lww::{Fixture, Result, span};

const CREATE: &str = "CREATE MATERIALIZED VIEW IF NOT EXISTS m TO m_t POPULATE AS SELECT model,countState() AS c FROM spans GROUP BY model";
const REPLACE: &str = "CREATE OR REPLACE MATERIALIZED VIEW m TO m_t POPULATE AS SELECT model,countState() AS c FROM spans GROUP BY model";

#[test]
fn atomic_budget_failure_and_retry() -> Result {
    let f = Fixture::new();
    {
        let db = f.open(false, "")?;
        db.ingest_spans((1..150).map(|id| span(id, 1, 1., false)).collect())?;
        db.flush()?;
    }
    let small = || {
        let mut cfg = DbConfig::new(f.path.join("local"));
        // Tighten below a single span batch after #454 eighth-of-limit POPULATE streaming.
        cfg.max_query_memory_bytes = 256;
        TrajectDb::open(cfg)
    };
    {
        let db = small()?;
        let result = db.query(CREATE);
        assert!(
            result
                .as_ref()
                .is_err_and(|e| e.to_string().contains("budget")),
            "{result:?}"
        );
        assert!(db.mv_catalog().get_mv("m")?.is_none());
        let dir = f.path.join("local/mv_states");
        assert!(
            !std::fs::read_dir(dir)?
                .flatten()
                .any(|f| f.file_name().to_string_lossy().starts_with("m."))
        );
    }
    {
        let db = f.open(false, "")?;
        db.query(CREATE)?;
        assert_eq!(
            db.query("SELECT countMerge(c) FROM m_t")?.rows[0][0].as_u64(),
            Some(149)
        );
    }
    {
        let db = small()?;
        let result = db.query(REPLACE);
        assert!(
            result
                .as_ref()
                .is_err_and(|e| e.to_string().contains("budget")),
            "{result:?}"
        );
        assert_eq!(
            db.mv_catalog().query_mv_rows("m")?[0].values["c"].as_u64(),
            Some(149)
        );
    }
    Ok(())
}
#[test]
fn exactly_once_on_idle_sources() -> Result {
    let f = Fixture::new();
    let db = f.open(false, "")?;
    db.ingest_spans(vec![span(1, 1, 1., false)])?;
    db.query("CREATE TABLE events (id Int64, kind String) ENGINE=MergeTree ORDER BY id")?;
    db.query("INSERT INTO events VALUES (1,'a')")?;
    let item = json::parse(
        r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"a","name":"grade","version_ns":1,"value":1}"#,
    )?;
    db.ingest_score_json_as_role(&[item], None)?;
    for ddl in [
        CREATE,
        "CREATE MATERIALIZED VIEW e TO e_t POPULATE AS SELECT kind,countState() AS c FROM events GROUP BY kind",
        "CREATE MATERIALIZED VIEW sc TO sc_t POPULATE AS SELECT name,countState() AS c FROM scores GROUP BY name",
    ] {
        db.query(ddl)?;
    }
    db.ingest_spans(vec![span(1, 1, 1., false)])?;
    let check = |db: &TrajectDb| -> Result {
        for (view, source) in [("m_t", "spans"), ("e_t", "events"), ("sc_t", "scores")] {
            let count = db.query(&format!("SELECT countMerge(c) FROM {view}"))?.rows[0][0].as_u64();
            assert_eq!(count, Some(1), "{view}");
            assert_eq!(
                count,
                db.query(&format!("SELECT count() FROM {source}"))?.rows[0][0].as_u64()
            );
        }
        Ok(())
    };
    check(&db)?;
    db.flush()?;
    drop(db);
    check(&f.open(false, "")?)
}

#[test]
fn decoded_history_exceeds_budget_on_local_and_stateless_sources() -> Result {
    use std::sync::atomic::Ordering;
    use trajectdb::query::{
        executor::{QueryExecutionContext, execute_statement_with_ctx},
        parser::parse_query,
    };
    for remote in [false, true] {
        let f = Fixture::new();
        let db = f.open(remote, "node")?;
        let count = 192;
        for start in (0..count).step_by(16) {
            let rows = (start + 1..=start + 16)
                .map(|id| {
                    let mut s = span(id, 1, 1., false);
                    s.output_text = "x".repeat(128 * 1024);
                    s
                })
                .collect();
            db.ingest_spans(rows)?;
            db.flush()?;
        }
        let ctx = QueryExecutionContext::new(None, 16 * 1024 * 1024, None);
        let result = execute_statement_with_ctx(&db, parse_query(CREATE)?, None, "view_lww_budget_and_concurrency", &ctx);
        match result {
            Ok(_) => {
                assert_eq!(ctx.used_bytes.load(Ordering::Relaxed), 0);
                assert_eq!(
                    db.mv_catalog().query_mv_rows("m")?[0].values["c"].as_u64(),
                    Some(count as u64)
                );
                println!("stateless={remote} 24 MiB history completed under 16 MiB");
            }
            Err(e) => {
                assert!(e.to_string().contains("budget"), "{e}");
                assert!(db.mv_catalog().get_mv("m")?.is_none());
                assert!(ctx.used_bytes.load(Ordering::Relaxed) <= ctx.max_memory_bytes);
                println!("stateless={remote} declined cleanly: {e}");
            }
        }
    }
    Ok(())
}

/// Concurrent score batch writers using durable WAL sync must not starve SQL reads or
/// `CREATE MATERIALIZED VIEW ... POPULATE` over `scores`, and the published view must count
/// every seeded and concurrent score exactly once.
#[test]
fn populate_over_scores_completes_under_concurrent_score_writers() -> Result {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    let f = Fixture::new();
    let mut cfg = DbConfig::new(f.path.join("local"));
    cfg.wal_sync_mode = trajectdb::SyncMode::Always;
    cfg.max_query_ms = Some(15_000);
    let db = Arc::new(TrajectDb::open(cfg)?);

    let seed_count = 200usize;
    let seed_items: Vec<trajectdb::codec::json::JsonValue> = (0..seed_count)
        .map(|i| {
            json::parse(&format!(
                r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"seed-{i}","name":"grade","version_ns":1,"value":1}}"#
            ))
            .unwrap()
        })
        .collect();
    db.ingest_score_json_as_role(&seed_items, None)?;

    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicUsize::new(0));
    let total_written = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    let writers = 4usize;
    let batch_size = 50usize;

    for w in 0..writers {
        let db = db.clone();
        let stop = stop.clone();
        let started = started.clone();
        let total_written = total_written.clone();
        handles.push(std::thread::spawn(move || -> std::result::Result<(), String> {
            let mut seq = 0usize;
            started.fetch_add(1, Ordering::Release);
            while !stop.load(Ordering::Acquire) {
                let batch: Vec<trajectdb::codec::json::JsonValue> = (0..batch_size)
                    .map(|j| {
                        let id = seq * batch_size + j;
                        json::parse(&format!(
                            r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","score_id":"w{w}-{id}","name":"grade","version_ns":1,"value":1}}"#
                        ))
                        .unwrap()
                    })
                    .collect();
                let n = db
                    .ingest_score_json_as_role(&batch, None)
                    .map_err(|e| e.to_string())?;
                total_written.fetch_add(n, Ordering::Relaxed);
                seq += 1;
            }
            Ok(())
        }));
    }

    // Wait until all 4 writer threads are actively streaming score batches.
    let spin_deadline = Instant::now() + Duration::from_secs(5);
    while (started.load(Ordering::Acquire) < writers || total_written.load(Ordering::Relaxed) == 0)
        && Instant::now() < spin_deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }

    // 1. Plain SQL read must complete promptly under active score ingest (no RwLock starvation).
    let select_t0 = Instant::now();
    let ping = db.query("SELECT 1")?;
    assert_eq!(ping.rows[0][0].as_u64(), Some(1));
    assert!(
        select_t0.elapsed() < Duration::from_secs(5),
        "SELECT 1 stalled for {:?} under concurrent score writers",
        select_t0.elapsed()
    );

    // 2. CREATE MATERIALIZED VIEW ... POPULATE over `scores` must terminate cleanly in bounded time.
    let pop_t0 = Instant::now();
    db.query(
        "CREATE MATERIALIZED VIEW mv_scores_conc TO mv_scores_conc_t POPULATE AS SELECT name, countState() AS c FROM scores GROUP BY name",
    )?;
    assert!(
        pop_t0.elapsed() < Duration::from_secs(10),
        "scores POPULATE took {:?} under concurrent score writers",
        pop_t0.elapsed()
    );

    // Let writers commit a few post-publish batches too, then stop cleanly.
    std::thread::sleep(Duration::from_millis(50));
    stop.store(true, Ordering::Release);
    for h in handles {
        h.join()
            .expect("score writer thread panicked")
            .map_err(std::io::Error::other)?;
    }

    let concurrent_acked = total_written.load(Ordering::Relaxed);
    assert!(concurrent_acked > 0, "expected concurrent score writes");
    let expected = (seed_count + concurrent_acked) as u64;
    let mv_count = db
        .query("SELECT countMerge(c) FROM mv_scores_conc_t")?
        .rows[0][0]
        .as_u64();
    let src_count = db.query("SELECT count() FROM scores")?.rows[0][0].as_u64();
    assert_eq!(src_count, Some(expected), "scores table count mismatch");
    assert_eq!(
        mv_count,
        Some(expected),
        "materialized view count must match scores exactly under concurrent writers"
    );
    Ok(())
}
