use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::materialized_views::{
    MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey,
    MvSourceTable,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex()));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u64, ver: i64, cost: f64, model: &str) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String("proj-1".into()));
    attrs.insert("_version".into(), JsonValue::Int(ver));
    let mut tb = [0u8; 16];
    tb[0..8].copy_from_slice(&(idx + 1).to_be_bytes());
    tb[8..16].copy_from_slice(&0x53u64.to_be_bytes());
    let mut sb = [0u8; 8];
    sb.copy_from_slice(&(idx + 1).to_be_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: "llm".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: model.into(),
        start_ns: 1_760_000_000_000_000_000 + idx * 1_000,
        end_ns: 1_760_000_000_000_000_500 + idx * 1_000,
        cost_usd: cost,
        attributes: attrs,
        ..Default::default()
    }
}

/// Assert that a direct MV read was refused because the MV state is corrupt or incomplete,
/// not for an unrelated reason.
fn assert_refused<T>(res: trajectdb::Result<T>, what: &str) {
    match res {
        Ok(_) => panic!("{what}: the read must be refused"),
        Err(err) => assert!(
            err.to_string().contains("corrupted or incomplete state"),
            "{what}: refused for the wrong reason: {err}"
        ),
    }
}

#[test]
fn tra53_direct_reads_refused_when_invalidated_and_restored_by_replace_populate() {
    let dir = TempDirGuard::new("tdb_tra53_direct_read");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query(
        "CREATE MATERIALIZED VIEW mv_cost TO mv_cost_t \
         AS SELECT model, countState() AS c, sumState(cost_usd) AS s \
         FROM spans GROUP BY model",
    )
    .expect("create mv");

    db.ingest_spans(vec![
        make_span(1, 1, 1.5, "gpt-4o"),
        make_span(2, 1, 2.5, "gpt-4o"),
    ])
    .expect("ingest spans");

    // Healthy direct read succeeds on both MV name and TO target table.
    let qr_mv = db
        .query("SELECT model, countMerge(c), sumMerge(s) FROM mv_cost GROUP BY model")
        .expect("healthy mv read");
    assert_eq!(qr_mv.rows.len(), 1);
    assert_eq!(qr_mv.rows[0][1], JsonValue::Int(2));

    let qr_t = db
        .query("SELECT model, countMerge(c), sumMerge(s) FROM mv_cost_t GROUP BY model")
        .expect("healthy target read");
    assert_eq!(qr_t.rows.len(), 1);
    assert_eq!(qr_t.rows[0][1], JsonValue::Int(2));

    // Explicit DELETE FROM spans rebuilds span MVs from surviving spans (TRA-208),
    // disabling transparent rewrite (`coverage_valid = false`) while keeping direct reads
    // serving exact surviving totals with zero deleted rows.
    db.query("DELETE FROM spans WHERE cost_usd < 2.0")
        .expect("delete span");
    assert!(!db.mv_catalog().is_span_coverage_valid());
    let qr_after_del = db
        .query("SELECT model, countMerge(c), sumMerge(s) FROM mv_cost_t GROUP BY model")
        .expect("read after delete rebuild");
    assert_eq!(qr_after_del.rows.len(), 1);
    assert_eq!(qr_after_del.rows[0][1], JsonValue::Int(1));
    assert_eq!(qr_after_del.rows[0][2], JsonValue::Float(2.5));

    // Damage the MV state for real instead of flipping the flag: corrupt the plaintext seen
    // SST that the DELETE rebuild spilled, then update the span it tracks. The update must
    // read the damaged block, so ingest quarantines the MV rather than count it twice. Direct
    // reads via query_mv_rows, the MV name and the TO target table MUST all be refused.
    db.mv_catalog().flush().expect("checkpoint mv state");
    let mut corrupted = 0;
    for entry in fs::read_dir(dir.0.join("mv_states"))
        .expect("read mv_states")
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("mv_cost.seen.") && name.ends_with(".sst") {
            let mut bytes = fs::read(entry.path()).expect("read seen sst");
            assert!(bytes.len() > 40);
            // First key byte of block 0: after the 16-byte header, the entry count and the
            // key length. The block CRC covers it.
            bytes[24] ^= 0xFF;
            fs::write(entry.path(), &bytes).expect("write corrupt seen sst");
            corrupted += 1;
        }
    }
    assert!(corrupted > 0, "the DELETE rebuild must have spilled a seen SST for mv_cost");
    db.ingest_spans(vec![make_span(2, 2, 2.5, "gpt-4o")])
        .expect("a damaged seen SST must quarantine the MV, not fail the ingest");
    assert!(!db.mv_catalog().is_span_coverage_valid());
    assert_refused(
        db.mv_catalog().query_mv_rows("mv_cost"),
        "query_mv_rows on the quarantined MV",
    );
    assert_refused(
        db.query("SELECT model, countMerge(c) FROM mv_cost GROUP BY model"),
        "SQL SELECT on the quarantined MV",
    );
    assert_refused(
        db.query("SELECT model, countMerge(c) FROM mv_cost_t GROUP BY model"),
        "SQL SELECT on the quarantined MV target table",
    );

    // Rebuilding via CREATE OR REPLACE ... POPULATE restores valid coverage and exact counts.
    db.query(
        "CREATE OR REPLACE MATERIALIZED VIEW mv_cost TO mv_cost_t POPULATE \
         AS SELECT model, countState() AS c, sumState(cost_usd) AS s \
         FROM spans GROUP BY model",
    )
    .expect("rebuild mv");
    assert!(db.mv_catalog().is_span_coverage_valid());

    let qr_after = db
        .query("SELECT model, countMerge(c), sumMerge(s) FROM mv_cost_t GROUP BY model")
        .expect("read after rebuild");
    assert_eq!(qr_after.rows.len(), 1);
    assert_eq!(qr_after.rows[0][1], JsonValue::Int(1));
}

#[test]
fn tra53_quarantine_on_open_persists_across_two_reopens_with_unflushed_wal() {
    let dir = TempDirGuard::new("tdb_tra53_reopen_twice");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(
            "CREATE MATERIALIZED VIEW mv_spill TO mv_spill_t \
             AS SELECT model, countState() AS c FROM spans GROUP BY model",
        )
        .expect("create mv");

        // Ingest spans and flush so `.seen.<seq>.sst` is materialized on disk.
        let spans: Vec<Span> = (0..256u64)
            .map(|i| make_span(i, 1, 1.0, "gpt-4o"))
            .collect();
        db.ingest_spans(spans).expect("ingest spill batch");
        db.mv_catalog().flush().expect("flush mv to materialize seen sst");
        // Ingest 2 more small unflushed WAL batches on top of the spilled SST.
        db.ingest_spans(vec![make_span(100_000, 1, 1.0, "gpt-4o")])
            .expect("unflushed batch 1");
        db.ingest_spans(vec![make_span(100_001, 1, 1.0, "gpt-4o")])
            .expect("unflushed batch 2");
    }

    // Delete the spilled `.seen.*.sst` file while `.wal` still has valid frames.
    let states_dir = dir.0.join("mv_states");
    let mut deleted_sst = false;
    for entry in fs::read_dir(&states_dir).expect("read mv_states").flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("mv_spill.seen.") && name.ends_with(".sst") {
            fs::remove_file(entry.path()).expect("delete seen sst");
            deleted_sst = true;
        }
    }
    assert!(deleted_sst, "expected spilled .seen.*.sst file to exist");

    // Reopen #1: MUST quarantine `.bin` + `.wal`, keep coverage_valid=false, and refuse direct SELECT.
    {
        let db1 = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 1");
        assert!(
            !db1.mv_catalog().is_span_coverage_valid(),
            "reopen 1 must have coverage_valid=false even with unflushed WAL frames"
        );
        assert_refused(
            db1.query("SELECT model, countMerge(c) FROM mv_spill GROUP BY model"),
            "reopen 1: direct SELECT on the quarantined MV",
        );
    }

    // Reopen #2: MUST STILL have coverage_valid=false and refuse direct SELECT!
    {
        let db2 = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 2");
        assert!(
            !db2.mv_catalog().is_span_coverage_valid(),
            "reopen 2 must STILL have coverage_valid=false (durable invalidation)"
        );
        assert_refused(
            db2.query("SELECT model, countMerge(c) FROM mv_spill_t GROUP BY model"),
            "reopen 2: direct SELECT on the quarantined MV target table",
        );
    }
}

#[test]
fn tra53_corrupt_sst_during_ingest_refuses_reads_instead_of_double_counting() {
    let dir = TempDirGuard::new("tdb_tra53_ingest_quarantine");
    let mv_name = "mv_iq";
    let def = MaterializedViewDef::new(
        mv_name,
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::Column("model".into())],
        None,
        vec![MvAggregateSpec {
            alias: "c".into(),
            func: MvAggregateFunc::Count,
            expr: String::new(),
            condition: None,
        }],
    );

    let cat = MaterializedViewCatalog::open(&dir.0).expect("open cat");
    cat.create_mv(def, false).expect("create mv");
    let batch: Vec<Span> = (0..128u64).map(|i| make_span(i, 1, 1.0, "gpt-4o")).collect();
    cat.on_spans_ingested(&batch).expect("ingest");
    cat.flush().expect("flush to sst");

    // Corrupt a data block byte inside the plaintext `.seen.*.sst`.
    let states_dir = dir.0.join("mv_states");
    let mut sst_path = None;
    for entry in fs::read_dir(&states_dir).expect("read mv_states").flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("mv_iq.seen.") && name.ends_with(".sst") {
            sst_path = Some(entry.path());
        }
    }
    let sst_path = sst_path.expect("sst must exist");
    let mut bytes = fs::read(&sst_path).expect("read sst");
    assert!(bytes.len() > 40);
    bytes[24] ^= 0xFF;
    fs::write(&sst_path, &bytes).expect("write corrupt sst");

    // Re-ingest key 0 at v2 -> triggers plaintext block corruption quarantine.
    let v2 = vec![make_span(0, 2, 1.0, "gpt-4o")];
    cat.on_spans_ingested(&v2).expect("quarantine cleanly");
    assert!(!cat.is_span_coverage_valid());
    assert_refused(
        cat.query_mv_rows(mv_name),
        "direct read after ingest quarantine (instead of double-counted rows)",
    );

    // Reopen must keep it refused!
    drop(cat);
    let cat2 = MaterializedViewCatalog::open(&dir.0).expect("reopen cat");
    assert!(!cat2.is_span_coverage_valid());
    assert_refused(
        cat2.query_mv_rows(mv_name),
        "direct read after reopening the quarantined catalog",
    );
}

#[test]
fn tra53_backup_vs_delete_no_deadlock() {
    let dir = TempDirGuard::new("tdb_tra53_backup_delete_lock");
    let bk_root = TempDirGuard::new("tdb_tra53_backup_out");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir.0)).expect("open db"));

    db.query(
        "CREATE MATERIALIZED VIEW mv_lock \
         AS SELECT model, countState() AS c FROM spans GROUP BY model",
    )
    .expect("create mv");
    let spans: Vec<Span> = (0..500u64).map(|i| make_span(i, 1, 1.0, "gpt-4o")).collect();
    db.ingest_spans(spans).expect("ingest");

    let stop = Arc::new(AtomicBool::new(false));
    let db_del = Arc::clone(&db);
    let stop_del = Arc::clone(&stop);
    let t_del = std::thread::spawn(move || {
        for i in 0..20u64 {
            if stop_del.load(Ordering::Relaxed) {
                break;
            }
            let del = db_del
                .query(&format!(
                    "DELETE FROM spans WHERE start_ns = {}",
                    1_760_000_000_000_000_000u64 + i * 1_000
                ))
                .expect("DELETE must succeed while backups run");
            assert_eq!(
                del.rows[0][1],
                JsonValue::Int(1),
                "DELETE {i} must remove exactly one span"
            );
            db_del
                .ingest_spans(vec![make_span(10_000 + i, 1, 1.0, "gpt-4o")])
                .expect("ingest must succeed while backups run");
        }
    });

    let (tx, rx) = std::sync::mpsc::channel();
    let db_bk = Arc::clone(&db);
    let bk_dir = bk_root.0.clone();
    let t_bk = std::thread::spawn(move || {
        for i in 0..10u64 {
            let out = bk_dir.join(format!("bk_{i}"));
            db_bk.backup_to(&out).expect("backup_to must not deadlock");
        }
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(60))
        .expect("backup_to vs DELETE deadlocked past 60s watchdog");
    t_bk.join().expect("backup thread joined cleanly");
    stop.store(true, Ordering::Relaxed);
    t_del.join().expect("delete thread joined cleanly");
}

#[test]
fn tra53_mv_continues_updating_after_delete_without_freezing() {
    let dir = TempDirGuard::new("tdb_tra53_delete_then_ingest");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query(
        "CREATE MATERIALIZED VIEW mv_after_del \
         AS SELECT model, countState() AS c FROM spans GROUP BY model",
    )
    .expect("create mv");
    let b1: Vec<Span> = (0..10u64).map(|i| make_span(i, 1, 1.0, "gpt-4o")).collect();
    db.ingest_spans(b1).expect("ingest 10");
    db.query(&format!(
        "DELETE FROM spans WHERE start_ns = {}",
        1_760_000_000_000_000_000u64
    ))
    .expect("delete 1 span");
    let b2: Vec<Span> = (100..110u64).map(|i| make_span(i, 1, 1.0, "gpt-4o")).collect();
    db.ingest_spans(b2).expect("ingest 10 more");
    let base_cnt = db.query("SELECT count() FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    let mv_cnt = db
        .query("SELECT countMerge(c) FROM mv_after_del")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(base_cnt, 19);
    assert_eq!(mv_cnt, base_cnt, "MV must not freeze after DELETE");
}
