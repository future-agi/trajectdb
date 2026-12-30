use std::fs;
use std::path::PathBuf;

use trajectdb::codec::{json, varint};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::wal::{SyncMode, WalRecordType, WriteAheadLog};

const SC_MV_DDL: &str = "CREATE MATERIALIZED VIEW sc_mv ENGINE = AggregatingMergeTree() ORDER BY name \
                         AS SELECT name, countState() AS c, sumState(value_num) AS s FROM scores GROUP BY name";

fn post_score(db: &TrajectDb, raw: &str) {
    let v = json::parse(raw).expect("parse score json");
    db.ingest_score_json_as_role(&[v], None)
        .expect("ingest score");
}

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

fn query_sc_mv(db: &TrajectDb) -> (i64, f64) {
    let qr = db
        .query("SELECT name, countMerge(c), sumMerge(s) FROM sc_mv WHERE name = 'correctness' GROUP BY name")
        .expect("query sc_mv");
    assert_eq!(qr.rows.len(), 1, "expected 1 row in sc_mv, got {:?}", qr.rows);
    (
        qr.rows[0][1].as_i64().unwrap(),
        qr.rows[0][2].as_f64().unwrap(),
    )
}

fn query_base_scores(db: &TrajectDb) -> (i64, f64) {
    let qr = db
        .query("SELECT count(), sum(value_num) FROM scores WHERE name = 'correctness'")
        .expect("query base scores");
    assert_eq!(qr.rows.len(), 1);
    (
        qr.rows[0][0].as_i64().unwrap(),
        qr.rows[0][1].as_f64().unwrap(),
    )
}

/// Path of a file of view `view` below `mv_states`.
fn mv_file(dir: &TempDirGuard, view: &str, ext: &str) -> PathBuf {
    dir.0.join("mv_states").join(format!("{view}.{ext}"))
}

/// Offsets of the frames in a view log: an 8-byte file header, then per frame a sequence (8),
/// a payload length (4), a checksum (4) and the payload.
fn mv_wal_frames(raw: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut at = 8;
    while at + 16 <= raw.len() {
        offsets.push(at);
        at += 16 + u32::from_le_bytes(raw[at + 8..at + 12].try_into().unwrap()) as usize;
    }
    assert_eq!(at, raw.len(), "the log must end with a whole frame");
    offsets
}

/// Flip a payload byte of the frame with number `frame` and leave later frames intact.
fn damage_mv_wal_frame(dir: &TempDirGuard, view: &str, frame: usize) {
    let path = mv_file(dir, view, "wal");
    let mut raw = fs::read(&path).expect("read view log");
    let frames = mv_wal_frames(&raw);
    assert!(frame + 1 < frames.len(), "{view}: {} frames", frames.len());
    raw[frames[frame] + 16] ^= 0xFF;
    fs::write(&path, &raw).expect("write damaged view log");
}

/// Flip a payload byte of the state file, so that its checksum fails.
fn damage_mv_checkpoint(dir: &TempDirGuard, view: &str) {
    let path = mv_file(dir, view, "bin");
    let mut raw = fs::read(&path).expect("read view state");
    let at = raw.len() / 2;
    raw[at] ^= 0xFF;
    fs::write(&path, &raw).expect("write damaged view state");
}

fn quarantined_files(dir: &TempDirGuard, view: &str, ext: &str) -> usize {
    fs::read_dir(dir.0.join("mv_states"))
        .unwrap()
        .filter(|e| {
            let name = e.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with(&format!("{view}.{ext}.corrupt."))
        })
        .count()
}

fn assert_refuses_reads(db: &TrajectDb, sql: &str, phase: &str) {
    let err = db.query(sql).map(|r| r.rows).expect_err(phase).to_string();
    assert!(err.contains("corrupted or incomplete state"), "{phase}: {err}");
}

fn text(s: &str) -> json::JsonValue {
    json::JsonValue::String(s.into())
}

const EVENTS_MV: &str = "MATERIALIZED VIEW mv_events ENGINE = AggregatingMergeTree() ORDER BY k";
const EVENTS_SELECT: &str = "AS SELECT k, count() AS cnt, sum(v) AS total FROM events GROUP BY k";
const READ_EVENTS_MV: &str = "SELECT k, cnt, total FROM mv_events ORDER BY k";

fn events_row(k: &str, cnt: i64, total: f64) -> Vec<json::JsonValue> {
    vec![text(k), json::JsonValue::Int(cnt), json::JsonValue::Float(total)]
}

/// A table with a view whose state file holds the first insert and whose log holds one frame
/// for each of the three later ones.
fn events_with_logged_inserts(dir: &TempDirGuard) -> TrajectDb {
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE events (k String, v Int64) ENGINE = MergeTree ORDER BY k").unwrap();
    db.query(&format!("CREATE {EVENTS_MV} {EVENTS_SELECT}")).unwrap();
    db.query("INSERT INTO events VALUES ('a', 10), ('b', 1)").unwrap();
    db.flush().unwrap();
    for row in ["('a', 20)", "('b', 7)", "('c', 3)"] {
        db.query(&format!("INSERT INTO events VALUES {row}")).unwrap();
    }
    db
}

fn ingest_span_batches(dir: &TempDirGuard, key_ring: Option<KeyRing>) {
    let mut cfg = DbConfig::new(&dir.0);
    // Reach the background flush that moves the replay position of the views, and stay below
    // the number of batches after which a view writes its state file.
    cfg.span_memtable_flush_rows = 10;
    cfg.key_ring = key_ring;
    let db = TrajectDb::open(cfg).unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW span_mv ENGINE = AggregatingMergeTree() ORDER BY model AS \
         SELECT model, count() AS cnt FROM spans GROUP BY model",
    )
    .unwrap();
    for batch in 0..5u8 {
        let spans = (0..3u8)
            .map(|n| Span {
                trace_id: TraceId([batch * 10 + n + 1; 16]),
                span_id: SpanId([batch * 10 + n + 1; 8]),
                name: "s".into(),
                model: "m1".into(),
                start_ns: 1_765_700_000_000_000_000 + u64::from(batch * 10 + n),
                end_ns: 1_765_700_000_000_000_500 + u64::from(batch * 10 + n),
                ..Default::default()
            })
            .collect();
        db.ingest_spans(spans).unwrap();
    }
    let position = dir.0.join("mv_watermark.lsn");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline
        && fs::read_to_string(&position)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
            < 10
    {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

const READ_SPAN_MV: &str = "SELECT model, cnt FROM span_mv";

#[test]
fn mv_wal_midfile_payload_corruption_marks_view_incomplete_instead_of_silent_truncation() {
    let dir = TempDirGuard::new("tdb_mv_wal_midfile");
    ingest_span_batches(&dir, None);
    damage_mv_wal_frame(&dir, "span_mv", 1);
    for open in ["first open", "second open"] {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert_eq!(
            db.query("SELECT count() FROM spans").unwrap().rows,
            vec![vec![json::JsonValue::Int(15)]],
            "{open}"
        );
        assert_refuses_reads(&db, READ_SPAN_MV, open);
        assert_eq!(quarantined_files(&dir, "span_mv", "wal"), 1, "{open}");
    }
}

#[test]
fn mv_wal_midfile_length_overrun_with_keyring_fails_closed() {
    let dir = TempDirGuard::new("tdb_mv_wal_overrun");
    let key_ring = KeyRing::new(1, [0x5A; 32]);
    ingest_span_batches(&dir, Some(key_ring.clone()));
    let path = mv_file(&dir, "span_mv", "wal");
    let mut raw = fs::read(&path).unwrap();
    let second = mv_wal_frames(&raw)[1];
    raw[second + 8..second + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    fs::write(&path, &raw).unwrap();
    let mut cfg = DbConfig::new(&dir.0);
    cfg.key_ring = Some(key_ring);
    assert!(TrajectDb::open(cfg).is_err(), "a damaged log with a master key must stop the open");
    assert_eq!(fs::read(&path).unwrap(), raw, "the damaged log must stay as it was");
}

#[test]
fn mv_wal_genuine_torn_tail_still_recovers_positive_control() {
    let dir = TempDirGuard::new("tdb_mv_wal_torn");
    ingest_span_batches(&dir, None);
    let path = mv_file(&dir, "span_mv", "wal");
    let intact = fs::read(&path).unwrap();
    // A partial header, a frame without its end, and a file that grew before its data came.
    let last = *mv_wal_frames(&intact).last().unwrap();
    for tail in [&[1, 2, 3, 4, 5][..], &intact[last..intact.len() - 3], &[0; 4096]] {
        fs::write(&path, [&intact[..], tail].concat()).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert_eq!(
            db.query(READ_SPAN_MV).unwrap().rows,
            vec![vec![text("m1"), json::JsonValue::Int(15)]],
            "tail of {} bytes",
            tail.len()
        );
        assert_eq!(quarantined_files(&dir, "span_mv", "wal"), 0);
    }
}

#[test]
fn scores_mv_corrupt_plaintext_checkpoint_marks_incomplete_and_refuses_reads() {
    let dir = TempDirGuard::new("tdb_mv_score_state");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query(SC_MV_DDL).unwrap();
        post_score(&db, &score_json("s1", 0.5, 1_000));
        post_score(&db, &score_json("s2", 1.0, 1_000));
        db.flush().unwrap();
        assert_eq!(query_sc_mv(&db), (2, 1.5));
    }
    damage_mv_checkpoint(&dir, "sc_mv");
    let read = "SELECT name, countMerge(c) FROM sc_mv GROUP BY name";
    for open in ["first open", "second open"] {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert_refuses_reads(&db, read, open);
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    // New scores do not lift the refusal, and neither does a restart after them.
    post_score(&db, &score_json("s3", 2.0, 1_000));
    assert_refuses_reads(&db, read, "after another score");
    let rebuild = SC_MV_DDL
        .replace("CREATE MATERIALIZED", "CREATE OR REPLACE MATERIALIZED")
        .replace("ORDER BY name", "ORDER BY name POPULATE");
    db.query(&rebuild).unwrap();
    assert_eq!(query_sc_mv(&db), (3, 3.5));
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_eq!(query_sc_mv(&db), (3, 3.5));
}

/// A rebuild from the table would leave out the updated row and count the row from before the
/// view, so the view refuses reads and is not rebuilt by itself.
#[test]
fn custom_table_mv_corrupt_checkpoint_refuses_reads_until_rebuilt() {
    let dir = TempDirGuard::new("tdb_mv_custom_state");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("CREATE TABLE events (k String, v Int64) ENGINE = MergeTree ORDER BY k").unwrap();
        db.query("INSERT INTO events VALUES ('before', 5)").unwrap();
        db.query(&format!("CREATE {EVENTS_MV} {EVENTS_SELECT}")).unwrap();
        db.query("INSERT INTO events VALUES ('a', 10), ('b', 7)").unwrap();
        db.query("ALTER TABLE events UPDATE v = 11 WHERE k = 'a'").unwrap();
        db.flush().unwrap();
        assert_eq!(
            db.query(READ_EVENTS_MV).unwrap().rows,
            vec![events_row("a", 1, 10.0), events_row("b", 1, 7.0)]
        );
    }
    damage_mv_checkpoint(&dir, "mv_events");
    for open in ["first open", "second open"] {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert_refuses_reads(&db, READ_EVENTS_MV, open);
        assert_eq!(quarantined_files(&dir, "mv_events", "bin"), 1, "{open}");
        db.query("INSERT INTO events VALUES ('c', 1)").unwrap();
        assert_refuses_reads(&db, READ_EVENTS_MV, open);
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query(&format!("CREATE OR REPLACE {EVENTS_MV} POPULATE {EVENTS_SELECT}")).unwrap();
    let rebuilt = vec![
        events_row("a", 1, 11.0),
        events_row("b", 1, 7.0),
        events_row("before", 1, 5.0),
        events_row("c", 2, 2.0),
    ];
    assert_eq!(db.query(READ_EVENTS_MV).unwrap().rows, rebuilt);
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert_eq!(db.query(READ_EVENTS_MV).unwrap().rows, rebuilt);
}

#[test]
fn custom_table_mv_damaged_wal_keeps_checkpoint_and_exact_totals() {
    for damaged in ["first frame", "second frame", "file header"] {
        let dir = TempDirGuard::new("tdb_mv_custom_wal");
        drop(events_with_logged_inserts(&dir));
        match damaged {
            "first frame" => damage_mv_wal_frame(&dir, "mv_events", 0),
            "second frame" => damage_mv_wal_frame(&dir, "mv_events", 1),
            _ => {
                let path = mv_file(&dir, "mv_events", "wal");
                let mut raw = fs::read(&path).unwrap();
                raw[0] ^= 0xFF;
                fs::write(&path, raw).unwrap();
            }
        }
        let exact = vec![events_row("a", 2, 30.0), events_row("b", 2, 8.0), events_row("c", 1, 3.0)];
        for open in 1..=2 {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            assert_eq!(db.query(READ_EVENTS_MV).unwrap().rows, exact, "{damaged}, open {open}");
            assert_eq!(quarantined_files(&dir, "mv_events", "wal"), 1);
        }
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query("INSERT INTO events VALUES ('c', 4)").unwrap();
        drop(db);
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        assert_eq!(
            db.query(READ_EVENTS_MV).unwrap().rows[2],
            events_row("c", 2, 7.0),
            "{damaged}, after another insert"
        );
    }
}

#[test]
fn custom_table_mv_damaged_wal_after_update_or_delete_refuses_reads() {
    for change in [
        "ALTER TABLE events UPDATE v = 100 WHERE k = 'b'",
        "ALTER TABLE events DELETE WHERE k = 'b'",
        "DELETE FROM events WHERE k = 'b'",
        "TRUNCATE TABLE events",
    ] {
        let dir = TempDirGuard::new("tdb_mv_custom_wal_changed");
        let db = events_with_logged_inserts(&dir);
        db.query(change).unwrap();
        drop(db);
        damage_mv_wal_frame(&dir, "mv_events", 0);
        for open in 1..=3 {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            assert_refuses_reads(&db, READ_EVENTS_MV, &format!("{change}, open {open}"));
            if open == 2 {
                // Later rows do not close the gap.
                db.query("INSERT INTO events VALUES ('d', 1)").unwrap();
            }
        }
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.query(&format!("CREATE OR REPLACE {EVENTS_MV} POPULATE {EVENTS_SELECT}")).unwrap();
        let base = db
            .query("SELECT k, count() AS cnt, sum(v) AS total FROM events GROUP BY k ORDER BY k")
            .unwrap()
            .rows;
        let view = db.query(READ_EVENTS_MV).unwrap().rows;
        assert_eq!(view.len(), base.len(), "{change}");
        for (v, b) in view.iter().zip(&base) {
            assert_eq!(v[0], b[0], "{change}");
            assert_eq!(v[1].as_i64(), b[1].as_i64(), "{change}");
            assert_eq!(v[2].as_f64(), b[2].as_f64(), "{change}");
        }
    }
}

#[test]
fn read_only_open_with_damaged_mv_wal_refuses_only_that_view() {
    let dir = TempDirGuard::new("tdb_mv_read_only");
    {
        let db = events_with_logged_inserts(&dir);
        db.query(SC_MV_DDL).unwrap();
        for (id, value) in [("s1", 0.5), ("s2", 1.0), ("s3", 2.0)] {
            post_score(&db, &score_json(id, value, 1_000));
        }
    }
    let read_only = || {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.read_only = true;
        TrajectDb::open(cfg)
    };
    let tables = |db: &TrajectDb| {
        ["scores", "events"].map(|t| db.query(&format!("SELECT count() FROM {t}")).unwrap().rows)
    };
    let healthy = {
        let db = read_only().unwrap();
        assert_eq!(query_sc_mv(&db), (3, 3.5));
        tables(&db)
    };
    damage_mv_wal_frame(&dir, "sc_mv", 1);
    let files = || -> Vec<(PathBuf, Vec<u8>)> {
        let mut files: Vec<_> = fs::read_dir(dir.0.join("mv_states"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .map(|p| (p.clone(), fs::read(p).unwrap()))
            .collect();
        files.sort();
        files
    };
    let before = files();
    let db = read_only().expect("a damaged frame must not stop a read-only open");
    assert_refuses_reads(&db, "SELECT name, countMerge(c) FROM sc_mv GROUP BY name", "read-only");
    assert_eq!(db.query(READ_EVENTS_MV).unwrap().rows.len(), 3);
    assert_eq!(tables(&db), healthy);
    drop(db);
    assert_eq!(files(), before, "a read-only open writes nothing");

    damage_mv_checkpoint(&dir, "sc_mv");
    assert!(read_only().is_err(), "a damaged state file still stops a read-only open");
}

#[test]
fn score_mv_retracts_regrades_retries_deletes_and_survives_restart() {
    let dir = TempDirGuard::new("tdb_tdb");
    let mv_ddl = "CREATE MATERIALIZED VIEW sc_mv ENGINE = AggregatingMergeTree() ORDER BY name \
                  AS SELECT name, countState() AS c, sumState(value_num) AS s FROM scores GROUP BY name";

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(mv_ddl).expect("create sc_mv");

        // 1. Re-grade s1: 0.2 -> 0.9.
        post_score(
            &db,
            r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.2}"#,
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
        post_score(
            &db,
            r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.9}"#,
        );
        let (mc, ms) = query_sc_mv(&db);
        assert_eq!(mc, 1, "regrade must not increment count");
        assert!((ms - 0.9).abs() < 1e-6, "regrade sum must be 0.9, got {ms}");

        // 2. Post s2=0.5, then delete s2 with is_deleted=true.
        post_score(
            &db,
            r#"{"score_id":"s2","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.5}"#,
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
        post_score(
            &db,
            r#"{"score_id":"s2","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","is_deleted":true}"#,
        );
        let (mc, ms) = query_sc_mv(&db);
        let (bc, bs) = query_base_scores(&db);
        assert_eq!(mc, bc);
        assert_eq!(mc, 1);
        assert!((ms - 0.9).abs() < 1e-6);
        assert!((bs - 0.9).abs() < 1e-6);

        // 3. Posting s1=0.9 again leaves view at 1, 0.9.
        post_score(
            &db,
            r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.9}"#,
        );
        let (mc, ms) = query_sc_mv(&db);
        assert_eq!(mc, 1);
        assert!((ms - 0.9).abs() < 1e-6);
    }

    // 4a. Reopen from WAL replay.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 1");
        let (mc, ms) = query_sc_mv(&db);
        assert_eq!(mc, 1);
        assert!((ms - 0.9).abs() < 1e-6);

        // Flush MV checkpoint + SST spill.
        db.mv_catalog().flush().expect("flush mv");
    }

    // 4b. Reopen after MV checkpoint.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 2");
        let (mc, ms) = query_sc_mv(&db);
        assert_eq!(mc, 1);
        assert!((ms - 0.9).abs() < 1e-6);
    }
}

#[test]
fn positive_control_three_distinct_scores_and_populate() {
    let dir = TempDirGuard::new("tdb_ctrl");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query(
        "CREATE MATERIALIZED VIEW sc_mv ENGINE = AggregatingMergeTree() ORDER BY name \
         AS SELECT name, countState() AS c, sumState(value_num) AS s FROM scores GROUP BY name",
    )
    .expect("create sc_mv");

    post_score(
        &db,
        r#"{"score_id":"a","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.2}"#,
    );
    post_score(
        &db,
        r#"{"score_id":"b","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.9}"#,
    );
    post_score(
        &db,
        r#"{"score_id":"c","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.5}"#,
    );

    let (mc, ms) = query_sc_mv(&db);
    let (bc, bs) = query_base_scores(&db);
    assert_eq!(mc, 3);
    assert_eq!(bc, 3);
    assert!((ms - 1.6).abs() < 1e-6);
    assert!((bs - 1.6).abs() < 1e-6);

    // POPULATE view must also track LWW state so a subsequent re-grade retracts cleanly.
    db.query(
        "CREATE MATERIALIZED VIEW sc_pop ENGINE = AggregatingMergeTree() ORDER BY name POPULATE \
         AS SELECT name, countState() AS c, sumState(value_num) AS s FROM scores GROUP BY name",
    )
    .expect("create sc_pop");
    std::thread::sleep(std::time::Duration::from_millis(2));
    post_score(
        &db,
        r#"{"score_id":"a","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":1.2}"#,
    );
    let qr_pop = db
        .query("SELECT name, countMerge(c), sumMerge(s) FROM sc_pop WHERE name = 'correctness' GROUP BY name")
        .expect("query sc_pop");
    assert_eq!(qr_pop.rows[0][1].as_i64().unwrap(), 3);
    assert!((qr_pop.rows[0][2].as_f64().unwrap() - 2.6).abs() < 1e-6);
}

#[test]
fn scoped_regrade_retracts_legacy_unscoped_score_from_mv() {
    let dir = TempDirGuard::new("tdb_legacy");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(
            "CREATE MATERIALIZED VIEW sc_mv ENGINE = AggregatingMergeTree() ORDER BY name \
             AS SELECT name, countState() AS c, sumState(value_num) AS s FROM scores GROUP BY name",
        )
        .expect("create sc_mv");

        // s1 first without a project, then re-graded with one.
        post_score(
            &db,
            r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.2}"#,
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
        post_score(
            &db,
            r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","project_id":"acme","value":0.9}"#,
        );
        let (bc, bs) = query_base_scores(&db);
        let (mc, ms) = query_sc_mv(&db);
        assert_eq!(bc, 1);
        assert!((bs - 0.9).abs() < 1e-6, "base sum must be 0.9, got {bs}");
        assert_eq!(mc, bc, "the legacy unscoped score must be retracted from the view");
        assert!((ms - 0.9).abs() < 1e-6, "view sum must be 0.9, got {ms}");
    }

    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    let (mc, ms) = query_sc_mv(&db);
    assert_eq!(mc, 1);
    assert!((ms - 0.9).abs() < 1e-6, "view sum after reopen must be 0.9, got {ms}");
}

fn assert_view_matches_base(db: &TrajectDb, phase: &str) {
    let (bc, bs) = query_base_scores(db);
    let (mc, ms) = query_sc_mv(db);
    assert_eq!(bc, 1, "{phase}: base count");
    assert!((bs - 0.9).abs() < 1e-6, "{phase}: base sum must be 0.9, got {bs}");
    assert_eq!(mc, bc, "{phase}: view count must equal scores count");
    assert!((ms - 0.9).abs() < 1e-6, "{phase}: view sum must be 0.9, got {ms}");
}

#[test]
fn delete_user_retracts_linked_scores_from_score_mv() {
    let dir = TempDirGuard::new("tdb_delete_user");
    let victim_trace = TraceId::new_random();
    let victim_span = SpanId::new_random();
    let other_trace = TraceId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(SC_MV_DDL).expect("create sc_mv");
        db.ingest_spans(vec![Span {
            trace_id: victim_trace,
            span_id: victim_span,
            user_id: "u1".into(),
            name: "n1".into(),
            start_ns: 1,
            end_ns: 2,
            ..Default::default()
        }])
        .expect("ingest u1 span");
        // Linked to u1's span: erased by DELETE USER.
        post_score(
            &db,
            &format!(
                r#"{{"score_id":"linked","trace_id":"{}","span_id":"{}","name":"correctness","value":0.4}}"#,
                victim_trace.to_hex(),
                victim_span.to_hex()
            ),
        );
        // Control on a trace with no u1 span: must survive.
        post_score(
            &db,
            &format!(
                r#"{{"score_id":"keep","trace_id":"{}","name":"correctness","value":0.9}}"#,
                other_trace.to_hex()
            ),
        );
        let (mc, ms) = query_sc_mv(&db);
        assert_eq!(mc, 2);
        assert!((ms - 1.3).abs() < 1e-6);

        db.delete_user_data("u1").expect("delete user");
        assert_view_matches_base(&db, "after DELETE USER");
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    assert_view_matches_base(&db, "after reopen");
    db.mv_catalog().flush().expect("flush mv");
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after checkpoint");
    assert_view_matches_base(&db, "after MV checkpoint");
}

#[test]
fn live_purge_trace_retracts_scores_from_score_mv() {
    let dir = TempDirGuard::new("tdb_purge_live");
    let victim_trace = TraceId::new_random();
    let other_trace = TraceId::new_random();
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query(SC_MV_DDL).expect("create sc_mv");
    post_score(
        &db,
        &format!(
            r#"{{"score_id":"victim","trace_id":"{}","name":"correctness","value":0.4}}"#,
            victim_trace.to_hex()
        ),
    );
    post_score(
        &db,
        &format!(
            r#"{{"score_id":"keep","trace_id":"{}","name":"correctness","value":0.9}}"#,
            other_trace.to_hex()
        ),
    );
    db.purge_trace(&victim_trace).expect("purge trace");
    assert_view_matches_base(&db, "after PURGE TRACE");
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    assert_view_matches_base(&db, "after reopen");
}

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

fn score_json(id: &str, value: f64, version_ns: u64) -> String {
    format!(
        r#"{{"score_id":"{id}","trace_id":"{TRACE}","name":"correctness","value":{value},"version_ns":{version_ns}}}"#
    )
}

fn score_key(raw: &str) -> String {
    EvalScore::from_json(&json::parse(raw).expect("parse score json"))
        .expect("score")
        .lsm_key()
}

fn assert_view_equals_base(db: &TrajectDb, phase: &str, count: i64, sum: f64) {
    let (bc, bs) = query_base_scores(db);
    let (mc, ms) = query_sc_mv(db);
    assert_eq!(bc, count, "{phase}: base count");
    assert!((bs - sum).abs() < 1e-6, "{phase}: base sum must be {sum}, got {bs}");
    assert_eq!(mc, bc, "{phase}: view count must equal scores count");
    assert!((ms - bs).abs() < 1e-6, "{phase}: view sum {ms} must equal scores sum {bs}");
}

/// `delete_score_at_version` must change a score MV exactly when it changes `scores`: a stale
/// lower-version delete leaves both alone, a newer versioned delete and an unversioned delete
/// remove the score from both, and the view still matches after reopen and an MV checkpoint.
#[test]
fn delete_score_at_version_retracts_from_score_mv() {
    let dir = TempDirGuard::new("tdb_delete_at_version");
    let keep = score_json("keep", 0.9, 200);
    let doomed = score_json("doomed", 0.5, 200);
    let unversioned = score_json("unversioned", 0.3, 200);
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(SC_MV_DDL).expect("create sc_mv");
        for raw in [&keep, &doomed, &unversioned] {
            post_score(&db, raw);
        }
        assert_view_equals_base(&db, "after three scores", 3, 1.7);

        // Version 100 is older than the stored version 200: nothing may change.
        db.delete_score_at_version(&score_key(&doomed), 100)
            .expect("stale delete");
        assert_view_equals_base(&db, "after stale versioned delete", 3, 1.7);

        // A newer explicit version wins in `scores` and must retract the view's contribution.
        db.delete_score_at_version(&score_key(&doomed), 300)
            .expect("versioned delete");
        assert_view_equals_base(&db, "after newer versioned delete", 2, 1.2);

        // Version 0 erases whatever version is stored.
        db.delete_score(&score_key(&unversioned))
            .expect("unversioned delete");
        assert_view_equals_base(&db, "after unversioned delete", 1, 0.9);
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    assert_view_equals_base(&db, "after reopen", 1, 0.9);
    db.mv_catalog().flush().expect("flush mv");
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after checkpoint");
    assert_view_equals_base(&db, "after MV checkpoint", 1, 0.9);
}

/// A lower-version score write is ignored by `scores` (LWW) and must not reach the view as a new
/// row; a lower-version tombstone is ignored by both. A higher version still re-grades both.
#[test]
fn stale_lower_version_write_and_delete_leave_score_mv_unchanged() {
    let dir = TempDirGuard::new("tdb_stale_version");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(SC_MV_DDL).expect("create sc_mv");
        post_score(&db, &score_json("s1", 0.9, 200));
        assert_view_equals_base(&db, "after s1 at version 200", 1, 0.9);

        post_score(&db, &score_json("s1", 0.2, 100));
        assert_view_equals_base(&db, "after stale s1 at version 100", 1, 0.9);

        post_score(
            &db,
            &format!(
                r#"{{"score_id":"s1","trace_id":"{TRACE}","name":"correctness","is_deleted":true,"version_ns":150}}"#
            ),
        );
        assert_view_equals_base(&db, "after stale tombstone at version 150", 1, 0.9);

        post_score(&db, &score_json("s1", 0.6, 300));
        assert_view_equals_base(&db, "after re-grade at version 300", 1, 0.6);
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    assert_view_equals_base(&db, "after reopen", 1, 0.6);
    db.mv_catalog().flush().expect("flush mv");
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after checkpoint");
    assert_view_equals_base(&db, "after MV checkpoint", 1, 0.6);
}

/// Crash after the `GdprPurgeTrace` WAL record but before the live score-MV retraction:
/// open-time replay must retract the purged scores from the view.
#[test]
fn gdpr_purge_trace_replay_retracts_scores_from_score_mv() {
    let dir = TempDirGuard::new("tdb_purge_replay");
    let victim_trace = TraceId::new_random();
    let other_trace = TraceId::new_random();
    let victim_json = format!(
        r#"{{"score_id":"victim","trace_id":"{}","name":"correctness","value":0.4,"version_ns":100}}"#,
        victim_trace.to_hex()
    );
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(SC_MV_DDL).expect("create sc_mv");
        post_score(&db, &victim_json);
        post_score(
            &db,
            &format!(
                r#"{{"score_id":"keep","trace_id":"{}","name":"correctness","value":0.9}}"#,
                other_trace.to_hex()
            ),
        );
        let (mc, _) = query_sc_mv(&db);
        assert_eq!(mc, 2);
    }

    // Append the V3 purge record a live `purge_trace` writes, as if the process died right
    // after it: `V3\0`, varint floor, varint-length target, then per key a varint
    // (version - floor) and a varint-length composite key (`1:` = score namespace).
    let victim_key = EvalScore::from_json(&json::parse(&victim_json).expect("parse victim"))
        .expect("victim score")
        .lsm_key();
    let floor: u64 = 1_000;
    let target = victim_trace.to_hex();
    let composite = format!("1:{victim_key}");
    let mut payload = b"V3\0".to_vec();
    varint::encode_u64(floor, &mut payload);
    varint::encode_u64(target.len() as u64, &mut payload);
    payload.extend_from_slice(target.as_bytes());
    varint::encode_u64(0, &mut payload);
    varint::encode_u64(composite.len() as u64, &mut payload);
    payload.extend_from_slice(composite.as_bytes());
    {
        let (mut wal, _, _) = WriteAheadLog::open(dir.0.join("wal"), 1 << 20, SyncMode::Always)
            .expect("open wal");
        wal.append(WalRecordType::GdprPurgeTrace, &payload)
            .expect("append purge record");
    }

    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after crash");
    assert_view_matches_base(&db, "after purge replay");
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("second reopen");
    assert_view_matches_base(&db, "after second replay");
}

/// DELETE USER logs the linked score keys inside its single `GdprPurgeUser` record. Crash right
/// after that record, before any live effect: open-time replay must erase the user's span and
/// the linked score, and retract the score from the view.
#[test]
fn gdpr_purge_user_replay_retracts_linked_scores_from_score_mv() {
    let dir = TempDirGuard::new("tdb_purge_user_replay");
    let victim_trace = TraceId::new_random();
    let victim_span = SpanId::new_random();
    let other_trace = TraceId::new_random();
    let linked_json = format!(
        r#"{{"score_id":"linked","trace_id":"{}","span_id":"{}","name":"correctness","value":0.4,"version_ns":100}}"#,
        victim_trace.to_hex(),
        victim_span.to_hex()
    );
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(SC_MV_DDL).expect("create sc_mv");
        db.ingest_spans(vec![Span {
            trace_id: victim_trace,
            span_id: victim_span,
            user_id: "u1".into(),
            name: "n1".into(),
            start_ns: 1,
            end_ns: 2,
            ..Default::default()
        }])
        .expect("ingest u1 span");
        post_score(&db, &linked_json);
        post_score(
            &db,
            &format!(
                r#"{{"score_id":"keep","trace_id":"{}","name":"correctness","value":0.9}}"#,
                other_trace.to_hex()
            ),
        );
        let (mc, _) = query_sc_mv(&db);
        assert_eq!(mc, 2);
        assert_eq!(db.get_trace_spans(&victim_trace).expect("spans").len(), 1);
    }

    // The V3 record a live DELETE USER writes: `V3\0`, varint floor, varint-length target
    // (the user id), then per key a varint (version - floor) and a varint-length composite
    // key (`1:` = score namespace).
    let linked_key = EvalScore::from_json(&json::parse(&linked_json).expect("parse linked"))
        .expect("linked score")
        .lsm_key();
    let floor: u64 = 1_000;
    let target = "u1";
    let composite = format!("1:{linked_key}");
    let mut payload = b"V3\0".to_vec();
    varint::encode_u64(floor, &mut payload);
    varint::encode_u64(target.len() as u64, &mut payload);
    payload.extend_from_slice(target.as_bytes());
    varint::encode_u64(0, &mut payload);
    varint::encode_u64(composite.len() as u64, &mut payload);
    payload.extend_from_slice(composite.as_bytes());
    {
        let (mut wal, _, _) = WriteAheadLog::open(dir.0.join("wal"), 1 << 20, SyncMode::Always)
            .expect("open wal");
        wal.append(WalRecordType::GdprPurgeUser, &payload)
            .expect("append purge record");
    }

    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after crash");
    assert!(db.get_trace_spans(&victim_trace).expect("spans").is_empty());
    assert_view_matches_base(&db, "after user purge replay");
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("second reopen");
    assert_view_matches_base(&db, "after second user purge replay");
}

/// Catalog export and import move views in a Multi-Raft snapshot install. A score view must
/// keep its per-score LWW history across them, from both its immutable runs and memory, so a
/// later re-grade or delete still retracts the value counted before the transfer, also after
/// a reopen and an MV checkpoint.
#[test]
fn score_members_survive_catalog_export_and_import() {
    let dir = TempDirGuard::new("tdb_export_import");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(SC_MV_DDL).expect("create sc_mv");
        post_score(&db, &score_json("s1", 0.2, 100));
        // s1's history now sits in an immutable run; s2 and s3 stay in memory.
        db.mv_catalog().flush().expect("flush mv");
        post_score(&db, &score_json("s2", 0.4, 100));
        post_score(&db, &score_json("s3", 0.1, 100));
        assert_view_equals_base(&db, "before export", 3, 0.7);

        let exported = db.mv_catalog().export_state_bytes().expect("export");
        db.mv_catalog()
            .import_state_bytes(&exported)
            .expect("import");
        assert_view_equals_base(&db, "after import", 3, 0.7);

        post_score(&db, &score_json("s1", 0.9, 200));
        assert_view_equals_base(&db, "after re-grade of an imported run score", 3, 1.4);

        post_score(
            &db,
            &format!(
                r#"{{"score_id":"s2","trace_id":"{TRACE}","name":"correctness","is_deleted":true,"version_ns":200}}"#
            ),
        );
        assert_view_equals_base(&db, "after delete of an imported memory score", 2, 1.0);
    }
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
        assert_view_equals_base(&db, "after reopen", 2, 1.0);
        // s3 has no record newer than the imported history.
        post_score(&db, &score_json("s3", 0.6, 200));
        assert_view_equals_base(&db, "after re-grade after reopen", 2, 1.5);
        db.mv_catalog().flush().expect("flush mv");
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after checkpoint");
    assert_view_equals_base(&db, "after MV checkpoint", 2, 1.5);
}
