//! Live-PostgreSQL tests: transactions the mirror gets again after it was interrupted, and changes
//! of several tables in one transaction.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use trajectdb::error::DbError;
use trajectdb::streaming::pg_cdc::{PgCdcErrorPolicy, PgCdcSink, PgMirrorConfig};

use crate::pg_mirror_live::{wait_until, Fixture, HookedSink, Mirror, SinkCall};

/// How the mirror receives and buffers a transaction.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Buffering {
    Memory,
    SpillFile,
    /// PostgreSQL sends a large transaction before it commits.
    Streamed,
}

/// Mirror settings that put everything PostgreSQL has ready into one flush, written one row at a
/// time.
fn config(fx: &Fixture, buffering: Buffering) -> PgMirrorConfig {
    let mut cfg = fx.config("s", "p");
    cfg.flush_interval = Duration::from_secs(20);
    cfg.snapshot_batch_rows = 1;
    cfg.reconnect_base_delay = Duration::from_millis(5);
    cfg.reconnect_max_delay = Duration::from_millis(5);
    match buffering {
        Buffering::Memory => {}
        Buffering::SpillFile => cfg.tx_spill_threshold_bytes = Some(1),
        Buffering::Streamed => cfg.pgoutput_streaming = true,
    }
    cfg
}

/// A sink that refuses one insert per attempt: the first insert in the first attempt, the second
/// one in the next attempt, and so on. A mirror that writes to it is interrupted after every
/// single row. Also returns the number of interruptions.
fn interrupted_after_every_insert(fx: &Fixture) -> (Arc<dyn PgCdcSink>, Arc<AtomicUsize>) {
    let interruptions = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&interruptions);
    let done_and_allowed = Mutex::new((0, 0));
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        if let SinkCall::Insert(..) = call {
            let mut state = done_and_allowed.lock().unwrap();
            let (done, allowed) = *state;
            if done == allowed {
                *state = (0, allowed + 1);
                count.fetch_add(1, Ordering::SeqCst);
                return Err(DbError::Http("the destination is gone".into()));
            }
            *state = (done + 1, allowed);
        }
        Ok(())
    });
    (sink, interruptions)
}

/// Wait until the destination has the rows PostgreSQL has, with the first letters of the large
/// columns.
fn wait_same_rows(fx: &Fixture, table: &str) {
    let want = fx.sql(&format!(
        "SELECT concat_ws('|', id, status, coalesce(substr(payload, 1, 3), 'null'), \
         coalesce(substr(notes, 1, 3), 'null')) FROM {table} ORDER BY id"
    ));
    let want: Vec<&str> = want.lines().collect();
    fx.wait_live(table, "id, status, substring(payload, 1, 3), substring(notes, 1, 3)", &want);
}

const TABLES: [&str; 4] = [
    "CREATE TABLE jobs(id int PRIMARY KEY, status text, payload text, notes text)",
    "ALTER TABLE jobs ALTER payload SET STORAGE EXTERNAL, ALTER notes SET STORAGE EXTERNAL",
    "CREATE TABLE logs(LIKE jobs INCLUDING ALL)",
    "CREATE TABLE audit(id int PRIMARY KEY)",
];

/// A value PostgreSQL stores out of line and does not send again when an update keeps it.
fn large(letters: &str) -> String {
    format!("repeat('{letters}', 1000)")
}

/// The mirror stores the changes of several transactions before it saves its position. When it is
/// interrupted in between, it applies them again to a destination that already has later ones.
#[test]
fn interrupted_flushes_are_applied_again() {
    for buffering in [Buffering::Memory, Buffering::SpillFile, Buffering::Streamed] {
        let Some(fx) = Fixture::start_with("replay", &["logical_decoding_work_mem=64kB"]) else {
            return;
        };
        fx.each(&TABLES);
        for (table, rows) in [("jobs", 13), ("logs", 9)] {
            // Every row has its own text, so that a mix-up shows.
            fx.sql(&format!(
                "INSERT INTO {table} SELECT g, 'new', repeat(chr(64 + g), 3000), \
                 repeat(chr(96 + g), 3000) FROM generate_series(1, {rows}) g"
            ));
        }
        fx.sql("CREATE PUBLICATION p FOR TABLE jobs, logs, audit");
        fx.mirror(config(&fx, buffering)).stop().unwrap();

        let (new, other) = (large("new"), large("oth"));
        let changes = [
            // Deleted after the update.
            "UPDATE jobs SET status = 'a' WHERE id = 1".to_string(),
            "DELETE FROM jobs WHERE id = 1".into(),
            // One of two large values removed after the update, and another update later.
            "UPDATE jobs SET status = 'a' WHERE id = 2".into(),
            "UPDATE jobs SET payload = NULL WHERE id = 2".into(),
            "UPDATE jobs SET status = 'b' WHERE id = 2".into(),
            // Moved to another key, and its old key used again.
            "UPDATE jobs SET status = 'a' WHERE id = 3".into(),
            "UPDATE jobs SET id = 30 WHERE id = 3".into(),
            format!("INSERT INTO jobs VALUES (3, 'c', {new}, {new})"),
            // Moved and then deleted.
            "UPDATE jobs SET id = 50 WHERE id = 5".into(),
            "UPDATE jobs SET status = 'a' WHERE id = 50".into(),
            "DELETE FROM jobs WHERE id = 50".into(),
            // Updated twice and replaced.
            "UPDATE jobs SET status = 'a' WHERE id = 6".into(),
            "UPDATE jobs SET status = 'b' WHERE id = 6".into(),
            format!("UPDATE jobs SET payload = {new} WHERE id = 6"),
            "UPDATE jobs SET id = 60 WHERE id = 6".into(),
            // Deleted, and another row gets its key.
            "DELETE FROM jobs WHERE id = 8".into(),
            "UPDATE jobs SET id = 8 WHERE id = 9".into(),
            // Only updated.
            "UPDATE jobs SET status = 'a' WHERE id = 7".into(),
            // Gone together with the whole table.
            "UPDATE logs SET status = 'a' WHERE id = 1".into(),
            "UPDATE logs SET id = 10 WHERE id = 2".into(),
            "TRUNCATE logs".into(),
            format!("INSERT INTO logs VALUES (1, 'd', {new}, {new})"),
            "INSERT INTO audit VALUES (1)".into(),
        ];
        match buffering {
            Buffering::Memory => {
                fx.each(&changes.each_ref().map(|c| c.as_str()));
                fx.each(&[
                    // Moved twice, and both old keys used again.
                    "UPDATE jobs SET id = 40 WHERE id = 4",
                    &format!("INSERT INTO jobs VALUES (4, 'c', {new}, NULL)"),
                    "UPDATE jobs SET id = 41 WHERE id = 40",
                    &format!("INSERT INTO jobs VALUES (40, 'c', {other}, {new})"),
                    // In one transaction: updated, deleted and its key given to another row, and
                    // two rows that are moved and then updated.
                    "BEGIN; UPDATE jobs SET status = 'a' WHERE id = 10; \
                     DELETE FROM jobs WHERE id = 10; UPDATE jobs SET id = 10 WHERE id = 11; \
                     UPDATE jobs SET id = id + 2000 WHERE id IN (12, 13); \
                     UPDATE jobs SET status = 'm' WHERE id > 2000; COMMIT",
                    "INSERT INTO audit VALUES (2)",
                ]);
            }
            // One transaction, because the mirror saves its position after each of these. It is
            // large enough for PostgreSQL to stream it.
            _ => {
                let large_change = format!(
                    "INSERT INTO logs SELECT g, 'x', {other}, {other} FROM generate_series(100, 130) g"
                );
                fx.sql(&format!("BEGIN; {large_change}; {}; COMMIT", changes.join("; ")));
                fx.sql("INSERT INTO audit VALUES (2)");
            }
        }
        let (sink, interruptions) = interrupted_after_every_insert(&fx);
        let mirror = Mirror::start(config(&fx, buffering), sink);
        for table in ["jobs", "logs"] {
            wait_same_rows(&fx, table);
        }
        fx.wait_live("audit", "id", &["1", "2"]);
        assert!(interruptions.load(Ordering::SeqCst) > 5, "{buffering:?}: {interruptions:?}");
        let streamed = mirror.metrics.streamed_tx_committed_total.load(Ordering::Relaxed);
        assert_eq!(streamed > 0, buffering == Buffering::Streamed, "{buffering:?}: {streamed}");

        // It goes on from there.
        fx.sql("UPDATE jobs SET status = 'z'");
        fx.sql("UPDATE jobs SET id = id + 1000");
        wait_same_rows(&fx, "jobs");
        assert_eq!(mirror.metrics.dlq_rows_total.load(Ordering::Relaxed), 0);
        mirror.stop().unwrap_or_else(|e| panic!("{buffering:?}: {e}"));
    }
}

/// A spilled transaction changes a row, deletes it and gives its key to another row. When it is
/// interrupted, the destination may have the first row under that key. The other row keeps its own
/// values all the same.
#[test]
fn a_moved_row_keeps_its_values_when_its_key_was_used_before() {
    for refused in 1..=3 {
        let Some(fx) = Fixture::start("reused_key") else {
            return;
        };
        fx.each(&TABLES);
        fx.each(&[
            &format!("INSERT INTO jobs VALUES (1, 'new', {0}, {0}), (2, 'new', {1}, {1})", large("one"), large("two")),
            "CREATE PUBLICATION p FOR TABLE jobs, audit",
        ]);
        fx.mirror(config(&fx, Buffering::SpillFile)).stop().unwrap();
        fx.sql(
            "BEGIN; UPDATE jobs SET status = 'a' WHERE id = 2; DELETE FROM jobs WHERE id = 2; \
             UPDATE jobs SET id = 2 WHERE id = 1; COMMIT",
        );
        let inserts = AtomicUsize::new(0);
        let sink = HookedSink::wrap(fx.sink(), move |call| match call {
            SinkCall::Insert(..) if inserts.fetch_add(1, Ordering::SeqCst) + 1 == refused => {
                Err(DbError::Http("the destination is gone".into()))
            }
            _ => Ok(()),
        });
        let mirror = Mirror::start(config(&fx, Buffering::SpillFile), sink);
        wait_same_rows(&fx, "jobs");
        fx.sql("UPDATE jobs SET status = 'z'");
        wait_same_rows(&fx, "jobs");
        mirror.stop().unwrap_or_else(|e| panic!("insert {refused}: {e}"));
    }
}

/// Rows the destination has already need less memory when a transaction is applied again. So it can
/// be written from a spill file the first time and from memory the next time.
#[test]
fn a_transaction_is_spilled_only_the_first_time() {
    let Some(fx) = Fixture::start("spilled_once") else {
        return;
    };
    fx.each(&TABLES);
    fx.each(&[
        "INSERT INTO jobs SELECT g, 'new', repeat(chr(64 + g), 3000), repeat(chr(96 + g), 3000) \
         FROM generate_series(1, 10) g",
        "CREATE PUBLICATION p FOR TABLE jobs, audit",
    ]);
    let config = || {
        let mut cfg = config(&fx, Buffering::Memory);
        // Twenty changes of 6 kB do not fit, fifteen do.
        cfg.tx_spill_threshold_bytes = Some(110_000);
        cfg
    };
    fx.mirror(config()).stop().unwrap();
    fx.sql("BEGIN; UPDATE jobs SET status = 'a'; UPDATE jobs SET id = id + 1000; COMMIT");
    // The updated rows, and then five new rows and five deletions.
    let inserts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&inserts);
    let sink = HookedSink::wrap(fx.sink(), move |call| match call {
        SinkCall::Insert(..) if count.fetch_add(1, Ordering::SeqCst) >= 20 => {
            Err(DbError::Http("the destination is gone".into()))
        }
        _ => Ok(()),
    });
    let mirror = Mirror::start(config(), sink);
    wait_until("the interruption", || inserts.load(Ordering::SeqCst) > 20);
    assert!(mirror.metrics.tx_spill_bytes_total.load(Ordering::Relaxed) > 0);
    let _ = mirror.stop();
    assert_eq!(fx.live("jobs", "id").len(), 10);

    let mirror = fx.mirror(config());
    wait_same_rows(&fx, "jobs");
    assert_eq!(mirror.metrics.tx_spill_bytes_total.load(Ordering::Relaxed), 0);
    mirror.stop().unwrap();
}

/// An update whose row the destination has really lost is still an error, also when the update was
/// made while the mirror was not running. The position stays before it.
#[test]
fn an_update_of_a_lost_row_is_still_an_error() {
    // The mirror compares with the end of the WAL that is on disk when it starts.
    let Some(fx) = Fixture::start_with("lost", &["synchronous_commit=on"]) else {
        return;
    };
    fx.each(&TABLES);
    fx.each(&[
        &format!("INSERT INTO jobs SELECT g, 'new', {0}, {0} FROM generate_series(1, 3) g", large("old")),
        "CREATE PUBLICATION p FOR TABLE jobs, audit",
    ]);
    fx.mirror(config(&fx, Buffering::Memory)).stop().unwrap();
    let before = fx.checkpoint("s").confirmed_flush_lsn;
    fx.db.query("TRUNCATE TABLE jobs").unwrap();
    fx.each(&[
        "UPDATE jobs SET status = 'a' WHERE id = 1",
        "INSERT INTO audit VALUES (1)",
        "UPDATE jobs SET status = 'a' WHERE id = 2",
        "DELETE FROM jobs WHERE id = 2",
    ]);
    for _ in 0..2 {
        let e = Mirror::start(config(&fx, Buffering::Memory), fx.sink()).wait_error();
        assert!(e.to_string().contains("cannot hydrate unchanged TOAST column 'payload'"), "{e}");
        assert_eq!(fx.checkpoint("s").confirmed_flush_lsn, before);
    }

    // The dead-letter policy records both updates and goes on. It does not wait for a later change
    // of the row, so the position moves with every flush.
    let mut cfg = config(&fx, Buffering::Memory);
    cfg.error_policy = PgCdcErrorPolicy::DeadLetter { table_name: "dlq".into() };
    let sink = HookedSink::wrap(fx.sink(), |call| match call {
        SinkCall::Insert("audit", _) => Err(DbError::Http("the destination is gone".into())),
        _ => Ok(()),
    });
    // An update can be recorded once per attempt.
    let recorded = || fx.db.query("SELECT DISTINCT lsn FROM dlq").map_or(0, |r| r.rows.len());
    let mirror = Mirror::start(cfg.clone(), sink);
    wait_until("the first update to be recorded", || recorded() > 0);
    wait_until("the position to move", || fx.checkpoint("s").confirmed_flush_lsn > before);
    let _ = mirror.stop();
    let mirror = fx.mirror(cfg);
    fx.wait_live("audit", "id", &["1"]);
    wait_until("the second update to be recorded", || recorded() == 2);
    fx.sql("UPDATE jobs SET status = 'b' WHERE id = 3");
    wait_until("the third update to be recorded", || recorded() == 3);
    mirror.stop().unwrap();
}

/// With the dead-letter policy a change that is too large removes the outdated row. A later update
/// of that row in the same transaction does not bring it back.
#[test]
fn an_outdated_row_stays_removed_when_its_transaction_is_applied_again() {
    for spill_threshold in [None, Some(1)] {
        let Some(fx) = Fixture::start("outdated") else {
            return;
        };
        fx.each(&TABLES);
        fx.each(&[
            &format!("INSERT INTO jobs VALUES (1, 'new', {0}, {0})", large("old")),
            "CREATE PUBLICATION p FOR TABLE jobs, audit",
        ]);
        let mut cfg = fx.config("s", "p");
        cfg.error_policy = PgCdcErrorPolicy::DeadLetter { table_name: "dlq".into() };
        cfg.tx_spill_threshold_bytes = spill_threshold;
        fx.mirror(cfg.clone()).stop().unwrap();
        fx.sql(
            "BEGIN; UPDATE jobs SET payload = repeat('x', 70000000) WHERE id = 1; \
             UPDATE jobs SET status = 'later' WHERE id = 1; COMMIT",
        );
        fx.sql("INSERT INTO audit VALUES (1)");
        let mirror = fx.mirror(cfg);
        fx.wait_live("audit", "id", &["1"]);
        assert_eq!(fx.live("jobs", "id"), Vec::<String>::new(), "{spill_threshold:?}");
        assert_eq!(fx.rows("SELECT op FROM dlq").len(), 2);
        mirror.stop().unwrap();
    }
}

/// While a prepared transaction is open, every start gets the streamed transactions after it
/// again, although the destination already has them and later ones.
#[test]
fn streamed_updates_behind_a_prepared_transaction_are_decoded_again() {
    let Some(fx) = Fixture::start_with("held", &["logical_decoding_work_mem=64kB"]) else {
        return;
    };
    if fx.major() < 15 {
        return;
    }
    fx.each(&TABLES);
    fx.each(&[
        &format!("INSERT INTO logs SELECT g, 'new', {0}, {0} FROM generate_series(1, 9) g", large("old")),
        &format!("INSERT INTO jobs VALUES (1, 'new', {0}, {0})", large("old")),
        "CREATE PUBLICATION p FOR TABLE jobs, logs, audit",
    ]);
    let config = || {
        let mut cfg = fx.config("s", "p");
        cfg.pgoutput_two_phase = true;
        cfg.pgoutput_streaming = true;
        cfg
    };
    let mirror = fx.mirror(config());
    fx.sql("BEGIN; INSERT INTO audit VALUES (1); PREPARE TRANSACTION 'open'");
    fx.sql(&format!(
        "BEGIN; UPDATE logs SET status = 'a'; UPDATE jobs SET status = 'a'; \
         INSERT INTO logs SELECT g, 'b', {0}, {0} FROM generate_series(100, 150) g; COMMIT",
        large("big")
    ));
    fx.sql("TRUNCATE logs");
    fx.sql("DELETE FROM jobs");
    fx.sql("INSERT INTO audit VALUES (2)");
    fx.wait_live("audit", "id", &["2"]);
    assert!(mirror.metrics.streamed_tx_committed_total.load(Ordering::Relaxed) > 0);
    mirror.stop().unwrap();

    let mirror = fx.mirror(config());
    fx.sql("COMMIT PREPARED 'open'");
    fx.wait_live("audit", "id", &["1", "2"]);
    assert!(fx.live("logs", "id").is_empty() && fx.live("jobs", "id").is_empty());
    mirror.stop().unwrap();
}

/// The rows of a prepared transaction are written after its COMMIT PREPARED. Until they are
/// stored, the position stays before its PREPARE, also when smaller commits are flushed first.
#[test]
fn a_prepared_transaction_survives_a_failed_write() {
    let Some(fx) = Fixture::start("prepared") else {
        return;
    };
    if fx.major() < 15 {
        return;
    }
    fx.each(&[
        "CREATE TABLE big(id int PRIMARY KEY, body text)",
        "CREATE TABLE small(id int PRIMARY KEY)",
        "CREATE PUBLICATION p FOR TABLE big, small",
    ]);
    let config = || {
        let mut cfg = config(&fx, Buffering::Memory);
        // The prepared transaction goes to a spill file, the commits around it stay in memory.
        cfg.tx_spill_threshold_bytes = Some(200);
        cfg.pgoutput_two_phase = true;
        cfg
    };
    fx.mirror(config()).stop().unwrap();
    fx.each(&[
        "BEGIN; INSERT INTO big SELECT g, 'x' FROM generate_series(1, 5) g; PREPARE TRANSACTION 'g1'",
        "INSERT INTO small VALUES (1)",
        "COMMIT PREPARED 'g1'",
        "INSERT INTO small VALUES (2)",
    ]);
    let failed = AtomicBool::new(false);
    let sink = HookedSink::wrap(fx.sink(), move |call| match call {
        SinkCall::Insert("big", _) if !failed.swap(true, Ordering::SeqCst) => {
            Err(DbError::Http("the destination is gone".into()))
        }
        _ => Ok(()),
    });
    let mirror = Mirror::start(config(), sink);
    fx.wait_live("small", "id", &["1", "2"]);
    fx.wait_live("big", "id", &["1", "2", "3", "4", "5"]);
    mirror.stop().unwrap();
}

/// Several tables can share a destination. A TRUNCATE of one of them does not remove the rows of
/// the others, neither from the destination nor from the values kept for later updates. A TRUNCATE
/// of any table does not separate a DELETE from a later INSERT of the same row.
#[test]
fn truncate_affects_only_its_own_table() {
    for buffering in [Buffering::Memory, Buffering::SpillFile, Buffering::Streamed] {
        let Some(fx) = Fixture::start_with("truncate", &["logical_decoding_work_mem=64kB"]) else {
            return;
        };
        fx.each(&[
            "CREATE TABLE ev_p1(id int PRIMARY KEY, status text, payload text, notes text)",
            "ALTER TABLE ev_p1 ALTER payload SET STORAGE EXTERNAL",
            "CREATE TABLE ev_p2(LIKE ev_p1 INCLUDING ALL)",
            "CREATE TABLE fact(id int PRIMARY KEY, v int)",
            "CREATE TABLE staging(id int PRIMARY KEY, v int)",
            "INSERT INTO fact VALUES (7, 1)",
            "INSERT INTO staging VALUES (1, 1)",
            &format!("INSERT INTO ev_p1 VALUES (1, 'new', {0}, 'n'), (2, 'new', {0}, 'n')", large("one")),
            &format!("INSERT INTO ev_p2 VALUES (7, 'new', {0}, 'n'), (8, 'new', {0}, 'n')", large("two")),
            "CREATE PUBLICATION p FOR TABLE ev_p1, ev_p2, fact, staging",
        ]);
        let mut cfg = config(&fx, buffering);
        for table in ["public.ev_p1", "public.ev_p2"] {
            cfg.table_route_overrides.insert(table.into(), "events".into());
        }
        // A large transaction, so that PostgreSQL streams it if that is enabled.
        let filler = "INSERT INTO fact SELECT g, g FROM generate_series(1000, 3000) g; \
                      DELETE FROM fact WHERE id >= 1000";
        let mirror = fx.mirror(cfg.clone());
        fx.sql(&format!(
            "BEGIN; TRUNCATE ev_p1; UPDATE ev_p2 SET status = 'x' WHERE id = 7; \
             DELETE FROM fact WHERE id = 7; TRUNCATE staging; INSERT INTO fact VALUES (7, 2); \
             {filler}; COMMIT"
        ));
        let events = "id, status, substring(payload, 1, 3)";
        fx.wait_live("events", events, &["7|x|two", "8|new|two"]);
        fx.wait_live("fact", "id, v", &["7|2"]);
        fx.wait_live("staging", "id", &[]);
        mirror.stop().unwrap_or_else(|e| panic!("{buffering:?}: {e}"));

        // The same in separate transactions that the mirror writes together.
        fx.each(&[
            &format!("INSERT INTO ev_p1 VALUES (3, 'new', {}, 'n')", large("one")),
            "UPDATE ev_p2 SET status = 'y' WHERE id = 8",
            "TRUNCATE ev_p1",
            "UPDATE ev_p2 SET status = 'z' WHERE id = 8",
            "UPDATE ev_p2 SET status = 'z' WHERE id = 7",
        ]);
        let mirror = fx.mirror(cfg);
        fx.wait_live("events", events, &["7|z|two", "8|z|two"]);
        mirror.stop().unwrap_or_else(|e| panic!("{buffering:?}: {e}"));
    }
}
