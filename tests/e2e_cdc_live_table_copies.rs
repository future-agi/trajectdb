//! Live-PostgreSQL tests: copies of whole tables while PostgreSQL keeps changing them.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use trajectdb::error::DbError;
use trajectdb::streaming::pg_cdc::PgMirrorMetrics;

use crate::pg_mirror_live::{wait_until, Fixture, HookedSink, Mirror, SinkCall};

/// Commands that give a table new storage are not visible to a snapshot taken before them. A table
/// they reach before its turn in the initial copy is copied from a newer snapshot, not as empty.
#[test]
fn tables_rewritten_during_the_initial_copy_keep_their_rows() {
    for parallelism in [1, 4] {
        let Some(fx) = Fixture::start("rewrite") else {
            return;
        };
        fx.each(&[
            "CREATE TABLE a(id int PRIMARY KEY)",
            "INSERT INTO a VALUES (1)",
            "CREATE TABLE b_rewritten(id int PRIMARY KEY, v int)",
            "INSERT INTO b_rewritten SELECT g, g FROM generate_series(1, 1000) g",
            "CREATE TABLE c_recreated(id int PRIMARY KEY)",
            "INSERT INTO c_recreated VALUES (1)",
            "CREATE TABLE d_truncated(id int PRIMARY KEY)",
            "INSERT INTO d_truncated VALUES (1)",
            "CREATE TABLE e_parted(id int PRIMARY KEY, v int) PARTITION BY RANGE (id)",
            "CREATE TABLE e_low PARTITION OF e_parted FOR VALUES FROM (0) TO (100)",
            "INSERT INTO e_parted VALUES (1, 1), (2, 2)",
            "CREATE TABLE f_wide(id int PRIMARY KEY, body text)",
            "INSERT INTO f_wide SELECT g, repeat('x', 100) FROM generate_series(1, 1000) g",
            "CREATE TABLE g_last(id int PRIMARY KEY)",
            "INSERT INTO g_last VALUES (1)",
            "CREATE PUBLICATION p FOR TABLE a, b_rewritten, c_recreated, d_truncated, e_parted, \
             f_wide, g_last WITH (publish_via_partition_root = true)",
        ]);
        let psql = fx.psql();
        let (during_a, during_g) = (AtomicBool::new(false), AtomicBool::new(false));
        let sink = HookedSink::wrap(fx.sink(), move |call| {
            match call {
                SinkCall::Insert("a", _) if !during_a.swap(true, Ordering::SeqCst) => psql.each(&[
                    "ALTER TABLE b_rewritten ADD COLUMN tok uuid NOT NULL DEFAULT gen_random_uuid()",
                    "DROP TABLE c_recreated",
                    "CREATE TABLE c_recreated(id int PRIMARY KEY, w text)",
                    "INSERT INTO c_recreated VALUES (7, 'new')",
                    "ALTER PUBLICATION p ADD TABLE c_recreated",
                    "TRUNCATE d_truncated",
                    "INSERT INTO d_truncated VALUES (8)",
                    "ALTER TABLE e_parted ALTER COLUMN v TYPE bigint",
                    "CREATE TABLE e_high(id int PRIMARY KEY, v bigint)",
                    "INSERT INTO e_high VALUES (100, 3)",
                    "ALTER TABLE e_parted ATTACH PARTITION e_high FOR VALUES FROM (100) TO (200)",
                ]),
                // A table that was copied is not kept locked for the other copies.
                SinkCall::Insert("g_last", _) if !during_g.swap(true, Ordering::SeqCst) => {
                    psql.sql("SET lock_timeout = '5s'; ALTER TABLE f_wide ADD COLUMN x int");
                }
                _ => {}
            }
            Ok(())
        });
        let mut cfg = fx.config("s", "p");
        cfg.snapshot_parallelism = parallelism;
        let mirror = Mirror::start(cfg, sink);
        mirror.wait_ready();

        let tokens = "SELECT count() FROM b_rewritten FINAL WHERE tok IS NOT NULL";
        assert_eq!(fx.rows(tokens)[0][0].as_i64(), Some(1000));
        assert_eq!(fx.live("c_recreated", "id, w"), ["7|new"]);
        // Everything written since the TRUNCATE arrives in the stream.
        fx.wait_live("d_truncated", "id", &["8"]);
        assert_eq!(fx.live("e_parted", "id, v"), ["1|1", "2|2", "100|3"]);
        assert_eq!(fx.live("f_wide", "id").len(), 1000);
        let ck = fx.checkpoint("s");
        assert_eq!(ck.tables.len(), 7);
        assert!(ck.tables.values().all(|t| t.snapshot_completed), "{:?}", ck.tables);

        fx.each(&[
            "UPDATE b_rewritten SET v = 0 WHERE id = 1",
            "DELETE FROM b_rewritten WHERE id > 1",
            "INSERT INTO c_recreated VALUES (9, 'later')",
            "INSERT INTO d_truncated VALUES (9)",
            "INSERT INTO e_parted VALUES (101, 4)",
            "DELETE FROM f_wide WHERE id > 1",
        ]);
        fx.wait_live("b_rewritten", "id, v", &["1|0"]);
        fx.wait_live("c_recreated", "id, w", &["7|new", "9|later"]);
        fx.wait_live("d_truncated", "id", &["8", "9"]);
        fx.wait_live("e_parted", "id, v", &["1|1", "2|2", "100|3", "101|4"]);
        fx.wait_live("f_wide", "id", &["1"]);
        mirror.stop().unwrap();
    }
}

/// Two rewrites can give a table new storage and leave its definition as it was.
#[test]
fn table_rewritten_twice_during_the_initial_copy_keeps_its_rows() {
    let Some(fx) = Fixture::start("rewrite_twice") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY)",
        "INSERT INTO a VALUES (1)",
        "CREATE TABLE b(id int PRIMARY KEY)",
        "INSERT INTO b VALUES (1), (2)",
        "CREATE PUBLICATION p FOR ALL TABLES",
    ]);
    let (psql, during_a) = (fx.psql(), AtomicBool::new(false));
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        if matches!(call, SinkCall::Insert("a", _)) && !during_a.swap(true, Ordering::SeqCst) {
            psql.each(&["ALTER TABLE b SET UNLOGGED", "ALTER TABLE b SET LOGGED"]);
        }
        Ok(())
    });
    let mirror = Mirror::start(fx.config("s", "p"), sink);
    mirror.wait_ready();
    assert_eq!(fx.live("b", "id"), ["1", "2"]);
    fx.sql("INSERT INTO b VALUES (3)");
    fx.wait_live("b", "id", &["1", "2", "3"]);
    mirror.stop().unwrap();
}

/// A table that enters the publication during the initial copy may have open writers, whose changes
/// PostgreSQL does not send. Its copy waits for them, as it does later on.
#[test]
fn table_added_during_the_initial_copy_waits_for_open_writers() {
    let Some(fx) = Fixture::start("added_early") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY)",
        "INSERT INTO a VALUES (1)",
        "CREATE TABLE c(id int PRIMARY KEY)",
        "CREATE PUBLICATION p FOR TABLE a, c",
    ]);
    let writer = Arc::new(Mutex::new(fx.session()));
    let (psql, open, during_a) = (fx.psql(), Arc::clone(&writer), AtomicBool::new(false));
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        if matches!(call, SinkCall::Insert("a", _)) && !during_a.swap(true, Ordering::SeqCst) {
            psql.each(&["DROP TABLE c", "CREATE TABLE c(id int PRIMARY KEY)"]);
            open.lock().unwrap().run("BEGIN; INSERT INTO c VALUES (1);");
            psql.sql("ALTER PUBLICATION p ADD TABLE c");
        }
        Ok(())
    });
    let mirror = Mirror::start(fx.config("s", "p"), sink);
    mirror.wait_ready();
    fx.each(&["INSERT INTO c VALUES (2)", "INSERT INTO a VALUES (2)"]);
    fx.wait_live("a", "id", &["1", "2"]);
    assert_eq!(fx.live("c", "id"), Vec::<String>::new());
    writer.lock().unwrap().run("COMMIT;");
    fx.wait_live("c", "id", &["1", "2"]);
    fx.sql("INSERT INTO c VALUES (3)");
    fx.wait_live("c", "id", &["1", "2", "3"]);
    mirror.stop().unwrap();
}

/// A standby does not tell which transactions are open on its primary, and it can have replayed the
/// commit of a transaction as its last record. Copies taken there still have exactly what the
/// stream does not bring.
#[test]
fn copies_taken_on_a_standby_fit_the_stream() {
    let Some(mut fx) = Fixture::start_with("standby_copy", &["logical_decoding_work_mem=64kB"]) else {
        return;
    };
    if fx.major() < 16 {
        return; // Earlier versions cannot decode on a standby.
    }
    fx.each(&[
        "CREATE TABLE acc(id int PRIMARY KEY, amount numeric(12, 2), note text)",
        // Without compression, so that the transaction below is large enough to be streamed.
        "ALTER TABLE acc ALTER note SET STORAGE EXTERNAL",
        "INSERT INTO acc SELECT g, 1, 'new' FROM generate_series(1, 50) g",
        "CREATE TABLE t(id int PRIMARY KEY)",
        "INSERT INTO t VALUES (1)",
        "CREATE TABLE other(id int PRIMARY KEY)",
        "CREATE PUBLICATION p FOR TABLE acc",
        "CREATE PUBLICATION everything FOR ALL TABLES",
    ]);
    let config = |fx: &Fixture, slot: &str, publication: &str| {
        let mut cfg = fx.config(slot, publication);
        cfg.pgoutput_streaming = true;
        cfg.pgoutput_two_phase = true;
        cfg.target_table_prefix = Some(format!("{slot}_"));
        cfg
    };
    for (slot, publication) in [("s", "p"), ("all", "everything")] {
        fx.mirror(config(&fx, slot, publication)).stop().unwrap();
    }
    let primary = fx.follow_new_primary();
    let start = |slot: &str, publication: &str| fx.mirror(config(&fx, slot, publication));

    // The copy of an added table waits for the transactions that were open when the mirror noticed
    // the table, and not for later ones.
    let mirror = start("s", "p");
    let (mut before, mut after) = (primary.session(), primary.session());
    before.run("BEGIN; INSERT INTO t VALUES (2);");
    primary.sql("ALTER PUBLICATION p ADD TABLE t");
    // The mirror looks for new tables about once a second.
    std::thread::sleep(std::time::Duration::from_millis(2500));
    after.run("BEGIN; INSERT INTO other VALUES (1);");
    primary.sql("INSERT INTO t VALUES (3)");
    primary.sql("UPDATE acc SET note = 'seen' WHERE id = 1");
    wait_until("the update", || fx.live("s_acc", "id, note")[0] == "1|seen");
    assert!(!fx.has_table("s_t"), "the copy must wait for the open transaction");
    before.run("COMMIT;");
    fx.wait_live("s_t", "id", &["1", "2", "3"]);
    after.run("COMMIT;");
    primary.sql("INSERT INTO t VALUES (4)");
    fx.wait_live("s_t", "id", &["1", "2", "3", "4"]);

    // A transaction that changes rows, then converts a column, and is the last one for a while. The
    // copy that follows has its result, so its own changes are not applied to that.
    primary.sql(
        "BEGIN; UPDATE acc SET note = repeat('x', 3000); \
         ALTER TABLE acc ALTER amount TYPE numeric(14, 2) USING amount * 100; COMMIT",
    );
    let want: Vec<String> = (1..=50).map(|id| format!("{id}|100.00|3000")).collect();
    let want: Vec<&str> = want.iter().map(String::as_str).collect();
    fx.wait_live("s_acc", "id, amount, length(note)", &want);
    // The copy can end before the mirror reads the commit of the streamed transaction.
    wait_until("the commit of the streamed transaction", || {
        mirror.metrics.streamed_tx_committed_total.load(Ordering::SeqCst) > 0
    });
    mirror.stop().unwrap();

    // A prepared transaction that creates a table, and renames a column after its first row. It is
    // committed before the mirror reads it, so the table is copied with its last layout.
    primary.sql(
        "BEGIN; CREATE TABLE fresh(id int PRIMARY KEY, a text); INSERT INTO fresh VALUES (1, 'v'); \
         ALTER TABLE fresh RENAME a TO b; PREPARE TRANSACTION 'g'",
    );
    primary.sql("COMMIT PREPARED 'g'");
    wait_until("the standby to have the table", || {
        fx.sql("SELECT count(*) FROM pg_class WHERE relname = 'fresh'").trim() == "1"
    });
    let mirror = start("all", "everything");
    fx.wait_live("all_fresh", "id, b", &["1|v"]);
    primary.sql("INSERT INTO other VALUES (2)");
    fx.wait_live("all_other", "id", &["1", "2"]);
    assert_eq!(fx.columns("all_fresh"), ["id", "b"]);
    assert_eq!(fx.live("all_fresh", "id, b"), ["1|v"]);
    mirror.stop().unwrap();
}

/// A command that waits for a lock on the table blocks the parallel copy workers, while the main
/// connection holds the lock the command waits for. The table is then copied over one connection.
#[test]
fn parallel_copy_does_not_block_on_a_waiting_schema_change() {
    let Some(fx) = Fixture::start("parallel_ddl") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, body text)",
        "INSERT INTO t SELECT g, repeat('x', 100) FROM generate_series(1, 1000) g",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    let (psql, waiting) = (fx.psql(), AtomicBool::new(false));
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        // The mirror creates its destination table while it holds the lock and before it starts
        // the workers.
        if let SinkCall::Ddl(sql) = call
            && sql.starts_with("CREATE TABLE")
            && !waiting.swap(true, Ordering::SeqCst)
        {
            let alter = psql.clone();
            std::thread::spawn(move || alter.sql("ALTER TABLE t ADD COLUMN x int"));
            let blocked = "SELECT count(*) FROM pg_locks WHERE NOT granted";
            wait_until("the schema change to wait", || psql.sql(blocked).trim() == "1");
        }
        Ok(())
    });
    let mut cfg = fx.config("s", "p");
    cfg.snapshot_parallelism = 4;
    let mirror = Mirror::start(cfg, sink);
    mirror.wait_ready();
    assert_eq!(fx.live("t", "id").len(), 1000);
    fx.sql("DELETE FROM t WHERE id > 1");
    fx.sql("UPDATE t SET x = 5 WHERE id = 1");
    fx.wait_live("t", "id, x", &["1|5"]);
    mirror.stop().unwrap();
}

/// PostgreSQL does not send the changes a transaction made to a table before the table entered the
/// publication. The copy waits until such transactions have ended, and other tables go on.
#[test]
fn copy_of_an_added_table_waits_for_open_writers() {
    let Some(fx) = Fixture::start("open_writer") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY)",
        "CREATE TABLE t(id int PRIMARY KEY, v text)",
        "INSERT INTO t VALUES (1, 'old'), (2, 'old')",
        "CREATE PUBLICATION p FOR TABLE a",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    let mut writer = fx.session();
    writer.run("BEGIN; INSERT INTO t VALUES (3, 'open');");
    fx.sql("ALTER PUBLICATION p ADD TABLE t");
    fx.each(&[
        "INSERT INTO t VALUES (4, 'added')",
        "UPDATE t SET v = 'new' WHERE id = 1",
        "DELETE FROM t WHERE id = 2",
        "INSERT INTO a VALUES (1)",
    ]);
    fx.wait_live("a", "id", &["1"]);
    writer.run("INSERT INTO t VALUES (5, 'open');");
    fx.sql("INSERT INTO a VALUES (2)");
    fx.wait_live("a", "id", &["1", "2"]);
    assert!(!fx.has_table("t"), "the copy must wait for the open transaction");
    writer.run("COMMIT;");
    fx.wait_live("t", "id, v", &["1|new", "3|open", "4|added", "5|open"]);
    fx.each(&["UPDATE t SET v = 'x' WHERE id = 3", "DELETE FROM t WHERE id = 4"]);
    fx.wait_live("t", "id, v", &["1|new", "3|x", "5|open"]);

    // A table created under FOR ALL TABLES is published from its first row, so nothing waits.
    mirror.stop().unwrap();
    fx.sql("CREATE PUBLICATION everything FOR ALL TABLES");
    let mirror = fx.mirror(fx.config("s2", "everything"));
    fx.sql("CREATE TABLE n(id int PRIMARY KEY)");
    writer.run("BEGIN; INSERT INTO n VALUES (1);");
    fx.sql("INSERT INTO n VALUES (2)");
    fx.wait_live("n", "id", &["2"]);
    writer.run("COMMIT;");
    fx.wait_live("n", "id", &["1", "2"]);
    mirror.stop().unwrap();
}

/// The same for a table that entered the publication while the mirror was stopped, with a prepared
/// transaction as the writer.
#[test]
fn restart_streams_while_the_copy_of_an_added_table_waits() {
    let Some(fx) = Fixture::start("open_writer_restart") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY)",
        "CREATE TABLE t(id int PRIMARY KEY, v text)",
        "INSERT INTO t VALUES (1, 'old')",
        "CREATE PUBLICATION p FOR TABLE a",
    ]);
    fx.mirror(fx.config("s", "p")).stop().unwrap();
    fx.sql("BEGIN; INSERT INTO t VALUES (2, 'prepared'); PREPARE TRANSACTION 'w'");
    fx.sql("ALTER PUBLICATION p ADD TABLE t");
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.each(&["UPDATE t SET v = 'new' WHERE id = 1", "INSERT INTO a VALUES (1)"]);
    fx.wait_live("a", "id", &["1"]);
    assert!(!fx.has_table("t"));
    fx.sql("COMMIT PREPARED 'w'");
    fx.wait_live("t", "id, v", &["1|new", "2|prepared"]);
    fx.sql("DELETE FROM t WHERE id = 2");
    fx.wait_live("t", "id, v", &["1|new"]);
    mirror.stop().unwrap();
}

/// A table can leave the publication and enter it again while its copy waits. A table whose changes
/// were skipped until now can also get a copy that waits. Both are mirrored after the copy.
#[test]
fn changes_after_a_postponed_copy_are_mirrored() {
    let Some(fx) = Fixture::start("copy_requeued") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY)",
        "CREATE TABLE t(id int PRIMARY KEY)",
        "CREATE TABLE ev(id int PRIMARY KEY) PARTITION BY RANGE (id)",
        "CREATE TABLE ev_a PARTITION OF ev FOR VALUES FROM (1) TO (100)",
        "CREATE PUBLICATION p FOR TABLE a, ev WITH (publish_via_partition_root = true)",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    let mut next_id = 0;
    // Returns when the mirror has read everything before this call.
    let mut pass = |statements: &[&str]| {
        fx.each(statements);
        next_id += 1;
        fx.sql(&format!("INSERT INTO a VALUES ({next_id})"));
        wait_until("the marker row", || fx.live("a", "id").len() == next_id);
    };
    let mut writer = fx.session();
    writer.run("BEGIN; INSERT INTO t VALUES (1);");
    pass(&["ALTER PUBLICATION p ADD TABLE t", "INSERT INTO t VALUES (2)"]);
    pass(&["ALTER PUBLICATION p DROP TABLE t"]);
    // The mirror looks for changes of the publication about once a second.
    std::thread::sleep(std::time::Duration::from_millis(2500));
    pass(&["ALTER PUBLICATION p ADD TABLE t", "INSERT INTO t VALUES (3)"]);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert!(!fx.has_table("t"), "the copy must wait for the open transaction");
    writer.run("COMMIT;");
    fx.wait_live("t", "id", &["1", "2", "3"]);
    fx.sql("INSERT INTO t VALUES (4)");
    fx.wait_live("t", "id", &["1", "2", "3", "4"]);

    // The changes of `ev_a` arrive under `ev` until it is detached and published on its own.
    pass(&["INSERT INTO ev VALUES (1)", "ALTER TABLE ev DETACH PARTITION ev_a"]);
    writer.run("BEGIN; INSERT INTO ev_a VALUES (2);");
    pass(&["ALTER PUBLICATION p ADD TABLE ev_a", "INSERT INTO ev_a VALUES (3)"]);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    writer.run("COMMIT;");
    fx.wait_live("ev_a", "id", &["1", "2", "3"]);
    fx.sql("INSERT INTO ev_a VALUES (4)");
    fx.wait_live("ev_a", "id", &["1", "2", "3", "4"]);
    mirror.stop().unwrap();
}

/// A filled destination that is emptied to be copied again is incomplete until the copy ends. The
/// mirror reports that, and a copy that cannot succeed does not empty the table.
#[test]
fn mirror_is_not_ready_while_a_filled_table_is_copied_again() {
    let Some(fx) = Fixture::start("recopy_ready") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, v int)",
        "INSERT INTO t VALUES (1, 10), (2, 20)",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    let metrics: Arc<Mutex<Option<Arc<PgMirrorMetrics>>>> = Arc::default();
    let seen: Arc<Mutex<Vec<(bool, bool)>>> = Arc::default();
    let (watched, log) = (Arc::clone(&metrics), Arc::clone(&seen));
    let failures = AtomicUsize::new(0);
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        if let SinkCall::Insert("t", _) = call
            && let Some(m) = watched.lock().unwrap().as_ref()
        {
            let gauge = "trajectdb_pg_mirror_tables_recopying{slot=\"s\"} 1";
            let state = (m.ready.load(Ordering::SeqCst), m.render_prometheus("s").contains(gauge));
            log.lock().unwrap().push(state);
            if failures.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(DbError::Http("destination unreachable".into()));
            }
        }
        Ok(())
    });
    let mirror = Mirror::start(fx.config("s", "p"), sink);
    mirror.wait_ready();
    *metrics.lock().unwrap() = Some(Arc::clone(&mirror.metrics));
    // A table that left the publication and entered it again is copied again. The first attempt
    // fails after the destination was emptied.
    fx.sql("ALTER PUBLICATION p DROP TABLE t");
    fx.sql("UPDATE t SET v = 1 WHERE id = 1");
    fx.sql("ALTER PUBLICATION p ADD TABLE t");
    fx.sql("INSERT INTO t VALUES (3, 30)");
    fx.wait_live("t", "id, v", &["1|1", "2|20", "3|30"]);
    wait_until("the mirror to be ready", || mirror.metrics.ready.load(Ordering::SeqCst));
    let states = seen.lock().unwrap().clone();
    assert!(states.len() >= 2 && states[0] == (false, true), "{states:?}");
    assert!(states.iter().all(|(ready, _)| !ready), "{states:?}");
    assert!(mirror.metrics.render_prometheus("s").contains("tables_recopying{slot=\"s\"} 0"));

    // The new column type does not fit the destination column, which must keep its rows.
    fx.sql("ALTER PUBLICATION p DROP TABLE t");
    fx.sql("ALTER TABLE t ALTER COLUMN v TYPE text USING 'x'");
    fx.sql("ALTER PUBLICATION p ADD TABLE t");
    fx.sql("INSERT INTO t VALUES (4, 'x')");
    let err = mirror.wait_error().to_string();
    assert!(err.contains("incompatible PostgreSQL column type change"), "{err}");
    assert_eq!(fx.live("t", "id, v"), ["1|1", "2|20", "3|30"]);
}

/// A late copy waits for a command that rewrites the table. Its snapshot is from before that, and
/// sees the new storage as empty, so the copy starts again with a newer one.
#[test]
fn table_rewritten_when_its_late_copy_starts_keeps_its_rows() {
    let Some(fx) = Fixture::start("late_rewrite") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY)",
        "CREATE TABLE t(id int PRIMARY KEY, v int)",
        "INSERT INTO t SELECT g, g FROM generate_series(1, 100) g",
        "CREATE PUBLICATION p FOR TABLE a",
    ]);
    let (psql, writer) = (fx.psql(), Arc::new(Mutex::new(fx.session())));
    let rewritten = Arc::new(AtomicBool::new(false));
    let during_copy = Arc::clone(&rewritten);
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        // The mirror creates the destination right before it locks the table.
        if let SinkCall::Ddl(sql) = call
            && sql.starts_with("CREATE TABLE")
            && sql.contains("`t`")
            && !during_copy.swap(true, Ordering::SeqCst)
        {
            writer.lock().unwrap().run(
                "BEGIN; ALTER TABLE t ADD COLUMN tok uuid NOT NULL DEFAULT gen_random_uuid();",
            );
            let (psql, writer) = (psql.clone(), Arc::clone(&writer));
            std::thread::spawn(move || {
                let blocked = "SELECT count(*) FROM pg_locks WHERE NOT granted";
                wait_until("the copy to wait", || psql.sql(blocked).trim() == "1");
                writer.lock().unwrap().run("COMMIT;");
            });
        }
        Ok(())
    });
    let mirror = Mirror::start(fx.config("s", "p"), sink);
    mirror.wait_ready();
    fx.sql("ALTER PUBLICATION p ADD TABLE t");
    wait_until("the late copy", || fx.live("t", "id").len() == 100);
    assert!(rewritten.load(Ordering::SeqCst));
    fx.sql("DELETE FROM t WHERE id > 1");
    fx.wait_live("t", "id, v", &["1|1"]);
    assert_eq!(fx.columns("t"), ["id", "v", "tok"]);
    mirror.stop().unwrap();
}

/// A late copy of a published column list needs no more privileges than the initial copy.
#[test]
fn late_copy_needs_only_the_published_columns() {
    let Some(fx) = Fixture::start("late_columns") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY, v text, secret text)",
        "INSERT INTO a VALUES (1, 'a', 's')",
        "CREATE TABLE t(id int PRIMARY KEY, v text, secret text)",
        "INSERT INTO t VALUES (1, 'a', 's')",
        "CREATE PUBLICATION p FOR TABLE a (id, v)",
        "CREATE ROLE cdc LOGIN REPLICATION PASSWORD 'cdc_password'",
        "GRANT SELECT (id, v) ON a, t TO cdc",
    ]);
    let mirror = fx.mirror(fx.config_as("s", "p", "cdc", "cdc_password"));
    assert_eq!(fx.live("a", "id, v"), ["1|a"]);
    fx.sql("ALTER PUBLICATION p ADD TABLE t (id, v)");
    fx.wait_live("t", "id, v", &["1|a"]);
    fx.sql("INSERT INTO t VALUES (2, 'b', 's')");
    fx.wait_live("t", "id, v", &["1|a", "2|b"]);
    assert_eq!(fx.columns("t"), ["id", "v"]);
    mirror.stop().unwrap();
}

/// PostgreSQL sends the new layout of a table only with its next change, so the mirror compares
/// the tables that transactions have changed with the catalog. It does that for many transactions
/// at once, and a transaction that converts a column after its changes still arrives.
#[test]
fn small_transactions_share_the_check_for_a_rewritten_table() {
    let settings = ["log_connections=on"];
    let Some(fx) = Fixture::start_with("shared_layout_check", &settings) else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, amount numeric(12, 2))",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    let connections = || {
        let log = std::fs::read_to_string(fx.dir.join("postgres.log")).unwrap();
        log.matches("connection received").count()
    };
    let before = connections();
    let inserts: String = (1..=500).map(|id| format!("INSERT INTO t VALUES ({id}, 1);\n")).collect();
    fx.session().run(&inserts);
    wait_until("the small transactions", || fx.live("t", "id").len() == 500);
    let made = connections() - before;
    assert!(made < 100, "{made} connections for 500 transactions");

    fx.sql(
        "BEGIN; UPDATE t SET amount = 2 WHERE id = 1; \
         ALTER TABLE t ALTER amount TYPE numeric(14, 2) USING amount * 100; COMMIT",
    );
    let converted = "SELECT count() FROM t FINAL WHERE amount IN ('100.00', '200.00')";
    wait_until("the converted rows", || fx.rows(converted)[0][0].as_i64() == Some(500));
    mirror.stop().unwrap();
}

/// A prepared `TRUNCATE` holds its lock until it is committed, so the initial copy of the table
/// waits for it and then takes a newer snapshot. The stream has that transaction too, and has it
/// again after a restart while another prepared transaction is open.
#[test]
fn prepared_truncate_during_the_initial_copy_is_applied_once() {
    let Some(fx) = Fixture::start("prepared_truncate") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY)",
        "INSERT INTO a VALUES (1)",
        "CREATE TABLE b(id int PRIMARY KEY)",
        "INSERT INTO b VALUES (1)",
        "CREATE TABLE c(id int PRIMARY KEY)",
        "CREATE PUBLICATION p FOR TABLE a, b, c",
    ]);
    let (psql, during_a) = (fx.psql(), AtomicBool::new(false));
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        if matches!(call, SinkCall::Insert("a", _)) && !during_a.swap(true, Ordering::SeqCst) {
            psql.each(&[
                "BEGIN; TRUNCATE b; INSERT INTO b VALUES (2); PREPARE TRANSACTION 'g1'",
                "BEGIN; INSERT INTO c VALUES (1); PREPARE TRANSACTION 'g2'",
            ]);
            let psql = psql.clone();
            std::thread::spawn(move || {
                let blocked = "SELECT count(*) FROM pg_locks WHERE NOT granted";
                wait_until("the copy to wait", || psql.sql(blocked).trim() == "1");
                psql.each(&["COMMIT PREPARED 'g1'", "INSERT INTO b VALUES (3)"]);
            });
        }
        Ok(())
    });
    let mut cfg = fx.config("s", "p");
    cfg.pgoutput_two_phase = true;
    cfg.pgoutput_proto_version = 3;
    let mirror = Mirror::start(cfg.clone(), sink);
    mirror.wait_ready();
    fx.wait_live("b", "id", &["2", "3"]);
    fx.sql("INSERT INTO b VALUES (4)");
    fx.wait_live("b", "id", &["2", "3", "4"]);
    mirror.stop().unwrap();

    let mirror = fx.mirror(cfg);
    fx.sql("COMMIT PREPARED 'g2'");
    fx.wait_live("c", "id", &["1"]);
    fx.sql("INSERT INTO b VALUES (5)");
    fx.wait_live("b", "id", &["2", "3", "4", "5"]);
    mirror.stop().unwrap();
}

/// The mirror stores a transaction before it looks in the catalog for a rewrite of its tables. When
/// that check fails, the next session makes it, although PostgreSQL does not send the transaction
/// again.
#[test]
fn failed_check_for_a_rewritten_table_is_made_again() {
    let Some(fx) = Fixture::start("layout_check_retry") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, amount numeric(12, 2))",
        "INSERT INTO t VALUES (1, 1), (2, 1)",
        "CREATE PUBLICATION p FOR TABLE t",
        "CREATE ROLE cdc LOGIN REPLICATION PASSWORD 'cdc_password'",
        "GRANT SELECT ON t TO cdc",
    ]);
    let (psql, streaming) = (fx.psql(), Arc::new(AtomicBool::new(false)));
    let refuse = Arc::clone(&streaming);
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        // The mirror's open connections stay, and new ones are refused.
        if matches!(call, SinkCall::Insert("t", _)) && refuse.swap(false, Ordering::SeqCst) {
            psql.sql("ALTER ROLE cdc CONNECTION LIMIT 0");
        }
        Ok(())
    });
    let mirror = Mirror::start(fx.config_as("s", "p", "cdc", "cdc_password"), sink);
    mirror.wait_ready();
    streaming.store(true, Ordering::SeqCst);
    fx.sql(
        "BEGIN; UPDATE t SET amount = 2 WHERE id = 1; \
         ALTER TABLE t ALTER amount TYPE numeric(14, 2) USING amount * 100; COMMIT",
    );
    mirror.wait_reported("too many connections for role");
    fx.sql("ALTER ROLE cdc CONNECTION LIMIT -1");
    fx.wait_live("t", "id, amount", &["1|200.00", "2|100.00"]);
    mirror.stop().unwrap();
}
