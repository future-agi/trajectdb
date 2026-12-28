//! Live-PostgreSQL tests: which columns form the mirror key, and how the mirror applies schema
//! changes when the decoded stream, its checkpoint and the live catalog are at different points.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use trajectdb::error::DbError;
use trajectdb::streaming::pg_cdc::{PgCdcSink, PgMirrorConfig};

use crate::pg_mirror_live::{Fixture, HookedSink, Mirror, SinkCall};

/// A sink that refuses the first rows after column `c` or `d` was added, as a destination that is
/// unreachable for a moment does. The mirror then decodes the transaction again from its start,
/// after the new layout was already applied.
fn sink_failing_after_add_column(fx: &Fixture) -> (Arc<dyn PgCdcSink>, Arc<AtomicUsize>) {
    let failures = Arc::new(AtomicUsize::new(0));
    let (armed, count) = (AtomicBool::new(false), Arc::clone(&failures));
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        match call {
            SinkCall::Ddl(sql)
                if ["`c`", "`d`"].iter().any(|c| sql.contains(&format!("ADD COLUMN IF NOT EXISTS {c}"))) =>
            {
                armed.store(true, Ordering::SeqCst);
            }
            SinkCall::Insert(..) if armed.swap(false, Ordering::SeqCst) => {
                count.fetch_add(1, Ordering::SeqCst);
                return Err(DbError::Http("destination unreachable".into()));
            }
            _ => {}
        }
        Ok(())
    });
    (sink, failures)
}

fn two_phase(mut cfg: PgMirrorConfig) -> PgMirrorConfig {
    cfg.pgoutput_proto_version = 3;
    cfg.pgoutput_two_phase = true;
    cfg
}

/// `PRIMARY KEY (id) INCLUDE (status)`: only `id` is a key column, for the primary key and for a
/// replica identity index, so an update of the included column replaces the row and a delete
/// (whose key tuple holds NULL for included columns) removes it.
#[test]
fn included_index_columns_are_not_key_columns() {
    let Some(fx) = Fixture::start("include_key") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE pk(id int, status text, note text, PRIMARY KEY (id) INCLUDE (status))",
        "INSERT INTO pk VALUES (1, 'a', 'n1'), (2, 'a', 'n2')",
        "CREATE TABLE ri(k int NOT NULL, status text, note text)",
        "CREATE UNIQUE INDEX ri_k ON ri(k) INCLUDE (status)",
        "ALTER TABLE ri REPLICA IDENTITY USING INDEX ri_k",
        "INSERT INTO ri VALUES (1, 'a', 'n1'), (2, 'a', 'n2')",
        "CREATE PUBLICATION p FOR TABLE pk, ri",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    let ck = fx.checkpoint("s");
    assert_eq!(ck.tables["public.pk"].pk_columns, ["id"]);
    assert_eq!(ck.tables["public.ri"].pk_columns, ["k"]);

    fx.each(&[
        "UPDATE pk SET status = 'b' WHERE id = 1",
        "DELETE FROM pk WHERE id = 2",
        "UPDATE ri SET status = 'b' WHERE k = 1",
        "DELETE FROM ri WHERE k = 2",
    ]);
    fx.wait_live("pk", "id, status, note", &["1|b|n1"]);
    fx.wait_live("ri", "k, status, note", &["1|b|n1"]);
    mirror.stop().unwrap();
}

/// A destination whose `ORDER BY` holds an included column (as earlier versions created it) would
/// keep the old and the new row of every update of that column, so the mirror refuses it.
#[test]
fn destination_sorted_by_an_included_column_is_refused() {
    let Some(fx) = Fixture::start("include_dest") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int, status text, PRIMARY KEY (id) INCLUDE (status))",
        "INSERT INTO t VALUES (1, 'a')",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    fx.db
        .query(
            "CREATE TABLE t (id Int64, status String, _peerdb_version Int64, _peerdb_is_deleted Int64, \
             _peerdb_synced_at String) ENGINE = ReplacingMergeTree(_peerdb_version, _peerdb_is_deleted) \
             ORDER BY (id, status)",
        )
        .unwrap();
    let err = Mirror::start(fx.config("s", "p"), fx.sink()).wait_error().to_string();
    assert!(err.contains("INCLUDE") && err.contains("(id, status)"), "{err}");

    // Without that table the same mirror starts again and creates it with the right key.
    fx.db.query("DROP TABLE t").unwrap();
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.sql("UPDATE t SET status = 'b' WHERE id = 1");
    fx.wait_live("t", "id, status", &["1|b"]);
    mirror.stop().unwrap();
}

/// With REPLICA IDENTITY FULL PostgreSQL sends complete old rows, so a destination that an earlier
/// version sorted by the included column too stays correct with that key.
#[test]
fn full_identity_keeps_a_destination_sorted_by_an_included_column() {
    let Some(fx) = Fixture::start("include_full") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int, status text, PRIMARY KEY (id) INCLUDE (status))",
        "ALTER TABLE t REPLICA IDENTITY FULL",
        "INSERT INTO t VALUES (1, 'a'), (2, 'a')",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    fx.db
        .query(
            "CREATE TABLE t (id Int64, status String, _peerdb_version Int64, _peerdb_is_deleted Int64, \
             _peerdb_synced_at String) ENGINE = ReplacingMergeTree(_peerdb_version, _peerdb_is_deleted) \
             ORDER BY (id, status)",
        )
        .unwrap();
    let mirror = fx.mirror(fx.config("s", "p"));
    assert_eq!(fx.checkpoint("s").tables["public.t"].pk_columns, ["id", "status"]);
    fx.each(&["UPDATE t SET status = 'b' WHERE id = 1", "DELETE FROM t WHERE id = 2"]);
    fx.wait_live("t", "id, status", &["1|b"]);
    mirror.stop().unwrap();
}

/// The same for a destination that also sorts by a column outside PostgreSQL's key. It can be NULL,
/// and PostgreSQL does not send a large value of it again when an update keeps it.
#[test]
fn full_identity_keeps_a_destination_sorted_by_another_column() {
    let Some(fx) = Fixture::start("wider_key") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, tenant text, v int)",
        "ALTER TABLE t ALTER tenant SET STORAGE EXTERNAL, REPLICA IDENTITY FULL",
        "INSERT INTO t VALUES (1, NULL, 0), (2, 'x', 0), (3, repeat('y', 5000), 0)",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    fx.db
        .query(
            "CREATE TABLE t (id Int64, tenant Nullable(String), v Nullable(Int64), \
             _peerdb_version Int64, _peerdb_is_deleted Int64, _peerdb_synced_at String) \
             ENGINE = ReplacingMergeTree(_peerdb_version, _peerdb_is_deleted) ORDER BY (tenant, id)",
        )
        .unwrap();
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.each(&["INSERT INTO t VALUES (4, NULL, 0), (5, 'x', 0)", "UPDATE t SET v = 1"]);
    let rows = "id, substring(tenant, 1, 1), v";
    fx.wait_live("t", rows, &["1|null|1", "2|x|1", "3|y|1", "4|null|1", "5|x|1"]);
    fx.each(&["UPDATE t SET tenant = NULL WHERE id = 2", "DELETE FROM t WHERE id IN (1, 3)"]);
    fx.wait_live("t", rows, &["2|null|1", "4|null|1", "5|x|1"]);
    mirror.stop().unwrap();
}

/// The copy of a table that appears in the stream already has its final layout. The older layout
/// that PostgreSQL sends with the transaction that created the table is not applied to the copy.
#[test]
fn copy_of_a_new_table_is_not_changed_back_to_an_older_layout() {
    let Some(fx) = Fixture::start("new_table_layout") else {
        return;
    };
    fx.each(&["CREATE TABLE seed(id int PRIMARY KEY)", "CREATE PUBLICATION p FOR ALL TABLES"]);
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.sql(
        "BEGIN; CREATE TABLE renamed(id int PRIMARY KEY, a text); \
         INSERT INTO renamed VALUES (1, 'v'); ALTER TABLE renamed RENAME COLUMN a TO b; COMMIT",
    );
    fx.sql(
        "BEGIN; CREATE TABLE extended(id int PRIMARY KEY, a text); \
         INSERT INTO extended VALUES (1, 'v'); ALTER TABLE extended ADD COLUMN b text; COMMIT",
    );
    fx.each(&["INSERT INTO renamed VALUES (2, 'w')", "INSERT INTO extended VALUES (2, 'w', 'x')"]);
    fx.wait_live("renamed", "id, b", &["1|v", "2|w"]);
    fx.wait_live("extended", "id, a, b", &["1|v|null", "2|w|x"]);
    assert_eq!(fx.columns("renamed"), ["id", "b"]);
    assert_eq!(fx.columns("extended"), ["id", "a", "b"]);
    mirror.stop().unwrap();
}

/// A transaction that changes a table and its layout is decoded again from its first layout when
/// its rows could not be stored. The layout it ends with was applied already and stays.
#[test]
fn replayed_transaction_keeps_the_layout_it_ends_with() {
    for prepared in [false, true] {
        let Some(fx) = Fixture::start("replayed_layout") else {
            return;
        };
        if prepared && fx.major() < 15 {
            return;
        }
        fx.each(&[
            "CREATE TABLE t(id int PRIMARY KEY, v int, z int)",
            "INSERT INTO t VALUES (1, 1, 1), (2, 2, 2)",
            "CREATE PUBLICATION p FOR TABLE t",
        ]);
        let (sink, failures) = sink_failing_after_add_column(&fx);
        let cfg = if prepared { two_phase(fx.config("s", "p")) } else { fx.config("s", "p") };
        let mirror = Mirror::start(cfg, sink);
        mirror.wait_ready();
        let transaction = |changes: &str| {
            fx.sql(&if prepared {
                format!("BEGIN; {changes}; PREPARE TRANSACTION 'x'")
            } else {
                format!("BEGIN; {changes}; COMMIT")
            });
            if prepared {
                fx.sql("COMMIT PREPARED 'x'");
            }
        };
        transaction(
            "UPDATE t SET v = v + 10 WHERE id = 1; ALTER TABLE t ADD COLUMN c int; \
             UPDATE t SET c = 5 WHERE id = 2",
        );
        fx.wait_live("t", "id, v, z, c", &["1|11|1|null", "2|2|2|5"]);
        assert_eq!(failures.load(Ordering::SeqCst), 1, "prepared: {prepared}");

        transaction(
            "UPDATE t SET v = v + 10 WHERE id = 1; ALTER TABLE t RENAME COLUMN v TO w; \
             ALTER TABLE t DROP COLUMN z; ALTER TABLE t ADD COLUMN d int; \
             UPDATE t SET d = 7 WHERE id = 2",
        );
        fx.wait_live("t", "id, w, c, d", &["1|21|null|null", "2|2|5|7"]);
        assert_eq!(failures.load(Ordering::SeqCst), 2, "prepared: {prepared}");
        assert_eq!(fx.columns("t"), ["id", "w", "c", "d"]);
        mirror.stop().unwrap();
    }
}

/// A prepared transaction that stays open makes PostgreSQL send later transactions again after a
/// restart. They were applied already, so their older layouts change nothing.
#[test]
fn restart_with_an_open_prepared_transaction_keeps_the_current_layout() {
    let Some(fx) = Fixture::start("held_prepare") else {
        return;
    };
    if fx.major() < 15 {
        return;
    }
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, v int)",
        "CREATE TABLE other(id int PRIMARY KEY)",
        "CREATE PUBLICATION p FOR TABLE t, other",
    ]);
    let mirror = fx.mirror(two_phase(fx.config("s", "p")));
    fx.sql("BEGIN; INSERT INTO other VALUES (1); PREPARE TRANSACTION 'held'");
    fx.each(&[
        "INSERT INTO t VALUES (1, 1)",
        "ALTER TABLE t ADD COLUMN c int",
        "INSERT INTO t VALUES (2, 2, 2)",
        "ALTER TABLE t RENAME COLUMN v TO w",
        "INSERT INTO t VALUES (3, 3, 3)",
    ]);
    fx.wait_live("t", "id, w, c", &["1|1|null", "2|2|2", "3|3|3"]);
    mirror.stop().unwrap();

    let layout_changes = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&layout_changes);
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        if let SinkCall::Ddl(_) = call {
            count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let mirror = Mirror::start(two_phase(fx.config("s", "p")), sink);
    mirror.wait_ready();
    fx.sql("INSERT INTO t VALUES (4, 4, 4)");
    fx.wait_live("t", "id, w, c", &["1|1|null", "2|2|2", "3|3|3", "4|4|4"]);
    assert_eq!(fx.live("other", "id").len(), 0);
    fx.sql("COMMIT PREPARED 'held'");
    fx.wait_live("other", "id", &["1"]);
    assert_eq!(layout_changes.load(Ordering::SeqCst), 0, "nothing is changed or copied again");
    mirror.stop().unwrap();
}

/// A rename back to an earlier name, and another column that takes that name, are new changes and
/// not a replay of the first rename.
#[test]
fn earlier_column_names_can_be_used_again() {
    for prepared in [false, true] {
        let Some(fx) = Fixture::start("rename_back") else {
            return;
        };
        if prepared && fx.major() < 15 {
            return;
        }
        fx.each(&[
            "CREATE TABLE t(id int PRIMARY KEY, a text)",
            "INSERT INTO t VALUES (1, 'one'), (2, 'two')",
            "CREATE PUBLICATION p FOR TABLE t",
        ]);
        let cfg = || if prepared { two_phase(fx.config("s", "p")) } else { fx.config("s", "p") };
        let change = |statements: &str| {
            fx.sql(&if prepared {
                format!("BEGIN; {statements}; PREPARE TRANSACTION 'x'")
            } else {
                format!("BEGIN; {statements}; COMMIT")
            });
            if prepared {
                fx.sql("COMMIT PREPARED 'x'");
            }
        };
        let mirror = fx.mirror(cfg());
        change("ALTER TABLE t RENAME COLUMN a TO b; UPDATE t SET b = 'x' WHERE id = 1");
        fx.wait_live("t", "id, b", &["1|x", "2|two"]);
        change("ALTER TABLE t RENAME COLUMN b TO a; UPDATE t SET a = 'y' WHERE id = 1");
        fx.wait_live("t", "id, a", &["1|y", "2|two"]);
        assert_eq!(fx.columns("t"), ["id", "a"]);

        // There and back within one transaction, with changes under both names.
        change(
            "ALTER TABLE t RENAME COLUMN a TO b; UPDATE t SET b = 'p' WHERE id = 1; \
             ALTER TABLE t RENAME COLUMN b TO a; UPDATE t SET a = 'q' WHERE id = 2",
        );
        fx.wait_live("t", "id, a", &["1|p", "2|q"]);
        assert_eq!(fx.columns("t"), ["id", "a"]);

        // The earlier name returns as another column, whose old rows are empty.
        change("ALTER TABLE t RENAME COLUMN a TO b; UPDATE t SET b = 'r' WHERE id = 1");
        fx.wait_live("t", "id, b", &["1|r", "2|q"]);
        change("ALTER TABLE t DROP COLUMN b, ADD COLUMN a text; UPDATE t SET a = 's' WHERE id = 1");
        fx.wait_live("t", "id, a", &["1|s", "2|null"]);
        assert_eq!(fx.columns("t"), ["id", "a"]);

        // The earlier name returns while the renamed column moves on to a third one, all while the
        // mirror is stopped, and with a checkpoint that does not say which transaction renamed it.
        change("ALTER TABLE t RENAME COLUMN a TO b; UPDATE t SET b = 't' WHERE id = 2");
        fx.wait_live("t", "id, b", &["1|s", "2|t"]);
        mirror.stop().unwrap();
        let mut ck = fx.checkpoint("s");
        for ddl in ck.table_column_ddl.values_mut() {
            assert!(!ddl.alias_xids.is_empty());
            ddl.alias_xids.clear();
        }
        ck.save(&fx.checkpoint_path("s"), None, None).unwrap();
        change(
            "ALTER TABLE t RENAME COLUMN b TO c; ALTER TABLE t ADD COLUMN a text; \
             UPDATE t SET a = 'u' WHERE id = 1",
        );
        let mirror = fx.mirror(cfg());
        fx.wait_live("t", "id, c, a", &["1|s|u", "2|t|null"]);
        assert_eq!(fx.columns("t").len(), 3);
        mirror.stop().unwrap();
    }
}

/// While a prepared transaction is open, a restart decodes later transactions again. PostgreSQL
/// sends a layout only once per connection, so a transaction that was applied already can be the
/// one it comes with, while the next transaction still has to be applied.
#[test]
fn layout_sent_with_an_applied_transaction_is_used_by_the_next_one() {
    let changes = [
        "ALTER TABLE t RENAME COLUMN a TO b; UPDATE t SET b = 'y' WHERE id = 2",
        "ALTER TABLE t ADD COLUMN c text; UPDATE t SET c = 'y' WHERE id = 2",
    ];
    for (applied_is_prepared, change) in [(false, changes[0]), (true, changes[0]), (true, changes[1])] {
        let Some(fx) = Fixture::start("applied_layout") else {
            return;
        };
        if fx.major() < 15 {
            return;
        }
        fx.each(&[
            "CREATE TABLE t(id int PRIMARY KEY, a text)",
            "INSERT INTO t VALUES (1, 'one'), (2, 'two')",
            "CREATE TABLE other(id int PRIMARY KEY)",
            "CREATE PUBLICATION p FOR TABLE t, other",
        ]);
        let (armed, failed) = (AtomicBool::new(false), Arc::new(AtomicBool::new(false)));
        let has_failed = Arc::clone(&failed);
        let sink = HookedSink::wrap(fx.sink(), move |call| {
            match call {
                SinkCall::Ddl(sql) if sql.contains("RENAME COLUMN") || sql.contains("`c`") => {
                    armed.store(true, Ordering::SeqCst);
                }
                SinkCall::Insert("t", _) if armed.swap(false, Ordering::SeqCst) => {
                    has_failed.store(true, Ordering::SeqCst);
                    return Err(DbError::Http("destination unreachable".into()));
                }
                _ => {}
            }
            Ok(())
        });
        let mirror = Mirror::start(two_phase(fx.config("s", "p")), sink);
        mirror.wait_ready();
        fx.sql("BEGIN; INSERT INTO other VALUES (1); PREPARE TRANSACTION 'held'");
        if applied_is_prepared {
            fx.sql("BEGIN; INSERT INTO t VALUES (3, 'three'); PREPARE TRANSACTION 'x'");
            fx.sql("COMMIT PREPARED 'x'");
        } else {
            fx.sql("INSERT INTO t VALUES (3, 'three')");
        }
        fx.wait_live("t", "id, a", &["1|one", "2|two", "3|three"]);
        fx.sql(&format!("BEGIN; UPDATE t SET a = 'x' WHERE id = 1; {change}; COMMIT"));
        if change.contains("RENAME") {
            fx.wait_live("t", "id, b", &["1|x", "2|y", "3|three"]);
        } else {
            fx.wait_live("t", "id, a, c", &["1|x|null", "2|two|y", "3|three|null"]);
        }
        assert!(failed.load(Ordering::SeqCst), "the transaction was written twice");
        fx.sql("COMMIT PREPARED 'held'");
        fx.wait_live("other", "id", &["1"]);
        mirror.stop().unwrap();
    }
}

/// One transaction renames a column back to an earlier name, writes, and then uses the free name
/// for a new column. Each row keeps its values under the names it was written with.
#[test]
fn names_that_change_again_within_a_prepared_transaction() {
    let Some(fx) = Fixture::start("names_again") else {
        return;
    };
    if fx.major() < 15 {
        return;
    }
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, a text, n int)",
        "INSERT INTO t VALUES (1, 'one', 1), (2, 'two', 2)",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    let mirror = fx.mirror(two_phase(fx.config("s", "p")));
    let prepared = |statements: &str| {
        fx.sql(&format!("BEGIN; {statements}; PREPARE TRANSACTION 'x'"));
        // The mirror decodes it before it is committed.
        let prepared = mirror.metrics.two_phase_prepared_total.load(Ordering::Relaxed);
        std::thread::sleep(std::time::Duration::from_millis(u64::from(prepared == 0) * 200 + 200));
        fx.sql("COMMIT PREPARED 'x'");
    };
    fx.sql("BEGIN; ALTER TABLE t RENAME COLUMN a TO b; UPDATE t SET b = 'x' WHERE id = 1; COMMIT");
    fx.wait_live("t", "id, b", &["1|x", "2|two"]);
    prepared(
        "ALTER TABLE t RENAME COLUMN b TO a; UPDATE t SET a = 'p' WHERE id = 1; \
         ALTER TABLE t ADD COLUMN b text; UPDATE t SET b = 'q' WHERE id = 2",
    );
    fx.wait_live("t", "id, a, b", &["1|p|null", "2|two|q"]);
    prepared(
        "ALTER TABLE t DROP COLUMN b; UPDATE t SET a = 'r' WHERE id = 1; \
         ALTER TABLE t ADD COLUMN b text; UPDATE t SET b = 's' WHERE id = 1",
    );
    fx.wait_live("t", "id, a, b", &["1|r|s", "2|two|null"]);

    // A copy of the whole table ends the time of the earlier names.
    fx.sql("BEGIN; ALTER TABLE t RENAME COLUMN a TO c; UPDATE t SET c = 'u' WHERE id = 1; COMMIT");
    fx.wait_live("t", "id, c, b", &["1|u|s", "2|two|null"]);
    fx.sql("BEGIN; ALTER TABLE t DROP COLUMN n, ADD COLUMN n int; UPDATE t SET n = 5 WHERE id = 1; COMMIT");
    fx.wait_live("t", "id, c, n", &["1|u|5", "2|two|null"]);
    prepared("ALTER TABLE t RENAME COLUMN c TO a; UPDATE t SET a = 'v' WHERE id = 1");
    fx.wait_live("t", "id, a, n", &["1|v|5", "2|two|null"]);
    assert_eq!(fx.columns("t").len(), 4);
    mirror.stop().unwrap();
}

/// PostgreSQL sends an open transaction in parts, and other transactions change the same table in
/// between. The layouts of the open one stay known until it ends.
#[test]
fn streamed_rename_with_other_changes_in_between() {
    let Some(fx) = Fixture::start_with("streamed_rename", &["logical_decoding_work_mem=64kB"]) else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, v int, pad text)",
        "INSERT INTO t SELECT g, g, repeat('x', 1000) FROM generate_series(1, 200) g",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    let mut cfg = fx.config("s", "p");
    cfg.pgoutput_streaming = true;
    let mirror = fx.mirror(cfg);
    fx.sql("ALTER TABLE t ADD COLUMN c text");
    let mut open = fx.session();
    open.run("BEGIN; UPDATE t SET c = 'x';");
    fx.sql("INSERT INTO t VALUES (1000, 1, 'p', 'q')");
    fx.wait_live("t", "id", &(1..=200).chain([1000]).map(|i| i.to_string()).collect::<Vec<_>>()
        .iter().map(String::as_str).collect::<Vec<_>>());
    open.run("ALTER TABLE t RENAME COLUMN c TO d; UPDATE t SET d = 'y' WHERE id = 1; COMMIT;");
    let mut want = vec!["1|y".to_string()];
    want.extend((2..=200).map(|id| format!("{id}|x")));
    want.push("1000|q".into());
    fx.wait_live("t", "id, d", &want.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(mirror.metrics.streamed_tx_committed_total.load(Ordering::Relaxed) > 0);
    assert_eq!(fx.columns("t").len(), 4);
    mirror.stop().unwrap();
}

/// A prepared transaction that was applied before a restart shows only at its commit that it was.
/// Until then its layout, which has a column that was dropped later, is not applied again.
#[test]
fn applied_prepared_transaction_does_not_bring_back_a_dropped_column() {
    let Some(fx) = Fixture::start("dropped_later") else {
        return;
    };
    if fx.major() < 15 {
        return;
    }
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, v int, z int)",
        "INSERT INTO t VALUES (1, 1, 1)",
        "CREATE TABLE other(id int PRIMARY KEY)",
        "CREATE PUBLICATION p FOR TABLE t, other",
    ]);
    let mirror = fx.mirror(two_phase(fx.config("s", "p")));
    fx.each(&[
        "BEGIN; INSERT INTO other VALUES (1); PREPARE TRANSACTION 'held'",
        "BEGIN; UPDATE t SET z = 2 WHERE id = 1; PREPARE TRANSACTION 'x'",
        "COMMIT PREPARED 'x'",
        "ALTER TABLE t DROP COLUMN z",
        "UPDATE t SET v = 2 WHERE id = 1",
    ]);
    fx.wait_live("t", "id, v", &["1|2"]);
    mirror.stop().unwrap();
    fx.each(&["ALTER TABLE t ADD COLUMN z text", "UPDATE t SET z = 'w' WHERE id = 1"]);
    let mirror = fx.mirror(two_phase(fx.config("s", "p")));
    fx.wait_live("t", "id, v, z", &["1|2|w"]);
    fx.sql("COMMIT PREPARED 'held'");
    fx.wait_live("other", "id", &["1"]);
    mirror.stop().unwrap();
}

/// While the mirror is stopped, a column is added, dropped and added again in separate commits. The
/// catalog then describes the last column, and the values of the first one must not stay.
#[test]
fn column_added_dropped_and_added_again_while_stopped_reads_null() {
    let Some(fx) = Fixture::start("readd_while_stopped") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY, v int)",
        "INSERT INTO t VALUES (1, 1), (2, 2)",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    fx.mirror(fx.config("s", "p")).stop().unwrap();
    fx.each(&[
        "ALTER TABLE t ADD COLUMN c text",
        "UPDATE t SET c = 'old' WHERE id = 1",
        "ALTER TABLE t DROP COLUMN c",
        "UPDATE t SET v = 9 WHERE id = 2",
        "ALTER TABLE t ADD COLUMN c text",
        "UPDATE t SET c = 'new' WHERE id = 2",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.wait_live("t", "id, v, c", &["1|1|null", "2|9|new"]);
    mirror.stop().unwrap();
}
