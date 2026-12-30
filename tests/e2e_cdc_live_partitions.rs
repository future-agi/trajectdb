//! Live-PostgreSQL tests: partitioned tables published through their root.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::pg_mirror_live::{wait_until, Fixture, HookedSink, Mirror, SinkCall};

/// `ev`, partitioned by month, with partitions `ev_a` and `ev_b`. The columns of `ev_b` have
/// another order than those of `ev`.
fn events(tag: &str) -> Option<Fixture> {
    let fx = Fixture::start(tag)?;
    fx.each(&[
        "CREATE TABLE ev(id int, d date, v text, PRIMARY KEY (id, d)) PARTITION BY RANGE (d)",
        "CREATE TABLE ev_a PARTITION OF ev FOR VALUES FROM ('2026-01-01') TO ('2026-02-01')",
        "CREATE TABLE ev_b(v text, d date NOT NULL, id int NOT NULL, PRIMARY KEY (id, d))",
        "ALTER TABLE ev ATTACH PARTITION ev_b FOR VALUES FROM ('2026-02-01') TO ('2026-03-01')",
        "INSERT INTO ev VALUES (1, '2026-01-05', 'a'), (2, '2026-02-05', 'b')",
        "CREATE PUBLICATION p FOR TABLE ev WITH (publish_via_partition_root = true)",
    ]);
    Some(fx)
}

/// PostgreSQL announces each partition before its first change, but the change arrives under the
/// partitioned table. Only that table is mirrored.
#[test]
fn partitions_published_through_their_root_are_not_mirrored_on_their_own() {
    let Some(fx) = events("leaf_relation") else {
        return;
    };
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.each(&[
        "INSERT INTO ev VALUES (3, '2026-01-06', 'c')",
        "UPDATE ev SET v = 'B' WHERE id = 2",
        "ALTER TABLE ev ADD COLUMN w int",
        "INSERT INTO ev VALUES (4, '2026-02-06', 'd', 4)",
    ]);
    fx.wait_live("ev", "id, v, w", &["1|a|null", "2|B|null", "3|c|null", "4|d|4"]);
    mirror.stop().unwrap();

    // The partition of the first change is gone before the mirror reads it.
    fx.each(&[
        "UPDATE ev SET v = 'A' WHERE id = 1",
        "ALTER TABLE ev DETACH PARTITION ev_a",
        "DROP TABLE ev_a",
        "UPDATE ev SET v = 'BB' WHERE id = 2",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.wait_live("ev", "id, v, w", &["1|A|null", "2|BB|null", "3|c|null", "4|d|4"]);
    mirror.stop().unwrap();
    assert!(!fx.has_table("ev_a") && !fx.has_table("ev_b"));
    assert_eq!(fx.checkpoint("s").tables.keys().collect::<Vec<_>>(), ["public.ev"]);
}

/// The publication names the schema of the partitions but not that of their partitioned table, so
/// each partition is published under its own name and mirrored on its own.
#[test]
fn partitions_published_by_their_schema_are_mirrored() {
    let Some(fx) = Fixture::start("leaf_schema") else {
        return;
    };
    fx.each(&[
        "CREATE SCHEMA part",
        "CREATE TABLE r(id int, d date, PRIMARY KEY (id, d)) PARTITION BY RANGE (d)",
        "CREATE TABLE part.r_a PARTITION OF r FOR VALUES FROM ('2026-01-01') TO ('2026-02-01')",
        "INSERT INTO r VALUES (1, '2026-01-05')",
        "CREATE PUBLICATION p FOR TABLES IN SCHEMA part WITH (publish_via_partition_root = true)",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.each(&[
        "CREATE TABLE part.r_b PARTITION OF r FOR VALUES FROM ('2026-02-01') TO ('2026-03-01')",
        "INSERT INTO r VALUES (2, '2026-01-06'), (3, '2026-02-05')",
    ]);
    fx.wait_live("r_a", "id", &["1", "2"]);
    fx.wait_live("r_b", "id", &["3"]);
    assert!(!fx.has_table("r"));
    mirror.stop().unwrap();
}

/// PostgreSQL sends no rows for `ATTACH PARTITION`, so the mirror copies what the partition had
/// before it was attached. The mirror's role may read only the partitioned table.
#[test]
fn rows_of_an_attached_partition_are_copied() {
    let Some(fx) = events("attach") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE ev_rest PARTITION OF ev DEFAULT",
        "INSERT INTO ev VALUES (10, '2026-04-01', 'r'), (11, '2026-04-02', 'r'), \
         (12, '2026-05-01', 'r')",
        "CREATE ROLE cdc LOGIN REPLICATION PASSWORD 'cdc_password'",
        "GRANT SELECT ON ev TO cdc",
    ]);
    let copies = Arc::new(AtomicUsize::new(0));
    let start = || {
        let count = Arc::clone(&copies);
        let sink = HookedSink::wrap(fx.sink(), move |call| {
            if let SinkCall::Ddl(sql) = call {
                assert!(!sql.contains("TRUNCATE"), "{sql}");
            }
            if let SinkCall::Insert(..) = call {
                count.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        });
        let mirror = Mirror::start(fx.config_as("s", "p", "cdc", "cdc_password"), sink);
        mirror.wait_ready();
        mirror
    };
    let mirror = start();
    fx.each(&[
        "CREATE TABLE ev_c(LIKE ev INCLUDING ALL)",
        "INSERT INTO ev_c SELECT g, '2026-03-01', 'c' FROM generate_series(100, 109) g",
        "ALTER TABLE ev ATTACH PARTITION ev_c FOR VALUES FROM ('2026-03-01') TO ('2026-04-01')",
    ]);
    // No row of `ev` changes, so only the comparison with the catalog can notice it.
    wait_until("the attached rows", || fx.live("ev", "id").len() == 15);
    fx.each(&["UPDATE ev SET v = 'x' WHERE id = 100", "DELETE FROM ev WHERE id > 101"]);
    fx.wait_live("ev", "id, v", &["1|a", "2|b", "10|r", "11|r", "12|r", "100|x", "101|c"]);

    // Rows that move from the default partition into a new one are deleted from the partitioned
    // table as far as PostgreSQL sends it, in the transaction that attaches them.
    let split = |partition: &str, from: &str, to: &str| {
        fx.sql(&format!(
            "BEGIN; CREATE TABLE {partition}(LIKE ev INCLUDING ALL); \
             WITH moved AS (DELETE FROM ev_rest WHERE d >= '{from}' AND d < '{to}' RETURNING *) \
             INSERT INTO {partition} SELECT * FROM moved; \
             ALTER TABLE ev ATTACH PARTITION {partition} FOR VALUES FROM ('{from}') TO ('{to}'); \
             COMMIT"
        ));
    };
    split("ev_d", "2026-04-01", "2026-05-01");
    let ck_has = |name: &str| {
        let ck = fx.checkpoint("s");
        ck.partition_leaves["public.ev"].values().any(|leaf| leaf.name == name)
    };
    wait_until("the split partition", || ck_has("public.ev_d"));
    fx.sql("UPDATE ev SET v = 'y' WHERE id = 1");
    let all = ["1|y", "2|b", "10|r", "11|r", "12|r", "100|x", "101|c"];
    fx.wait_live("ev", "id, v", &all);
    mirror.stop().unwrap();

    // The same while the mirror is stopped: it copies the partition before it reads the deletes.
    split("ev_e", "2026-05-01", "2026-06-01");
    let mirror = start();
    fx.sql("UPDATE ev SET v = 'Y' WHERE id = 1");
    let all = ["1|Y", "2|b", "10|r", "11|r", "12|r", "100|x", "101|c"];
    fx.wait_live("ev", "id, v", &all);
    wait_until("the second split partition", || ck_has("public.ev_e"));
    fx.wait_live("ev", "id, v", &all);
    mirror.stop().unwrap();

    // Known partitions are not copied again.
    let before = copies.load(Ordering::SeqCst);
    let mirror = start();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    mirror.stop().unwrap();
    assert_eq!(copies.load(Ordering::SeqCst), before);
}

/// The rows of a detached partition stay in the mirror. When it is attached again, its rows may
/// have changed unseen, so the table is copied again.
#[test]
fn partition_attached_again_brings_its_changes() {
    let Some(fx) = events("reattach") else {
        return;
    };
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.sql("ALTER TABLE ev DETACH PARTITION ev_a");
    wait_until("the detached partition", || {
        let ck = fx.checkpoint("s");
        ck.partition_leaves["public.ev"].values().any(|leaf| leaf.detached)
    });
    fx.sql("INSERT INTO ev VALUES (3, '2026-02-06', 'c')");
    fx.wait_live("ev", "id, v", &["1|a", "2|b", "3|c"]);
    fx.each(&[
        "DELETE FROM ev_a WHERE id = 1",
        "INSERT INTO ev_a VALUES (4, '2026-01-07', 'd')",
        "ALTER TABLE ev ATTACH PARTITION ev_a FOR VALUES FROM ('2026-01-01') TO ('2026-02-01')",
    ]);
    fx.wait_live("ev", "id, v", &["2|b", "3|c", "4|d"]);

    // A partition that is dropped is forgotten, and its rows stay.
    fx.each(&["ALTER TABLE ev DETACH PARTITION ev_a", "DROP TABLE ev_a"]);
    wait_until("the dropped partition", || {
        fx.checkpoint("s").partition_leaves["public.ev"].len() == 1
    });
    fx.sql("INSERT INTO ev VALUES (5, '2026-02-07', 'e')");
    fx.wait_live("ev", "id, v", &["2|b", "3|c", "4|d", "5|e"]);
    mirror.stop().unwrap();
}

/// `DETACH PARTITION ... CONCURRENTLY` first marks the partition and then waits for older
/// transactions. Until it ends, the partition is neither attached again nor a reason to copy the
/// table, whose destination may have rows PostgreSQL has no more.
#[test]
fn partition_that_is_being_detached_does_not_start_a_copy() {
    let Some(fx) = events("detaching") else {
        return;
    };
    fx.sql("CREATE TABLE ev_c PARTITION OF ev FOR VALUES FROM ('2026-03-01') TO ('2026-04-01')");
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.each(&["ALTER TABLE ev DETACH PARTITION ev_b", "DROP TABLE ev_b"]);
    let is_detached = || {
        let ck = fx.checkpoint("s");
        ck.partition_leaves["public.ev"].values().any(|leaf| leaf.detached)
    };
    wait_until("the dropped partition", || {
        !is_detached() && fx.checkpoint("s").partition_leaves["public.ev"].len() == 2
    });
    let mut reader = fx.session();
    reader.run("BEGIN; SELECT count(*) FROM ev \\gset");
    let psql = fx.psql();
    let detach = std::thread::spawn(move || {
        psql.sql("ALTER TABLE ev DETACH PARTITION ev_a CONCURRENTLY");
    });
    wait_until("the marked partition", || {
        fx.sql("SELECT count(*) FROM pg_inherits WHERE inhdetachpending").trim() == "1"
    });
    wait_until("the detached partition", is_detached);
    fx.sql("INSERT INTO ev VALUES (3, '2026-03-05', 'c')");
    fx.wait_live("ev", "id, v", &["1|a", "2|b", "3|c"]);
    reader.run("COMMIT;");
    detach.join().unwrap();
    fx.sql("INSERT INTO ev VALUES (4, '2026-03-06', 'd')");
    fx.wait_live("ev", "id, v", &["1|a", "2|b", "3|c", "4|d"]);
    mirror.stop().unwrap();
}

/// An update that keeps a large value needs the row in the destination. In a partition that was
/// just attached the row may still be missing, and its copy may wait for an open transaction.
#[test]
fn large_values_in_a_just_attached_partition_are_kept() {
    let Some(fx) = events("attach_toast") else {
        return;
    };
    fx.sql("ALTER TABLE ev ALTER v SET STORAGE EXTERNAL, ADD COLUMN n int");
    let mut cfg = fx.config("s", "p");
    // Too long for the regular comparison with the catalog.
    cfg.status_interval = std::time::Duration::from_secs(60);
    let mirror = fx.mirror(cfg.clone());
    let attach = |partition: &str, id: u32, from: &str, to: &str| {
        fx.each(&[
            &format!("CREATE TABLE {partition}(LIKE ev INCLUDING ALL)"),
            &format!("INSERT INTO {partition} VALUES ({id}, '{from}', repeat('c', 5000), 0)"),
            &format!(
                "ALTER TABLE ev ATTACH PARTITION {partition} FOR VALUES FROM ('{from}') TO ('{to}')"
            ),
        ]);
    };
    attach("ev_c", 100, "2026-03-01", "2026-04-01");
    fx.sql("UPDATE ev SET n = 1 WHERE id = 100");
    let rows = "id, n, length(v)";
    fx.wait_live("ev", rows, &["1|null|1", "2|null|1", "100|1|5000"]);

    attach("ev_d", 200, "2026-04-01", "2026-05-01");
    let mut writer = fx.session();
    writer.run("BEGIN; INSERT INTO ev VALUES (201, '2026-04-02', 'open', 0);");
    fx.sql("UPDATE ev SET n = 1 WHERE id = 200");
    fx.sql("UPDATE ev SET n = 2 WHERE id = 100");
    fx.wait_live("ev", rows, &["1|null|1", "2|null|1", "100|2|5000"]);
    mirror.stop().unwrap();
    let mirror = fx.mirror(cfg);
    fx.sql("UPDATE ev SET n = 2 WHERE id = 200");
    fx.sql("UPDATE ev SET n = 3 WHERE id = 100");
    fx.wait_live("ev", rows, &["1|null|1", "2|null|1", "100|3|5000"]);
    writer.run("COMMIT;");
    let all = ["1|null|1", "2|null|1", "100|3|5000", "200|2|5000", "201|0|4"];
    fx.wait_live("ev", rows, &all);
    fx.sql("UPDATE ev SET n = 3 WHERE id = 200");
    fx.wait_live("ev", rows, &["1|null|1", "2|null|1", "100|3|5000", "200|3|5000", "201|0|4"]);
    mirror.stop().unwrap();
}

/// The mirror's role needs no privilege on a partition or on its schema, and the partition can
/// have any name, because only the partitioned table is mirrored.
#[test]
fn partitions_the_role_cannot_use_do_not_stop_the_mirror() {
    let Some(fx) = events("leaf_names") else {
        return;
    };
    fx.each(&[
        "CREATE ROLE cdc LOGIN REPLICATION PASSWORD 'cdc_password'",
        "GRANT SELECT ON ev TO cdc",
        "CREATE SCHEMA part",
        "CREATE TABLE part.ev_c PARTITION OF ev FOR VALUES FROM ('2026-03-01') TO ('2026-04-01')",
        "CREATE TABLE \"ev_2026-04\" PARTITION OF ev FOR VALUES FROM ('2026-04-01') TO ('2026-05-01')",
        "CREATE TABLE \"ev_2026-05\" PARTITION OF ev FOR VALUES FROM ('2026-05-01') TO ('2026-06-01')",
    ]);
    for streaming in [false, true] {
        let mut cfg = fx.config_as("s", "p", "cdc", "cdc_password");
        cfg.pgoutput_streaming = streaming;
        let mirror = fx.mirror(cfg);
        let id = if streaming { 20 } else { 10 };
        fx.sql(&format!(
            "INSERT INTO ev VALUES ({id}, '2026-03-05', 'c'), ({}, '2026-04-05', 'd')",
            id + 1
        ));
        fx.wait_live("ev", "id, v", match streaming {
            false => &["1|a", "2|b", "10|c", "11|d"],
            true => &["1|a", "2|b", "10|c", "11|d", "12|e", "20|c", "21|d"],
        });
        mirror.stop().unwrap();
        if !streaming {
            // This partition is gone before the mirror reads its change.
            fx.each(&[
                "INSERT INTO ev VALUES (12, '2026-05-05', 'e')",
                "ALTER TABLE ev DETACH PARTITION \"ev_2026-05\"",
                "DROP TABLE \"ev_2026-05\"",
            ]);
        }
    }
    assert_eq!(fx.checkpoint("s").tables.keys().collect::<Vec<_>>(), ["public.ev"]);
}

/// PostgreSQL publishes a partition together with its partitioned table, also when only the schema
/// of the partitioned table is in the publication.
#[test]
fn partitions_in_another_schema_than_their_table_are_mirrored() {
    let Some(fx) = events("other_schema") else {
        return;
    };
    fx.sql("CREATE SCHEMA part");
    fx.sql("CREATE PUBLICATION q FOR TABLES IN SCHEMA public");
    let mut cfg = fx.config("s", "q");
    // Too long for the regular comparison with the publication.
    cfg.status_interval = std::time::Duration::from_secs(60);
    let mirror = fx.mirror(cfg);
    fx.each(&[
        "CREATE TABLE part.ev_c PARTITION OF ev FOR VALUES FROM ('2026-03-01') TO ('2026-04-01')",
        "INSERT INTO ev VALUES (3, '2026-03-05', 'c')",
        "INSERT INTO ev VALUES (4, '2026-03-06', 'd')",
    ]);
    fx.wait_live("ev_c", "id, v", &["3|c", "4|d"]);
    mirror.stop().unwrap();
}

/// A table that is filled first and then attached is mirrored on its own until then. Afterwards
/// its changes arrive under the partitioned table, and it is not copied again.
#[test]
fn table_that_becomes_a_partition_is_not_copied_again() {
    let Some(fx) = events("staging") else {
        return;
    };
    fx.sql("CREATE PUBLICATION q FOR ALL TABLES WITH (publish_via_partition_root = true)");
    let truncated = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&truncated);
    let sink = HookedSink::wrap(fx.sink(), move |call| {
        if let SinkCall::Ddl(sql) = call
            && sql.contains("TRUNCATE")
        {
            count.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    });
    let mirror = Mirror::start(fx.config("s", "q"), sink);
    mirror.wait_ready();
    fx.sql("CREATE TABLE ev_c(LIKE ev INCLUDING ALL)");
    fx.sql("INSERT INTO ev_c VALUES (100, '2026-03-01', 'c')");
    fx.wait_live("ev_c", "id, v", &["100|c"]);
    let before = truncated.load(Ordering::SeqCst);
    fx.sql("ALTER TABLE ev ATTACH PARTITION ev_c FOR VALUES FROM ('2026-03-01') TO ('2026-04-01')");
    wait_until("the table to leave the publication", || {
        fx.checkpoint("s").pub_membership_ids["public.ev_c"] == "__dropped__"
    });
    fx.wait_live("ev", "id, v", &["1|a", "2|b", "100|c"]);
    // PostgreSQL announces the partition again before each of these changes.
    for id in 101..104 {
        fx.sql("ANALYZE ev_c");
        fx.sql(&format!("INSERT INTO ev VALUES ({id}, '2026-03-02', 'c')"));
        wait_until("the new row", || fx.live("ev", "id").len() as u32 == id - 97);
    }
    assert_eq!(truncated.load(Ordering::SeqCst), before);
    mirror.stop().unwrap();
}

/// A partitioned table that is dropped does not keep the mirror from noticing new partitions of
/// other tables.
#[test]
fn dropped_table_does_not_hide_partitions_of_other_tables() {
    let Some(fx) = events("dropped_root") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a_ev(id int, d date, PRIMARY KEY (id, d)) PARTITION BY RANGE (d)",
        "CREATE TABLE a_ev_1 PARTITION OF a_ev FOR VALUES FROM ('2026-01-01') TO ('2026-02-01')",
        "ALTER PUBLICATION p ADD TABLE a_ev",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.each(&[
        "DROP TABLE a_ev",
        "CREATE TABLE ev_c(LIKE ev INCLUDING ALL)",
        "INSERT INTO ev_c VALUES (100, '2026-03-01', 'c')",
        "ALTER TABLE ev ATTACH PARTITION ev_c FOR VALUES FROM ('2026-03-01') TO ('2026-04-01')",
    ]);
    fx.wait_live("ev", "id, v", &["1|a", "2|b", "100|c"]);
    mirror.stop().unwrap();
}

/// While the mirror is stopped, the table is truncated and a partition with rows is attached. The
/// `TRUNCATE` arrives after the partition was copied and must not take its rows with it.
#[test]
fn truncate_before_an_attached_partition_keeps_its_rows() {
    let Some(fx) = events("attach_truncate") else {
        return;
    };
    fx.mirror(fx.config("s", "p")).stop().unwrap();
    fx.each(&[
        "TRUNCATE ev",
        "CREATE TABLE ev_c(LIKE ev INCLUDING ALL)",
        "INSERT INTO ev_c VALUES (100, '2026-03-01', 'c')",
        "ALTER TABLE ev ATTACH PARTITION ev_c FOR VALUES FROM ('2026-03-01') TO ('2026-04-01')",
        "INSERT INTO ev VALUES (3, '2026-02-06', 'd')",
    ]);
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.wait_live("ev", "id, v", &["3|d", "100|c"]);
    mirror.stop().unwrap();
}

/// Copies an attached HASH partition while the mirror's role has the setting `test.hash`. The hash
/// function of the partitioned table sleeps when it is `slow` and fails when it is `fail`. The
/// other partition has 50 rows, so a slow read through the partitioned table finds the first row
/// after five seconds.
fn attach_hash_partition(tag: &str, hash: &str, may_read_partition: bool) {
    let Some(fx) = Fixture::start_with(tag, &["wal_sender_timeout=3s"]) else {
        return;
    };
    fx.each(&[
        "CREATE FUNCTION test_hash(v int, seed int8) RETURNS int8 IMMUTABLE STRICT \
         LANGUAGE plpgsql AS $$ BEGIN \
         IF current_setting('test.hash', true) = 'slow' THEN PERFORM pg_sleep(0.1); END IF; \
         IF current_setting('test.hash', true) = 'fail' THEN RAISE 'the whole table is read'; END IF; \
         RETURN v; END $$",
        "CREATE OPERATOR CLASS test_ops FOR TYPE int USING hash \
         AS OPERATOR 1 = (int, int), FUNCTION 2 test_hash(int, int8)",
        "CREATE TABLE h(id int PRIMARY KEY, v text) PARTITION BY HASH (id test_ops)",
        "CREATE TABLE h_0 PARTITION OF h FOR VALUES WITH (MODULUS 2, REMAINDER 0)",
        "INSERT INTO h SELECT g, 'old' FROM generate_series(1, 99, 2) g",
        "CREATE PUBLICATION p FOR TABLE h WITH (publish_via_partition_root = true)",
        "CREATE ROLE cdc LOGIN REPLICATION PASSWORD 'cdc_password'",
        "GRANT SELECT ON h TO cdc",
        &format!("ALTER ROLE cdc SET test.hash = '{hash}'"),
        "CREATE TABLE \"h-1\"(v text, id int PRIMARY KEY)",
        "INSERT INTO \"h-1\" VALUES ('new', 2), ('new', 4)",
    ]);
    if may_read_partition {
        fx.sql("GRANT SELECT ON \"h-1\" TO cdc");
    }
    let mut cfg = fx.config_as("s", "p", "cdc", "cdc_password");
    cfg.socket_timeout = Duration::from_secs(2);
    let new_rows = || {
        let rows = fx.live("h", "id, v");
        rows.into_iter().filter(|row| row.ends_with("new")).collect::<Vec<_>>()
    };
    let attach = "ALTER TABLE h ATTACH PARTITION \"h-1\" FOR VALUES WITH (MODULUS 2, REMAINDER 1)";
    if !may_read_partition {
        // PostgreSQL really sends nothing for longer than the socket timeout.
        let mut impatient = cfg.clone();
        impatient.copy_idle_timeout = Duration::from_millis(2500);
        let mirror = fx.mirror(impatient);
        fx.sql(attach);
        mirror.wait_reported("PostgreSQL sent no COPY data for 2.5 seconds");
        assert_eq!(new_rows(), Vec::<String>::new());
        mirror.stop().unwrap();
    }
    let mirror = fx.mirror(cfg);
    if may_read_partition {
        fx.sql(attach);
    }
    wait_until("the attached rows", || new_rows() == ["2|new", "4|new"]);
    // The replication connection was kept alive meanwhile, and the copy needed one attempt.
    assert_eq!(mirror.metrics.reconnects_total.load(Ordering::SeqCst), 0);
    assert_eq!(mirror.metrics.errors_total.load(Ordering::SeqCst), 0);
    fx.each(&["UPDATE h SET v = 'newer' WHERE id = 2", "DELETE FROM h WHERE id <> 2"]);
    fx.wait_live("h", "id, v", &["2|newer"]);
    mirror.stop().unwrap();
}

/// PostgreSQL cannot prune partitions with the condition of a HASH partition. A role that may read
/// the partition reads only that.
#[test]
fn hash_partition_is_copied_without_a_scan_of_the_table() {
    attach_hash_partition("hash_only", "fail", true);
}

/// A role that may read only the partitioned table scans all of it. That is not cut off when no row
/// arrives within the socket timeout.
#[test]
fn slow_scan_for_a_hash_partition_outlasts_the_socket_timeout() {
    attach_hash_partition("hash_slow", "slow", false);
}

/// A DEFAULT partition is copied with and without a privilege on it. Its own row-level security
/// policies do not apply to a read through the partitioned table.
#[test]
fn rows_of_an_attached_default_partition_are_copied() {
    for grants in [
        &[][..],
        &["GRANT SELECT ON ev_rest TO cdc"][..],
        &["GRANT SELECT ON ev_rest TO cdc", "ALTER TABLE ev_rest ENABLE ROW LEVEL SECURITY"][..],
    ] {
        let Some(fx) = events("attach_default") else {
            return;
        };
        fx.each(&[
            "CREATE ROLE cdc LOGIN REPLICATION PASSWORD 'cdc_password'",
            "GRANT SELECT ON ev TO cdc",
            "CREATE TABLE ev_rest(v text, id int NOT NULL, d date NOT NULL, PRIMARY KEY (id, d))",
            "INSERT INTO ev_rest VALUES ('r', 10, '2026-04-01'), ('r', 11, '2026-05-01')",
        ]);
        fx.each(grants);
        let mirror = fx.mirror(fx.config_as("s", "p", "cdc", "cdc_password"));
        fx.sql("ALTER TABLE ev ATTACH PARTITION ev_rest DEFAULT");
        fx.wait_live("ev", "id, v", &["1|a", "2|b", "10|r", "11|r"]);
        fx.each(&["UPDATE ev SET v = 'x' WHERE id = 10", "DELETE FROM ev WHERE id = 11"]);
        fx.wait_live("ev", "id, v", &["1|a", "2|b", "10|x"]);
        assert_eq!(mirror.metrics.errors_total.load(Ordering::SeqCst), 0, "{grants:?}");
        mirror.stop().unwrap();
    }
}

/// While the copy of an attached partition waits for an open transaction, each update that keeps a
/// large value of it finds no row in the destination. These updates do not each compare the
/// partitions with the catalog, and one in a partition attached later still gets its row.
#[test]
fn updates_that_wait_for_a_partition_share_one_comparison() {
    let Some(fx) = Fixture::start_with("shared_comparison", &["log_statement=all"]) else {
        return;
    };
    fx.each(&[
        "CREATE TABLE ev(id int PRIMARY KEY, n int, v text) PARTITION BY RANGE (id)",
        "ALTER TABLE ev ALTER v SET STORAGE EXTERNAL",
        "CREATE TABLE ev_a PARTITION OF ev FOR VALUES FROM (0) TO (1000)",
        "CREATE TABLE marker(id int PRIMARY KEY)",
        "CREATE PUBLICATION p FOR TABLE ev, marker WITH (publish_via_partition_root = true)",
    ]);
    let mut cfg = fx.config("s", "p");
    // Too long for the regular comparison with the catalog.
    cfg.status_interval = Duration::from_secs(60);
    let mirror = fx.mirror(cfg);
    let comparisons = || {
        let log = std::fs::read_to_string(fx.dir.join("postgres.log")).unwrap();
        log.matches("WITH RECURSIVE attached").count()
    };
    let attach = |partition: &str, from: u32| {
        fx.each(&[
            &format!("CREATE TABLE {partition}(LIKE ev INCLUDING ALL)"),
            &format!(
                "INSERT INTO {partition} SELECT g, 0, repeat('c', 5000) \
                 FROM generate_series({from}, {from} + 299) g"
            ),
            &format!(
                "ALTER TABLE ev ATTACH PARTITION {partition} FOR VALUES FROM ({from}) TO ({from} + 1000)"
            ),
        ]);
    };
    attach("ev_b", 1000);
    let mut writer = fx.session();
    writer.run("BEGIN; INSERT INTO ev VALUES (1999, 0, 'open');");
    let before = comparisons();
    // One transaction with many updates, and many transactions with one.
    fx.sql("UPDATE ev SET n = 1 WHERE id BETWEEN 1000 AND 1299");
    for id in 1000..1040 {
        fx.sql(&format!("UPDATE ev SET n = 2 WHERE id = {id}"));
    }
    fx.sql("INSERT INTO marker VALUES (1)");
    fx.wait_live("marker", "id", &["1"]);
    let made = comparisons() - before;
    assert!((1..30).contains(&made), "{made} comparisons for 340 updates");

    attach("ev_c", 2000);
    fx.sql("UPDATE ev SET n = 3 WHERE id BETWEEN 2000 AND 2299");
    fx.sql("INSERT INTO marker VALUES (2)");
    writer.run("COMMIT;");
    let changed = "SELECT count() FROM ev FINAL WHERE n = 3 AND length(v) = 5000";
    wait_until("the rows of both partitions", || {
        fx.live("ev", "id").len() == 601 && fx.rows(changed)[0][0].as_i64() == Some(300)
    });
    let n = |id: u32| fx.rows(&format!("SELECT n FROM ev FINAL WHERE id = {id}"))[0][0].as_i64();
    assert_eq!([n(1000), n(1039), n(1040), n(1999)], [Some(2), Some(2), Some(1), Some(0)]);
    mirror.stop().unwrap();
}
