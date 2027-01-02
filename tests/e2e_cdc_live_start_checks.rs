//! Live-PostgreSQL tests: what `pg-mirror` checks before it copies or resumes.

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::streaming::pg_cdc::{LocalTrajectDbSink, PgCdcSink, RemoteHttpTrajectDbSink};
use trajectdb::streaming::NetworkEndpointPolicy;

use crate::pg_mirror_live::{remove_file, wait_until, Fixture, Mirror};

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    let status = Command::new("cp").arg("-a").arg(from).arg(to).status().unwrap();
    assert!(status.success(), "copying {}", from.display());
}

fn start_as_standby(fx: &mut Fixture) {
    std::fs::write(fx.pgdata.join("standby.signal"), "").unwrap();
    fx.start_server(&["hot_standby=on"]);
}

/// Promote a standby, as a failover does: it continues on a new timeline.
fn promote(fx: &Fixture) {
    let out = Command::new(fx.bin.join("pg_ctl"))
        .arg("-D")
        .arg(&fx.pgdata)
        .args(["promote", "-w", "-t", "20"])
        .output()
        .unwrap();
    assert!(out.status.success(), "promote: {}", String::from_utf8_lossy(&out.stderr));
    wait_until("the promotion", || fx.sql("SELECT pg_is_in_recovery()").trim() == "f");
}

fn accounts(tag: &str) -> Option<Fixture> {
    let fx = Fixture::start(tag)?;
    fx.each(&[
        "CREATE TABLE acc(id int PRIMARY KEY, v int)",
        "INSERT INTO acc VALUES (1, 10)",
        "CREATE PUBLICATION p FOR TABLE acc",
    ]);
    Some(fx)
}

/// PostgreSQL 14 can stop sending the changes of an attached partition, so the mirror refuses it
/// before it creates anything. `PG_BIN_DIR` selects the version.
#[test]
fn only_postgresql_15_and_later_is_mirrored() {
    let Some(fx) = accounts("server_version") else {
        return;
    };
    let mirror = Mirror::start(fx.config("s", "p"), fx.sink());
    if fx.major() >= 15 {
        mirror.wait_ready();
        assert_eq!(fx.live("acc", "id, v"), ["1|10"]);
        mirror.stop().unwrap();
        return;
    }
    let err = mirror.wait_error();
    assert!(matches!(err, DbError::InvalidArgument(_)), "{err:?}");
    assert!(err.to_string().contains("requires PostgreSQL 15 or later"), "{err}");
    assert_eq!(fx.sql("SELECT count(*) FROM pg_replication_slots").trim(), "0");
    assert!(!fx.has_table("acc") && !fx.checkpoint_path("s").exists());
}

/// PostgreSQL silently starts at a recreated slot's position, so changes made between the
/// checkpoint and the new slot would be in neither the copy nor the stream.
#[test]
fn recreated_slot_ahead_of_the_checkpoint_is_refused() {
    let Some(fx) = accounts("slot_gap") else {
        return;
    };
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.sql("INSERT INTO acc VALUES (2, 20)");
    fx.wait_live("acc", "id, v", &["1|10", "2|20"]);
    mirror.stop().unwrap();

    // An untouched slot resumes, also after changes made while the mirror was down.
    fx.sql("INSERT INTO acc VALUES (3, 30)");
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.wait_live("acc", "id, v", &["1|10", "2|20", "3|30"]);
    mirror.stop().unwrap();

    fx.each(&[
        "SELECT pg_drop_replication_slot('s')",
        "INSERT INTO acc VALUES (4, 40)",
        "SELECT pg_create_logical_replication_slot('s', 'pgoutput')",
    ]);
    let err = Mirror::start(fx.config("s", "p"), fx.sink()).wait_error().to_string();
    assert!(err.contains("ahead of the checkpoint") && err.contains("re-bootstrap"), "{err}");

    // An advanced slot skipped changes too.
    fx.each(&[
        "SELECT pg_drop_replication_slot('s')",
        "SELECT pg_create_logical_replication_slot('s', 'pgoutput')",
        "INSERT INTO acc VALUES (5, 50)",
        "SELECT pg_replication_slot_advance('s', pg_current_wal_lsn())",
    ]);
    let err = Mirror::start(fx.config("s", "p"), fx.sink()).wait_error().to_string();
    assert!(err.contains("ahead of the checkpoint"), "{err}");
}

/// The object store copy of the checkpoint may lag behind the position the mirror acknowledged.
/// Rows up to that position were stored first, so a replacement host resumes from it.
#[test]
fn checkpoint_restored_from_a_lagging_object_store_copy_resumes() {
    let Some(fx) = accounts("ck_store") else {
        return;
    };
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let cfg = || {
        let mut cfg = fx.config("s", "p");
        cfg.checkpoint_object_store = Some((Arc::clone(&store), "ck/s".into()));
        cfg
    };
    // How often the mirror continued from the slot instead of the checkpoint, as metric and status.
    let adoptions = |mirror: &Mirror| {
        let count = mirror.metrics.slot_position_adoptions_total.load(Ordering::SeqCst);
        let line = format!("trajectdb_pg_mirror_slot_position_adoptions_total{{slot=\"s\"}} {count}\n");
        assert!(mirror.metrics.render_prometheus("s").contains(&line));
        let status = mirror.status();
        let status = status.get("slot_position_adoptions_total").and_then(|v| v.as_i64());
        assert_eq!(status, Some(count as i64));
        count
    };
    let mirror = fx.mirror(cfg());
    assert_eq!(adoptions(&mirror), 0);
    let old_copy = store.get("ck/s").unwrap();
    fx.sql("INSERT INTO acc VALUES (2, 20)");
    fx.wait_live("acc", "id, v", &["1|10", "2|20"]);
    mirror.stop().unwrap();

    store.put("ck/s", &old_copy).unwrap();
    remove_file(&fx.checkpoint_path("s"));
    fx.sql("INSERT INTO acc VALUES (3, 30)");
    // A runner that restores the copy but never resumes (the process is replaced at once) must not
    // leave a local file that looks like the mirror's own.
    drop(trajectdb::streaming::pg_cdc::PgMirrorRunner::new(cfg(), fx.sink()).unwrap());
    assert!(!fx.checkpoint_path("s").exists());
    let mirror = fx.mirror(cfg());
    fx.wait_live("acc", "id, v", &["1|10", "2|20", "3|30"]);
    assert_eq!(adoptions(&mirror), 1);
    let first_host = std::fs::read(fx.checkpoint_path("s")).unwrap();
    mirror.stop().unwrap();

    // The mirror runs on another host for a while and then returns to the first one, whose local
    // file is old.
    remove_file(&fx.checkpoint_path("s"));
    let mirror = fx.mirror(cfg());
    fx.sql("INSERT INTO acc VALUES (4, 40)");
    fx.wait_live("acc", "id, v", &["1|10", "2|20", "3|30", "4|40"]);
    mirror.stop().unwrap();
    std::fs::write(fx.checkpoint_path("s"), first_host).unwrap();
    let mirror = fx.mirror(cfg());
    fx.sql("INSERT INTO acc VALUES (5, 50)");
    fx.wait_live("acc", "id, v", &["1|10", "2|20", "3|30", "4|40", "5|50"]);
    mirror.stop().unwrap();
}

/// A clean stop uploads its last position, and a refused start uploads the position it refused. A
/// slot ahead of such a copy was recreated, also for a host that has only the copy.
#[test]
fn replacement_host_refuses_a_recreated_slot() {
    let Some(fx) = accounts("slot_store") else {
        return;
    };
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let cfg = || {
        let mut cfg = fx.config("s", "p");
        cfg.checkpoint_object_store = Some((Arc::clone(&store), "ck/s".into()));
        cfg
    };
    let recreate_slot = || {
        fx.each(&[
            "SELECT pg_drop_replication_slot('s')",
            "INSERT INTO acc SELECT max(id) + 1, 0 FROM acc",
            "SELECT pg_create_logical_replication_slot('s', 'pgoutput')",
        ]);
    };
    let refused = || {
        let err = Mirror::start(cfg(), fx.sink()).wait_error().to_string();
        assert!(err.contains("ahead of the checkpoint"), "{err}");
    };
    fx.mirror(cfg()).stop().unwrap();
    // The copy of a clean stop: the replacement host is the first one to see the new slot.
    recreate_slot();
    remove_file(&fx.checkpoint_path("s"));
    refused();
    refused();

    // A copy from a running mirror may lag, but not once the host that wrote it was refused.
    fx.sql("SELECT pg_drop_replication_slot('s')");
    remove_file(&fx.checkpoint_path("s"));
    store.delete("ck/s").unwrap();
    let mirror = fx.mirror(cfg());
    let running_copy = store.get("ck/s").unwrap();
    mirror.stop().unwrap();
    store.put("ck/s", &running_copy).unwrap();
    recreate_slot();
    refused();
    remove_file(&fx.checkpoint_path("s"));
    refused();
}

/// A standby can be promoted while the mirror streams from it, and logical decoding continues on
/// the new timeline. The next start must not take that for a failover that lost changes.
#[test]
fn standby_promoted_while_streaming_resumes() {
    let Some(mut fx) = accounts("standby_promoted") else {
        return;
    };
    if fx.major() < 16 {
        return; // Earlier versions cannot decode on a standby.
    }
    fx.mirror(fx.config("s", "p")).stop().unwrap();
    fx.stop_server();
    start_as_standby(&mut fx);
    let mirror = fx.mirror(fx.config("s", "p"));
    promote(&fx);
    fx.sql("INSERT INTO acc VALUES (2, 20)");
    fx.wait_live("acc", "id, v", &["1|10", "2|20"]);
    mirror.stop().unwrap();
    assert_eq!(fx.checkpoint("s").timeline_id, 2);
    assert!(fx.checkpoint("s").timeline_from_primary);
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.sql("INSERT INTO acc VALUES (3, 30)");
    fx.wait_live("acc", "id, v", &["1|10", "2|20", "3|30"]);
    mirror.stop().unwrap();
}

/// After a failover the new timeline shares the old WAL only up to the switch point: a mirror
/// that stopped before it continues, one that applied more must be rebuilt.
#[test]
fn failover_resumes_only_when_no_applied_wal_was_lost() {
    let Some(mut fx) = accounts("timeline") else {
        return;
    };
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.sql("INSERT INTO acc VALUES (2, 20)");
    fx.wait_live("acc", "id, v", &["1|10", "2|20"]);
    mirror.stop().unwrap();

    // Everything the mirror applied is on the promoted server.
    fx.stop_server();
    start_as_standby(&mut fx);
    promote(&fx);
    fx.sql("INSERT INTO acc VALUES (3, 30)");
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.wait_live("acc", "id, v", &["1|10", "2|20", "3|30"]);
    mirror.stop().unwrap();
    assert_eq!(fx.checkpoint("s").timeline_id, 2);

    // A standby that is promoted without the last changes: id 4 was mirrored but is lost.
    fx.stop_server();
    let standby = fx.dir.join("standby");
    copy_dir(&fx.pgdata, &standby);
    fx.start_server(&[]);
    let mirror = fx.mirror(fx.config("s", "p"));
    fx.sql("INSERT INTO acc VALUES (4, 40)");
    fx.wait_live("acc", "id, v", &["1|10", "2|20", "3|30", "4|40"]);
    mirror.stop().unwrap();
    assert!(fx.checkpoint("s").timeline_from_primary);
    let major = fx.major();
    fx.stop_server();
    if major >= 16 {
        // Restarting against a caught-up standby on the same timeline must not bypass timeline
        // continuity when later failing over to a lagging promoted server.
        start_as_standby(&mut fx);
        fx.mirror(fx.config("s", "p")).stop().unwrap();
        assert!(!fx.checkpoint("s").timeline_from_primary && fx.checkpoint("s").timeline_id == 2);
        fx.stop_server();
    }
    fx.pgdata = standby;
    start_as_standby(&mut fx);
    // The mirror may find the standby before it is promoted. It waits, and still knows afterwards
    // that it applied more than that.
    let mirror = Mirror::start(fx.config("s", "p"), fx.sink());
    mirror.wait_reported("waiting until it catches up or is promoted");
    let _ = mirror.stop();
    promote(&fx);
    let err = Mirror::start(fx.config("s", "p"), fx.sink()).wait_error().to_string();
    assert!(err.contains("timeline 3") && err.contains("re-bootstrap"), "{err}");

    // Primary and legacy v1.14.2 checkpoints (omitting `timeline_from_primary`) must both fail closed.
    let mut primary = fx.checkpoint("s");
    primary.timeline_from_primary = true;
    primary.save(&fx.checkpoint_path("s"), None, None).unwrap();
    let err = Mirror::start(fx.config("s", "p"), fx.sink()).wait_error().to_string();
    assert!(err.contains("timeline 3") && err.contains("re-bootstrap"), "{err}");

    let mut legacy = fx.checkpoint("s");
    legacy.timeline_from_primary = false;
    let legacy_json = String::from_utf8(legacy.to_json_bytes()).unwrap();
    assert!(!legacy_json.contains("timeline_from_primary"), "{legacy_json}");
    legacy.save(&fx.checkpoint_path("s"), None, None).unwrap();
    let err = Mirror::start(fx.config("s", "p"), fx.sink()).wait_error().to_string();
    assert!(err.contains("timeline 3") && err.contains("re-bootstrap"), "{err}");
}

/// A mirror that starts while another one still uses the slot waits until the slot is free, and
/// then continues where the other one stopped. Its own checkpoint is older: it read the shared
/// file before the other mirror's last changes, or restored a copy that lags behind.
#[test]
fn second_mirror_takes_over_when_the_slot_is_free() {
    for same_host in [true, false] {
        let Some(fx) = accounts("takeover") else {
            return;
        };
        let copies = [(); 2].map(|()| -> Arc<dyn ObjectStore> { Arc::new(InMemoryObjectStore::new()) });
        let cfg = |host: usize| {
            let mut cfg = fx.config("s", "p");
            if !same_host {
                cfg.checkpoint_path = fx.checkpoint_path(&format!("host{host}"));
                cfg.checkpoint_object_store = Some((Arc::clone(&copies[host]), "ck/s".into()));
            }
            cfg
        };
        let first = fx.mirror(cfg(0));
        if !same_host {
            copies[1].put("ck/s", &copies[0].get("ck/s").unwrap()).unwrap();
        }
        let confirmed = "SELECT confirmed_flush_lsn FROM pg_replication_slots";
        let insert_and_confirm = |id: u32| {
            let before = fx.sql(confirmed);
            fx.sql(&format!("INSERT INTO acc VALUES ({id}, 0)"));
            wait_until("the mirror to confirm the row", || {
                fx.live("acc", "id").len() as u32 == id && fx.sql(confirmed) != before
            });
        };
        if !same_host {
            insert_and_confirm(2);
        }
        let second = Mirror::start(cfg(1), fx.sink());
        if same_host {
            second.wait_reported("is active for PID");
            insert_and_confirm(2);
        }
        second.wait_reported("is in use and ahead of this mirror's checkpoint");
        insert_and_confirm(3);
        first.stop().unwrap();
        second.wait_ready();
        insert_and_confirm(4);
        second.stop().unwrap();
    }
}

/// An object store that refuses to store anything while it is read-only.
struct ReadOnlyStore {
    inner: InMemoryObjectStore,
    read_only: AtomicBool,
}

impl ObjectStore for ReadOnlyStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if self.read_only.load(Ordering::SeqCst) {
            return Err(DbError::Storage("the bucket is read-only".into()));
        }
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

/// The copy of a clean stop is the last word of the mirror that wrote it. The next start replaces
/// it before it acknowledges anything, also when that takes several attempts.
#[test]
fn mirror_resumes_only_after_it_replaced_the_copy_of_a_clean_stop() {
    let Some(fx) = accounts("final_copy") else {
        return;
    };
    let store = Arc::new(ReadOnlyStore {
        inner: InMemoryObjectStore::new(),
        read_only: AtomicBool::new(false),
    });
    let cfg = || {
        let mut cfg = fx.config("s", "p");
        cfg.checkpoint_object_store = Some((Arc::clone(&store) as Arc<dyn ObjectStore>, "ck/s".into()));
        cfg
    };
    fx.mirror(cfg()).stop().unwrap();
    store.read_only.store(true, Ordering::SeqCst);
    fx.sql("INSERT INTO acc VALUES (2, 20)");
    for _ in 0..2 {
        let mirror = Mirror::start(cfg(), fx.sink());
        mirror.wait_reported("the bucket is read-only");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let _ = mirror.stop();
        assert_eq!(fx.live("acc", "id"), ["1"]);
    }
    store.read_only.store(false, Ordering::SeqCst);
    let mirror = fx.mirror(cfg());
    fx.wait_live("acc", "id", &["1", "2"]);
    mirror.stop().unwrap();
}

/// `--tables` names tables the publication does not publish: refused before a slot exists, because
/// they would be copied once and never change again.
#[test]
fn unpublished_tables_are_refused_on_a_first_start() {
    let Some(fx) = Fixture::start("unpublished") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE orders(id int PRIMARY KEY)",
        "CREATE TABLE customers(id int PRIMARY KEY)",
        "CREATE TABLE ev(id int, d date, PRIMARY KEY (id, d)) PARTITION BY RANGE (d)",
        "CREATE TABLE ev_a PARTITION OF ev FOR VALUES FROM ('2026-01-01') TO ('2026-02-01')",
        "INSERT INTO orders VALUES (1)",
        "INSERT INTO ev VALUES (1, '2026-01-05')",
        "CREATE PUBLICATION p FOR TABLE orders, ev",
        "CREATE PUBLICATION p_root FOR TABLE ev WITH (publish_via_partition_root = true)",
    ]);
    let refused = |publication: &str, tables: &[&str], via_root: bool| {
        let mut cfg = fx.config("s", publication);
        cfg.tables = tables.iter().map(|t| t.to_string()).collect();
        cfg.publish_via_partition_root = via_root;
        let err = Mirror::start(cfg, fx.sink()).wait_error().to_string();
        assert_eq!(fx.sql("SELECT count(*) FROM pg_replication_slots").trim(), "0", "{err}");
        err
    };
    let err = refused("p", &["public.orders", "public.customers"], false);
    assert!(err.contains("'public.customers' is not in the publication"), "{err}");
    assert!(!err.contains("'public.orders'"), "only the unpublished table is named: {err}");
    let err = refused("p", &["public.ev"], false);
    assert!(err.contains("'public.ev' is partitioned"), "{err}");
    assert!(err.contains("publish_via_partition_root = true"), "{err}");
    let err = refused("p_root", &["public.ev_a"], false);
    assert!(err.contains("'public.ev_a' is a partition"), "{err}");
    let err = refused("p", &["public.ev"], true);
    assert!(err.contains("--publish-via-partition-root"), "{err}");

    // The tables the publication does publish start as before.
    let mut cfg = fx.config("s", "p_root");
    cfg.tables = vec!["public.ev".into()];
    cfg.publish_via_partition_root = true;
    let mirror = fx.mirror(cfg);
    fx.sql("INSERT INTO ev VALUES (2, '2026-01-06')");
    fx.wait_live("ev", "id, d", &["1|2026-01-05", "2|2026-01-06"]);
    mirror.stop().unwrap();
}

/// A table that leaves the publication later does not stop the mirror of the others.
#[test]
fn a_table_removed_from_the_publication_does_not_stop_a_running_mirror() {
    let Some(fx) = Fixture::start("pub_removed") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE a(id int PRIMARY KEY)",
        "CREATE TABLE b(id int PRIMARY KEY)",
        "CREATE PUBLICATION p FOR TABLE a, b",
    ]);
    let cfg = || {
        let mut cfg = fx.config("s", "p");
        cfg.tables = vec!["public.a".into(), "public.b".into()];
        cfg
    };
    let mirror = fx.mirror(cfg());
    fx.each(&["ALTER PUBLICATION p DROP TABLE b", "INSERT INTO a VALUES (1)"]);
    fx.wait_live("a", "id", &["1"]);
    mirror.stop().unwrap();
    let mirror = fx.mirror(cfg());
    fx.sql("INSERT INTO a VALUES (2)");
    fx.wait_live("a", "id", &["1", "2"]);
    mirror.stop().unwrap();
}

/// Streaming carries every row, so the mirror must not copy, count or repair through row-level
/// security policies that hide some of them.
#[test]
fn row_level_security_stops_the_copy_instead_of_hiding_rows() {
    let Some(fx) = Fixture::start("rls") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE docs(id int PRIMARY KEY, body text)",
        "INSERT INTO docs SELECT g, 'x' FROM generate_series(1, 5) g",
        "ALTER TABLE docs ENABLE ROW LEVEL SECURITY",
        "CREATE TABLE open(id int PRIMARY KEY)",
        "CREATE ROLE cdc LOGIN REPLICATION PASSWORD 'cdc_password'",
        "GRANT SELECT ON ALL TABLES IN SCHEMA public TO cdc",
        "CREATE PUBLICATION p FOR TABLE docs, open",
    ]);
    let cfg = || fx.config_as("s", "p", "cdc", "cdc_password");
    let err = Mirror::start(cfg(), fx.sink()).wait_error().to_string();
    assert!(err.contains("row-level security") && err.contains("public.docs"), "{err}");
    assert!(err.contains("row-level security") && !err.contains("public.open"), "{err}");
    let slots = fx.sql("SELECT count(*) FROM pg_replication_slots");
    assert_eq!(slots.trim(), "0", "a refused first start must not leave a slot behind");

    fx.sql(&format!("ALTER ROLE cdc {}", ["BY", "PASSRLS"].concat()));
    let mirror = fx.mirror(cfg());
    assert_eq!(fx.live("docs", "id").len(), 5);

    // Policies that start to apply later do not stop streaming, but a parity check refuses to
    // compare against the filtered table.
    fx.sql(&format!("ALTER ROLE cdc NO{}", ["BY", "PASSRLS"].concat()));
    fx.sql("INSERT INTO docs VALUES (6, 'y')");
    fx.wait_live("docs", "id", &["1", "2", "3", "4", "5", "6"]);
    mirror.stop().unwrap();
    let runner = trajectdb::streaming::pg_cdc::PgMirrorRunner::new(cfg(), fx.sink()).unwrap();
    let err = runner.verify_parity().expect_err("parity must refuse a filtered table").to_string();
    assert!(err.contains("row-level security"), "{err}");
    let err = runner.verify_parity_deep().expect_err("deep parity must refuse it too").to_string();
    assert!(err.contains("row-level security"), "{err}");

    // A restart that copies nothing still works.
    let mirror = fx.mirror(cfg());
    fx.sql("DELETE FROM docs WHERE id = 1");
    fx.wait_live("docs", "id", &["2", "3", "4", "5", "6"]);
    mirror.stop().unwrap();
}

/// `--allow-rebootstrap-on-missing-checkpoint` empties the destinations also when the slot is gone
/// together with the checkpoint, so rows deleted in the meantime do not stay live.
#[test]
fn rebuild_without_checkpoint_and_slot_empties_the_destination() {
    let Some(fx) = Fixture::start("reset_no_slot") else {
        return;
    };
    fx.each(&[
        "CREATE TABLE t(id int PRIMARY KEY)",
        "INSERT INTO t SELECT g FROM generate_series(1, 10) g",
        "CREATE PUBLICATION p FOR TABLE t",
    ]);
    let lose_slot_and_checkpoint = || {
        fx.sql("SELECT pg_drop_replication_slot('s')");
        remove_file(&fx.checkpoint_path("s"));
    };
    fx.mirror(fx.config("s", "p")).stop().unwrap();
    assert_eq!(fx.live("t", "id").len(), 10);

    lose_slot_and_checkpoint();
    fx.sql("DELETE FROM t WHERE id <= 3");
    let mut cfg = fx.config("s", "p");
    cfg.allow_rebootstrap_on_missing_checkpoint = true;
    fx.mirror(cfg).stop().unwrap();
    assert_eq!(fx.live("t", "id"), ["4", "5", "6", "7", "8", "9", "10"]);

    // Without the flag a filled destination is only reported, because several mirrors may feed it.
    lose_slot_and_checkpoint();
    fx.db.query("INSERT INTO t VALUES (99, 1, 0, '')").unwrap();
    fx.mirror(fx.config("s", "p")).stop().unwrap();
    assert_eq!(fx.live("t", "id"), ["4", "5", "6", "7", "8", "9", "10", "99"]);
}

/// Both sinks report the sorting key and the stored rows of a destination table.
#[test]
fn sinks_describe_an_existing_destination() {
    let dir = std::env::temp_dir().join(format!("tdb_sink_describe_{}", std::process::id()));
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir)).unwrap());
    let srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();
    let remote = RemoteHttpTrajectDbSink::from_url(
        &format!("http://{}", srv.addr),
        None,
        None,
        None,
        NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        },
    )
    .unwrap();
    let local = LocalTrajectDbSink::new(Arc::clone(&db));
    db.query("CREATE TABLE d (a Int64, b String, v Int64) ENGINE = ReplacingMergeTree(v) ORDER BY (a, b)")
        .unwrap();
    for sink in [&local as &dyn PgCdcSink, &remote] {
        db.query("TRUNCATE TABLE d").unwrap();
        assert_eq!(sink.sorting_key("d").unwrap(), Some(vec!["a".to_string(), "b".to_string()]));
        assert_eq!(sink.stored_row_count("d").unwrap(), Some(0));
        db.query("INSERT INTO d VALUES (1, 'x', 1), (2, 'y', 1)").unwrap();
        assert_eq!(sink.stored_row_count("d").unwrap(), Some(2));
        // `system.tables` also lists a built-in table `datasets`.
        for missing in ["missing", "datasets"] {
            assert_eq!(sink.sorting_key(missing).unwrap(), None);
            assert_eq!(sink.stored_row_count(missing).unwrap(), None);
        }
    }
    db.query("CREATE TABLE datasets (id Int64, name String, v Int64) ENGINE = ReplacingMergeTree(v) ORDER BY id")
        .unwrap();
    db.query("INSERT INTO datasets VALUES (1, 'x', 1)").unwrap();
    for sink in [&local as &dyn PgCdcSink, &remote] {
        assert_eq!(sink.sorting_key("datasets").unwrap(), Some(vec!["id".to_string()]));
        assert_eq!(sink.stored_row_count("datasets").unwrap(), Some(1));
    }
    drop(srv);
    let _ = std::fs::remove_dir_all(&dir);
}
