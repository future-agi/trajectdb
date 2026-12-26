//! End-to-end verification of O(1) relational-table WAL row-delta logging,
//! transactional staging/savepoints/rollback, crash recovery, checkpointing,
//! WAL shipping replication, and backward-compatible legacy whole-table replay.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::server::pgwire::{PgWireConfig, spawn_pgwire_server_with_config};
use trajectdb::storage::relations::{ColumnDef, UserTable};
use trajectdb::storage::wal::{SyncMode, WalRecordType, WriteAheadLog};
use trajectdb::{DbConfig, SpanId, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_{prefix}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wal_dir_total_bytes(data_dir: &Path) -> u64 {
    let wal_dir = data_dir.join("wal");
    let Ok(rd) = fs::read_dir(&wal_dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            total += meta.len();
        }
    }
    total
}

fn active_wal_segment_path(data_dir: &Path) -> PathBuf {
    let wal_dir = data_dir.join("wal");
    let mut segs: Vec<PathBuf> = fs::read_dir(&wal_dir)
        .expect("read wal dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("log"))
        .collect();
    segs.sort();
    segs.pop().expect("at least one active WAL segment")
}

fn load_rows_in_batches(db: &TrajectDb, table: &str, start_id: i64, end_id_exclusive: i64) {
    const BATCH: i64 = 5_000;
    let mut cur = start_id;
    while cur < end_id_exclusive {
        let stop = (cur + BATCH).min(end_id_exclusive);
        let mut rows = Vec::with_capacity((stop - cur) as usize);
        for id in cur..stop {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::Int(id));
            m.insert("v".into(), JsonValue::String(format!("row_payload_{id:06}")));
            rows.push(m);
        }
        db.insert_into_table(table, rows).expect("batch insert");
        cur = stop;
    }
}

#[test]
fn test_single_row_insert_wal_bytes_and_latency_stay_o1_at_1k_10k_100k() {
    let tmp = TempDirGuard::new("rel_wal_o1_scaling");
    let dir = tmp.path();

    let (bytes_1k, bytes_10k, bytes_100k, dur_100k_ms);
    {
        let mut cfg = DbConfig::new(dir);
        cfg.wal_sync_mode = SyncMode::Buffered;
        let db = TrajectDb::open(cfg).expect("open db");
        db.query("CREATE TABLE big (id INT PRIMARY KEY, v TEXT)")
            .expect("create table");

        // Scale tier 1: 1,000 existing rows
        load_rows_in_batches(&db, "big", 1, 1_001);
        let before_1k = wal_dir_total_bytes(dir);
        db.query("INSERT INTO big (id, v) VALUES (1000001, 'probe_1k')")
            .expect("single insert at 1k");
        bytes_1k = wal_dir_total_bytes(dir).saturating_sub(before_1k);

        // Scale tier 2: 10,000 existing rows
        load_rows_in_batches(&db, "big", 1_001, 10_001);
        let before_10k = wal_dir_total_bytes(dir);
        db.query("INSERT INTO big (id, v) VALUES (1000002, 'probe_10k')")
            .expect("single insert at 10k");
        bytes_10k = wal_dir_total_bytes(dir).saturating_sub(before_10k);

        // Scale tier 3: 100,000 existing rows. Sample 5 single-row probe inserts and take the
        // minimum latency so a single OS scheduler preemption under parallel CI load does not
        // mask genuine O(1) performance, while an O(N) whole-table rewrite fails every probe.
        load_rows_in_batches(&db, "big", 10_001, 100_001);
        let probe_specs = [
            (1_000_003i64, "probe_100k"),
            (1_000_011, "probe_100k_2"),
            (1_000_012, "probe_100k_3"),
            (1_000_013, "probe_100k_4"),
            (1_000_014, "probe_100k_5"),
        ];
        let mut min_dur = u128::MAX;
        let mut max_bytes = 0u64;
        for (probe_id, probe_val) in probe_specs {
            let before = wal_dir_total_bytes(dir);
            let t0 = Instant::now();
            db.query(&format!(
                "INSERT INTO big (id, v) VALUES ({probe_id}, '{probe_val}')"
            ))
            .expect("single insert at 100k");
            min_dur = min_dur.min(t0.elapsed().as_millis());
            let written = wal_dir_total_bytes(dir).saturating_sub(before);
            assert!(
                written > 0 && written < 1_024,
                "single-row INSERT id={probe_id} at 100k rows wrote {written} WAL bytes (expected O(1) < 1024)"
            );
            max_bytes = max_bytes.max(written);
        }
        dur_100k_ms = min_dur;
        bytes_100k = max_bytes;

        // Single-row UPDATE and DELETE at 100k rows must also emit O(1) WAL deltas.
        let before_upd = wal_dir_total_bytes(dir);
        db.query("UPDATE big SET v = 'probe_100k_upd' WHERE id = 1000003")
            .expect("single update at 100k");
        let upd_bytes = wal_dir_total_bytes(dir).saturating_sub(before_upd);
        assert!(
            upd_bytes > 0 && upd_bytes < 1_024,
            "single-row UPDATE at 100k rows wrote {upd_bytes} WAL bytes (expected O(1) < 1024)"
        );

        let before_del = wal_dir_total_bytes(dir);
        db.query("DELETE FROM big WHERE id = 1000003")
            .expect("single delete at 100k");
        let del_bytes = wal_dir_total_bytes(dir).saturating_sub(before_del);
        assert!(
            del_bytes > 0 && del_bytes < 1_024,
            "single-row DELETE at 100k rows wrote {del_bytes} WAL bytes (expected O(1) < 1024)"
        );
        // Drop WITHOUT flush to also verify full WAL replay of 100k+ row deltas!
    }

    assert!(
        bytes_1k > 0 && bytes_1k < 1_024,
        "single-row INSERT at 1k rows wrote {bytes_1k} WAL bytes (expected O(1) < 1024)"
    );
    assert!(
        bytes_10k > 0 && bytes_10k < 1_024,
        "single-row INSERT at 10k rows wrote {bytes_10k} WAL bytes (expected O(1) < 1024)"
    );
    assert!(
        bytes_100k > 0 && bytes_100k < 1_024,
        "single-row INSERT at 100k rows wrote {bytes_100k} WAL bytes (expected O(1) < 1024)"
    );
    assert!(
        bytes_100k <= bytes_1k * 2 + 64,
        "WAL bytes grew with table size: 1k={bytes_1k}, 10k={bytes_10k}, 100k={bytes_100k}"
    );
    assert!(
        dur_100k_ms < 200,
        "single-row INSERT latency at 100k rows regressed to {dur_100k_ms} ms"
    );

    // Reopen from WAL only and verify exact state, then flush (whole-table checkpoint) + reopen.
    {
        let db = TrajectDb::open_path(dir).expect("reopen from WAL");
        let cnt = db.query("SELECT COUNT(*) FROM big").expect("count");
        assert_eq!(cnt.rows[0][0].as_i64(), Some(100_006));
        let p1 = db
            .query("SELECT v FROM big WHERE id = 1000001")
            .expect("select 1k probe");
        assert_eq!(p1.rows[0][0].as_str(), Some("probe_1k"));
        let p2 = db
            .query("SELECT v FROM big WHERE id = 1000002")
            .expect("select 10k probe");
        assert_eq!(p2.rows[0][0].as_str(), Some("probe_10k"));
        let deleted = db
            .query("SELECT v FROM big WHERE id = 1000003")
            .expect("select deleted probe");
        assert!(deleted.rows.is_empty());

        db.flush().expect("checkpoint whole-table snapshot");
        db.query("INSERT INTO big (id, v) VALUES (1000004, 'post_ckpt')")
            .expect("post-checkpoint insert");
    }

    let db2 = TrajectDb::open_path(dir).expect("reopen after checkpoint + delta");
    let cnt2 = db2.query("SELECT COUNT(*) FROM big").expect("count 2");
    assert_eq!(cnt2.rows[0][0].as_i64(), Some(100_007));
    let p4 = db2
        .query("SELECT v FROM big WHERE id = 1000004")
        .expect("select post-ckpt");
    assert_eq!(p4.rows[0][0].as_str(), Some("post_ckpt"));
}

#[test]
fn test_transactional_dml_savepoints_rollback_uncommitted_and_crash_recovery() {
    let tmp = TempDirGuard::new("rel_wal_tx_recovery");
    let dir = tmp.path();

    {
        let mut cfg = DbConfig::new(dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).expect("open db");
        db.query("CREATE TABLE accounts (id INT PRIMARY KEY, name TEXT NOT NULL, bal INT)")
            .expect("create accounts");
        db.query("INSERT INTO accounts (id, name, bal) VALUES (1, 'alice', 100), (2, 'bob', 200)")
            .expect("seed accounts");

        // Committed multi-statement tx with SAVEPOINT + ROLLBACK TO SAVEPOINT.
        let sess = "tx_commit_sess";
        db.query_in_session("BEGIN", None, sess).expect("begin");
        db.query_in_session(
            "INSERT INTO accounts (id, name, bal) VALUES (3, 'carol', 300)",
            None,
            sess,
        )
        .expect("insert carol");
        db.query_in_session(
            "UPDATE accounts SET bal = 150 WHERE id = 1",
            None,
            sess,
        )
        .expect("update alice");
        db.query_in_session("SAVEPOINT sp1", None, sess)
            .expect("savepoint sp1");
        db.query_in_session(
            "INSERT INTO accounts (id, name, bal) VALUES (4, 'dave', 400)",
            None,
            sess,
        )
        .expect("insert dave");
        db.query_in_session("DELETE FROM accounts WHERE id = 2", None, sess)
            .expect("delete bob");
        db.query_in_session(
            "UPDATE accounts SET bal = 999 WHERE id = 3",
            None,
            sess,
        )
        .expect("update carol");
        // Verify isolation before rollback to savepoint: outside session still sees only 2 rows.
        let outside = db.query("SELECT COUNT(*) FROM accounts").expect("outside count");
        assert_eq!(outside.rows[0][0].as_i64(), Some(2));
        db.query_in_session("ROLLBACK TO SAVEPOINT sp1", None, sess)
            .expect("rollback to sp1");
        db.query_in_session(
            "INSERT INTO accounts (id, name, bal) VALUES (5, 'eve', 500)",
            None,
            sess,
        )
        .expect("insert eve");
        db.query_in_session("COMMIT", None, sess).expect("commit");

        // Verify a single-row transactional COMMIT against a 10k-row table writes < 1 KiB of WAL.
        let mut cur = 100i64;
        while cur < 10_100 {
            let stop = (cur + 5_000).min(10_100);
            let mut pad = Vec::with_capacity((stop - cur) as usize);
            for id in cur..stop {
                pad.push(BTreeMap::from([
                    ("id".into(), JsonValue::Int(id)),
                    ("name".into(), JsonValue::String(format!("acct_{id:06}"))),
                    ("bal".into(), JsonValue::Int(id)),
                ]));
            }
            db.insert_into_table("accounts", pad)
                .expect("batch insert accounts");
            cur = stop;
        }
        let tx_wal_before = wal_dir_total_bytes(dir);
        db.query_in_session("BEGIN", None, "small_tx_sess")
            .expect("begin small tx");
        db.query_in_session(
            "INSERT INTO accounts (id, name, bal) VALUES (20001, 'small_tx', 1)",
            None,
            "small_tx_sess",
        )
        .expect("insert small tx");
        db.query_in_session("COMMIT", None, "small_tx_sess")
            .expect("commit small tx");
        let tx_wal_bytes = wal_dir_total_bytes(dir).saturating_sub(tx_wal_before);
        assert!(
            tx_wal_bytes > 0 && tx_wal_bytes < 1_024,
            "single-row transactional COMMIT at 10k rows wrote {tx_wal_bytes} WAL bytes (expected < 1024)"
        );
        db.query("DELETE FROM accounts WHERE id >= 100")
            .expect("cleanup pad rows");

        // Explicit ROLLBACK transaction must leave zero durable effect.
        let rb_sess = "tx_rollback_sess";
        db.query_in_session("BEGIN", None, rb_sess)
            .expect("begin rollback tx");
        db.query_in_session(
            "INSERT INTO accounts (id, name, bal) VALUES (6, 'frank', 600)",
            None,
            rb_sess,
        )
        .expect("insert frank");
        db.query_in_session("DELETE FROM accounts WHERE id = 1", None, rb_sess)
            .expect("delete alice in rb tx");
        db.query_in_session("ROLLBACK", None, rb_sess)
            .expect("rollback tx");

        // Active uncommitted transaction when process crashes (never committed).
        let open_sess = "tx_uncommitted_sess";
        db.query_in_session("BEGIN", None, open_sess)
            .expect("begin open tx");
        db.query_in_session(
            "INSERT INTO accounts (id, name, bal) VALUES (7, 'uncommitted_mem', 700)",
            None,
            open_sess,
        )
        .expect("insert uncommitted");
        // Drop DB without flush or commit!
    }

    // Append torn garbage bytes directly to the active WAL segment simulating power loss mid-write.
    let seg_path = active_wal_segment_path(dir);
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&seg_path)
            .expect("open wal segment for torn tail");
        f.write_all(&[0x40, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x25, 0x7B])
            .expect("write torn tail");
    }

    // Reopen and verify deterministic crash recovery + torn-tail repair!
    {
        let db = TrajectDb::open_path(dir).expect("reopen after crash");
        let stats = db.stats().expect("stats");
        assert_eq!(stats.recovery.truncated_corrupt_tail_bytes, 10);

        let res = db
            .query("SELECT id, name, bal FROM accounts ORDER BY id")
            .expect("select recovered accounts");
        let got: Vec<(i64, String, i64)> = res
            .rows
            .iter()
            .map(|r| {
                (
                    r[0].as_i64().unwrap(),
                    r[1].as_str().unwrap().to_string(),
                    r[2].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (1, "alice".to_string(), 150),
                (2, "bob".to_string(), 200),
                (3, "carol".to_string(), 300),
                (5, "eve".to_string(), 500),
            ]
        );

        // Verify a new transaction after crash commits cleanly and survives another reopen!
        db.query_in_session("BEGIN", None, "post_crash")
            .expect("begin post-crash tx");
        db.query_in_session(
            "INSERT INTO accounts (id, name, bal) VALUES (6, 'after_crash', 600)",
            None,
            "post_crash",
        )
        .expect("insert post-crash row");
        db.query_in_session("COMMIT", None, "post_crash")
            .expect("commit post-crash tx");
    }

    let db2 = TrajectDb::open_path(dir).expect("second reopen");
    let res2 = db2
        .query("SELECT id, name, bal FROM accounts ORDER BY id")
        .expect("select after second reopen");
    assert_eq!(res2.rows.len(), 5);
    assert_eq!(res2.rows[4][0].as_i64(), Some(6));
    assert_eq!(res2.rows[4][1].as_str(), Some("after_crash"));
}

#[test]
fn test_legacy_whole_table_wal_replay_mixed_with_row_deltas() {
    let tmp = TempDirGuard::new("rel_wal_legacy_compat");
    let dir = tmp.path();

    // Synthesize a pre-upgrade WAL containing legacy UserTablePut (19) + UserTableDrop (20).
    {
        let (mut wal, _, _) =
            WriteAheadLog::open(dir.join("wal"), 64 * 1024 * 1024, SyncMode::Always)
                .expect("create wal");

        let cols = vec![
            ColumnDef {
                name: "id".into(),
                col_type: "INT".into(),
                primary_key: true,
                not_null: true,
            },
            ColumnDef {
                name: "v".into(),
                col_type: "TEXT".into(),
                primary_key: false,
                not_null: false,
            },
        ];
        let mut legacy = UserTable::new("legacy_tbl".into(), cols.clone());
        for (id, v) in [(1, "v1"), (2, "v2"), (3, "v3")] {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("v".into(), JsonValue::String(v.into()));
            legacy.validate_and_insert(r).unwrap();
        }
        let old_tbl = UserTable::new("old_tbl".into(), cols);

        wal.append(WalRecordType::UserTablePut, &legacy.encode_bin())
            .expect("append legacy put");
        wal.append(WalRecordType::UserTablePut, &old_tbl.encode_bin())
            .expect("append old_tbl put");
        let drop_ver = legacy.updated_ns.max(old_tbl.updated_ns).saturating_add(10);
        let mut drop_payload = Vec::with_capacity(8 + "old_tbl".len());
        drop_payload.extend_from_slice(&drop_ver.to_le_bytes());
        drop_payload.extend_from_slice(b"old_tbl");
        wal.append(WalRecordType::UserTableDrop, &drop_payload)
            .expect("append legacy drop");
        wal.sync().expect("sync wal");
    }

    // Open on top of the legacy WAL, apply new SQL DML/DDL (which log row-delta records),
    // and reopen WITHOUT flush so WAL replay mixes legacy UserTablePut/Drop + new row-delta records!
    {
        let db = TrajectDb::open_path(dir).expect("open legacy WAL");
        let tables = db.list_user_tables().expect("list user tables");
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].name, "legacy_tbl");

        db.query("INSERT INTO legacy_tbl (id, v) VALUES (4, 'v4')")
            .expect("insert on legacy table");
        db.query("UPDATE legacy_tbl SET v = 'updated_v2' WHERE id = 2")
            .expect("update on legacy table");
        db.query("DELETE FROM legacy_tbl WHERE id = 1")
            .expect("delete on legacy table");
        db.query("ALTER TABLE legacy_tbl ADD COLUMN tag TEXT")
            .expect("alter legacy table");

        let entries = db.wal_entries_since(0, 100).expect("read wal entries");
        let deltas: Vec<_> = entries
            .iter()
            .filter(|e| e.record_type == WalRecordType::UserTableDelta)
            .collect();
        assert!(
            deltas.len() >= 4,
            "expected UserTableDelta (type 37) frames for DML/DDL on legacy table, got {}",
            deltas.len()
        );
        for d in deltas {
            assert!(
                d.payload.len() < 1_024,
                "UserTableDelta frame payload was {} bytes (expected < 1024)",
                d.payload.len()
            );
        }
    }

    {
        let db = TrajectDb::open_path(dir).expect("reopen mixed legacy + delta WAL");
        let tables = db.list_user_tables().expect("list user tables");
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].name, "legacy_tbl");

        let res = db
            .query("SELECT id, v, tag FROM legacy_tbl ORDER BY id")
            .expect("select legacy_tbl");
        assert_eq!(res.rows.len(), 3);
        assert_eq!(res.rows[0][0].as_i64(), Some(2));
        assert_eq!(res.rows[0][1].as_str(), Some("updated_v2"));
        assert_eq!(res.rows[0][2], JsonValue::Null);
        assert_eq!(res.rows[1][0].as_i64(), Some(3));
        assert_eq!(res.rows[1][1].as_str(), Some("v3"));
        assert_eq!(res.rows[2][0].as_i64(), Some(4));
        assert_eq!(res.rows[2][1].as_str(), Some("v4"));

        // Further SQL mutations + flush + reopen must keep everything intact.
        db.query("UPDATE legacy_tbl SET tag = 'migrated' WHERE id = 4")
            .expect("update migrated column");
        db.flush().expect("flush");
    }

    let db2 = TrajectDb::open_path(dir).expect("reopen after flush");
    let res2 = db2
        .query("SELECT id, v, tag FROM legacy_tbl WHERE id = 4")
        .expect("select row 4");
    assert_eq!(res2.rows.len(), 1);
    assert_eq!(res2.rows[0][2].as_str(), Some("migrated"));
}

#[test]
fn test_crash_after_flush_before_wal_prune_is_idempotent() {
    let tmp = TempDirGuard::new("rel_wal_crash_post_flush");
    let dir = tmp.path();

    let saved_wal_bytes: Vec<(String, Vec<u8>)>;
    {
        let mut cfg = DbConfig::new(dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).expect("open db");
        db.query("CREATE TABLE items (id INT PRIMARY KEY, v TEXT)")
            .expect("create items");
        db.query("INSERT INTO items (id, v) VALUES (1, 'a'), (2, 'b')")
            .expect("insert initial");

        // Multi-statement tx on the same table before flush
        db.query_in_session("BEGIN", None, "s1").expect("begin");
        db.query_in_session("INSERT INTO items (id, v) VALUES (3, 'c')", None, "s1")
            .expect("tx insert");
        db.query_in_session("UPDATE items SET v = 'a2' WHERE id = 1", None, "s1")
            .expect("tx update");
        db.query_in_session("DELETE FROM items WHERE id = 2", None, "s1")
            .expect("tx delete");
        db.query_in_session("COMMIT", None, "s1").expect("commit");

        // Capture active WAL segments BEFORE flush prunes them!
        let pre_flush_entries = db.wal_entries_since(0, 100).expect("read pre-flush wal");
        let pre_flush_deltas: Vec<_> = pre_flush_entries
            .iter()
            .filter(|e| e.record_type == WalRecordType::UserTableDelta)
            .collect();
        assert!(
            pre_flush_deltas.len() >= 5,
            "expected UserTableDelta (type 37) frames before flush, got {}",
            pre_flush_deltas.len()
        );
        for d in pre_flush_deltas {
            assert!(
                d.payload.len() < 1_024,
                "pre-flush UserTableDelta payload was {} bytes (expected < 1024)",
                d.payload.len()
            );
        }
        saved_wal_bytes = fs::read_dir(dir.join("wal"))
            .expect("read wal dir")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("log"))
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    fs::read(e.path()).expect("read wal seg"),
                )
            })
            .collect();

        // Flush materializes the whole-table snapshot to eval_lsm SSTable.
        db.flush().expect("flush");
        // Write one more delta AFTER flush so WAL has post-flush records too!
        db.query("INSERT INTO items (id, v) VALUES (4, 'd')")
            .expect("post-flush insert");
    }

    // Restore the pre-prune WAL segment alongside the flushed eval_lsm SSTable & post-flush WAL
    // to simulate a crash right after eval_lsm.flush() and BEFORE wal.checkpoint_and_prune()!
    for (fname, bytes) in saved_wal_bytes {
        fs::write(dir.join("wal").join(fname), bytes).expect("restore pre-prune wal seg");
    }

    let db2 = TrajectDb::open_path(dir).expect("reopen with pre-prune WAL + flushed SST");
    let res = db2
        .query("SELECT id, v FROM items ORDER BY id")
        .expect("select items");
    let rows: Vec<(i64, String)> = res
        .rows
        .iter()
        .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        rows,
        vec![
            (1, "a2".to_string()),
            (3, "c".to_string()),
            (4, "d".to_string()),
        ]
    );
}

#[test]
fn test_wal_shipping_replication_row_deltas_and_tx_boundaries() {
    let leader_dir = TempDirGuard::new("rel_wal_ship_leader");
    let follower_dir = TempDirGuard::new("rel_wal_ship_follower");

    let leader = TrajectDb::open_path(leader_dir.path()).expect("open leader");
    let follower = TrajectDb::open_path(follower_dir.path()).expect("open follower");

    leader
        .query("CREATE TABLE orders (id INT PRIMARY KEY, item TEXT, qty INT)")
        .expect("create orders");
    leader
        .query("INSERT INTO orders (id, item, qty) VALUES (1, 'gpu', 2), (2, 'cpu', 4)")
        .expect("insert orders");
    leader
        .query("ALTER TABLE orders ADD COLUMN note TEXT")
        .expect("alter orders");

    // Multi-statement transaction with >2 WAL records to exercise pagination boundary handling.
    leader.query_in_session("BEGIN", None, "ship_tx").unwrap();
    leader
        .query_in_session(
            "INSERT INTO orders (id, item, qty, note) VALUES (3, 'ram', 8, 'tx1')",
            None,
            "ship_tx",
        )
        .unwrap();
    leader
        .query_in_session(
            "UPDATE orders SET qty = 10, note = 'bumped' WHERE id = 1",
            None,
            "ship_tx",
        )
        .unwrap();
    leader
        .query_in_session("DELETE FROM orders WHERE id = 2", None, "ship_tx")
        .unwrap();
    leader
        .query_in_session(
            "INSERT INTO orders (id, item, qty, note) VALUES (4, 'ssd', 16, 'tx2')",
            None,
            "ship_tx",
        )
        .unwrap();
    leader.query_in_session("COMMIT", None, "ship_tx").unwrap();

    // Ship WAL in small pages (limit = 2) to verify transactions never break across pages.
    let mut cursor = 0u64;
    let mut shipped_delta_frames = 0usize;
    loop {
        let batch = leader.wal_entries_since(cursor, 2).expect("wal_entries_since");
        if batch.is_empty() {
            break;
        }
        for e in &batch {
            if e.record_type == WalRecordType::UserTableDelta {
                shipped_delta_frames += 1;
                assert!(
                    e.payload.len() < 1_024,
                    "shipped UserTableDelta frame payload was {} bytes (expected < 1024)",
                    e.payload.len()
                );
            }
        }
        cursor = batch.last().unwrap().lsn;
        follower
            .apply_replicated_wal_entries(batch)
            .expect("apply replicated wal");
    }
    assert!(
        shipped_delta_frames >= 8,
        "expected >= 8 shipped UserTableDelta (type 37) frames, got {shipped_delta_frames}"
    );

    let expected = vec![
        (1, "gpu".to_string(), 10, Some("bumped".to_string())),
        (3, "ram".to_string(), 8, Some("tx1".to_string())),
        (4, "ssd".to_string(), 16, Some("tx2".to_string())),
    ];
    let extract = |db: &TrajectDb| {
        let res = db
            .query("SELECT id, item, qty, note FROM orders ORDER BY id")
            .expect("select orders");
        res.rows
            .iter()
            .map(|r| {
                (
                    r[0].as_i64().unwrap(),
                    r[1].as_str().unwrap().to_string(),
                    r[2].as_i64().unwrap(),
                    r[3].as_str().map(|s| s.to_string()),
                )
            })
            .collect::<Vec<_>>()
    };

    assert_eq!(extract(&leader), expected);
    assert_eq!(extract(&follower), expected);

    // Reopen follower without flush and verify replicated WAL replays cleanly.
    drop(follower);
    let follower2 = TrajectDb::open_path(follower_dir.path()).expect("reopen follower");
    assert_eq!(extract(&follower2), expected);
}

// ---------------------------------------------------------------------------
// Extended-protocol PGwire helper
// ---------------------------------------------------------------------------

fn pg_write(s: &mut TcpStream, tag: u8, body: &[u8]) {
    let mut buf = Vec::with_capacity(5 + body.len());
    buf.push(tag);
    buf.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    buf.extend_from_slice(body);
    s.write_all(&buf).expect("pg write");
}

fn pg_read(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("pg read header");
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len - 4];
    s.read_exact(&mut body).expect("pg read body");
    (hdr[0], body)
}

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut startup = 196_608u32.to_be_bytes().to_vec();
    startup.extend_from_slice(b"user\0postgres\0database\0trajectdb\0\0");
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    loop {
        match pg_read(&mut s) {
            (b'E', body) => panic!("PGwire login failed: {}", String::from_utf8_lossy(&body)),
            (b'Z', _) => return s,
            _ => {}
        }
    }
}

fn pg_ext_insert_unspecified_oids(s: &mut TcpStream, sql: &str, id: i64, val: &str) {
    let mut parse = vec![0u8]; // unnamed statement
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&2u16.to_be_bytes());
    parse.extend_from_slice(&0u32.to_be_bytes()); // unspecified OID
    parse.extend_from_slice(&0u32.to_be_bytes()); // unspecified OID
    pg_write(s, b'P', &parse);

    let id_s = id.to_string();
    let mut bind = vec![0u8, 0u8]; // unnamed portal & statement
    bind.extend_from_slice(&0u16.to_be_bytes()); // all text params
    bind.extend_from_slice(&2u16.to_be_bytes());
    bind.extend_from_slice(&(id_s.len() as i32).to_be_bytes());
    bind.extend_from_slice(id_s.as_bytes());
    bind.extend_from_slice(&(val.len() as i32).to_be_bytes());
    bind.extend_from_slice(val.as_bytes());
    bind.extend_from_slice(&0u16.to_be_bytes()); // default result format
    pg_write(s, b'B', &bind);

    let mut execute = vec![0u8];
    execute.extend_from_slice(&0u32.to_be_bytes());
    pg_write(s, b'E', &execute);
    pg_write(s, b'S', &[]);

    loop {
        match pg_read(s) {
            (b'E', body) => {
                panic!("PGwire extended insert failed: {}", String::from_utf8_lossy(&body));
            }
            (b'Z', _) => return,
            _ => {}
        }
    }
}

#[test]
fn test_pgwire_extended_protocol_insert_o1_latency_and_wal_bytes_at_1k_10k_100k() {
    let tmp = TempDirGuard::new("rel_wal_pgwire_ext_o1");
    let dir = tmp.path();

    let mut cfg = DbConfig::new(dir);
    cfg.wal_sync_mode = SyncMode::Buffered;
    let db = TrajectDb::open(cfg).expect("open db");
    db.query("CREATE TABLE big (id INT PRIMARY KEY, v TEXT)")
        .expect("create big");

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0"))
        .expect("spawn pgwire");
    let mut conn = pg_connect(&pg.addr);
    let sql = "INSERT INTO big (id, v) VALUES ($1, $2)";

    let measure_tier = |conn: &mut TcpStream, base_id: i64| -> (u128, u64) {
        let mut min_us = u128::MAX;
        let mut max_bytes = 0u64;
        for i in 0..11 {
            let before = wal_dir_total_bytes(dir);
            let t0 = Instant::now();
            pg_ext_insert_unspecified_oids(conn, sql, base_id + i, "probe_val");
            min_us = min_us.min(t0.elapsed().as_micros());
            max_bytes = max_bytes.max(wal_dir_total_bytes(dir).saturating_sub(before));
        }
        (min_us, max_bytes)
    };

    load_rows_in_batches(&db, "big", 1, 1_001);
    let (t1k_us, b1k) = measure_tier(&mut conn, 2_000_000);

    load_rows_in_batches(&db, "big", 1_001, 10_001);
    let (t10k_us, b10k) = measure_tier(&mut conn, 2_100_000);

    load_rows_in_batches(&db, "big", 10_001, 100_001);
    let (t100k_us, b100k) = measure_tier(&mut conn, 2_200_000);

    assert!(b1k > 0 && b1k < 1_024, "1k WAL bytes={b1k}");
    assert!(b10k > 0 && b10k < 1_024, "10k WAL bytes={b10k}");
    assert!(b100k > 0 && b100k < 1_024, "100k WAL bytes={b100k}");
    assert!(
        t100k_us < t1k_us * 3 + 1_000,
        "PGwire extended-protocol INSERT latency grew with table size: t1k={t1k_us}us, t10k={t10k_us}us, t100k={t100k_us}us"
    );
}

#[test]
fn test_tx_staged_rowids_do_not_collide_with_concurrent_autocommit() {
    let tmp = TempDirGuard::new("rel_wal_tx_rowid_race");
    let db = TrajectDb::open_path(tmp.path()).expect("open db");

    // UPDATE variant
    db.query("CREATE TABLE big_upd (id INT PRIMARY KEY, v TEXT)")
        .expect("create big_upd");
    load_rows_in_batches(&db, "big_upd", 101, 201);

    db.query_in_session("BEGIN", None, "sess_a").expect("begin a");
    db.query_in_session("INSERT INTO big_upd (id, v) VALUES (10, 'a')", None, "sess_a")
        .expect("a insert 10");
    db.query("INSERT INTO big_upd (id, v) VALUES (20, 'b')")
        .expect("b autocommit insert 20");
    let upd_res = db
        .query_in_session("UPDATE big_upd SET v = 'y' WHERE id = 20", None, "sess_a")
        .expect("a update 20");
    assert_eq!(upd_res.rows[0][1].as_i64(), Some(1));
    db.query_in_session("COMMIT", None, "sess_a").expect("commit a");

    let rows_10 = db
        .query("SELECT id, v FROM big_upd WHERE id = 10")
        .expect("select 10");
    assert_eq!(rows_10.rows.len(), 1);
    assert_eq!(rows_10.rows[0][1].as_str(), Some("a"));
    let rows_20 = db
        .query("SELECT id, v FROM big_upd WHERE id = 20")
        .expect("select 20");
    assert_eq!(rows_20.rows.len(), 1);
    assert_eq!(rows_20.rows[0][1].as_str(), Some("y"));

    // DELETE variant
    db.query("CREATE TABLE big_del (id INT PRIMARY KEY, v TEXT)")
        .expect("create big_del");
    load_rows_in_batches(&db, "big_del", 101, 201);

    db.query_in_session("BEGIN", None, "sess_a2")
        .expect("begin a2");
    db.query_in_session("INSERT INTO big_del (id, v) VALUES (10, 'a')", None, "sess_a2")
        .expect("a2 insert 10");
    db.query("INSERT INTO big_del (id, v) VALUES (20, 'b')")
        .expect("b2 autocommit insert 20");
    let del_res = db
        .query_in_session("DELETE FROM big_del WHERE id = 20", None, "sess_a2")
        .expect("a2 delete 20");
    assert_eq!(del_res.rows[0][1].as_i64(), Some(1));
    db.query_in_session("COMMIT", None, "sess_a2")
        .expect("commit a2");

    let rows_10 = db
        .query("SELECT id, v FROM big_del WHERE id = 10")
        .expect("select 10 del");
    assert_eq!(rows_10.rows.len(), 1);
    let rows_20 = db
        .query("SELECT id, v FROM big_del WHERE id = 20")
        .expect("select 20 del");
    assert!(rows_20.rows.is_empty());
}

#[test]
fn test_explicit_rowid_insert_appends_and_legacy_duplicate_rowid_preserved() {
    // (a) Autocommit explicit _rowid appends instead of overwriting
    let tmp_a = TempDirGuard::new("rel_wal_explicit_rowid_a");
    {
        let db = TrajectDb::open_path(tmp_a.path()).expect("open a");
        db.query("CREATE TABLE big (id INT PRIMARY KEY, v TEXT)")
            .expect("create big");
        db.query("INSERT INTO big (id, v) VALUES (1, 'orig'), (2, 'two')")
            .expect("seed");
        db.query("INSERT INTO big (_rowid, id, v) VALUES (1, 999, 'x')")
            .expect("explicit rowid insert");
        let cnt = db.query("SELECT COUNT(*) FROM big").expect("count");
        assert_eq!(cnt.rows[0][0].as_i64(), Some(3));
        let r1 = db.query("SELECT v FROM big WHERE id = 1").expect("select 1");
        assert_eq!(r1.rows.len(), 1);
        assert_eq!(r1.rows[0][0].as_str(), Some("orig"));
        let r999 = db
            .query("SELECT v FROM big WHERE id = 999")
            .expect("select 999");
        assert_eq!(r999.rows.len(), 1);
        assert_eq!(r999.rows[0][0].as_str(), Some("x"));
    }

    // (c) Transactional explicit _rowid + UPDATE on original row
    let tmp_c = TempDirGuard::new("rel_wal_explicit_rowid_c");
    {
        let db = TrajectDb::open_path(tmp_c.path()).expect("open c");
        db.query("CREATE TABLE big (id INT PRIMARY KEY, v TEXT)")
            .expect("create big");
        db.query("INSERT INTO big (id, v) VALUES (1, 'orig'), (2, 'two')")
            .expect("seed");
        db.query_in_session("BEGIN", None, "s1").expect("begin");
        db.query_in_session(
            "INSERT INTO big (_rowid, id, v) VALUES (1, 999, 'x')",
            None,
            "s1",
        )
        .expect("tx explicit rowid insert");
        db.query_in_session("UPDATE big SET v = 'y' WHERE id = 1", None, "s1")
            .expect("tx update original id=1");
        db.query_in_session("COMMIT", None, "s1").expect("commit");

        let r1 = db.query("SELECT v FROM big WHERE id = 1").expect("select 1");
        assert_eq!(r1.rows.len(), 1);
        assert_eq!(r1.rows[0][0].as_str(), Some("y"));
        let r999 = db
            .query("SELECT v FROM big WHERE id = 999")
            .expect("select 999");
        assert_eq!(r999.rows.len(), 1);
        assert_eq!(r999.rows[0][0].as_str(), Some("x"));
    }

    // (b) Legacy UserTablePut with duplicate _rowid = 1
    let tmp_b = TempDirGuard::new("rel_wal_legacy_dup_rowid");
    {
        let (mut wal, _, _) =
            WriteAheadLog::open(tmp_b.path().join("wal"), 64 * 1024 * 1024, SyncMode::Always)
                .expect("create wal");
        let cols = vec![
            ColumnDef {
                name: "id".into(),
                col_type: "INT".into(),
                primary_key: true,
                not_null: true,
            },
            ColumnDef {
                name: "v".into(),
                col_type: "TEXT".into(),
                primary_key: false,
                not_null: false,
            },
        ];
        let mut legacy = UserTable::new("dup_tbl".into(), cols);
        legacy
            .validate_and_insert(BTreeMap::from([
                ("_rowid".into(), JsonValue::Int(1)),
                ("id".into(), JsonValue::Int(10)),
                ("v".into(), JsonValue::String("first".into())),
            ]))
            .unwrap();
        legacy
            .validate_and_insert(BTreeMap::from([
                ("_rowid".into(), JsonValue::Int(1)),
                ("id".into(), JsonValue::Int(20)),
                ("v".into(), JsonValue::String("second".into())),
            ]))
            .unwrap();
        wal.append(WalRecordType::UserTablePut, &legacy.encode_bin())
            .expect("write legacy put");
        wal.sync().expect("sync wal");
    }
    {
        let db = TrajectDb::open_path(tmp_b.path()).expect("open legacy dup rowid");
        let del = db
            .query("DELETE FROM dup_tbl WHERE id = 20")
            .expect("delete second");
        assert_eq!(del.rows[0][1].as_i64(), Some(1));
        let left = db
            .query("SELECT id, v FROM dup_tbl ORDER BY id")
            .expect("select remaining");
        assert_eq!(left.rows.len(), 1);
        assert_eq!(left.rows[0][0].as_i64(), Some(10));
    }
    let db2 = TrajectDb::open_path(tmp_b.path()).expect("reopen after delete");
    let left2 = db2
        .query("SELECT id, v FROM dup_tbl ORDER BY id")
        .expect("select remaining 2");
    assert_eq!(left2.rows.len(), 1);
    assert_eq!(left2.rows[0][0].as_i64(), Some(10));
}

#[test]
fn test_float_pk_equality_matches_json_value_parity() {
    let tmp = TempDirGuard::new("rel_wal_float_pk");
    let db = TrajectDb::open_path(tmp.path()).expect("open db");

    // Autocommit: normalized float PK treats -0.0 == 0.0, NaN == NaN, and keeps +Inf != -Inf.
    db.query("CREATE TABLE fpk (k FLOAT PRIMARY KEY)")
        .expect("create fpk");
    let ins = |t: &str, v: f64| {
        db.insert_into_table(t, vec![BTreeMap::from([("k".into(), JsonValue::Float(v))])])
    };
    ins("fpk", 0.0).expect("0.0 accepted");
    assert!(ins("fpk", -0.0).is_err(), "-0.0 must conflict with 0.0");
    ins("fpk", f64::NAN).expect("first NaN accepted");
    assert!(
        ins("fpk", f64::NAN).is_err(),
        "duplicate NaN must be rejected"
    );
    ins("fpk", f64::INFINITY).expect("+Inf accepted");
    ins("fpk", f64::NEG_INFINITY).expect("-Inf accepted");
    assert!(
        ins("fpk", f64::INFINITY).is_err(),
        "duplicate +Inf must be rejected"
    );

    // Transactional
    db.query("CREATE TABLE fpk_tx (k FLOAT PRIMARY KEY)")
        .expect("create fpk_tx");
    let ins_tx = |v: f64| {
        db.insert_into_table_in(
            "fpk_sess",
            "fpk_tx",
            vec![BTreeMap::from([("k".into(), JsonValue::Float(v))])],
        )
    };
    db.query_in_session("BEGIN", None, "fpk_sess").unwrap();
    ins_tx(0.0).expect("tx 0.0 accepted");
    assert!(ins_tx(-0.0).is_err(), "tx -0.0 must conflict with 0.0");
    ins_tx(f64::NAN).expect("tx first NaN accepted");
    assert!(
        ins_tx(f64::NAN).is_err(),
        "tx duplicate NaN must be rejected"
    );
    ins_tx(f64::INFINITY).expect("tx +Inf accepted");
    ins_tx(f64::NEG_INFINITY).expect("tx -Inf accepted");
    assert!(
        ins_tx(f64::INFINITY).is_err(),
        "tx duplicate +Inf must be rejected"
    );
    db.query_in_session("COMMIT", None, "fpk_sess")
        .expect("tx commit");
}

#[test]
fn test_composite_pk_columns_validated_independently_e2e() {
    let tmp = TempDirGuard::new("rel_wal_comp_pk");
    let db = TrajectDb::open_path(tmp.path()).expect("open db");

    db.query("CREATE TABLE t (a INT, b INT, PRIMARY KEY (a, b))")
        .expect("create t");
    db.query("INSERT INTO t (a, b) VALUES (5, 5)")
        .expect("(5,5) accepted on empty table");
    db.query("INSERT INTO t (a, b) VALUES (1, 10)")
        .expect("(1,10) accepted");
    db.query("INSERT INTO t (a, b) VALUES (2, 1)")
        .expect("(2,1) accepted");
    assert!(
        db.query("INSERT INTO t (a, b) VALUES (3, 10)").is_err(),
        "(3,10) must be rejected for duplicate b=10"
    );

    db.query("CREATE TABLE t_tx (a INT, b INT, PRIMARY KEY (a, b))")
        .expect("create t_tx");
    db.query_in_session("BEGIN", None, "cpk").unwrap();
    db.query_in_session("INSERT INTO t_tx (a, b) VALUES (5, 5)", None, "cpk")
        .expect("tx (5,5) accepted");
    db.query_in_session("INSERT INTO t_tx (a, b) VALUES (1, 10)", None, "cpk")
        .expect("tx (1,10) accepted");
    db.query_in_session("INSERT INTO t_tx (a, b) VALUES (2, 1)", None, "cpk")
        .expect("tx (2,1) accepted");
    assert!(
        db.query_in_session("INSERT INTO t_tx (a, b) VALUES (3, 10)", None, "cpk")
            .is_err(),
        "tx (3,10) must be rejected for duplicate b=10"
    );
    db.query_in_session("COMMIT", None, "cpk").unwrap();
}

#[test]
fn test_update_set_rowid_preserves_rowid_index_consistency() {
    let tmp = TempDirGuard::new("rel_wal_upd_rowid");
    let db = TrajectDb::open_path(tmp.path()).expect("open db");

    // DELETE after UPDATE SET _rowid = 1
    db.query("CREATE TABLE t1 (id INT PRIMARY KEY, v TEXT)")
        .expect("create t1");
    db.query("INSERT INTO t1 (id, v) VALUES (1, 'one'), (2, 'two')")
        .expect("seed t1");
    db.query("UPDATE t1 SET _rowid = 1 WHERE id = 2")
        .expect("set rowid=1 on id=2");
    db.query("DELETE FROM t1 WHERE id = 2").expect("delete id=2");
    let r1 = db.query("SELECT id, v FROM t1 ORDER BY id").expect("select t1");
    assert_eq!(r1.rows.len(), 1);
    assert_eq!(r1.rows[0][0].as_i64(), Some(1));
    assert_eq!(r1.rows[0][1].as_str(), Some("one"));

    // UPDATE after UPDATE SET _rowid = 1
    db.query("CREATE TABLE t2 (id INT PRIMARY KEY, v TEXT)")
        .expect("create t2");
    db.query("INSERT INTO t2 (id, v) VALUES (1, 'one'), (2, 'two')")
        .expect("seed t2");
    db.query("UPDATE t2 SET _rowid = 1 WHERE id = 2")
        .expect("set rowid=1 on id=2");
    db.query("UPDATE t2 SET v = 'x' WHERE id = 2")
        .expect("update v on id=2");
    let r2 = db.query("SELECT id, v FROM t2 ORDER BY id").expect("select t2");
    assert_eq!(r2.rows.len(), 2);
    assert_eq!(r2.rows[0][0].as_i64(), Some(1));
    assert_eq!(r2.rows[0][1].as_str(), Some("one"));
    assert_eq!(r2.rows[1][0].as_i64(), Some(2));
    assert_eq!(r2.rows[1][1].as_str(), Some("x"));
}

#[test]
fn test_rowid_numbering_matches_dev_across_explicit_rowid_and_rollback() {
    let tmp = TempDirGuard::new("rel_wal_rowid_parity");
    {
        let db = TrajectDb::open_path(tmp.path()).expect("open db");

        // (i) Explicit _rowid advances next_rowid by 1 (never raises to rid+1) in autocommit,
        // after UPDATE SET _rowid, and inside transactions.
        db.query("CREATE TABLE t_exp (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_exp");
        db.query("INSERT INTO t_exp (_rowid, id, v) VALUES (1000, 5, 'a')")
            .expect("explicit rowid 1000");
        db.query("INSERT INTO t_exp (id, v) VALUES (6, 'b')")
            .expect("auto rowid after explicit");
        let r6 = db
            .query("SELECT _rowid FROM t_exp WHERE id = 6")
            .expect("select id=6");
        assert_eq!(
            r6.rows[0][0].as_i64(),
            Some(2),
            "auto _rowid after explicit 1000 must be 2 (not 1001)"
        );

        db.query("UPDATE t_exp SET _rowid = 5000 WHERE id = 6")
            .expect("set rowid 5000");
        db.query("INSERT INTO t_exp (id, v) VALUES (7, 'c')")
            .expect("auto rowid after update");
        let r7 = db
            .query("SELECT _rowid FROM t_exp WHERE id = 7")
            .expect("select id=7");
        assert_eq!(
            r7.rows[0][0].as_i64(),
            Some(3),
            "auto _rowid after UPDATE SET _rowid=5000 must be 3 (not 5001)"
        );

        db.query("CREATE TABLE t_exp_tx (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_exp_tx");
        db.query_in_session("BEGIN", None, "exp_tx").unwrap();
        db.query_in_session(
            "INSERT INTO t_exp_tx (_rowid, id, v) VALUES (1000, 5, 'a')",
            None,
            "exp_tx",
        )
        .unwrap();
        db.query_in_session("INSERT INTO t_exp_tx (id, v) VALUES (6, 'b')", None, "exp_tx")
            .unwrap();
        db.query_in_session("COMMIT", None, "exp_tx").unwrap();
        let r6_tx = db
            .query("SELECT _rowid FROM t_exp_tx WHERE id = 6")
            .expect("select tx id=6");
        assert_eq!(
            r6_tx.rows[0][0].as_i64(),
            Some(2),
            "tx auto _rowid after explicit 1000 must be 2 (not 1001)"
        );

        // (ii) ROLLBACK and ROLLBACK TO SAVEPOINT must not leak next_rowid.
        db.query("CREATE TABLE t_rb (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_rb");
        db.query("INSERT INTO t_rb (id, v) VALUES (1, 'seed')")
            .expect("seed t_rb");
        db.query_in_session("BEGIN", None, "rb1").unwrap();
        db.query_in_session("INSERT INTO t_rb (id, v) VALUES (2, 'u1')", None, "rb1")
            .unwrap();
        db.query_in_session("INSERT INTO t_rb (id, v) VALUES (3, 'u2')", None, "rb1")
            .unwrap();
        db.query_in_session("ROLLBACK", None, "rb1").unwrap();
        db.query("INSERT INTO t_rb (id, v) VALUES (4, 'after_rb')")
            .expect("insert after rollback");
        let r4 = db
            .query("SELECT _rowid FROM t_rb WHERE id = 4")
            .expect("select id=4");
        assert_eq!(
            r4.rows[0][0].as_i64(),
            Some(2),
            "ROLLBACK must not advance committed next_rowid"
        );

        db.query_in_session("BEGIN", None, "sp_s").unwrap();
        db.query_in_session("INSERT INTO t_rb (id, v) VALUES (5, 'keep')", None, "sp_s")
            .unwrap();
        db.query_in_session("SAVEPOINT sp1", None, "sp_s").unwrap();
        db.query_in_session("INSERT INTO t_rb (id, v) VALUES (6, 'drop1')", None, "sp_s")
            .unwrap();
        db.query_in_session("INSERT INTO t_rb (id, v) VALUES (7, 'drop2')", None, "sp_s")
            .unwrap();
        db.query_in_session("ROLLBACK TO SAVEPOINT sp1", None, "sp_s")
            .unwrap();
        db.query_in_session("COMMIT", None, "sp_s").unwrap();
        db.query("INSERT INTO t_rb (id, v) VALUES (8, 'after_sp')")
            .expect("insert after savepoint commit");
        let r5 = db
            .query("SELECT _rowid FROM t_rb WHERE id = 5")
            .expect("select id=5");
        let r8 = db
            .query("SELECT _rowid FROM t_rb WHERE id = 8")
            .expect("select id=8");
        assert_eq!(r5.rows[0][0].as_i64(), Some(3));
        assert_eq!(
            r8.rows[0][0].as_i64(),
            Some(4),
            "ROLLBACK TO SAVEPOINT must not leak next_rowid"
        );

        // (iii) Concurrent autocommit + tx staged insert + tx own update preserves distinct rowids
        // and updates both rows cleanly without pre-reserving committed next_rowid.
        db.query("CREATE TABLE t_conc (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_conc");
        db.query("INSERT INTO t_conc (id, v) VALUES (1, 'seed')")
            .expect("seed t_conc");
        db.query_in_session("BEGIN", None, "conc_a").unwrap();
        db.query_in_session("INSERT INTO t_conc (id, v) VALUES (10, 'a')", None, "conc_a")
            .unwrap();
        db.query_in_session("UPDATE t_conc SET v = 'a2' WHERE id = 10", None, "conc_a")
            .unwrap();
        db.query("INSERT INTO t_conc (id, v) VALUES (20, 'b')")
            .expect("autocommit 20");
        db.query_in_session("UPDATE t_conc SET v = 'b2' WHERE id = 20", None, "conc_a")
            .unwrap();
        db.query_in_session("COMMIT", None, "conc_a").unwrap();
        let conc_rows = db
            .query("SELECT id, _rowid, v FROM t_conc ORDER BY id")
            .expect("select t_conc");
        assert_eq!(conc_rows.rows.len(), 3);
        assert_eq!(conc_rows.rows[1][0].as_i64(), Some(10));
        assert_eq!(conc_rows.rows[1][2].as_str(), Some("a2"));
        assert_eq!(conc_rows.rows[2][0].as_i64(), Some(20));
        assert_eq!(conc_rows.rows[2][2].as_str(), Some("b2"));
        assert_ne!(
            conc_rows.rows[1][1].as_i64(),
            conc_rows.rows[2][1].as_i64(),
            "committed staged insert and concurrent autocommit insert must have distinct _rowid"
        );

        db.flush().expect("flush before reopen");
    }

    // Reopen from SST + WAL: reloading via from_user_table must preserve next_rowid without
    // jumping above explicit _rowid=1000 / 5000.
    let db2 = TrajectDb::open_path(tmp.path()).expect("reopen db");
    db2.query("INSERT INTO t_exp (id, v) VALUES (8, 'd')")
        .expect("insert after reopen");
    let r8 = db2
        .query("SELECT _rowid FROM t_exp WHERE id = 8")
        .expect("select id=8");
    assert_eq!(
        r8.rows[0][0].as_i64(),
        Some(4),
        "reopened table must preserve next_rowid=4 (not jump to 5001)"
    );
    db2.query("INSERT INTO t_rb (id, v) VALUES (9, 'reopen')")
        .expect("insert t_rb after reopen");
    let r9 = db2
        .query("SELECT _rowid FROM t_rb WHERE id = 9")
        .expect("select id=9");
    assert_eq!(r9.rows[0][0].as_i64(), Some(5));
}

#[test]
fn test_tx_duplicate_and_non_integer_rowid_survives_concurrent_autocommit_delete() {
    let tmp = TempDirGuard::new("rel_wal_tx_dup_rowid_shift");
    {
        let db = TrajectDb::open_path(tmp.path()).expect("open db");

        // Case A: duplicate _rowid UPDATE (middle row pos 5 AND tail row pos 9) survives
        // concurrent autocommit DELETE of earlier row pos 0 without overwriting a neighbor,
        // duplicating PKs, or silently dropping the tail UPDATE.
        db.query("CREATE TABLE t_upd (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_upd");
        for i in 0..10 {
            if i == 1 || i == 5 || i == 9 {
                db.query(&format!(
                    "INSERT INTO t_upd (_rowid, id, v) VALUES (1, {i}, 'v{i}')"
                ))
                .expect("insert dup rowid");
            } else {
                db.query(&format!("INSERT INTO t_upd (id, v) VALUES ({i}, 'v{i}')"))
                    .expect("insert row");
            }
        }
        db.query_in_session("BEGIN", None, "sess_a").unwrap();
        let u5 = db
            .query_in_session("UPDATE t_upd SET v = 'y5' WHERE id = 5", None, "sess_a")
            .expect("tx update id=5");
        assert_eq!(u5.rows[0][1].as_i64(), Some(1));
        let u9 = db
            .query_in_session("UPDATE t_upd SET v = 'y9' WHERE id = 9", None, "sess_a")
            .expect("tx update id=9");
        assert_eq!(u9.rows[0][1].as_i64(), Some(1));

        // Concurrent autocommit deletes pos 0, shifting pos 5 -> 4 and pos 9 -> 8.
        let d0 = db
            .query("DELETE FROM t_upd WHERE id = 0")
            .expect("autocommit delete id=0");
        assert_eq!(d0.rows[0][1].as_i64(), Some(1));

        // Intra-tx view must still match the exact rows after the shift.
        let intra = db
            .query_in_session(
                "SELECT id, v FROM t_upd WHERE id IN (1, 5, 6, 9) ORDER BY id",
                None,
                "sess_a",
            )
            .expect("intra-tx select");
        assert_eq!(intra.rows.len(), 4);
        assert_eq!(intra.rows[0][1].as_str(), Some("v1"));
        assert_eq!(intra.rows[1][1].as_str(), Some("y5"));
        assert_eq!(intra.rows[2][1].as_str(), Some("v6"));
        assert_eq!(intra.rows[3][1].as_str(), Some("y9"));

        db.query_in_session("COMMIT", None, "sess_a")
            .expect("commit sess_a");

        let after_upd = db
            .query("SELECT id, v FROM t_upd ORDER BY id")
            .expect("select after commit");
        assert_eq!(after_upd.rows.len(), 9);
        let by_id: BTreeMap<i64, String> = after_upd
            .rows
            .iter()
            .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
            .collect();
        assert_eq!(by_id.len(), 9, "must have 9 distinct PKs with no duplicates");
        assert_eq!(by_id.get(&1).map(String::as_str), Some("v1"));
        assert_eq!(by_id.get(&5).map(String::as_str), Some("y5"));
        assert_eq!(by_id.get(&6).map(String::as_str), Some("v6"));
        assert_eq!(by_id.get(&9).map(String::as_str), Some("y9"));

        // Case B: duplicate _rowid DELETE survives concurrent autocommit DELETE of earlier row.
        db.query("CREATE TABLE t_del (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_del");
        for i in 0..10 {
            if i == 1 || i == 5 {
                db.query(&format!(
                    "INSERT INTO t_del (_rowid, id, v) VALUES (1, {i}, 'v{i}')"
                ))
                .expect("insert dup rowid del");
            } else {
                db.query(&format!("INSERT INTO t_del (id, v) VALUES ({i}, 'v{i}')"))
                    .expect("insert row del");
            }
        }
        db.query_in_session("BEGIN", None, "sess_d").unwrap();
        let d5 = db
            .query_in_session("DELETE FROM t_del WHERE id = 5", None, "sess_d")
            .expect("tx delete id=5");
        assert_eq!(d5.rows[0][1].as_i64(), Some(1));
        db.query("DELETE FROM t_del WHERE id = 0")
            .expect("autocommit delete id=0");
        db.query_in_session("COMMIT", None, "sess_d")
            .expect("commit sess_d");
        let after_del = db
            .query("SELECT id FROM t_del ORDER BY id")
            .expect("select after del commit");
        let del_ids: Vec<i64> = after_del
            .rows
            .iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(del_ids, vec![1, 2, 3, 4, 6, 7, 8, 9]);

        // Case C: non-integer _rowid UPDATE survives concurrent autocommit DELETE of earlier row.
        db.query("CREATE TABLE t_str (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_str");
        for i in 0..8 {
            let mut row = BTreeMap::from([
                ("id".into(), JsonValue::Int(i)),
                ("v".into(), JsonValue::String(format!("v{i}"))),
            ]);
            if i == 5 {
                row.insert("_rowid".into(), JsonValue::String("str_rid".into()));
            }
            db.insert_into_table("t_str", vec![row])
                .expect("insert t_str");
        }
        db.query_in_session("BEGIN", None, "sess_s").unwrap();
        let us = db
            .query_in_session("UPDATE t_str SET v = 'updated' WHERE id = 5", None, "sess_s")
            .expect("tx update str rowid");
        assert_eq!(us.rows[0][1].as_i64(), Some(1));
        db.query("DELETE FROM t_str WHERE id = 0")
            .expect("autocommit delete t_str id=0");
        db.query_in_session("COMMIT", None, "sess_s")
            .expect("commit sess_s");
        let str_rows = db
            .query("SELECT id, _rowid, v FROM t_str WHERE id IN (5, 6) ORDER BY id")
            .expect("select t_str");
        assert_eq!(str_rows.rows.len(), 2);
        assert_eq!(str_rows.rows[0][0].as_i64(), Some(5));
        assert_eq!(str_rows.rows[0][1].as_str(), Some("str_rid"));
        assert_eq!(str_rows.rows[0][2].as_str(), Some("updated"));
        assert_eq!(str_rows.rows[1][0].as_i64(), Some(6));
        assert_eq!(str_rows.rows[1][2].as_str(), Some("v6"));

        // Case D: unique _rowid made ambiguous by a concurrent autocommit INSERT before COMMIT
        // still updates the exact target row (never dropped, never overwrites the new row).
        db.query("CREATE TABLE t_amb (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_amb");
        db.query("INSERT INTO t_amb (id, v) VALUES (1, 'v1'), (5, 'v5')")
            .expect("seed t_amb");
        let rid5 = db
            .query("SELECT _rowid FROM t_amb WHERE id = 5")
            .expect("get rid5")
            .rows[0][0]
            .as_i64()
            .unwrap();
        db.query_in_session("BEGIN", None, "sess_amb").unwrap();
        db.query_in_session("UPDATE t_amb SET v = 'y5' WHERE id = 5", None, "sess_amb")
            .expect("tx update id=5");
        db.query(&format!(
            "INSERT INTO t_amb (_rowid, id, v) VALUES ({rid5}, 999, 'dup')"
        ))
        .expect("concurrent dup rowid insert");
        db.query_in_session("COMMIT", None, "sess_amb")
            .expect("commit sess_amb");
        let amb_rows = db
            .query("SELECT id, v FROM t_amb ORDER BY id")
            .expect("select t_amb");
        assert_eq!(amb_rows.rows.len(), 3);
        assert_eq!(amb_rows.rows[1][0].as_i64(), Some(5));
        assert_eq!(amb_rows.rows[1][1].as_str(), Some("y5"));
        assert_eq!(amb_rows.rows[2][0].as_i64(), Some(999));
        assert_eq!(amb_rows.rows[2][1].as_str(), Some("dup"));

        // Case E: concurrent autocommit DELETE of the exact target row aborts COMMIT with an
        // explicit serialization conflict rather than silently dropping or clobbering a neighbor.
        db.query("CREATE TABLE t_con (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_con");
        db.query("INSERT INTO t_con (id, v) VALUES (1, 'v1'), (5, 'v5'), (6, 'v6')")
            .expect("seed t_con");
        db.query_in_session("BEGIN", None, "sess_con").unwrap();
        db.query_in_session("UPDATE t_con SET v = 'y5' WHERE id = 5", None, "sess_con")
            .expect("tx update id=5 con");
        db.query("DELETE FROM t_con WHERE id = 5")
            .expect("concurrent delete id=5");
        assert!(
            db.query_in_session("COMMIT", None, "sess_con").is_err(),
            "COMMIT must fail when the updated target row was concurrently deleted"
        );
        let con_rows = db
            .query("SELECT id, v FROM t_con ORDER BY id")
            .expect("select t_con");
        assert_eq!(con_rows.rows.len(), 2);
        assert_eq!(con_rows.rows[0][0].as_i64(), Some(1));
        assert_eq!(con_rows.rows[1][0].as_i64(), Some(6));
        assert_eq!(con_rows.rows[1][1].as_str(), Some("v6"));
    }

    // Reopen from WAL: all committed states replay identically.
    let db2 = TrajectDb::open_path(tmp.path()).expect("reopen after concurrent shifts");
    let r_upd = db2
        .query("SELECT id, v FROM t_upd WHERE id IN (1, 5, 6, 9) ORDER BY id")
        .expect("reopen select t_upd");
    assert_eq!(r_upd.rows.len(), 4);
    assert_eq!(r_upd.rows[0][1].as_str(), Some("v1"));
    assert_eq!(r_upd.rows[1][1].as_str(), Some("y5"));
    assert_eq!(r_upd.rows[2][1].as_str(), Some("v6"));
    assert_eq!(r_upd.rows[3][1].as_str(), Some("y9"));

    let r_del = db2
        .query("SELECT id FROM t_del ORDER BY id")
        .expect("reopen select t_del");
    let del_ids: Vec<i64> = r_del.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert_eq!(del_ids, vec![1, 2, 3, 4, 6, 7, 8, 9]);

    let r_str = db2
        .query("SELECT id, _rowid, v FROM t_str WHERE id = 5")
        .expect("reopen select t_str");
    assert_eq!(r_str.rows.len(), 1);
    assert_eq!(r_str.rows[0][1].as_str(), Some("str_rid"));
    assert_eq!(r_str.rows[0][2].as_str(), Some("updated"));

    let r_amb = db2
        .query("SELECT id, v FROM t_amb ORDER BY id")
        .expect("reopen select t_amb");
    assert_eq!(r_amb.rows.len(), 3);
    assert_eq!(r_amb.rows[1][1].as_str(), Some("y5"));
    assert_eq!(r_amb.rows[2][1].as_str(), Some("dup"));
}

#[test]
fn test_autocommit_multirow_update_mutating_rowid_matches_dev_and_replays() {
    let leader_dir = TempDirGuard::new("rel_wal_multirow_rowid_leader");
    let follower_dir = TempDirGuard::new("rel_wal_multirow_rowid_follower");

    let extract = |db: &TrajectDb, table: &str| -> Vec<(i64, i64, String)> {
        let res = db
            .query(&format!("SELECT id, _rowid, v FROM {table} ORDER BY id"))
            .expect("select rows");
        res.rows
            .iter()
            .map(|r| {
                (
                    r[0].as_i64().unwrap(),
                    r[1].as_i64().unwrap(),
                    r[2].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };

    let expected_shift = vec![
        (1, 2, "z".to_string()),
        (2, 3, "after".to_string()),
        (3, 4, "z".to_string()),
    ];
    let expected_collide = vec![
        (1, 2, "z".to_string()),
        (2, 2, "only2".to_string()),
    ];
    let expected_swap = vec![
        (1, 2, "swapped".to_string()),
        (2, 1, "swapped".to_string()),
    ];
    let expected_alter = vec![
        (1, 2, "alt".to_string()),
        (2, 3, "alt".to_string()),
    ];
    let expected_tx = vec![
        (1, 2, "txz".to_string()),
        (2, 3, "txz".to_string()),
    ];

    {
        let leader = TrajectDb::open_path(leader_dir.path()).expect("open leader");
        let follower = TrajectDb::open_path(follower_dir.path()).expect("open follower");

        // Case 1: consecutive _rowid shift (`_rowid = _rowid + 1`) updates all rows.
        leader
            .query("CREATE TABLE t_shift (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_shift");
        leader
            .query("INSERT INTO t_shift (id, v) VALUES (1, 'a'), (2, 'b'), (3, 'c')")
            .expect("seed t_shift");
        let u_shift = leader
            .query("UPDATE t_shift SET _rowid = _rowid + 1, v = 'z'")
            .expect("shift rowids");
        assert_eq!(u_shift.rows[0][1].as_i64(), Some(3));
        assert_eq!(
            extract(&leader, "t_shift"),
            vec![
                (1, 2, "z".to_string()),
                (2, 3, "z".to_string()),
                (3, 4, "z".to_string()),
            ]
        );
        leader
            .query("UPDATE t_shift SET v = 'after' WHERE id = 2")
            .expect("follow-up update after shift");
        assert_eq!(extract(&leader, "t_shift"), expected_shift);

        // Case 2: collapsing multiple rows onto an existing row's `_rowid` updates all rows.
        leader
            .query("CREATE TABLE t_collide (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_collide");
        leader
            .query("INSERT INTO t_collide (id, v) VALUES (1, 'a'), (2, 'b')")
            .expect("seed t_collide");
        let u_col = leader
            .query("UPDATE t_collide SET _rowid = 2, v = 'z'")
            .expect("collide rowids");
        assert_eq!(u_col.rows[0][1].as_i64(), Some(2));
        assert_eq!(
            extract(&leader, "t_collide"),
            vec![(1, 2, "z".to_string()), (2, 2, "z".to_string())]
        );
        leader
            .query("UPDATE t_collide SET v = 'only2' WHERE id = 2")
            .expect("follow-up update on collided rowid");
        assert_eq!(extract(&leader, "t_collide"), expected_collide);

        // Case 3: swapping `_rowid` across rows updates both rows and preserves index integrity.
        leader
            .query("CREATE TABLE t_swap (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_swap");
        leader
            .query("INSERT INTO t_swap (id, v) VALUES (1, 'a'), (2, 'b')")
            .expect("seed t_swap");
        let u_swap = leader
            .query("UPDATE t_swap SET _rowid = CASE WHEN _rowid = 1 THEN 2 ELSE 1 END, v = 'swapped'")
            .expect("swap rowids");
        assert_eq!(u_swap.rows[0][1].as_i64(), Some(2));
        assert_eq!(extract(&leader, "t_swap"), expected_swap);

        // Case 4: `ALTER TABLE ... UPDATE` shares `update_user_table_in`.
        leader
            .query("CREATE TABLE t_alter (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_alter");
        leader
            .query("INSERT INTO t_alter (id, v) VALUES (1, 'a'), (2, 'b')")
            .expect("seed t_alter");
        let u_alt = leader
            .query("ALTER TABLE t_alter UPDATE _rowid = _rowid + 1, v = 'alt' WHERE id >= 1")
            .expect("alter table update rowids");
        assert_eq!(u_alt.rows[0][1].as_i64(), Some(2));
        assert_eq!(extract(&leader, "t_alter"), expected_alter);

        // Case 5: transactional multi-row `_rowid` shift parity.
        leader
            .query("CREATE TABLE t_tx (id INT PRIMARY KEY, v TEXT)")
            .expect("create t_tx");
        leader
            .query("INSERT INTO t_tx (id, v) VALUES (1, 'a'), (2, 'b')")
            .expect("seed t_tx");
        leader.query_in_session("BEGIN", None, "tx_shift").unwrap();
        let u_tx = leader
            .query_in_session(
                "UPDATE t_tx SET _rowid = _rowid + 1, v = 'txz'",
                None,
                "tx_shift",
            )
            .expect("tx shift rowids");
        assert_eq!(u_tx.rows[0][1].as_i64(), Some(2));
        leader.query_in_session("COMMIT", None, "tx_shift").unwrap();
        assert_eq!(extract(&leader, "t_tx"), expected_tx);

        // Replicate all WAL entries to follower and verify identical state.
        let mut cursor = 0u64;
        loop {
            let batch = leader.wal_entries_since(cursor, 16).expect("wal_entries_since");
            if batch.is_empty() {
                break;
            }
            cursor = batch.last().unwrap().lsn;
            follower
                .apply_replicated_wal_entries(batch)
                .expect("apply replicated wal");
        }
        assert_eq!(extract(&follower, "t_shift"), expected_shift);
        assert_eq!(extract(&follower, "t_collide"), expected_collide);
        assert_eq!(extract(&follower, "t_swap"), expected_swap);
        assert_eq!(extract(&follower, "t_alter"), expected_alter);
        assert_eq!(extract(&follower, "t_tx"), expected_tx);
    }

    // Reopen both leader and follower from WAL without flush and verify identical replay.
    for dir in [leader_dir.path(), follower_dir.path()] {
        let reopened = TrajectDb::open_path(dir).expect("reopen from WAL");
        assert_eq!(extract(&reopened, "t_shift"), expected_shift);
        assert_eq!(extract(&reopened, "t_collide"), expected_collide);
        assert_eq!(extract(&reopened, "t_swap"), expected_swap);
        assert_eq!(extract(&reopened, "t_alter"), expected_alter);
        assert_eq!(extract(&reopened, "t_tx"), expected_tx);
    }
}

#[test]
fn test_snapshot_tombstone_install_over_dirty_cached_table_stays_deleted_after_restart() {
    let leader_dir = TempDirGuard::new("rel_wal_snap_tombstone_leader");
    let follower_dir = TempDirGuard::new("rel_wal_snap_tombstone_follower");

    let mut chunks = Vec::new();
    {
        let leader = TrajectDb::open_path(leader_dir.path()).expect("open leader");
        leader
            .query("CREATE TABLE t_gone (id INT PRIMARY KEY, v TEXT)")
            .expect("leader create");
        leader
            .query("INSERT INTO t_gone (id, v) VALUES (10, 'seed')")
            .expect("leader insert");
        leader.query("DROP TABLE t_gone").expect("leader drop");
        leader
            .stream_keyed_tables_chunks(64 * 1024, |chunk| {
                chunks.push(chunk);
                Ok(())
            })
            .expect("stream keyed chunks");
    }
    assert!(
        chunks
            .iter()
            .any(|c| c.contains(r#"[13,"t_gone",null]"#) && c.contains("keyed_versions_ns")),
        "leader snapshot must contain versioned tombstone for t_gone"
    );

    // Ensure follower's local CreateTable/InsertRows version V_f is strictly greater than V_L.
    std::thread::sleep(std::time::Duration::from_millis(2));
    {
        let follower = TrajectDb::open_path(follower_dir.path()).expect("open follower");
        follower
            .query("CREATE TABLE t_gone (id INT PRIMARY KEY, v TEXT)")
            .expect("follower create");
        follower
            .query("INSERT INTO t_gone (id, v) VALUES (1, 'a'), (2, 'b'), (3, 'c')")
            .expect("follower insert into dirty cache");
        for chunk in &chunks {
            follower
                .import_keyed_tables_json(chunk)
                .expect("install snapshot chunk");
        }
        assert!(
            follower
                .list_user_tables()
                .unwrap()
                .iter()
                .all(|t| t.name != "t_gone"),
            "t_gone must be removed immediately on snapshot tombstone install"
        );
    }

    // Reopen follower without WAL checkpoint: pre-install dirty WAL frames must not resurrect t_gone.
    let follower_reopened = TrajectDb::open_path(follower_dir.path()).expect("reopen follower");
    assert!(
        follower_reopened
            .list_user_tables()
            .unwrap()
            .iter()
            .all(|t| t.name != "t_gone"),
        "t_gone must stay deleted after restart without WAL checkpoint"
    );
    assert!(follower_reopened.query("SELECT id FROM t_gone").is_err());
}

#[test]
fn test_wal_shipping_user_table_delta_redelivery_after_crash_is_idempotent() {
    let leader_dir = TempDirGuard::new("rel_wal_ship_idem_leader");
    let follower_dir = TempDirGuard::new("rel_wal_ship_idem_follower");

    let extract = |db: &TrajectDb, table: &str| -> Vec<(i64, i64, String)> {
        let res = db
            .query(&format!("SELECT id, _rowid, v FROM {table} ORDER BY id"))
            .expect("select rows");
        res.rows
            .iter()
            .map(|r| {
                (
                    r[0].as_i64().unwrap(),
                    r[1].as_i64().unwrap(),
                    r[2].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };

    let leader = TrajectDb::open_path(leader_dir.path()).expect("open leader");
    leader
        .query("CREATE TABLE t_rep (id INT PRIMARY KEY, v TEXT)")
        .expect("create t_rep");
    leader
        .query("INSERT INTO t_rep (id, v) VALUES (1, 'seed1'), (2, 'seed2')")
        .expect("seed t_rep");

    let seed_entries = leader.wal_entries_since(0, 128).expect("seed wal entries");
    let cursor_0 = seed_entries.last().unwrap().lsn;

    // Generate a batch with InsertRows (including duplicate _rowid), UpdateRows, positional
    // DeleteRows, and a committed multi-statement transaction.
    leader
        .query("INSERT INTO t_rep (id, v) VALUES (3, 'c'), (4, 'd')")
        .expect("insert 3,4");
    leader
        .query("INSERT INTO t_rep (_rowid, id, v) VALUES (1, 5, 'dup_rid')")
        .expect("insert dup rowid");
    leader
        .query("UPDATE t_rep SET v = 'c_upd' WHERE id = 3")
        .expect("update id=3");
    // Deleting id=1 (shares _rowid=1 with id=5) emits a positional DeleteRows delta.
    leader
        .query("DELETE FROM t_rep WHERE id = 1")
        .expect("positional delete id=1");
    leader.query_in_session("BEGIN", None, "rep_tx").unwrap();
    leader
        .query_in_session(
            "INSERT INTO t_rep (id, v) VALUES (6, 'tx6'), (7, 'tx7')",
            None,
            "rep_tx",
        )
        .unwrap();
    leader
        .query_in_session(
            "UPDATE t_rep SET v = 'tx6_upd' WHERE id = 6",
            None,
            "rep_tx",
        )
        .unwrap();
    leader
        .query_in_session("DELETE FROM t_rep WHERE id = 7", None, "rep_tx")
        .unwrap();
    leader.query_in_session("COMMIT", None, "rep_tx").unwrap();

    let expected = extract(&leader, "t_rep");
    assert_eq!(expected.len(), 5);
    let batch = leader
        .wal_entries_since(cursor_0, 256)
        .expect("delta batch");
    assert!(batch.len() >= 6, "expected multi-record UserTableDelta batch");
    let batch_end_lsn = batch.last().unwrap().lsn;

    // Phase 1: Replicate seed, then apply the full batch, then roll back REPLICATED_LSN to
    // cursor_0 to simulate a crash before `persist_replicated_lsn`.
    {
        let follower = TrajectDb::open_path(follower_dir.path()).expect("open follower");
        follower
            .apply_replicated_wal_entries(seed_entries)
            .expect("apply seed");
        assert_eq!(follower.last_replicated_lsn(), cursor_0);
        follower
            .apply_replicated_wal_entries(batch.clone())
            .expect("apply delta batch");
        assert_eq!(extract(&follower, "t_rep"), expected);
    }
    std::fs::write(
        follower_dir.path().join("wal").join("REPLICATED_LSN"),
        format!("{cursor_0}\n"),
    )
    .expect("simulate stale REPLICATED_LSN before persist");

    // Reopen follower with stale cursor_0 and re-ship the EXACT same batch.
    {
        let follower2 = TrajectDb::open_path(follower_dir.path()).expect("reopen follower");
        assert_eq!(follower2.last_replicated_lsn(), cursor_0);
        assert_eq!(extract(&follower2, "t_rep"), expected);
        follower2
            .apply_replicated_wal_entries(batch.clone())
            .expect("re-apply same batch after crash");
        assert_eq!(
            extract(&follower2, "t_rep"),
            expected,
            "redelivered UserTableDelta batch must not duplicate rows or re-delete by position"
        );
        assert_eq!(follower2.last_replicated_lsn(), batch_end_lsn);
    }

    // Phase 2: Simulate crash before persist_replicated_lsn followed by reopen -> flush (which
    // prunes local WAL) -> second reopen -> re-ship of the same batch.
    std::fs::write(
        follower_dir.path().join("wal").join("REPLICATED_LSN"),
        format!("{cursor_0}\n"),
    )
    .expect("reset REPLICATED_LSN for flush-prune test");
    {
        let follower3 = TrajectDb::open_path(follower_dir.path()).expect("reopen before flush");
        follower3.flush().expect("flush and prune local WAL");
    }
    {
        let follower4 = TrajectDb::open_path(follower_dir.path()).expect("reopen after flush");
        assert_eq!(follower4.last_replicated_lsn(), cursor_0);
        follower4
            .apply_replicated_wal_entries(batch.clone())
            .expect("re-apply batch after WAL prune");
        assert_eq!(
            extract(&follower4, "t_rep"),
            expected,
            "redelivered batch after WAL prune must stay strictly idempotent"
        );
        assert_eq!(follower4.last_replicated_lsn(), batch_end_lsn);
    }

    // Phase 3: Mid-batch crash (first half of batch applied, second half not yet applied,
    // plus a partial uncommitted tx prefix before crash, then full batch re-shipped).
    let partial_dir = TempDirGuard::new("rel_wal_ship_midbatch_follower");
    let split = batch.len() - 1; // stops right before the final CommitTx!
    let seed_entries_2 = leader.wal_entries_since(0, 128).expect("seed wal entries 2");
    {
        let follower = TrajectDb::open_path(partial_dir.path()).expect("open partial follower");
        follower
            .apply_replicated_wal_entries(seed_entries_2)
            .expect("apply seed 2");
        follower
            .apply_replicated_wal_entries(batch[..split].to_vec())
            .expect("apply partial batch");
    }
    std::fs::write(
        partial_dir.path().join("wal").join("REPLICATED_LSN"),
        format!("{cursor_0}\n"),
    )
    .expect("simulate mid-batch crash before REPLICATED_LSN");

    {
        let follower2 = TrajectDb::open_path(partial_dir.path()).expect("reopen partial follower");
        assert_eq!(follower2.last_replicated_lsn(), cursor_0);
        follower2
            .apply_replicated_wal_entries(batch.clone())
            .expect("re-ship full batch after mid-batch crash");
        assert_eq!(
            extract(&follower2, "t_rep"),
            expected,
            "re-shipping full batch after mid-batch crash must apply tail exactly once"
        );
        assert_eq!(follower2.last_replicated_lsn(), batch_end_lsn);
    }
    // Also simulate a second crash before REPLICATED_LSN after the partial-tx retry so local WAL
    // contains both the discarded partial tx prefix and the committed retry.
    std::fs::write(
        partial_dir.path().join("wal").join("REPLICATED_LSN"),
        format!("{cursor_0}\n"),
    )
    .expect("simulate second crash after partial-tx retry");
    {
        let follower3 = TrajectDb::open_path(partial_dir.path()).expect("reopen after double crash");
        assert_eq!(
            extract(&follower3, "t_rep"),
            expected,
            "local WAL replay after partial-tx retry must deduplicate stale prefix"
        );
        follower3
            .apply_replicated_wal_entries(batch)
            .expect("re-ship after double crash");
        assert_eq!(extract(&follower3, "t_rep"), expected);
        assert_eq!(follower3.last_replicated_lsn(), batch_end_lsn);
    }
}

#[test]
fn test_concurrent_tx_update_pk_commit_conflict_and_in_tx_pk_swap() {
    let tmp = TempDirGuard::new("rel_wal_concurrent_tx_upd_pk");
    let db = TrajectDb::open_path(tmp.path()).expect("open db");

    db.query("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)")
        .expect("create t");
    db.query("INSERT INTO t (id, v) VALUES (1, 'a')")
        .expect("seed row 1");

    // (a) Concurrent Tx1 UPDATE PK to 2 + Tx2 autocommit INSERT PK 2 -> Tx1 COMMIT must fail
    //     with a PK violation and leave zero duplicate PKs in `t`.
    db.query_in_session("BEGIN", None, "s1").expect("s1 begin");
    db.query_in_session("UPDATE t SET id = 2 WHERE id = 1", None, "s1")
        .expect("s1 staged update");
    db.query("INSERT INTO t (id, v) VALUES (2, 'b')")
        .expect("s2 concurrent insert id=2");
    let commit_err = db
        .query_in_session("COMMIT", None, "s1")
        .expect_err("s1 COMMIT must fail on concurrent PK insert");
    assert!(
        commit_err.to_string().contains("PRIMARY KEY"),
        "expected PK violation error, got: {commit_err}"
    );
    let _ = db.query_in_session("ROLLBACK", None, "s1");

    let after_a = db
        .query("SELECT id, v FROM t ORDER BY id")
        .expect("select after a");
    let rows_a: Vec<(i64, String)> = after_a
        .rows
        .iter()
        .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        rows_a,
        vec![(1, "a".to_string()), (2, "b".to_string())],
        "no duplicate PKs after failed concurrent UPDATE COMMIT"
    );

    // (b) Two concurrent transactions updating distinct rows to the same PK 99:
    //     first COMMIT succeeds, second COMMIT fails with a PK violation.
    db.query_in_session("BEGIN", None, "u1").expect("u1 begin");
    db.query_in_session("UPDATE t SET id = 99 WHERE id = 1", None, "u1")
        .expect("u1 staged update 1->99");
    db.query_in_session("BEGIN", None, "u2").expect("u2 begin");
    db.query_in_session("UPDATE t SET id = 99 WHERE id = 2", None, "u2")
        .expect("u2 staged update 2->99");

    db.query_in_session("COMMIT", None, "u1")
        .expect("u1 COMMIT succeeds");
    let u2_err = db
        .query_in_session("COMMIT", None, "u2")
        .expect_err("u2 COMMIT must fail on concurrent UPDATE PK collision");
    assert!(
        u2_err.to_string().contains("PRIMARY KEY"),
        "expected PK violation error for u2, got: {u2_err}"
    );
    let _ = db.query_in_session("ROLLBACK", None, "u2");

    let after_b = db
        .query("SELECT id, v FROM t ORDER BY id")
        .expect("select after b");
    let rows_b: Vec<(i64, String)> = after_b
        .rows
        .iter()
        .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(rows_b, vec![(2, "b".to_string()), (99, "a".to_string())]);

    // (c) In-tx PK swap across rows in a single statement must succeed and persist across reopen.
    db.query_in_session("BEGIN", None, "swap")
        .expect("swap begin");
    db.query_in_session(
        "UPDATE t SET id = CASE WHEN id = 2 THEN 99 ELSE 2 END",
        None,
        "swap",
    )
    .expect("swap staged update");
    db.query_in_session("COMMIT", None, "swap")
        .expect("swap COMMIT must succeed");

    let expected_c = vec![(2, "a".to_string()), (99, "b".to_string())];
    let after_c = db
        .query("SELECT id, v FROM t ORDER BY id")
        .expect("select after swap");
    let rows_c: Vec<(i64, String)> = after_c
        .rows
        .iter()
        .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(rows_c, expected_c);

    drop(db);
    let reopened = TrajectDb::open_path(tmp.path()).expect("reopen after swap");
    let after_reopen = reopened
        .query("SELECT id, v FROM t ORDER BY id")
        .expect("select after reopen");
    let rows_reopen: Vec<(i64, String)> = after_reopen
        .rows
        .iter()
        .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(rows_reopen, expected_c);
}
