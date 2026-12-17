//! TRA-381: plain `VACUUM` and `SYSTEM COMPACT` compact every custom table even when one of them
//! fails, then return an error that names the failing table. Custom-table TTL runs only on
//! explicit compaction, never in a flush.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::engine::{DbConfig, TrajectDb};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_tra381_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn count(db: &TrajectDb, table: &str) -> i64 {
    db.query(&format!("SELECT COUNT(*) FROM {table}")).unwrap().rows[0][0]
        .as_i64()
        .unwrap()
}

/// `a_broken` sorts before `b_events`, so its failure comes first in the compaction loop.
/// `b_events` holds one expired row and one live row; reads do not apply TTL, so both count
/// until a compaction removes the expired one.
fn open_with_failing_first_table(dir: &Path) -> TrajectDb {
    {
        let db = TrajectDb::open(DbConfig::new(dir)).unwrap();
        db.query(
            "CREATE TABLE a_broken (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 30 DAY DELETE",
        )
        .unwrap();
        db.query(&format!("INSERT INTO a_broken VALUES (1, {})", now_secs() - 10 * 86_400))
            .unwrap();
    }
    // As in tra09_plain_vacuum_and_system_compact_report_invalid_stored_ttl: a stored TTL that
    // no longer validates makes compact_table fail for a_broken only.
    let cat_path = dir.join("custom_tables").join("catalog.json");
    let raw = std::fs::read_to_string(&cat_path).unwrap();
    let patched = raw.replace(
        "ts + INTERVAL 30 DAY DELETE",
        "ts + INTERVAL 1 DAY TO VOLUME 'cold'",
    );
    assert_ne!(raw, patched, "failed to inject the invalid TTL into catalog.json");
    std::fs::write(&cat_path, patched).unwrap();
    let db = TrajectDb::open(DbConfig::new(dir)).unwrap();
    db.query(
        "CREATE TABLE b_events (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY DELETE",
    )
    .unwrap();
    let now = now_secs();
    db.query(&format!(
        "INSERT INTO b_events VALUES (1, {}), (2, {now})",
        now - 5 * 86_400
    ))
    .unwrap();
    db
}

#[test]
fn tra381_vacuum_and_system_compact_continue_past_a_failing_custom_table() {
    for stmt in ["VACUUM", "SYSTEM COMPACT"] {
        let g = DirGuard(temp_dir("continue"));
        let db = open_with_failing_first_table(&g.0);
        assert_eq!(count(&db, "b_events"), 2, "{stmt}: reads must not apply TTL");

        let err = db
            .query(stmt)
            .expect_err("a custom table that fails to compact must surface as an error");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("{stmt} failed to compact custom table")) && msg.contains("a_broken"),
            "{stmt}: the error must name the failing table, got: {msg}"
        );
        assert!(
            !msg.contains("b_events"),
            "{stmt}: b_events compacted cleanly and must not be reported, got: {msg}"
        );
        // The loop went on past a_broken: b_events was compacted and lost its expired row.
        assert_eq!(
            count(&db, "b_events"),
            1,
            "{stmt}: a failing table must not stop TTL on the tables after it"
        );
        assert_eq!(count(&db, "a_broken"), 1, "{stmt}: the failed table must keep its rows");
    }
}

#[test]
fn tra381_flush_does_not_apply_custom_table_ttl() {
    let g = DirGuard(temp_dir("flush"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query(
        "CREATE TABLE ttl_flush (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY DELETE",
    )
    .unwrap();
    let now = now_secs();
    db.query(&format!(
        "INSERT INTO ttl_flush VALUES (1, {}), (2, {now})",
        now - 5 * 86_400
    ))
    .unwrap();
    db.flush().unwrap();
    db.query("FLUSH").unwrap();
    assert_eq!(count(&db, "ttl_flush"), 2, "a flush must not purge expired custom-table rows");
    drop(db);

    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    assert_eq!(count(&db, "ttl_flush"), 2, "a restart must not purge expired custom-table rows");
    db.query("OPTIMIZE TABLE ttl_flush FINAL").unwrap();
    assert_eq!(count(&db, "ttl_flush"), 1, "an explicit compaction applies the TTL");
}
