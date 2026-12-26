//! Regression tests verifying per-statement Raft replay cursor granularity across:
//! 1. Multi-statement `ApplyLocalHttpWrite` batches issuing 2+ writes to the same table and MV
//!    (both rows must apply on first apply; replay adds 0 rows). A second test removes the
//!    migration record before replay, so the statements really re-run and only the
//!    per-statement step guard stops them (the mid-entry partial re-run is covered by
//!    `cluster::multi_raft::tests::test_replay_step_ordinal_deterministic_across_truncate_create_insert_rerun`).
//! 2. Large (>= 10,000-row) ClickHouse HTTP `JSONEachRow` columnar fast-path inserts under Raft
//!    (the first apply is proven to take the direct `.ctseg` path via `table_disk_stats`, and
//!    replay must keep exact row count `N` and the single segment).
//! 3. `ALTER TABLE ... CLEAR COLUMN` plus sibling mutations (`UPDATE` increment, `DELETE`)
//!    followed by later writes under Raft replay (replaying the earlier mutation must preserve
//!    later writes and never double-apply).
//! 4. `TRUNCATE TABLE` at index N followed by an INSERT at N+1, replayed from N after a rewind and
//!    reopen (replaying the TRUNCATE must not wipe the rows written at N+1, and the INSERT must
//!    not add them twice).
//! 5. Materialized views created mid-replay-window (both `POPULATE` and empty) must record their
//!    creation cursor so replaying earlier base-table inserts never double-counts into them, while
//!    subsequent inserts apply normally.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use trajectdb::cluster::multi_raft::{
    MultiRaftCmd, ReplicatedPrincipal, ShardRaftConfig, ShardRaftGroup,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_raft_step_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn open_single_node(db_dir: &Path, raft_dir: &Path) -> (Arc<TrajectDb>, Arc<ShardRaftGroup>) {
    let db = Arc::new(TrajectDb::open(DbConfig::new(db_dir)).expect("open TrajectDb"));
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        raft_dir,
        db.clone(),
    ))
    .expect("open ShardRaftGroup");
    (db, group)
}

fn admin_principal() -> ReplicatedPrincipal {
    ReplicatedPrincipal {
        actor: "admin".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: true,
        auth_method: "local_open".into(),
    }
}

fn http_write_cmd(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> MultiRaftCmd {
    MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: method.into(),
        path: path.into(),
        query: query.into(),
        body_b64: if body.is_empty() {
            String::new()
        } else {
            base64_encode(body)
        },
        headers: BTreeMap::new(),
        auth_token: None,
        principal: Some(admin_principal()),
    }
}

fn query_single_u64(db: &TrajectDb, sql: &str) -> u64 {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
    let row = res
        .rows
        .first()
        .unwrap_or_else(|| panic!("expected row for SQL: {sql}"));
    match row.first().expect("first col") {
        JsonValue::Int(n) => *n as u64,
        JsonValue::Float(n) => *n as u64,
        other => panic!("unexpected numeric value for `{sql}`: {other:?}"),
    }
}

fn query_single_str(db: &TrajectDb, sql: &str) -> String {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
    let row = res
        .rows
        .first()
        .unwrap_or_else(|| panic!("expected row for SQL: {sql}"));
    match row.first().expect("first col") {
        JsonValue::String(s) => s.clone(),
        JsonValue::Null => String::new(),
        other => other.to_canonical_string(),
    }
}

fn propose_and_wait(group: &ShardRaftGroup, cmd: MultiRaftCmd) -> u64 {
    let (idx, term, _) = group
        .propose_cmd_local(cmd, None)
        .expect("propose_cmd_local failed")
        .expect("local node must be leader");
    let res = group
        .wait_for_commit(idx, term, 1, Duration::from_secs(10))
        .expect("wait_for_commit failed");
    if let Some(status) = res.http_status {
        assert!(
            (200..300).contains(&status),
            "unexpected HTTP status {status} at idx={idx}: {:?}",
            res.http_body_b64
        );
    }
    idx
}

fn rewind_and_replay(db_dir: &Path, raft_dir: &Path, rewind_to: u64, expect_min_idx: u64) -> (Arc<TrajectDb>, Arc<ShardRaftGroup>) {
    let applied_state = raft_dir
        .join("multi_raft")
        .join("shard_0")
        .join("applied_index.state");
    fs::write(&applied_state, format!("applied_index={rewind_to}\n")).unwrap();
    let (db, group) = open_single_node(db_dir, raft_dir);
    let _ = group.trigger_election().expect("re-elect leader");
    group.apply_committed().expect("replay apply_committed");
    assert!(
        group.last_applied_index() >= expect_min_idx,
        "expected replay through {expect_min_idx}, got {}",
        group.last_applied_index()
    );
    (db, group)
}

#[test]
fn test_multi_statement_same_table_inserts_in_single_raft_entry_and_replay() {
    let dir = make_temp_dir("multi_stmt");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let mig_idx;
    let same_entry_mv_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");
        assert_eq!(group.status().unwrap().role, RaftRole::Leader);

        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE items (id UInt64, grp String) ENGINE = MergeTree ORDER BY id".into(),
                None,
            ),
        );
        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE MATERIALIZED VIEW mv_items ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM items GROUP BY grp".into(),
                None,
            ),
        );

        // Single ApplyLocalHttpWrite executing two INSERT statements into the same table.
        let migration_body = br#"{
            "version": "20261214_01",
            "name": "seed_two_rows",
            "statements": [
                "INSERT INTO items (id, grp) VALUES (1, 'g')",
                "INSERT INTO items (id, grp) VALUES (2, 'g')"
            ]
        }"#;
        mig_idx = propose_and_wait(
            &group,
            http_write_cmd("POST", "/api/v1/admin/migrations/record", "", migration_body),
        );
        assert_eq!(
            query_single_u64(&db, "SELECT count() FROM items"),
            2,
            "both INSERT statements in a single Raft entry must apply on first apply"
        );
        assert_eq!(
            query_single_u64(&db, "SELECT countMerge(c) FROM mv_items"),
            2,
            "both INSERT statements in a single Raft entry must feed existing MV on first apply"
        );

        // Single ApplyLocalHttpWrite creating an MV and then executing 2 INSERTs into the base table.
        let same_entry_body = br#"{
            "version": "20261214_02",
            "name": "mv_and_two_inserts",
            "statements": [
                "CREATE MATERIALIZED VIEW mv_same ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM items GROUP BY grp",
                "INSERT INTO items (id, grp) VALUES (3, 'g')",
                "INSERT INTO items (id, grp) VALUES (4, 'g')"
            ]
        }"#;
        same_entry_mv_idx = propose_and_wait(
            &group,
            http_write_cmd("POST", "/api/v1/admin/migrations/record", "", same_entry_body),
        );
        assert_eq!(query_single_u64(&db, "SELECT count() FROM items"), 4);
        assert_eq!(query_single_u64(&db, "SELECT countMerge(c) FROM mv_items"), 4);
        assert_eq!(
            query_single_u64(&db, "SELECT countMerge(c) FROM mv_same"),
            2,
            "same-entry MV must receive both subsequent INSERTs in that Raft entry"
        );
    }

    // Rewind before both multi-statement entries and replay across reopen.
    let (db, _group) = rewind_and_replay(&db_dir, &raft_dir, mig_idx - 1, same_entry_mv_idx);
    assert_eq!(
        query_single_u64(&db, "SELECT count() FROM items"),
        4,
        "replaying multi-statement entries must add 0 duplicate rows"
    );
    assert_eq!(
        query_single_u64(&db, "SELECT countMerge(c) FROM mv_items"),
        4,
        "replaying multi-statement entries must not double-count mv_items"
    );
    assert_eq!(
        query_single_u64(&db, "SELECT countMerge(c) FROM mv_same"),
        2,
        "replaying multi-statement entries must not double-count mv_same"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Replay of a multi-statement entry whose statements were applied but whose migration record
/// never became durable (crash between the statement loop and `record_applied`). The migration
/// history guard cannot short-circuit here, so every statement re-runs and only the
/// per-statement Raft step guard can keep the table and MV from double-applying.
#[test]
fn test_multi_statement_entry_rerun_without_migration_record_hits_step_guard() {
    let dir = make_temp_dir("multi_stmt_rerun");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");
    const VERSION: &str = "20261214_11";

    let mig_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");
        assert_eq!(group.status().unwrap().role, RaftRole::Leader);

        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE items (id UInt64, grp String) ENGINE = MergeTree ORDER BY id".into(),
                None,
            ),
        );
        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE MATERIALIZED VIEW mv_items ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM items GROUP BY grp".into(),
                None,
            ),
        );

        let migration_body = br#"{
            "version": "20261214_11",
            "name": "seed_two_rows_rerun",
            "statements": [
                "INSERT INTO items (id, grp) VALUES (1, 'g')",
                "INSERT INTO items (id, grp) VALUES (2, 'g')"
            ]
        }"#;
        mig_idx = propose_and_wait(
            &group,
            http_write_cmd("POST", "/api/v1/admin/migrations/record", "", migration_body),
        );
        assert_eq!(query_single_u64(&db, "SELECT count() FROM items"), 2);
        assert_eq!(query_single_u64(&db, "SELECT countMerge(c) FROM mv_items"), 2);
        assert!(
            db.migrations().is_applied(VERSION).unwrap(),
            "first apply must record the migration"
        );

        // Simulate the crash window: statements applied, migration record not yet durable.
        assert!(
            db.migrations().remove_applied(VERSION).unwrap(),
            "migration record must exist before it is removed"
        );
        assert!(!db.migrations().is_applied(VERSION).unwrap());
    }

    let (db, _group) = rewind_and_replay(&db_dir, &raft_dir, mig_idx - 1, mig_idx);
    // The replay got past the migration history guard and finished the statement loop: the
    // record is written only after every statement has run.
    assert!(
        db.migrations().is_applied(VERSION).unwrap(),
        "replay must re-run the statement loop and re-record the migration"
    );
    assert_eq!(
        query_single_u64(&db, "SELECT count() FROM items"),
        2,
        "re-running both INSERTs of an applied entry must add 0 rows (per-statement step guard)"
    );
    assert_eq!(
        query_single_u64(&db, "SELECT countMerge(c) FROM mv_items"),
        2,
        "re-running both INSERTs of an applied entry must not double-count mv_items"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_json_each_row_columnar_10k_fast_path_replay_no_duplicates() {
    let dir = make_temp_dir("json_each_row_10k");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    const BATCH_ROWS: usize = 10_005;
    // The layout probe below tells the direct `.ctseg` path apart from the WAL + memtable row
    // path only while one batch cannot fill the memtable (the row path flushes at the cap).
    let memtable_cap = trajectdb::storage::custom_tables::DEFAULT_MEMTABLE_MAX_ROWS;
    assert!(
        BATCH_ROWS < memtable_cap,
        "BATCH_ROWS ({BATCH_ROWS}) must stay below the default memtable cap ({memtable_cap})"
    );
    let ins_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");

        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE bulk_events (id Int64, label String) ENGINE = MergeTree ORDER BY id"
                    .into(),
                None,
            ),
        );

        let mut ndjson = String::with_capacity(BATCH_ROWS * 32);
        for i in 0..BATCH_ROWS {
            ndjson.push_str(&format!("{{\"id\":{i},\"label\":\"r{i}\"}}\n"));
        }
        ins_idx = propose_and_wait(
            &group,
            http_write_cmd(
                "POST",
                "/",
                "query=INSERT%20INTO%20bulk_events%20FORMAT%20JSONEachRow",
                ndjson.as_bytes(),
            ),
        );
        assert_eq!(
            query_single_u64(&db, "SELECT count() FROM bulk_events"),
            BATCH_ROWS as u64
        );
        // Prove the first apply took the columnar fast path: it writes one `.ctseg` segment
        // holding the whole batch and never touches the memtable. The row fallback would leave
        // all BATCH_ROWS rows in the memtable with no segment.
        let stats = db
            .custom_tables()
            .table_disk_stats("bulk_events")
            .expect("bulk_events disk stats after first apply");
        assert_eq!(
            stats.memtable_rows, 0,
            "first apply must take the columnar fast path (rows found in the memtable)"
        );
        assert_eq!(
            stats.segment_count, 1,
            "first apply must write exactly one direct .ctseg segment"
        );
        assert_eq!(
            stats.disk_rows, BATCH_ROWS as u64,
            "the direct .ctseg segment must hold the whole batch"
        );
    }

    let (db, _group) = rewind_and_replay(&db_dir, &raft_dir, ins_idx - 1, ins_idx);
    assert_eq!(
        query_single_u64(&db, "SELECT count() FROM bulk_events"),
        BATCH_ROWS as u64,
        "replaying >=10k JSONEachRow columnar fast-path insert must not duplicate rows"
    );
    // Same inputs and state take the same path on replay, so the fast-path guard is what
    // stops the batch: an unguarded replay would add a second segment.
    let stats = db
        .custom_tables()
        .table_disk_stats("bulk_events")
        .expect("bulk_events disk stats after replay");
    assert_eq!(
        stats.segment_count, 1,
        "replay must not write a second .ctseg segment"
    );
    assert_eq!(stats.memtable_rows, 0, "replay must not append rows to the memtable");
    assert_eq!(stats.disk_rows, BATCH_ROWS as u64);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_clear_column_and_mutation_replay_preserves_later_writes() {
    let dir = make_temp_dir("clear_col_mutations");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let clear_idx;
    let final_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");

        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE ledger (id Int64, note String, amt Int64) ENGINE = MergeTree ORDER BY id"
                    .into(),
                None,
            ),
        );
        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "INSERT INTO ledger (id, note, amt) VALUES (1, 'old', 5)".into(),
                None,
            ),
        );
        clear_idx = propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(0, "ALTER TABLE ledger CLEAR COLUMN note".into(), None),
        );
        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "INSERT INTO ledger (id, note, amt) VALUES (2, 'keep_me', 10)".into(),
                None,
            ),
        );
        // Non-idempotent UPDATE increment and DELETE before a later INSERT for the deleted key.
        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "ALTER TABLE ledger UPDATE amt = amt + 10 WHERE id = 2".into(),
                None,
            ),
        );
        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "ALTER TABLE ledger DELETE WHERE id = 99".into(),
                None,
            ),
        );
        final_idx = propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "INSERT INTO ledger (id, note, amt) VALUES (99, 'reborn', 42)".into(),
                None,
            ),
        );

        assert_eq!(query_single_str(&db, "SELECT note FROM ledger WHERE id = 1"), "");
        assert_eq!(query_single_str(&db, "SELECT note FROM ledger WHERE id = 2"), "keep_me");
        assert_eq!(query_single_u64(&db, "SELECT amt FROM ledger WHERE id = 2"), 20);
        assert_eq!(query_single_str(&db, "SELECT note FROM ledger WHERE id = 99"), "reborn");
        assert_eq!(query_single_u64(&db, "SELECT count() FROM ledger"), 3);
    }

    // Rewind before CLEAR COLUMN, UPDATE, DELETE, and later INSERTs, then replay all of them.
    let (db, _group) = rewind_and_replay(&db_dir, &raft_dir, clear_idx - 1, final_idx);
    assert_eq!(
        query_single_str(&db, "SELECT note FROM ledger WHERE id = 1"),
        "",
        "row inserted before CLEAR COLUMN must remain cleared"
    );
    assert_eq!(
        query_single_str(&db, "SELECT note FROM ledger WHERE id = 2"),
        "keep_me",
        "replaying CLEAR COLUMN must NOT wipe values inserted after CLEAR COLUMN"
    );
    assert_eq!(
        query_single_u64(&db, "SELECT amt FROM ledger WHERE id = 2"),
        20,
        "replaying UPDATE amt = amt + 10 must NOT double-increment"
    );
    assert_eq!(
        query_single_str(&db, "SELECT note FROM ledger WHERE id = 99"),
        "reborn",
        "replaying DELETE WHERE id = 99 must NOT delete a row inserted later"
    );
    assert_eq!(query_single_u64(&db, "SELECT count() FROM ledger"), 3);

    let _ = fs::remove_dir_all(&dir);
}

/// Crash window `[TRUNCATE t @ N, INSERT t @ N+1]`: `applied_index.state` still says N-1 while
/// both entries are durable. On replay the TRUNCATE at N must be skipped by the table's replay
/// cursor (it already ran, and re-running it would wipe the rows written at N+1), and the INSERT
/// at N+1 must be skipped too, so the table holds exactly the post-TRUNCATE rows.
#[test]
fn test_truncate_then_insert_replay_keeps_later_rows() {
    let dir = make_temp_dir("truncate_window");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let trunc_idx;
    let after_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");

        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE trunc_t (id UInt64, grp String) ENGINE = MergeTree ORDER BY id".into(),
                None,
            ),
        );
        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "INSERT INTO trunc_t (id, grp) VALUES (1, 'old'), (2, 'old'), (3, 'old')".into(),
                None,
            ),
        );
        trunc_idx = propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(0, "TRUNCATE TABLE trunc_t".into(), None),
        );
        after_idx = propose_and_wait(
            &group,
            MultiRaftCmd::insert_custom_rows(
                0,
                "trunc_t".into(),
                r#"[{"id":10,"grp":"new"},{"id":11,"grp":"new"}]"#.into(),
                None,
            ),
        );
        assert!(after_idx > trunc_idx, "the INSERT must follow the TRUNCATE in the log");

        assert_eq!(query_single_u64(&db, "SELECT count() FROM trunc_t"), 2);
        assert_eq!(query_single_u64(&db, "SELECT sum(id) FROM trunc_t"), 21);
    }

    // Rewind to just before the TRUNCATE, reopen, and replay [TRUNCATE @ N, INSERT @ N+1].
    let (db, _group) = rewind_and_replay(&db_dir, &raft_dir, trunc_idx - 1, after_idx);
    assert_eq!(
        query_single_u64(&db, "SELECT count() FROM trunc_t"),
        2,
        "replaying TRUNCATE @ N must not wipe the rows inserted at N+1, and the INSERT must not \
         add them twice"
    );
    assert_eq!(
        query_single_u64(&db, "SELECT sum(id) FROM trunc_t"),
        21,
        "after replay the table must hold exactly ids 10 and 11 (no pre-TRUNCATE row may return)"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_mid_window_created_mv_not_double_counted_on_replay() {
    let dir = make_temp_dir("mid_window_mv");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let ins_idx;
    let mv_empty_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");

        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE metrics (id UInt64, grp String) ENGINE = MergeTree ORDER BY id".into(),
                None,
            ),
        );

        let mut rows = String::from("[");
        for i in 0..10 {
            if i > 0 {
                rows.push(',');
            }
            rows.push_str(&format!("{{\"id\":{i},\"grp\":\"g\"}}"));
        }
        rows.push(']');
        ins_idx = propose_and_wait(
            &group,
            MultiRaftCmd::insert_custom_rows(0, "metrics".into(), rows, None),
        );

        // Create both a POPULATE MV and an empty MV AFTER the initial insert.
        propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE MATERIALIZED VIEW mv_late_pop ENGINE = AggregatingMergeTree() POPULATE AS SELECT grp, countState() AS c FROM metrics GROUP BY grp".into(),
                None,
            ),
        );
        mv_empty_idx = propose_and_wait(
            &group,
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE MATERIALIZED VIEW mv_late_empty ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM metrics GROUP BY grp".into(),
                None,
            ),
        );

        assert_eq!(query_single_u64(&db, "SELECT count() FROM metrics"), 10);
        assert_eq!(query_single_u64(&db, "SELECT countMerge(c) FROM mv_late_pop"), 10);
        assert_eq!(query_single_u64(&db, "SELECT countMerge(c) FROM mv_late_empty"), 0);
    }

    // Rewind before the initial insert and replay [ins_idx ..= mv_empty_idx].
    let (db, group) = rewind_and_replay(&db_dir, &raft_dir, ins_idx - 1, mv_empty_idx);
    assert_eq!(query_single_u64(&db, "SELECT count() FROM metrics"), 10);
    assert_eq!(
        query_single_u64(&db, "SELECT countMerge(c) FROM mv_late_pop"),
        10,
        "POPULATE MV created mid-window must NOT double-count replayed earlier insert"
    );
    assert_eq!(
        query_single_u64(&db, "SELECT countMerge(c) FROM mv_late_empty"),
        0,
        "empty MV created mid-window must NOT ingest replayed earlier insert"
    );

    // Subsequent inserts at a higher Raft index must still feed both MVs normally.
    propose_and_wait(
        &group,
        MultiRaftCmd::insert_custom_rows(
            0,
            "metrics".into(),
            r#"[{"id":100,"grp":"g"},{"id":101,"grp":"g"},{"id":102,"grp":"g"}]"#.into(),
            None,
        ),
    );
    assert_eq!(query_single_u64(&db, "SELECT count() FROM metrics"), 13);
    assert_eq!(query_single_u64(&db, "SELECT countMerge(c) FROM mv_late_pop"), 13);
    assert_eq!(query_single_u64(&db, "SELECT countMerge(c) FROM mv_late_empty"), 3);

    let _ = fs::remove_dir_all(&dir);
}
