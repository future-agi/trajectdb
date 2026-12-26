//! Regression Tests: `apply_committed` MUST apply every non-idempotent command exactly
//! once per `(shard_id, raft_index)` across:
//!   (a) crash/rewind of `applied_index.state` + reopen,
//!   (b) mid-batch non-deterministic I/O error on a later entry followed by retry,
//!   (c) MV WAL feed error after durable custom-table insert followed by retry,
//!   (d) replay of the original command set,
//! (e) replay of a replicated HTTP insert introduced with,
//!   (f) MV feed error after a durable replicated HTTP insert followed by retry,
//!   (g) rewind + reopen replay of `IngestScoreBatch` entries into a `scores`-sourced MV,
//!   (h) rewind + reopen replay of the leader-appended `RoutedReplicationBarrier` and
//!       `ActivateFeature` entries.
//!
//! Cases (a) through (d) use commands available on the pre-fix baseline. The HTTP case
//! uses the wire representation so the file also compiles against that older API.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use trajectdb::cluster::multi_raft::{
    MultiRaftCmd, ShardRaftConfig, ShardRaftGroup, SPAN_PARTS_FEATURE,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind};

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_e2e_{}_{}_{}",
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

fn query_single_u64(db: &TrajectDb, sql: &str) -> u64 {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
    let row = res
        .rows
        .first()
        .unwrap_or_else(|| panic!("expected row for SQL: {sql}"));
    match row.first().expect("first col") {
        JsonValue::Int(n) => *n as u64,
        JsonValue::Float(n) => *n as u64,
        other => panic!("unexpected count value for `{sql}`: {other:?}"),
    }
}

fn make_rows_json(start: usize, count: usize) -> String {
    let mut s = String::from("[");
    for i in 0..count {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"id\":{},\"grp\":\"g\"}}", start + i));
    }
    s.push(']');
    s
}

fn open_single_node(
    db_dir: &Path,
    raft_dir: &Path,
) -> (Arc<TrajectDb>, Arc<ShardRaftGroup>) {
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

#[test]
fn test_a_applied_index_rewind_reopen_no_duplicate_rows_or_mv() {
    let dir = make_temp_dir("rewind_reopen");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let ins_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");
        assert_eq!(group.status().unwrap().role, RaftRole::Leader);

        let (idx1, t1, _) = group
            .propose_cmd_local(
                MultiRaftCmd::execute_ddl(
                    0,
                    "CREATE TABLE t (id UInt64, grp String) ENGINE = MergeTree ORDER BY id"
                        .to_string(),
                    None,
                ),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx1, t1, 1, Duration::from_secs(5))
            .unwrap();

        let (idx2, t2, _) = group
            .propose_cmd_local(
                MultiRaftCmd::execute_ddl(
                    0,
                    "CREATE MATERIALIZED VIEW mv_t ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM t GROUP BY grp"
                        .to_string(),
                    None,
                ),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx2, t2, 1, Duration::from_secs(5))
            .unwrap();

        let (idx3, t3, _) = group
            .propose_cmd_local(
                MultiRaftCmd::insert_custom_rows(0, "t".to_string(), make_rows_json(1, 10), None),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx3, t3, 10, Duration::from_secs(5))
            .unwrap();
        ins_idx = idx3;

        // Positive control before rewind
        assert_eq!(query_single_u64(&db, "SELECT count() FROM t"), 10);
        assert_eq!(query_single_u64(&db, "SELECT countMerge(c) FROM mv_t"), 10);
    }

    // Simulate kill -9 between apply_single_entry and persist_applied_index: rewind applied_index.state
    let applied_state = raft_dir
        .join("multi_raft")
        .join("shard_0")
        .join("applied_index.state");
    fs::write(&applied_state, format!("applied_index={}\n", ins_idx - 1)).unwrap();

    // Reopen DB (replays custom-table WAL & MV WAL) and ShardRaftGroup, elect self so commit_index
    // advances past ins_idx, then call apply_committed() to actually replay ins_idx!
    let (db, group) = open_single_node(&db_dir, &raft_dir);
    let _ = group.trigger_election().expect("re-elect leader");
    group.apply_committed().expect("re-apply committed");
    assert!(
        group.last_applied_index() >= ins_idx,
        "must have re-applied through ins_idx={ins_idx}, got {}",
        group.last_applied_index()
    );

    let t_count = query_single_u64(&db, "SELECT count() FROM t");
    let mv_count = query_single_u64(&db, "SELECT countMerge(c) FROM mv_t");
    assert_eq!(
        t_count, 10,
        "regression(a): applied_index rewind + reopen duplicated MergeTree rows (got {t_count})"
    );
    assert_eq!(
        mv_count, 10,
        "regression(a): applied_index rewind + reopen duplicated MV target count (got {mv_count})"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_b_mid_batch_io_error_retry_no_duplicate_rows() {
    let dir = make_temp_dir("mid_batch_err");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let ins1_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");

        for sql in [
            "CREATE TABLE t (id UInt64, grp String) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE t2 (id UInt64, grp String) ENGINE = MergeTree ORDER BY id",
            "CREATE MATERIALIZED VIEW mv_t ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM t GROUP BY grp",
        ] {
            let (idx, term, _) = group
                .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
                .unwrap()
                .unwrap();
            group
                .wait_for_commit(idx, term, 1, Duration::from_secs(5))
                .unwrap();
        }

        // Propose two inserts: t (10 rows) then t2 (5 rows)
        let (i1, t1, _) = group
            .propose_cmd_local(
                MultiRaftCmd::insert_custom_rows(0, "t".to_string(), make_rows_json(1, 10), None),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(i1, t1, 10, Duration::from_secs(5))
            .unwrap();
        ins1_idx = i1;

        let (i2, t2, _) = group
            .propose_cmd_local(
                MultiRaftCmd::insert_custom_rows(0, "t2".to_string(), make_rows_json(100, 5), None),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(i2, t2, 5, Duration::from_secs(5))
            .unwrap();

        assert_eq!(query_single_u64(&db, "SELECT count() FROM t"), 10);
        assert_eq!(query_single_u64(&db, "SELECT count() FROM t2"), 5);
        assert_eq!(query_single_u64(&db, "SELECT countMerge(c) FROM mv_t"), 10);
    }

    // Rewind applied_index before BOTH inserts AND wipe t2's WAL + make t2.wal read-only so entry 2
    // fails with DbError::Io on the first pass of a 2-entry batch [t, t2]!
    let applied_state = raft_dir
        .join("multi_raft")
        .join("shard_0")
        .join("applied_index.state");
    fs::write(&applied_state, format!("applied_index={}\n", ins1_idx - 1)).unwrap();

    // Remove t2.wal so t2 is empty and create an unwritable t2.wal to trigger a one-time IO error
    let t2_wal = db_dir.join("custom_tables").join("t2.wal");
    let _ = fs::remove_file(&t2_wal);

    let (db, group) = open_single_node(&db_dir, &raft_dir);
    assert_eq!(query_single_u64(&db, "SELECT count() FROM t2"), 0);

    // Replace t2.wal with a directory so append_wal_batch returns DbError::Io (EISDIR)
    fs::create_dir_all(&t2_wal).unwrap();
    let _ = group.trigger_election().expect("re-elect leader");
    let err = group.apply_committed();
    assert!(
        err.is_err(),
        "expected mid-batch IO error on t2, got: {err:?}"
    );
    // The failed pass must persist the entry that succeeded before the error (ins1) and stop
    // at the failing one, so the retry starts at t2's entry instead of re-running ins1. Without
    // this the test could pass on t's per-table replay cursor alone.
    assert_eq!(
        group.last_applied_index(),
        ins1_idx,
        "regression(b): after the failed pass, last_applied must be exactly ins1_idx={ins1_idx}"
    );
    assert!(
        db.is_multi_raft_apply_halted(),
        "regression(b): the non-deterministic error on t2 must halt apply"
    );

    // Clear the transient IO fault and retry apply_committed()
    fs::remove_dir(&t2_wal).unwrap();
    group
        .apply_committed()
        .expect("retry apply_committed must succeed");
    assert!(
        group.last_applied_index() > ins1_idx,
        "must have applied past ins1_idx={ins1_idx}, got {}",
        group.last_applied_index()
    );
    assert!(
        !db.is_multi_raft_apply_halted(),
        "regression(b): a successful retry must clear the apply halt"
    );

    let t_count = query_single_u64(&db, "SELECT count() FROM t");
    let t2_count = query_single_u64(&db, "SELECT count() FROM t2");
    let mv_count = query_single_u64(&db, "SELECT countMerge(c) FROM mv_t");
    assert_eq!(
        t_count, 10,
        "regression(b): mid-batch error + retry duplicated rows in t (got {t_count})"
    );
    assert_eq!(
        t2_count, 5,
        "regression(b): expected 5 rows in t2 after retry (got {t2_count})"
    );
    assert_eq!(
        mv_count, 10,
        "regression(b): mid-batch error + retry duplicated MV count (got {mv_count})"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_c_mv_feed_error_after_durable_insert_retry_no_duplicate_rows() {
    let dir = make_temp_dir("mv_feed_err");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let (db, group) = open_single_node(&db_dir, &raft_dir);
    let _ = group.trigger_election().expect("elect leader");

    for sql in [
        "CREATE TABLE t (id UInt64, grp String) ENGINE = MergeTree ORDER BY id",
        "CREATE MATERIALIZED VIEW mv_t ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM t GROUP BY grp",
    ] {
        let (idx, term, _) = group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, 1, Duration::from_secs(5))
            .unwrap();
    }

    // Replace mv_t.wal with a directory so custom_tables.insert_rows("t") succeeds durably
    // and THEN mv_catalog.on_custom_rows_ingested fails with DbError::Io (EISDIR)!
    let mv_wal = db_dir.join("mv_states").join("mv_t.wal");
    let _ = fs::remove_file(&mv_wal);
    fs::create_dir_all(&mv_wal).unwrap();

    // Propose InsertCustomRows (single-node propose calls apply_committed, which returns Err
    // because mv_t.wal is a directory AFTER t.wal durably committed the 10 rows!).
    let propose_res = group.propose_cmd_local(
        MultiRaftCmd::insert_custom_rows(0, "t".to_string(), make_rows_json(1, 10), None),
        None,
    );
    assert!(
        propose_res.is_err(),
        "expected MV WAL IO error after durable custom-table insert, got: {propose_res:?}"
    );
    // Rows are ALREADY durable in `t`!
    assert_eq!(query_single_u64(&db, "SELECT count() FROM t"), 10);

    // Clear the transient IO fault and retry apply_committed()
    fs::remove_dir(&mv_wal).unwrap();
    group
        .apply_committed()
        .expect("retry apply_committed after MV WAL recovery must succeed");

    let t_count = query_single_u64(&db, "SELECT count() FROM t");
    let mv_count = query_single_u64(&db, "SELECT countMerge(c) FROM mv_t");
    assert_eq!(
        t_count, 10,
        "regression(c): MV feed error + retry duplicated rows in t (got {t_count})"
    );
    assert_eq!(
        mv_count, 10,
        "regression(c): MV feed error + retry duplicated MV count (got {mv_count})"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_d_replay_original_multiraft_commands_is_idempotent() {
    let dir = make_temp_dir("all_cmds_idempotent");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let trace_keep = TraceId::new_random();
    let trace_del = TraceId::new_random();
    let span_keep = Span {
        trace_id: trace_keep,
        span_id: SpanId::new_random(),
        name: "keep_span".into(),
        kind: SpanKind::Llm,
        ..Span::default()
    };
    let span_del = Span {
        trace_id: trace_del,
        span_id: SpanId::new_random(),
        name: "del_span".into(),
        kind: SpanKind::Llm,
        ..Span::default()
    };
    let score_json = trajectdb::codec::json::parse(&format!(
        r#"{{"score_id":"tdb-score-1","trace_id":"{}","name":"accuracy","value_num":0.95}}"#,
        trace_keep.to_hex()
    ))
    .unwrap();
    let score = EvalScore::from_json(&score_json).unwrap();

    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");

        let cmds = vec![
            MultiRaftCmd::from_spans(0, &[span_keep.clone(), span_del.clone()]),
            MultiRaftCmd::from_scores(0, std::slice::from_ref(&score)),
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_all (id UInt64) ENGINE = MergeTree ORDER BY id".to_string(),
                None,
            ),
            MultiRaftCmd::insert_custom_rows(
                0,
                "t_all".to_string(),
                r#"[{"id":1},{"id":2},{"id":3}]"#.to_string(),
                None,
            ),
            MultiRaftCmd::DeleteByFilter {
                fencing_term: 0,
                trace_id: Some(trace_del.to_hex()),
                user_id: None,
            },
            MultiRaftCmd::EpochFence { new_term: 2 },
            MultiRaftCmd::Noop,
        ];
        for cmd in cmds {
            if group.status().unwrap().role != RaftRole::Leader {
                let _ = group.trigger_election().expect("re-elect leader");
            }
            let (idx, term, _) = group.propose_cmd_local(cmd, None).unwrap().unwrap();
            group
                .wait_for_commit(idx, term, 0, Duration::from_secs(5))
                .unwrap();
        }
        assert_eq!(query_single_u64(&db, "SELECT count() FROM spans"), 1);
        assert_eq!(query_single_u64(&db, "SELECT count() FROM scores"), 1);
        assert_eq!(query_single_u64(&db, "SELECT count() FROM t_all"), 3);
    }

    // Rewind applied_index all the way back to 0 so EVERY MultiRaftCmd kind in the log replays!
    let applied_state = raft_dir
        .join("multi_raft")
        .join("shard_0")
        .join("applied_index.state");
    fs::write(&applied_state, "applied_index=0\n").unwrap();

    let (db, group) = open_single_node(&db_dir, &raft_dir);
    let _ = group.trigger_election().expect("re-elect leader");
    group.apply_committed().expect("replay all cmd kinds");
    assert!(
        group.last_applied_index() >= 7,
        "must have replayed all entries, got last_applied={}",
        group.last_applied_index()
    );

    assert_eq!(query_single_u64(&db, "SELECT count() FROM spans"), 1);
    assert_eq!(query_single_u64(&db, "SELECT count() FROM scores"), 1);
    assert_eq!(
        query_single_u64(&db, "SELECT count() FROM t_all"),
        3,
        "regression(d): replaying all MultiRaftCmd kinds duplicated t_all rows"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_e_replay_replicated_http_insert_is_idempotent() {
    let dir = make_temp_dir("http_replay");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");
    let index = {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        group.trigger_election().unwrap();
        db.query("CREATE TABLE http_rows (id UInt64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let payload = trajectdb::codec::base64::base64_encode(br#"{"id":54}"#);
        let wire = format!(
            r#"{{"op":"apply_local_http_write","fencing_term":0,"method":"POST","path":"/","query":"query=INSERT%20INTO%20http_rows%20FORMAT%20JSONEachRow","headers":{{}},"body_b64":"{payload}"}}"#
        );
        let cmd = MultiRaftCmd::from_bytes(wire.as_bytes()).unwrap();
        let (index, term, _) = group.propose_cmd_local(cmd, None).unwrap().unwrap();
        group
            .wait_for_commit(index, term, 0, Duration::from_secs(5))
            .unwrap();
        assert_eq!(query_single_u64(&db, "SELECT sum(id) FROM http_rows"), 54);
        index
    };
    fs::write(
        raft_dir.join("multi_raft/shard_0/applied_index.state"),
        format!("applied_index={}\n", index - 1),
    )
    .unwrap();
    let (db, group) = open_single_node(&db_dir, &raft_dir);
    group.trigger_election().unwrap();
    group.apply_committed().unwrap();
    assert!(group.last_applied_index() >= index);
    assert_eq!(query_single_u64(&db, "SELECT count() FROM http_rows"), 1);
    assert_eq!(query_single_u64(&db, "SELECT sum(id) FROM http_rows"), 54);
    drop(group);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

/// (f) Case (c) on the replicated ClickHouse HTTP insert path (`POST /` carried by
/// `ApplyLocalHttpWrite`): an MV feed error after the rows are durable must halt apply on that
/// replica instead of being recorded as a client error and skipped. The retry must skip the
/// durable insert and feed the MV target exactly once.
#[test]
fn test_f_http_insert_mv_feed_error_halts_then_feeds_mv_once() {
    let dir = make_temp_dir("http_mv_feed_err");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let (db, group) = open_single_node(&db_dir, &raft_dir);
    group.trigger_election().expect("elect leader");
    for sql in [
        "CREATE TABLE t (id UInt64, grp String) ENGINE = MergeTree ORDER BY id",
        "CREATE MATERIALIZED VIEW mv_t ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM t GROUP BY grp",
    ] {
        let (idx, term, _) = group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, 1, Duration::from_secs(5))
            .unwrap();
    }

    // Replace mv_t.wal with a directory so the custom-table insert commits durably and THEN the
    // MV feed fails with DbError::Io (EISDIR).
    let mv_wal = db_dir.join("mv_states").join("mv_t.wal");
    let _ = fs::remove_file(&mv_wal);
    fs::create_dir_all(&mv_wal).unwrap();

    let mut ndjson = String::new();
    for id in 1..=10 {
        ndjson.push_str(&format!("{{\"id\":{id},\"grp\":\"g\"}}\n"));
    }
    let payload = trajectdb::codec::base64::base64_encode(ndjson.as_bytes());
    let wire = format!(
        r#"{{"op":"apply_local_http_write","fencing_term":0,"method":"POST","path":"/","query":"query=INSERT%20INTO%20t%20FORMAT%20JSONEachRow","headers":{{}},"body_b64":"{payload}"}}"#
    );
    let cmd = MultiRaftCmd::from_bytes(wire.as_bytes()).unwrap();
    let before = group.last_applied_index();
    let propose_res = group.propose_cmd_local(cmd, None);
    assert!(
        propose_res.is_err(),
        "MV WAL I/O error after a durable HTTP insert must halt apply, got: {propose_res:?}"
    );
    // The insert is the last committed entry. A routed-replication barrier may precede it in
    // this term and applies as a no-op, so check the insert's own index rather than `before`.
    let insert_index = group.commit_index();
    assert!(insert_index > before, "the HTTP insert entry must be committed");
    assert_eq!(
        group.last_applied_index(),
        insert_index - 1,
        "the HTTP insert entry must not be marked applied while its MV feed failed"
    );
    assert!(db.is_multi_raft_apply_halted());
    // Rows are ALREADY durable in `t`.
    assert_eq!(query_single_u64(&db, "SELECT count() FROM t"), 10);

    // Clear the transient IO fault and retry apply_committed().
    fs::remove_dir(&mv_wal).unwrap();
    group
        .apply_committed()
        .expect("retry apply_committed after MV WAL recovery must succeed");
    assert!(
        group.last_applied_index() >= insert_index,
        "the HTTP insert entry must apply after the retry"
    );
    assert!(!db.is_multi_raft_apply_halted());
    let t_count = query_single_u64(&db, "SELECT count() FROM t");
    let mv_count = query_single_u64(&db, "SELECT countMerge(c) FROM mv_t");
    assert_eq!(
        t_count, 10,
        "regression(f): HTTP insert MV feed error + retry duplicated rows in t (got {t_count})"
    );
    assert_eq!(
        mv_count, 10,
        "regression(f): HTTP insert MV feed error + retry must feed the MV exactly once (got {mv_count})"
    );

    drop(group);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

fn make_score(trace: TraceId, score_id: &str, value: f64, version_ns: u64) -> EvalScore {
    let score_json = trajectdb::codec::json::parse(&format!(
        r#"{{"score_id":"{score_id}","trace_id":"{}","name":"accuracy","value_num":{value},"version_ns":{version_ns}}}"#,
        trace.to_hex()
    ))
    .unwrap();
    EvalScore::from_json(&score_json).unwrap()
}

/// (g) `IngestScoreBatch` replay into a `scores`-sourced MV. Score MV feeds carry no Raft replay
/// cursor; exactly-once rests on the MV's per-key LWW record (a re-delivered score at an equal
/// version retracts its earlier contribution before re-adding it, and a lower version is
/// ignored). Rewinding `applied_index.state` over two score batches, the second of which
/// re-grades one score at a higher version, then reopening and replaying both entries must
/// leave `scores` and the MV target unchanged.
#[test]
fn test_g_score_batch_replay_into_scores_mv_is_idempotent() {
    let dir = make_temp_dir("score_mv_replay");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");

    let trace = TraceId::new_random();
    let first_batch = [
        make_score(trace, "tdb-g-1", 0.9, 1),
        make_score(trace, "tdb-g-2", 0.8, 1),
        make_score(trace, "tdb-g-3", 0.7, 1),
    ];
    let regrade = [make_score(trace, "tdb-g-1", 0.1, 2)];

    let first_idx;
    let regrade_idx;
    {
        let (db, group) = open_single_node(&db_dir, &raft_dir);
        let _ = group.trigger_election().expect("elect leader");

        let (idx, term, _) = group
            .propose_cmd_local(
                MultiRaftCmd::execute_ddl(
                    0,
                    "CREATE MATERIALIZED VIEW mv_sc TO mv_sc_target AS SELECT name, countState() AS c FROM scores GROUP BY name"
                        .to_string(),
                    None,
                ),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, 1, Duration::from_secs(5))
            .unwrap();

        let (idx, term, _) = group
            .propose_cmd_local(MultiRaftCmd::from_scores(0, &first_batch), None)
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, first_batch.len(), Duration::from_secs(5))
            .unwrap();
        first_idx = idx;

        let (idx, term, _) = group
            .propose_cmd_local(MultiRaftCmd::from_scores(0, &regrade), None)
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, regrade.len(), Duration::from_secs(5))
            .unwrap();
        regrade_idx = idx;

        // Positive control before the rewind: 3 score keys, the re-grade replaced one of them.
        assert_eq!(query_single_u64(&db, "SELECT count() FROM scores"), 3);
        assert_eq!(
            query_single_u64(&db, "SELECT countMerge(c) FROM mv_sc_target"),
            3
        );
    }

    // Simulate kill -9 before `applied_index.state` covered either score batch.
    let applied_state = raft_dir
        .join("multi_raft")
        .join("shard_0")
        .join("applied_index.state");
    fs::write(&applied_state, format!("applied_index={}\n", first_idx - 1)).unwrap();

    let (db, group) = open_single_node(&db_dir, &raft_dir);
    let _ = group.trigger_election().expect("re-elect leader");
    group.apply_committed().expect("replay score batches");
    assert!(
        group.last_applied_index() >= regrade_idx,
        "must have re-applied through regrade_idx={regrade_idx}, got {}",
        group.last_applied_index()
    );

    let scores_count = query_single_u64(&db, "SELECT count() FROM scores");
    let mv_count = query_single_u64(&db, "SELECT countMerge(c) FROM mv_sc_target");
    assert_eq!(
        scores_count, 3,
        "regression(g): replaying IngestScoreBatch duplicated scores (got {scores_count})"
    );
    assert_eq!(
        mv_count, 3,
        "regression(g): replaying IngestScoreBatch fed the scores MV again (got {mv_count})"
    );

    drop(group);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// (h) Replay of the entries only the leader appends. Before the first span batch of its term
/// whose input messages keep `parts`, a single-node leader appends a `RoutedReplicationBarrier`
/// and then the `span_parts_v1` `ActivateFeature`. Rewinding `applied_index.state` to just before
/// the barrier, then reopening and replaying the barrier, the activation and the batch, must not
/// halt apply, must leave `features.state` unchanged and must not duplicate spans.
#[test]
fn test_h_replay_barrier_and_feature_activation_is_idempotent() {
    let dir = make_temp_dir("barrier_feature_replay");
    let db_dir = dir.join("db");
    let raft_dir = dir.join("raft");
    let shard_dir = raft_dir.join("multi_raft").join("shard_0");
    let features_state = shard_dir.join("features.state");

    let plain_span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "plain_span".into(),
        kind: SpanKind::Llm,
        ..Span::default()
    };
    let text_part =
        trajectdb::codec::json::parse(r#"{"type":"text","content":"hello"}"#).unwrap();
    let parts_span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "parts_span".into(),
        kind: SpanKind::Llm,
        input_messages: vec![ChatMessage {
            parts: Some(Arc::from(vec![text_part])),
            ..ChatMessage::new("user", "hello")
        }],
        ..Span::default()
    };

    let base_idx;
    let batch_idx;
    let features_before;
    {
        let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open TrajectDb"));
        let mut config =
            ShardRaftConfig::new(0, 1, "127.0.0.1:0", HashMap::new(), &raft_dir, db.clone());
        // Activation needs this off; set it so the environment cannot turn it on.
        config.preserve_downgrade = false;
        let group = ShardRaftGroup::open(config).expect("open ShardRaftGroup");
        let _ = group.trigger_election().expect("elect leader");

        // A legacy entry, so no barrier goes before it.
        let (idx, term, spans) = group
            .propose_cmd_local(
                MultiRaftCmd::from_spans(0, std::slice::from_ref(&plain_span)),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, spans, Duration::from_secs(5))
            .unwrap();
        base_idx = idx;

        let (idx, term, spans) = group
            .propose_cmd_local(
                MultiRaftCmd::from_spans(0, std::slice::from_ref(&parts_span)),
                None,
            )
            .unwrap()
            .unwrap();
        group
            .wait_for_commit(idx, term, spans, Duration::from_secs(5))
            .unwrap();
        batch_idx = idx;

        assert_eq!(
            batch_idx,
            base_idx + 3,
            "regression(h): the leader must append a routed-replication barrier and the \
             {SPAN_PARTS_FEATURE} activation right before the first batch that keeps parts"
        );
        assert_eq!(query_single_u64(&db, "SELECT count() FROM spans"), 2);
        features_before =
            fs::read(&features_state).expect("the applied activation writes features.state");
    }

    // Simulate kill -9 before `applied_index.state` covered the barrier, the activation or the
    // batch, so all three replay.
    fs::write(
        shard_dir.join("applied_index.state"),
        format!("applied_index={base_idx}\n"),
    )
    .unwrap();

    let (db, group) = open_single_node(&db_dir, &raft_dir);
    let _ = group.trigger_election().expect("re-elect leader");
    group
        .apply_committed()
        .expect("replay the barrier, the activation and the batch");
    assert!(
        group.last_applied_index() >= batch_idx,
        "must have re-applied through batch_idx={batch_idx}, got {}",
        group.last_applied_index()
    );
    assert!(
        !db.is_multi_raft_apply_halted(),
        "regression(h): replaying the barrier or the activation must not halt apply"
    );
    assert_eq!(
        fs::read(&features_state).expect("read features.state after replay"),
        features_before,
        "regression(h): replaying the activation must keep the feature at its first index"
    );
    let spans_count = query_single_u64(&db, "SELECT count() FROM spans");
    assert_eq!(
        spans_count, 2,
        "regression(h): replaying the barrier, the activation and the batch duplicated spans (got {spans_count})"
    );

    drop(group);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
