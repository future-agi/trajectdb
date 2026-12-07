//! The operator full LWW reconcile (`OPTIMIZE TABLE <span table> FINAL`) runs only when issued
//! directly on one node, by an admin:
//! 1. a Multi-Raft `ExecuteDdl` apply (live, catch-up or restart replay, including entries already
//!    in an older log) runs the ordinary compaction instead, so one log entry never runs the full
//!    reconcile on every replica at once (apply can still halt on a failure that stops any write,
//!    such as a full disk);
//! 2. the cluster coordinator refuses to broadcast it (also with inline comments or lowercase),
//!    while `OPTIMIZE TABLE spans` without `FINAL` still broadcasts; migration statements never
//!    run it on any node, in any form or wrapper, and the coordinator also refuses a migration
//!    body that plainly contains it;
//! 3. a failed pass stops, returns the error to the caller and leaves read-time dedup on;
//! 4. a write-only role is refused; an admin role may run it.
//!
//! The store used throughout is ONE segment holding two versions of K. `compact()` needs at least
//! two small segments to merge, so it can never clear the dedup flag there, while the full
//! reconcile rewrites that segment and clears it. Whether `lww_unreconciled` survives therefore
//! shows which of the two ran.
//!
//! Every per-key query filters by `trace_id`, which LWW tombstone copies keep, so segment pruning
//! can never hide the winning version from the dedup pass.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use trajectdb::cluster::coordinator::{
    CoordinatorConfig, is_cluster_broadcast_ddl, is_coordinator_refused_lww_full_reconcile,
    migration_body_has_refused_lww_full_reconcile, spawn_coordinator,
    spawn_coordinator_with_config,
};
use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::sharding::{ConsistentHashRing, DEFAULT_VNODES_PER_SHARD};
use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::is_lww_full_reconcile_stmt;
use trajectdb::query::parser::parse_query;
use trajectdb::security::RoleDef;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

const BASE_NS: u64 = 1_780_500_000_000_000_000;

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = SpanId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("trajectdb_v181_lwwfull_{tag}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    // Only explicit `flush()` calls create segments in these tests.
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn lww_span(tid: TraceId, sid: SpanId, name: &str, ver: u64) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".to_string(), JsonValue::Int(ver as i64));
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS + ver,
        end_ns: BASE_NS + ver + 1_000,
        status: SpanStatus::Ok,
        attributes: attrs,
        ..Span::default()
    }
}

fn plain_span(name: &str) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS + 10_000,
        end_ns: BASE_NS + 11_000,
        status: SpanStatus::Ok,
        ..Span::default()
    }
}

/// Sorted names of every visible row of trace `tid`.
fn names_for_trace(db: &TrajectDb, tid: TraceId) -> Vec<String> {
    let res = db
        .query(&format!(
            "SELECT name FROM spans WHERE trace_id = '{}'",
            tid.to_hex()
        ))
        .unwrap();
    let mut names: Vec<String> = res
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect();
    names.sort();
    names
}

fn unreconciled_marker(dir: &Path) -> PathBuf {
    dir.join("lww_unreconciled")
}

fn reconciled_marker(dir: &Path) -> PathBuf {
    dir.join("lww_reconciled")
}

/// One segment holding K v1, K v2 and a filler, with read-time dedup on.
fn build_single_segment_two_versions(dir: &Path, tid: TraceId, sid: SpanId) -> TrajectDb {
    let db = TrajectDb::open(cfg(dir)).unwrap();
    db.ingest_spans(vec![
        lww_span(tid, sid, "k_v1", 1),
        lww_span(tid, sid, "k_v2", 2),
        plain_span("filler"),
    ])
    .unwrap();
    db.flush().unwrap();
    assert!(
        unreconciled_marker(dir).exists(),
        "precondition: LWW ingest must switch dedup on"
    );
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    db
}

/// `segments_compacted` (third column) of an `OPTIMIZE TABLE spans ...` result.
fn segments_compacted(res: &trajectdb::query::executor::QueryResult) -> Option<i64> {
    res.rows.first().and_then(|r| r.get(2)).and_then(|v| v.as_i64())
}

/// Assert the store is still unreconciled (dedup on), i.e. the full reconcile did not run.
fn assert_dedup_still_on(dir: &Path, why: &str) {
    assert!(unreconciled_marker(dir).exists(), "{why}: lww_unreconciled must remain");
    assert!(!reconciled_marker(dir).exists(), "{why}: lww_reconciled must not be written");
}

/// Assert the full reconcile ran and switched dedup off.
fn assert_fully_reconciled(dir: &Path, why: &str) {
    assert!(reconciled_marker(dir).exists(), "{why}: lww_reconciled must be written");
    assert!(!unreconciled_marker(dir).exists(), "{why}: lww_unreconciled must be removed");
}

#[test]
fn test_replicated_execute_ddl_apply_of_optimize_final_runs_plain_compaction() {
    let base = make_temp_dir("raft_apply");
    let dir = base.join("db");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let db = Arc::new(build_single_segment_two_versions(&dir, tid, sid));
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        base.join("raft"),
        db.clone(),
    ))
    .unwrap();
    let _ = group.trigger_election().unwrap();
    assert_eq!(group.status().unwrap().role, RaftRole::Leader);

    // The log entry a coordinator broadcast (or an older binary) would have proposed.
    let (idx, term, _) = group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(0, "OPTIMIZE TABLE spans FINAL".to_string(), None),
            None,
        )
        .unwrap()
        .unwrap();
    group
        .wait_for_commit(idx, term, 1, Duration::from_secs(10))
        .expect("the OPTIMIZE ... FINAL log entry must commit and apply");
    assert!(
        group.last_applied_index() >= idx,
        "apply must advance past the OPTIMIZE ... FINAL entry"
    );
    assert_dedup_still_on(&dir, "a replicated apply must run the ordinary compaction");
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);

    // The same statement issued directly on the node runs the full reconcile.
    let res = db.query("OPTIMIZE TABLE spans FINAL").unwrap();
    assert_eq!(
        segments_compacted(&res),
        Some(1),
        "the direct full reconcile must rewrite the one hot segment"
    );
    assert_fully_reconciled(&dir, "a direct OPTIMIZE ... FINAL");
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);

    drop(group);
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_replicated_apply_entry_point_never_runs_full_reconcile_and_does_not_leak() {
    let dir = make_temp_dir("apply_entry_point");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let db = build_single_segment_two_versions(&dir, tid, sid);

    let res = db
        .query_as_role_replicated_apply("OPTIMIZE TABLE spans FINAL", None)
        .unwrap();
    assert_eq!(res.rows[0][1].as_str(), Some("OPTIMIZED"));
    assert_eq!(
        segments_compacted(&res),
        Some(0),
        "the ordinary compaction has nothing to merge in a one-segment store"
    );
    assert_dedup_still_on(&dir, "the replicated-apply entry point");

    // The scoped flag is reset after the call: a direct statement on the same thread runs the
    // full reconcile.
    let res = db.query("OPTIMIZE TABLE spans FINAL").unwrap();
    assert_eq!(segments_compacted(&res), Some(1));
    assert_fully_reconciled(&dir, "a direct OPTIMIZE ... FINAL after a replicated apply");
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_coordinator_refusal_classifier_matches_executor_full_reconcile() {
    for sql in [
        "OPTIMIZE TABLE spans FINAL",
        "-- operator maintenance\nOPTIMIZE TABLE spans FINAL",
        "OPTIMIZE TABLE observations FINAL",
        "OPTIMIZE TABLE tracer_observation_span FINAL",
        "OPTIMIZE TABLE tracer_observation_span_v2 FINAL",
        "OPTIMIZE TABLE traces FINAL",
        // Inline comment, lowercase, extra whitespace and newlines.
        "OPTIMIZE /* x */ TABLE spans FINAL",
        "optimize table spans final",
        "\n  OPTIMIZE   TABLE\n   spans\n\n  FINAL  \n",
    ] {
        assert!(
            is_coordinator_refused_lww_full_reconcile(sql),
            "the coordinator must refuse: {sql}"
        );
    }
    // The inline-comment form must reach the DDL broadcast path, which then refuses it, instead of
    // being routed as an ordinary query.
    assert!(
        is_cluster_broadcast_ddl("OPTIMIZE /* x */ TABLE spans FINAL"),
        "an inline-comment OPTIMIZE ... FINAL must be classified as broadcast DDL"
    );
    for sql in [
        "OPTIMIZE TABLE spans",
        "optimize table spans",
        "OPTIMIZE TABLE scores FINAL",
        "OPTIMIZE TABLE trajectory_items FINAL",
        "VACUUM",
        "SELECT name FROM spans LIMIT 1",
    ] {
        assert!(
            !is_coordinator_refused_lww_full_reconcile(sql),
            "the coordinator must still broadcast: {sql}"
        );
    }
    assert!(is_lww_full_reconcile_stmt(
        &parse_query("OPTIMIZE TABLE spans FINAL").unwrap()
    ));
    assert!(!is_lww_full_reconcile_stmt(
        &parse_query("OPTIMIZE TABLE spans").unwrap()
    ));
}

/// Minimal HTTP/1.1 POST; returns the status code and the raw response text.
fn http_post(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write req");
    stream.flush().expect("flush req");
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let raw = String::from_utf8_lossy(&resp).to_string();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, raw)
}

fn query_body(sql: &str) -> String {
    let mut obj = BTreeMap::new();
    obj.insert("query".to_string(), JsonValue::String(sql.to_string()));
    JsonValue::Object(obj).to_canonical_string()
}

#[test]
fn test_coordinator_refuses_optimize_final_and_still_broadcasts_plain_optimize() {
    let base = make_temp_dir("coord_refusal");
    let dir = base.join("shard0");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let db = build_single_segment_two_versions(&dir, tid, sid);
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn shard server");
    let mut ring = ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD);
    ring.add_shard(0, vec![format!("http://{}", srv.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");

    let (st, raw) = http_post(
        &coord.addr,
        "/api/v1/query",
        &query_body("OPTIMIZE TABLE spans FINAL"),
    );
    assert_eq!(st, 400, "the coordinator must refuse OPTIMIZE ... FINAL: {raw}");
    assert!(
        raw.contains("one node at a time"),
        "the refusal must tell the operator to issue it per node: {raw}"
    );
    assert_dedup_still_on(&dir, "a refused coordinator OPTIMIZE ... FINAL");

    // Without FINAL the statement still broadcasts and runs the ordinary compaction.
    let (st, raw) = http_post(&coord.addr, "/api/v1/query", &query_body("OPTIMIZE TABLE spans"));
    assert_eq!(st, 200, "OPTIMIZE TABLE spans must still broadcast: {raw}");
    assert_dedup_still_on(&dir, "a broadcast OPTIMIZE without FINAL");

    // Issued directly on the node, FINAL runs the full reconcile.
    let res = db.query("OPTIMIZE TABLE spans FINAL").unwrap();
    assert_eq!(segments_compacted(&res), Some(1));
    assert_fully_reconciled(&dir, "a direct OPTIMIZE ... FINAL on the shard");
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);

    drop(coord);
    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_migration_body_classifier_finds_optimize_final() {
    for body in [
        r#"{"version":"1","statements":["OPTIMIZE TABLE spans FINAL"]}"#,
        r#"{"version":"1","sql":"CREATE TABLE t (a Int64); OPTIMIZE TABLE spans FINAL"}"#,
    ] {
        assert!(
            migration_body_has_refused_lww_full_reconcile(body.as_bytes()),
            "the coordinator must refuse this migration body: {body}"
        );
    }
    for body in [
        r#"{"version":"1","statements":["OPTIMIZE TABLE spans"]}"#,
        r#"{"version":"1","statements":["OPTIMIZE TABLE spans FINAL""#,
    ] {
        assert!(
            !migration_body_has_refused_lww_full_reconcile(body.as_bytes()),
            "the coordinator must not refuse this migration body: {body}"
        );
    }
}

/// [`http_post`] with an `x-api-key` header.
fn http_post_with_key(addr: &str, path: &str, body: &str, api_key: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nx-api-key: {api_key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write req");
    stream.flush().expect("flush req");
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let raw = String::from_utf8_lossy(&resp).to_string();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, raw)
}

#[test]
fn test_coordinator_refuses_migration_record_with_optimize_final() {
    let base = make_temp_dir("coord_migration_refusal");
    let dir = base.join("shard0");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let db = build_single_segment_two_versions(&dir, tid, sid);
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn shard server");
    let mut ring = ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD);
    ring.add_shard(0, vec![format!("http://{}", srv.addr)]);
    let admin_key = "k_coord_admin";
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_admin_api_keys(&[admin_key.to_string()]),
    )
    .expect("spawn coordinator");
    let body = r#"{"version":"1","statements":["OPTIMIZE TABLE spans FINAL"]}"#;

    // Control: the route needs the admin key.
    let (st, raw) = http_post(&coord.addr, "/api/v1/admin/migrations/record", body);
    assert_eq!(st, 403, "the migration route must require the admin key: {raw}");

    let (st, raw) =
        http_post_with_key(&coord.addr, "/api/v1/admin/migrations/record", body, admin_key);
    assert_eq!(
        st,
        400,
        "the coordinator must refuse a migration that runs OPTIMIZE ... FINAL: {raw}"
    );
    assert!(
        raw.contains("one node at a time"),
        "the refusal must tell the operator to issue it per node: {raw}"
    );
    assert_dedup_still_on(&dir, "a refused coordinator migration with OPTIMIZE ... FINAL");
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);

    drop(coord);
    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

/// Migration statements run on every node, so the node itself never runs the full reconcile for
/// them, whatever form or wrapper carries `FINAL`: plain, `EXPLAIN ANALYZE`, or `EXECUTE` of a
/// template prepared in an earlier migration. Sent straight to the node's own
/// `/api/v1/admin/migrations/record` (no coordinator, so no text check can catch it), each one
/// leaves dedup on. A direct `OPTIMIZE TABLE spans FINAL` afterwards still reconciles, so the
/// store could be reconciled all along.
#[test]
fn test_node_migration_record_never_runs_full_reconcile_in_any_form() {
    let base = make_temp_dir("node_migration_guard");
    let dir = base.join("node");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let db = build_single_segment_two_versions(&dir, tid, sid);
    // One worker: every request below runs on the same server thread, so the final direct
    // FINAL over HTTP shows the migration guard was released on that thread, also after a
    // migration that failed.
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 1).expect("spawn node server");

    let bodies = [
        r#"{"version":"m1","statements":["OPTIMIZE TABLE spans FINAL"]}"#,
        r#"{"version":"m2","statements":["EXPLAIN ANALYZE OPTIMIZE TABLE spans FINAL"]}"#,
        r#"{"version":"m3","statements":["PREPARE lww_full AS OPTIMIZE TABLE spans FINAL"]}"#,
        r#"{"version":"m4","statements":["EXECUTE lww_full"]}"#,
        r#"{"version":"m5","sql":"OPTIMIZE /* x */ TABLE spans FINAL;"}"#,
        // Split and quote divergence: the node runs each `statements` element whole, and a
        // quoted `;`, an escaped quote or a trailing comment can split differently than the
        // lexer tokenises it.
        r#"{"version":"m7","statements":["SELECT 1; OPTIMIZE TABLE spans FINAL"]}"#,
        r#"{"version":"m8","sql":"SELECT 'it\\'s; x'; OPTIMIZE TABLE spans FINAL -- ;"}"#,
        r#"{"version":"m9","sql":"SELECT \"a;b\"; optimize\ntable\tspans final"}"#,
    ];
    for body in bodies {
        let (st, raw) = http_post(&srv.addr, "/api/v1/admin/migrations/record", body);
        // A form the node cannot run fails the migration, which is also safe; what matters is
        // that no form runs the full reconcile.
        assert_dedup_still_on(
            &dir,
            &format!("a node migration ({body}) answered {st}: {raw}"),
        );
    }
    // The plain form must have been accepted and run (as the ordinary compaction).
    let (st, raw) = http_post(
        &srv.addr,
        "/api/v1/admin/migrations/record",
        r#"{"version":"m6","statements":["OPTIMIZE TABLE spans FINAL"]}"#,
    );
    assert_eq!(st, 200, "a node migration with plain OPTIMIZE ... FINAL must apply: {raw}");
    assert_dedup_still_on(&dir, "a node migration with plain OPTIMIZE ... FINAL");

    // A migration whose statement fails, right before the direct statement below.
    let (st, raw) = http_post(
        &srv.addr,
        "/api/v1/admin/migrations/record",
        r#"{"version":"m10","statements":["OPTIMIZE TABLE spans FINAL","NOT VALID SQL AT ALL"]}"#,
    );
    assert_ne!(st, 200, "a migration with an invalid statement must fail: {raw}");
    assert_dedup_still_on(&dir, "a failed node migration");

    // Issued directly on the node through its own HTTP query route (same server thread),
    // outside a migration, FINAL runs the full reconcile: the guard did not leak.
    let (st, raw) = http_post(
        &srv.addr,
        "/api/v1/query",
        &query_body("OPTIMIZE TABLE spans FINAL"),
    );
    assert_eq!(st, 200, "a direct OPTIMIZE ... FINAL over HTTP must succeed: {raw}");
    assert_fully_reconciled(&dir, "a direct OPTIMIZE ... FINAL over HTTP after the migrations");
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);

    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&base);
}

/// `next_seg=` from the segment MANIFEST: the id the next written segment gets.
fn manifest_next_segment_id(segs_dir: &Path) -> u64 {
    let manifest = fs::read_to_string(segs_dir.join("MANIFEST")).unwrap();
    manifest
        .lines()
        .find_map(|l| l.trim().strip_prefix("next_seg=")?.parse().ok())
        .expect("the MANIFEST must record next_seg=")
}

#[test]
fn test_direct_optimize_final_failure_returns_error_and_keeps_dedup_on() {
    let dir = make_temp_dir("final_fails");
    let segs_dir = dir.join("segments");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let db = build_single_segment_two_versions(&dir, tid, sid);

    // Make the pass's segment writes fail: a directory at each temp-file path the next segments
    // would use, so creating the file fails on every platform.
    let next = manifest_next_segment_id(&segs_dir);
    let blockers: Vec<PathBuf> = (next..next + 16)
        .map(|id| segs_dir.join(format!("seg_{id:08}.tseg.tmp")))
        .collect();
    for b in &blockers {
        fs::create_dir_all(b).unwrap();
    }

    let failed = db.query("OPTIMIZE TABLE spans FINAL");
    assert!(
        failed.is_err(),
        "a failed full reconcile must return its error to the caller"
    );
    assert_dedup_still_on(&dir, "a failed full reconcile");
    assert_eq!(
        names_for_trace(&db, tid),
        vec!["k_v2".to_string()],
        "the store must be unchanged and still deduplicated after the failure"
    );

    // Nothing retried it behind the caller's back; once the cause is gone, the operator re-issues
    // the statement and it completes.
    for b in &blockers {
        let _ = fs::remove_dir_all(b);
    }
    assert_dedup_still_on(&dir, "after the failure, before the re-issue");
    let res = db.query("OPTIMIZE TABLE spans FINAL").unwrap();
    assert_eq!(segments_compacted(&res), Some(1));
    assert_fully_reconciled(&dir, "the re-issued OPTIMIZE ... FINAL");
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_optimize_final_requires_admin_role() {
    let dir = make_temp_dir("final_requires_admin");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let db = build_single_segment_two_versions(&dir, tid, sid);
    db.create_role(RoleDef {
        role_name: "lww_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::new(),
        api_key: Some("k_lww_writer".into()),
        created_ns: 1,
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "lww_ops".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::new(),
        api_key: Some("k_lww_ops".into()),
        created_ns: 1,
    })
    .unwrap();

    match db.query_as_role("OPTIMIZE TABLE spans FINAL", Some("lww_writer")) {
        Ok(_) => panic!("a write-only role must not run OPTIMIZE TABLE spans FINAL"),
        Err(e) => assert!(
            e.to_string().to_ascii_lowercase().contains("permission denied"),
            "a write-only role must get a permission error: {e}"
        ),
    }
    assert_dedup_still_on(&dir, "a refused non-admin OPTIMIZE ... FINAL");

    let res = db
        .query_as_role("OPTIMIZE TABLE spans FINAL", Some("lww_ops"))
        .unwrap();
    assert_eq!(segments_compacted(&res), Some(1));
    assert_fully_reconciled(&dir, "an admin OPTIMIZE ... FINAL");
    assert_eq!(names_for_trace(&db, tid), vec!["k_v2".to_string()]);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
