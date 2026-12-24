use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    CoordinatorApiKeyPolicy, CoordinatorConfig, spawn_coordinator_with_config,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::security::RoleDef;
use trajectdb::security::enterprise::AuditFailurePolicy;
use trajectdb::server::http::spawn_server;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_repl_audit_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    raw.push_str(body);
    stream.write_all(raw.as_bytes()).expect("write request");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read response");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body_part.to_string())
}

fn make_span(trace_id: TraceId, user_id: &str, name: &str) -> Span {
    let mut obj = BTreeMap::new();
    obj.insert("trace_id".into(), JsonValue::String(trace_id.to_hex()));
    obj.insert(
        "span_id".into(),
        JsonValue::String(SpanId::new_random().to_hex()),
    );
    obj.insert("name".into(), JsonValue::String(name.into()));
    obj.insert("kind".into(), JsonValue::String("LLM".into()));
    obj.insert("status".into(), JsonValue::String("OK".into()));
    obj.insert("user_id".into(), JsonValue::String(user_id.into()));
    obj.insert(
        "output_text".into(),
        JsonValue::String(format!("payload-{name}")),
    );
    Span::from_json(&JsonValue::Object(obj)).expect("make_span")
}

fn query_count(coord_addr: &str, admin_key: &str, sql: &str) -> i64 {
    let mut obj = BTreeMap::new();
    obj.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(obj).to_canonical_string();
    let (status, resp) = http_req(
        coord_addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {admin_key}")),
        ],
        &body,
    );
    assert_eq!(status, 200, "count query `{sql}` failed: {resp}");
    let v = json::parse(&resp).expect("parse count json");
    let rows = v.get("rows").and_then(|r| r.as_array()).expect("rows");
    if rows.is_empty() {
        return 0;
    }
    rows[0]
        .as_object()
        .and_then(|m| m.values().next())
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
}

fn exec_query(coord_addr: &str, bearer: &str, sql: &str) -> (u16, String) {
    let mut obj = BTreeMap::new();
    obj.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(obj).to_canonical_string();
    http_req(
        coord_addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {bearer}")),
        ],
        &body,
    )
}

fn fault_path(db: &TrajectDb) -> PathBuf {
    let audit_path = db.audit_logger().path();
    let anchor_dir = match audit_path.parent() {
        Some(parent) if parent.file_name().and_then(|n| n.to_str()) == Some("audit") => {
            parent.parent().unwrap_or(parent).to_path_buf()
        }
        Some(parent) => parent.to_path_buf(),
        None => PathBuf::from("."),
    };
    let stem = audit_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("siem_audit");
    anchor_dir
        .join(format!(".{stem}_anchor.json"))
        .with_extension("json.tmp")
}

struct TestCluster {
    _dir: PathBuf,
    shard_nodes: Vec<Vec<Arc<MultiRaftClusterNode>>>,
    shard_dbs: Vec<Vec<Arc<TrajectDb>>>,
    _shard_http: Vec<trajectdb::server::http::ServerHandle>,
    coord: trajectdb::cluster::coordinator::CoordinatorHandle,
    ring: ConsistentHashRing,
    admin_key: String,
    role_key: String,
    admin_role_key: String,
}

impl TestCluster {
    fn spawn(tag: &str, num_shards: u32) -> Self {
        let dir = temp_dir(tag);
        let admin_key = "audit-cluster-admin-key".to_string();
        let role_key = "audit-cluster-writer-key".to_string();
        let admin_role_key = "audit-cluster-admin-role-key".to_string();
        let mut ring = ConsistentHashRing::new(16);
        let mut replica_map: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
        let mut shard_nodes = Vec::new();
        let mut shard_dbs = Vec::new();
        let mut shard_http = Vec::new();

        for sid in 0..num_shards {
            let mut nodes = Vec::new();
            let mut dbs = Vec::new();
            let mut http_eps = Vec::new();
            let mut mr_reps = Vec::new();

            for idx in 1..=3u64 {
                let nid = u64::from(sid) * 10 + idx;
                let mut cfg = MultiRaftNodeConfig::new(
                    nid,
                    "127.0.0.1:0",
                    dir.join(format!("s{sid}_raft_{nid}")),
                );
                cfg.heartbeat_ms = 50;
                cfg.election_timeout_ms = 240;
                nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn multiraft node"));
            }

            for node in &nodes {
                let nid = node.node_id();
                let mut db_cfg = DbConfig::new(dir.join(format!("s{sid}_db_{nid}")));
                db_cfg.api_keys = vec![admin_key.clone()];
                let db = Arc::new(TrajectDb::open(db_cfg).expect("open replica db"));
                db.create_role(RoleDef {
                    role_name: "ops_writer".into(),
                    is_superuser: false,
                    can_write: true,
                    can_admin: false,
                    allowed_tables: HashSet::from(["*".into()]),
                    api_key: Some(role_key.clone()),
                    created_ns: 1,
                })
                .expect("create ops_writer role");
                db.create_role(RoleDef {
                    role_name: "ops_admin".into(),
                    is_superuser: true,
                    can_write: true,
                    can_admin: true,
                    allowed_tables: HashSet::from(["*".into()]),
                    api_key: Some(admin_role_key.clone()),
                    created_ns: 1,
                })
                .expect("create ops_admin role");
                let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn replica http");
                let http_url = format!("http://{}", srv.addr);
                http_eps.push(http_url.clone());
                mr_reps.push(ShardReplicaEndpoint::new(
                    nid,
                    sid,
                    http_url,
                    node.addr().to_string(),
                ));
                let peers: HashMap<u64, String> = nodes
                    .iter()
                    .filter(|n| n.node_id() != nid)
                    .map(|n| (n.node_id(), n.addr().to_string()))
                    .collect();
                node.add_shard(sid, peers, db.clone(), None)
                    .expect("add shard");
                dbs.push(db);
                shard_http.push(srv);
            }
            ring.add_shard(sid, http_eps);
            replica_map.insert(sid, mr_reps);
            shard_nodes.push(nodes);
            shard_dbs.push(dbs);
        }

        // Wait for all shards to elect a leader and commit term no-op.
        for (sid, nodes) in shard_nodes.iter().enumerate() {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut elected = false;
            while Instant::now() < deadline {
                if nodes.iter().any(|n| {
                    n.shard_status(sid as u32)
                        .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
                }) {
                    elected = true;
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            assert!(elected, "shard {sid} failed to elect leader");
        }

        let router = Arc::new(ShardLeaderRouter::with_replicas(
            replica_map,
            None,
            "localhost",
        ));
        let policies = vec![
            CoordinatorApiKeyPolicy::new("ops_writer", &role_key, false, true, BTreeMap::new()),
            CoordinatorApiKeyPolicy::new("ops_admin", &admin_role_key, true, true, BTreeMap::new()),
        ];
        let coord = spawn_coordinator_with_config(
            ring.clone(),
            CoordinatorConfig::new("127.0.0.1:0")
                .with_multi_raft_router(router)
                .with_api_key_policies(policies)
                .with_api_keys(std::slice::from_ref(&admin_key))
                .with_admin_api_keys(std::slice::from_ref(&admin_key)),
        )
        .expect("spawn coordinator");

        Self {
            _dir: dir,
            shard_nodes,
            shard_dbs,
            _shard_http: shard_http,
            coord,
            ring,
            admin_key,
            role_key,
            admin_role_key,
        }
    }

    fn leader_index(&self, sid: usize) -> usize {
        self.shard_nodes[sid]
            .iter()
            .position(|n| {
                n.shard_status(sid as u32)
                    .is_ok_and(|st| st.role == RaftRole::Leader)
            })
            .expect("shard must have leader")
    }

    fn shard_log_len(&self, sid: usize) -> usize {
        let li = self.leader_index(sid);
        self.shard_nodes[sid][li]
            .shard_status(sid as u32)
            .expect("status")
            .log_len
    }

    fn pick_trace_for_shard(&self, target_sid: u32, seed: u128) -> TraceId {
        let mut i = seed;
        loop {
            let tid = TraceId(i.to_be_bytes());
            if self.ring.route(&tid.to_hex()).map(|s| s.shard_id) == Some(target_sid) {
                return tid;
            }
            i += 1;
        }
    }

    fn ingest_spans(&self, spans: &[Span]) {
        let arr = JsonValue::Array(spans.iter().map(|s| s.to_json()).collect());
        let (code, body) = http_req(
            &self.coord.addr,
            "POST",
            "/api/v1/spans/batch",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &format!("Bearer {}", self.admin_key)),
            ],
            &arr.to_canonical_string(),
        );
        assert!(
            code == 200 || code == 201,
            "ingest spans failed (HTTP {code}): {body}"
        );
    }
}

#[test]
fn replicated_deletes_fail_closed_on_leader_audit_fault_and_isolate_follower_faults() {
    let cl = TestCluster::spawn("failclosed_2shard", 2);

    // Create custom tables owned by `ops_writer` so BOTH `ops_writer` (role key) and `admin_key`
    // are authorized to run ALTER TABLE ... DELETE and TRUNCATE TABLE on them.
    let (c1, b1) = exec_query(
        &cl.coord.addr,
        &cl.role_key,
        "CREATE TABLE audit_events (id Int64, label String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(c1, 200, "create audit_events: {b1}");
    let (c2, b2) = exec_query(
        &cl.coord.addr,
        &cl.role_key,
        "CREATE TABLE audit_trunc (id Int64, label String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(c2, 200, "create audit_trunc: {b2}");

    // Seed spans on shard 0 and shard 1, plus custom table rows.
    let t_s0_healthy = cl.pick_trace_for_shard(0, 100);
    let t_s0_del_role = cl.pick_trace_for_shard(0, 200);
    let t_s0_del_admin = cl.pick_trace_for_shard(0, 300);
    let t_s0_purge_role = cl.pick_trace_for_shard(0, 400);
    let t_s0_purge_admin = cl.pick_trace_for_shard(0, 500);
    let t_s0_user = cl.pick_trace_for_shard(0, 600);
    let t_s0_filter = cl.pick_trace_for_shard(0, 700);
    let t_s1_follow = cl.pick_trace_for_shard(1, 800);

    cl.ingest_spans(&[
        make_span(t_s0_healthy, "u_healthy", "span_healthy"),
        make_span(t_s0_del_role, "u_keep", "span_del_role"),
        make_span(t_s0_del_admin, "u_keep", "span_del_admin"),
        make_span(t_s0_purge_role, "u_keep", "span_purge_role"),
        make_span(t_s0_purge_admin, "u_keep", "span_purge_admin"),
        make_span(t_s0_user, "u_target", "span_user"),
        make_span(t_s0_filter, "u_filter", "span_filter"),
        make_span(t_s1_follow, "u_follow", "span_follow"),
    ]);
    let (ci1, bi1) = exec_query(
        &cl.coord.addr,
        &cl.admin_key,
        "INSERT INTO audit_events (id, label) VALUES (1, 'a'), (2, 'b')",
    );
    assert_eq!(ci1, 200, "insert audit_events: {bi1}");
    let (ci2, bi2) = exec_query(
        &cl.coord.addr,
        &cl.admin_key,
        "INSERT INTO audit_trunc (id, label) VALUES (10, 'x'), (20, 'y')",
    );
    assert_eq!(ci2, 200, "insert audit_trunc: {bi2}");

    // Positive control: with healthy leader ledgers, a role-key DELETE FROM spans succeeds and
    // records a `mutation.intent` (`requested`) entry on the shard 0 leader's audit ledger.
    let (ch, bh) = exec_query(
        &cl.coord.addr,
        &cl.role_key,
        &format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            t_s0_healthy.to_hex()
        ),
    );
    assert_eq!(ch, 200, "positive control healthy delete failed: {bh}");
    assert_eq!(
        query_count(
            &cl.coord.addr,
            &cl.admin_key,
            &format!(
                "SELECT count() FROM spans WHERE trace_id = '{}'",
                t_s0_healthy.to_hex()
            ),
        ),
        0,
        "positive control span must be deleted"
    );
    let li0 = cl.leader_index(0);
    let leader0_intents = cl.shard_dbs[0][li0]
        .audit_logger()
        .query_logs(1000, Some("mutation.intent"))
        .expect("query leader0 intents");
    assert!(
        leader0_intents
            .iter()
            .any(|ev| ev.outcome == "requested" && ev.resource.contains(&t_s0_healthy.to_hex())),
        "healthy replicated DELETE must record a requested mutation.intent on the leader ledger; found: {leader0_intents:?}"
    );

    // Fault injection: break shard 0 leader's audit ledger (default AuditFailurePolicy::FailOperation).
    let leader0_fault = fault_path(&cl.shard_dbs[0][li0]);
    fs::create_dir_all(&leader0_fault).expect("inject leader0 audit fault");
    let log_len_before = cl.shard_log_len(0);

    // 1. DELETE FROM spans (role key + admin key)
    let (st, body) = exec_query(
        &cl.coord.addr,
        &cl.role_key,
        &format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            t_s0_del_role.to_hex()
        ),
    );
    assert_eq!(st, 503, "role DELETE FROM spans must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    let (st, body) = exec_query(
        &cl.coord.addr,
        &cl.admin_key,
        &format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            t_s0_del_admin.to_hex()
        ),
    );
    assert_eq!(st, 503, "admin DELETE FROM spans must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    // 2. PURGE TRACE (admin role key + bare admin key)
    let (st, body) = exec_query(
        &cl.coord.addr,
        &cl.admin_role_key,
        &format!("PURGE TRACE '{}'", t_s0_purge_role.to_hex()),
    );
    assert_eq!(st, 503, "role PURGE TRACE must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    let (st, body) = exec_query(
        &cl.coord.addr,
        &cl.admin_key,
        &format!("PURGE TRACE '{}'", t_s0_purge_admin.to_hex()),
    );
    assert_eq!(st, 503, "admin PURGE TRACE must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    // 3. DELETE USER (admin role key + bare admin key)
    let (st, body) = exec_query(&cl.coord.addr, &cl.admin_role_key, "DELETE USER 'u_target'");
    assert_eq!(st, 503, "role DELETE USER must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    let (st, body) = exec_query(&cl.coord.addr, &cl.admin_key, "DELETE USER 'u_target'");
    assert_eq!(st, 503, "admin DELETE USER must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    // 4. ALTER TABLE ... DELETE (role key + admin key)
    let (st, body) = exec_query(
        &cl.coord.addr,
        &cl.role_key,
        "ALTER TABLE audit_events DELETE WHERE id = 1",
    );
    assert_eq!(st, 503, "role ALTER TABLE DELETE must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    let (st, body) = exec_query(
        &cl.coord.addr,
        &cl.admin_key,
        "ALTER TABLE audit_events DELETE WHERE id = 2",
    );
    assert_eq!(st, 503, "admin ALTER TABLE DELETE must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    // 5. TRUNCATE TABLE (role key + admin key)
    let (st, body) = exec_query(&cl.coord.addr, &cl.role_key, "TRUNCATE TABLE audit_trunc");
    assert_eq!(st, 503, "role TRUNCATE TABLE must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    let (st, body) = exec_query(&cl.coord.addr, &cl.admin_key, "TRUNCATE TABLE audit_trunc");
    assert_eq!(st, 503, "admin TRUNCATE TABLE must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    // 6. POST /api/v1/admin/delete-by-filter (admin key)
    let (st, body) = http_req(
        &cl.coord.addr,
        "POST",
        "/api/v1/admin/delete-by-filter",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &format!("Bearer {}", cl.admin_key)),
        ],
        &format!(r#"{{"trace_id":"{}"}}"#, t_s0_filter.to_hex()),
    );
    assert_eq!(st, 503, "delete-by-filter must refuse with 503: {body}");
    assert!(body.contains("58030"), "expected SQLSTATE 58030: {body}");

    // Assert shard 0 Raft log did NOT grow and ALL rows/traces remain intact!
    assert_eq!(
        cl.shard_log_len(0),
        log_len_before,
        "shard 0 Raft log must not grow when leader audit ledger refuses deletes"
    );
    for tid in [
        t_s0_del_role,
        t_s0_del_admin,
        t_s0_purge_role,
        t_s0_purge_admin,
        t_s0_user,
        t_s0_filter,
    ] {
        assert_eq!(
            query_count(
                &cl.coord.addr,
                &cl.admin_key,
                &format!("SELECT count() FROM spans WHERE trace_id = '{}'", tid.to_hex()),
            ),
            1,
            "refused delete must leave trace {} intact",
            tid.to_hex()
        );
    }
    assert_eq!(
        query_count(&cl.coord.addr, &cl.admin_key, "SELECT count() FROM audit_events"),
        2,
        "audit_events rows must remain intact"
    );
    assert_eq!(
        query_count(&cl.coord.addr, &cl.admin_key, "SELECT count() FROM audit_trunc"),
        2,
        "audit_trunc rows must remain intact"
    );

    // Test AuditFailurePolicy::Continue on broken leader ledger: delete proceeds & records failure.
    cl.shard_dbs[0][li0]
        .audit_logger()
        .set_failure_policy(AuditFailurePolicy::Continue);
    let failures_before = cl.shard_dbs[0][li0].audit_logger().append_failures();
    let (st, body) = exec_query(
        &cl.coord.addr,
        &cl.admin_key,
        &format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            t_s0_del_admin.to_hex()
        ),
    );
    assert_eq!(st, 200, "continue policy must permit delete: {body}");
    assert!(
        cl.shard_dbs[0][li0].audit_logger().append_failures() > failures_before,
        "continue policy must still increment append_failures"
    );
    cl.shard_dbs[0][li0]
        .audit_logger()
        .set_failure_policy(AuditFailurePolicy::FailOperation);

    // Clear leader0 fault and recover transient ledger state.
    fs::remove_dir(&leader0_fault).expect("clear leader0 fault");
    assert!(
        cl.shard_dbs[0][li0]
            .audit_logger()
            .try_recover_transient()
            .expect("recover leader0 ledger")
    );

    // Break ONLY a follower's audit ledger on shard 1: deletes must succeed everywhere and
    // follower apply must NOT halt.
    let li1 = cl.leader_index(1);
    let fi1 = (li1 + 1) % 3;
    let follower1_fault = fault_path(&cl.shard_dbs[1][fi1]);
    fs::create_dir_all(&follower1_fault).expect("inject follower1 audit fault");

    let (st, body) = exec_query(
        &cl.coord.addr,
        &cl.admin_key,
        &format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            t_s1_follow.to_hex()
        ),
    );
    assert_eq!(
        st, 200,
        "delete with broken follower ledger must succeed: {body}"
    );
    let commit1 = cl.shard_nodes[1][li1]
        .shard_status(1)
        .expect("leader1 status")
        .commit_index;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if cl.shard_nodes[1][fi1]
            .shard_status(1)
            .is_ok_and(|st| st.last_applied >= commit1)
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !cl.shard_dbs[1][fi1].is_multi_raft_apply_halted(),
        "follower with broken audit ledger must never halt apply"
    );
    assert!(
        cl.shard_nodes[1][fi1]
            .shard_status(1)
            .expect("follower1 status")
            .last_applied
            >= commit1,
        "follower1 must apply past committed delete despite broken local audit ledger"
    );
    assert_eq!(
        query_count(
            &cl.coord.addr,
            &cl.admin_key,
            &format!(
                "SELECT count() FROM spans WHERE trace_id = '{}'",
                t_s1_follow.to_hex()
            ),
        ),
        0,
        "deleted trace must be gone after commit with broken follower ledger"
    );

    fs::remove_dir(&follower1_fault).expect("clear follower1 fault");

    // Reconcile committed deletes across all shards & replicas via GET /api/v1/audit/reconcile:
    // the ONE delete executed under `AuditFailurePolicy::Continue` with a broken ledger MUST be
    // reported as unaudited, while every healthy delete (and the delete with broken follower
    // ledger!) MUST be accounted for cleanly!
    let (rst, rbody) = http_req(
        &cl.coord.addr,
        "GET",
        "/api/v1/audit/reconcile",
        &[("Authorization", &format!("Bearer {}", cl.admin_key))],
        "",
    );
    assert_eq!(rst, 200, "GET /api/v1/audit/reconcile failed: {rbody}");
    let rjson = json::parse(&rbody).expect("parse reconcile json");
    assert_eq!(
        rjson.get("valid").and_then(|v| v.as_bool()),
        Some(false),
        "reconcile must report valid=false because one delete ran under continue with broken ledger: {rbody}"
    );
    assert_eq!(
        rjson.get("unaudited_count").and_then(|v| v.as_i64()),
        Some(1),
        "reconcile must list exactly the 1 unaudited delete: {rbody}"
    );
    let unaudited = rjson
        .get("unaudited")
        .and_then(|v| v.as_array())
        .expect("unaudited array");
    assert!(
        unaudited[0]
            .get("resource")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.contains(&t_s0_del_admin.to_hex())),
        "unaudited delete must identify t_s0_del_admin: {rbody}"
    );
}

#[test]
fn replicated_delete_audit_reconciles_across_leader_failover_and_detects_removed_records() {
    use trajectdb::cluster::multi_raft::reconcile_committed_deletes;

    let cl = TestCluster::spawn("reconcile_failover", 1);
    let mut tids = Vec::new();
    let mut spans = Vec::new();
    for i in 0..12u128 {
        let tid = cl.pick_trace_for_shard(0, 50_000 + i * 17);
        tids.push(tid);
        spans.push(make_span(tid, &format!("u_{i}"), &format!("sp_{i}")));
    }
    cl.ingest_spans(&spans);

    // Issue 6 deletes before leadership step-down (alternating role key and admin key) and
    // measure average latency.
    let t_start = Instant::now();
    for (i, tid) in tids[0..6].iter().enumerate() {
        let key = if i % 2 == 0 {
            &cl.role_key
        } else {
            &cl.admin_key
        };
        let (st, body) = exec_query(
            &cl.coord.addr,
            key,
            &format!("DELETE FROM spans WHERE trace_id = '{}'", tid.to_hex()),
        );
        assert_eq!(st, 200, "delete {i} before failover failed: {body}");
    }

    // Force a leadership change by stepping down the current leader for transfer.
    let old_li = cl.leader_index(0);
    cl.shard_nodes[0][old_li]
        .shard_group(0)
        .expect("shard 0 group")
        .step_down_for_transfer();

    // Wait for a different replica to become leader on shard 0.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if cl.shard_nodes[0]
            .iter()
            .enumerate()
            .any(|(i, n)| i != old_li && n.shard_status(0).is_ok_and(|s| s.role == RaftRole::Leader))
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    // Issue 6 more deletes after leadership change.
    for (i, tid) in tids[6..12].iter().enumerate() {
        let key = if i % 2 == 0 {
            &cl.role_key
        } else {
            &cl.admin_key
        };
        let (st, body) = exec_query(
            &cl.coord.addr,
            key,
            &format!("DELETE FROM spans WHERE trace_id = '{}'", tid.to_hex()),
        );
        assert_eq!(st, 200, "delete {i} after failover failed: {body}");
    }
    let avg_ms = t_start.elapsed().as_secs_f64() * 1000.0 / 12.0;
    eprintln!("[replicated_delete_audit] 12 audited deletes across leadership transfer avg={avg_ms:.2} ms/stmt");

    // All 12 committed deletes must reconcile cleanly across all 3 replicas' ledgers!
    let (rst, rbody) = http_req(
        &cl.coord.addr,
        "GET",
        "/api/v1/audit/reconcile",
        &[("Authorization", &format!("Bearer {}", cl.admin_key))],
        "",
    );
    assert_eq!(rst, 200, "reconcile failed: {rbody}");
    let rjson = json::parse(&rbody).expect("parse reconcile");
    assert_eq!(rjson.get("valid").and_then(|v| v.as_bool()), Some(true), "{rbody}");
    assert_eq!(
        rjson.get("unaudited_count").and_then(|v| v.as_i64()),
        Some(0),
        "{rbody}"
    );
    assert!(
        rjson
            .get("committed_deletes_checked")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            >= 12,
        "{rbody}"
    );

    // Verify caller attribution across replica ledgers: role-key deletes carry `api_key_role:ops_writer`
    // and admin-key deletes carry `admin_api_key`.
    let mut all_events = Vec::new();
    for db in &cl.shard_dbs[0] {
        all_events.push(db.audit_logger().read_all_events(Some("mutation.")).unwrap());
    }
    let flat_intents: Vec<_> = all_events
        .iter()
        .flatten()
        .filter(|e| e.action == "mutation.intent" && e.outcome == "requested")
        .collect();
    assert!(
        flat_intents
            .iter()
            .any(|e| e.actor == "api_key_role:ops_writer" && e.role == "ops_writer"),
        "expected role-key actor attribution in mutation.intent: {flat_intents:?}"
    );
    assert!(
        flat_intents
            .iter()
            .any(|e| e.actor == "admin_api_key" && e.role == "admin"),
        "expected admin-key actor attribution in mutation.intent: {flat_intents:?}"
    );

    // Intentionally remove the `mutation.intent` records for tids[2] and tids[9] and verify
    // `reconcile_committed_deletes` lists EXACTLY those 2 committed deletes!
    let li = cl.leader_index(0);
    let committed = cl.shard_nodes[0][li]
        .shard_group(0)
        .expect("shard 0 group")
        .committed_delete_positions()
        .unwrap();
    let target_a = tids[2].to_hex();
    let target_b = tids[9].to_hex();
    let tampered_events: Vec<Vec<_>> = all_events
        .into_iter()
        .map(|evs| {
            evs.into_iter()
                .filter(|e| {
                    !(e.action == "mutation.intent"
                        && (e.resource.contains(&target_a) || e.resource.contains(&target_b)))
                })
                .collect()
        })
        .collect();
    let missing = reconcile_committed_deletes(&committed, &tampered_events);
    assert_eq!(
        missing.len(),
        2,
        "reconcile must detect exactly the 2 intentionally removed audit intents: {missing:?}"
    );
    assert!(missing.iter().any(|p| p.resource.contains(&target_a)));
    assert!(missing.iter().any(|p| p.resource.contains(&target_b)));
}

