//! End-to-end tests verifying that client validation errors echoing `"permission denied"` return
//! HTTP 400 (on standalone REST, ClickHouse HTTP, and 3-node Multi-Raft clusters across apply
//! levels 1..=3 without halting apply), while genuine rights refusals still return HTTP 403 and
//! an unreadable local external-lake folder on a follower still halts apply.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ReplicatedPrincipal,
    ShardGroupStatus, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::RoleDef;
use trajectdb::server::http::{HttpRequest, HttpResponse};
use trajectdb::server::routes::handle_request;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tdb_rights_refusal_{tag}_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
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

fn header_val(resp: &HttpResponse, name: &str) -> Option<String> {
    resp.extra_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = l.local_addr().expect("local_addr").to_string();
    drop(l);
    addr
}

fn peers_excluding(addrs: &[(u64, String)], self_id: u64) -> HashMap<u64, String> {
    addrs
        .iter()
        .filter(|&&(id, _)| id != self_id)
        .map(|(id, addr)| (*id, addr.clone()))
        .collect()
}

fn admin_replicated_principal() -> ReplicatedPrincipal {
    ReplicatedPrincipal {
        actor: "admin".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: false,
        auth_method: "api_key".into(),
    }
}

fn make_span(label: &str) -> Span {
    let now = now_unix_nanos();
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: label.into(),
        kind: SpanKind::Custom,
        status: SpanStatus::Ok,
        start_ns: now,
        end_ns: now + 1_000,
        attributes: BTreeMap::new(),
        ..Span::default()
    }
}

fn spawn_three_nodes(
    dir: &Path,
    addrs: &[(u64, String)],
    level: u32,
) -> (Vec<Arc<MultiRaftClusterNode>>, Vec<Arc<TrajectDb>>) {
    spawn_three_nodes_with_keyrings(dir, addrs, level, None)
}

fn spawn_three_nodes_with_keyrings(
    dir: &Path,
    addrs: &[(u64, String)],
    level: u32,
    key_rings: Option<&[trajectdb::crypto::aead::KeyRing]>,
) -> (Vec<Arc<MultiRaftClusterNode>>, Vec<Arc<TrajectDb>>) {
    let mut nodes = Vec::with_capacity(3);
    let mut dbs = Vec::with_capacity(3);
    for (idx, &(node_id, ref addr)) in addrs.iter().enumerate() {
        let node_dir = dir.join(format!("node_{node_id}"));
        let mut ncfg = MultiRaftNodeConfig::new(node_id, addr, &node_dir);
        ncfg.heartbeat_ms = 100;
        ncfg.election_timeout_ms = 1000;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn MultiRaftClusterNode");
        let db_dir = dir.join(format!("db_n{node_id}_s0"));
        let mut db_cfg = DbConfig::new(&db_dir);
        if let Some(krs) = key_rings {
            db_cfg.key_ring = Some(krs[idx].clone());
        }
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open TrajectDb"));
        let mut scfg = ShardRaftConfig::new(
            0,
            node_id,
            node.addr().to_string(),
            peers_excluding(addrs, node_id),
            node_dir,
            Arc::clone(&db),
        );
        scfg.heartbeat_ms = 100;
        scfg.election_timeout_ms = 1000;
        scfg.apply_level_max_override = Some(level);
        scfg.preserve_downgrade = level == 1;
        node.add_shard_with_config(scfg).expect("attach shard 0");
        nodes.push(node);
        dbs.push(db);
    }
    (nodes, dbs)
}

fn wait_for_leader(
    nodes: &[Arc<MultiRaftClusterNode>],
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n) in nodes.iter().enumerate() {
            if let Ok(st) = n.shard_status(0)
                && st.role == RaftRole::Leader
                && best
                    .as_ref()
                    .is_none_or(|(_, b)| st.current_term > b.current_term)
            {
                best = Some((i, st));
            }
        }
        if let Some(found) = best {
            return found;
        }
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_apply_level(nodes: &[Arc<MultiRaftClusterNode>], level: u32, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.apply_level == level))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for apply_level={level}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_all_applied(nodes: &[Arc<MultiRaftClusterNode>], target_idx: u64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.last_applied >= target_idx))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all nodes to apply index {target_idx}; statuses={:?}",
            nodes
                .iter()
                .map(|n| {
                    n.shard_status(0)
                        .map(|s| (s.node_id, s.last_applied, s.last_apply_error))
                })
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_all_healthy(nodes: &[Arc<MultiRaftClusterNode>], ctx: &str) {
    for (i, n) in nodes.iter().enumerate() {
        let g = n.shard_group(0).expect("shard 0 group");
        let st = n.shard_status(0).expect("shard 0 status");
        assert!(
            g.apply_halted_index().is_none(),
            "{ctx}: node {i} halted at {:?}, err={:?}",
            g.apply_halted_index(),
            st.last_apply_error
        );
        assert!(
            st.last_apply_error.is_none(),
            "{ctx}: node {i} recorded apply error: {:?}",
            st.last_apply_error
        );
    }
}

fn commit_ddl(nodes: &[Arc<MultiRaftClusterNode>], sql: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx].shard_group(0).expect("leader shard 0");
        let last_err = match group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(5)) {
                    Ok(_) => {
                        wait_all_applied(nodes, idx, Duration::from_secs(8));
                        assert_all_healthy(nodes, sql);
                        return idx;
                    }
                    Err(e) => format!("wait_for_commit: {e:?}"),
                }
            }
            Ok(Err(nl)) => format!("not leader: {nl:?}"),
            Err(e) => format!("propose err: {e:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "failed to commit DDL '{sql}': {last_err}"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn commit_span_write(nodes: &[Arc<MultiRaftClusterNode>], label: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx].shard_group(0).expect("leader shard 0");
        let cmd = MultiRaftCmd::from_spans(0, &[make_span(label)]);
        let last_err = match group.propose_cmd_local(cmd, None) {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(5)) {
                    Ok(_) => {
                        wait_all_applied(nodes, idx, Duration::from_secs(8));
                        assert_all_healthy(nodes, label);
                        return idx;
                    }
                    Err(e) => format!("wait_for_commit: {e:?}"),
                }
            }
            Ok(Err(nl)) => format!("not leader: {nl:?}"),
            Err(e) => format!("propose err: {e:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "failed to commit span write '{label}': {last_err}"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn propose_http_in_log(
    nodes: &[Arc<MultiRaftClusterNode>],
    method: &str,
    path: &str,
    headers: BTreeMap<String, String>,
    body: &[u8],
) -> (u64, u16, String) {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx].shard_group(0).expect("leader shard 0");
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: method.into(),
            path: path.into(),
            query: String::new(),
            body_b64: base64_encode(body),
            headers: headers.clone(),
            auth_token: None,
            principal: Some(admin_replicated_principal()),
        };
        let last_err = match group.propose_cmd_local(cmd, None) {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(8)) {
                    Ok(receipt) => {
                        let status = receipt.http_status.expect("receipt http_status");
                        let resp_body = receipt
                            .http_body_b64
                            .as_deref()
                            .and_then(|b64| base64_decode(b64).ok())
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .unwrap_or_default();
                        return (idx, status, resp_body);
                    }
                    Err(e) => format!("wait_for_commit: {e:?}"),
                }
            }
            Ok(Err(nl)) => format!("not leader: {nl:?}"),
            Err(e) => format!("propose err: {e:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "failed to propose {method} {path}: {last_err}"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn bad_flight_policy_body() -> &'static [u8] {
    br#"{"policy_id":"bad_sig_ver_pol","version":1,"hybrid_pq_signature":{"version":"permission denied"},"rules":[{"rule_id":"r1","condition":{"type":"metric_threshold","metric":"brake_g","op":">=","value":0.8}}]}"#
}

#[test]
fn test_single_server_trigger_requests_return_400_and_secret_select_returns_403() {
    let dir = TempDirGuard::new("single_server");
    let admin_key = "rr_admin_key_0001";
    let reader_key = "rr_reader_key_0002";

    let mut cfg = DbConfig::new(dir.path().join("db"));
    cfg.api_keys = vec![admin_key.to_string()];
    let db = TrajectDb::open(cfg).expect("open TrajectDb");

    db.query("CREATE TABLE ev (id BIGINT, ts BIGINT)").unwrap();
    db.query("INSERT INTO ev VALUES (1, 1000)").unwrap();
    db.query("CREATE TABLE secret (id BIGINT, val TEXT)").unwrap();
    db.query("INSERT INTO secret VALUES (1, 'top')").unwrap();

    // Create a restricted role that has access to `ev` only (no grant on `secret`).
    db.create_role(RoleDef {
        role_name: "restricted_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["ev".to_string()]),
        api_key: Some(reader_key.to_string()),
        created_ns: 1,
    })
    .unwrap();

    let send = |method: &str, path: &str, key: &str, ct: &str, body: &[u8]| {
        let mut headers = HashMap::new();
        headers.insert("authorization".into(), format!("Bearer {key}"));
        if !ct.is_empty() {
            headers.insert("content-type".into(), ct.into());
        }
        handle_request(
            &db,
            &HttpRequest {
                method: method.into(),
                path: path.into(),
                query: String::new(),
                headers,
                body: body.to_vec(),
            },
        )
    };

    // 1. UPDATE ev SET ts = dateAdd('permission denied', 1, ts) WHERE id = 1 over /api/v1/query -> 400
    let update_sql = "UPDATE ev SET ts = dateAdd('permission denied', 1, ts) WHERE id = 1";
    let update_json = format!(r#"{{"query":"{update_sql}"}}"#);
    let r_rest = send(
        "POST",
        "/api/v1/query",
        admin_key,
        "application/json",
        update_json.as_bytes(),
    );
    let rest_body = String::from_utf8_lossy(&r_rest.body);
    assert_eq!(r_rest.status, 400, "REST UPDATE dateAdd must be 400: {rest_body}");
    assert_eq!(
        header_val(&r_rest, "X-TrajectDB-Error-Class").as_deref(),
        Some("deterministic_client"),
        "REST UPDATE dateAdd must be deterministic_client: {rest_body}"
    );
    assert!(
        rest_body.contains("unsupported dateAdd unit 'permission denied'"),
        "expected echoed unit in error: {rest_body}"
    );

    // Audit outcome for the failed UPDATE must be "error", never "deny".
    let logs_after_update = db.audit_logger().query_logs(20, Some("sql.query")).unwrap();
    let update_ev = logs_after_update
        .iter()
        .find(|ev| ev.resource.contains("UPDATE ev SET ts = dateAdd"))
        .expect("expected sql.query audit event for UPDATE ev");
    assert_eq!(
        update_ev.outcome, "error",
        "client validation error echoing 'permission denied' must audit as error, not deny"
    );

    // 2. Same UPDATE through ClickHouse HTTP POST / -> 400
    let r_ch = send(
        "POST",
        "/",
        admin_key,
        "text/plain",
        update_sql.as_bytes(),
    );
    let ch_body = String::from_utf8_lossy(&r_ch.body);
    assert_eq!(r_ch.status, 400, "ClickHouse HTTP UPDATE dateAdd must be 400: {ch_body}");
    assert_eq!(
        header_val(&r_ch, "X-TrajectDB-Error-Class").as_deref(),
        Some("deterministic_client"),
        "ClickHouse HTTP UPDATE dateAdd must carry deterministic_client: {ch_body}"
    );
    assert!(
        ch_body.contains("unsupported dateAdd unit 'permission denied'"),
        "expected echoed unit in ClickHouse HTTP error: {ch_body}"
    );

    // Row in `ev` is unchanged.
    let ev_rows = db.query("SELECT ts FROM ev WHERE id = 1").unwrap();
    assert_eq!(ev_rows.rows, vec![vec![JsonValue::Int(1000)]]);

    // 3. POST /api/v1/robotics/flight-recorder/policy with hybrid_pq_signature.version = "permission denied" -> 400
    let r_pol = send(
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        admin_key,
        "application/json",
        bad_flight_policy_body(),
    );
    let pol_body = String::from_utf8_lossy(&r_pol.body);
    assert_eq!(
        r_pol.status, 400,
        "flight policy with bad hybrid_pq_signature.version must be 400: {pol_body}"
    );
    assert!(
        pol_body.to_ascii_lowercase().contains("permission denied"),
        "expected invalid version text in error body: {pol_body}"
    );
    assert!(
        db.list_flight_trigger_policies().is_empty(),
        "rejected flight policy must not be stored"
    );

    // 4. SELECT * FROM secret without right -> still 403 over REST and ClickHouse HTTP, audited as "deny".
    let r_sec_rest = send(
        "POST",
        "/api/v1/query",
        reader_key,
        "application/json",
        br#"{"query":"SELECT * FROM secret"}"#,
    );
    let sec_rest_body = String::from_utf8_lossy(&r_sec_rest.body);
    assert_eq!(
        r_sec_rest.status, 403,
        "SELECT * FROM secret without right must be 403 on /api/v1/query: {sec_rest_body}"
    );
    let logs_after_sec = db.audit_logger().query_logs(20, Some("sql.query")).unwrap();
    let sec_ev = logs_after_sec
        .iter()
        .find(|ev| ev.resource.contains("SELECT * FROM secret"))
        .expect("expected sql.query audit event for SELECT * FROM secret");
    assert_eq!(sec_ev.outcome, "deny", "unauthorized SELECT must audit as deny");

    let r_sec_ch = send(
        "POST",
        "/",
        reader_key,
        "text/plain",
        b"SELECT * FROM secret",
    );
    let sec_ch_body = String::from_utf8_lossy(&r_sec_ch.body);
    assert_eq!(
        r_sec_ch.status, 403,
        "SELECT * FROM secret without right must be 403 on ClickHouse HTTP: {sec_ch_body}"
    );
    assert!(
        sec_ch_body.contains("Code: 497"),
        "expected ClickHouse Code: 497 on unauthorized SELECT: {sec_ch_body}"
    );
}

#[test]
fn test_cluster_levels_1_to_3_trigger_requests_return_400_and_never_stop() {
    let update_sql = "UPDATE ev SET ts = dateAdd('permission denied', 1, ts) WHERE id = 1";
    let update_json = format!(r#"{{"query":"{update_sql}"}}"#);

    for level in [1u32, 2u32, 3u32] {
        let dir = TempDirGuard::new(&format!("cluster_l{level}"));
        let addrs: Vec<(u64, String)> = (1..=3).map(|id| (id, free_addr())).collect();
        let (nodes, dbs) = spawn_three_nodes(dir.path(), &addrs, level);
        let _ = wait_for_leader(&nodes, Duration::from_secs(10));
        wait_for_apply_level(&nodes, level, Duration::from_secs(10));

        commit_ddl(&nodes, "CREATE TABLE ev (id BIGINT, ts BIGINT)");
        commit_ddl(&nodes, "INSERT INTO ev VALUES (1, 1000)");

        let mut json_hdrs = BTreeMap::new();
        json_hdrs.insert("content-type".into(), "application/json".into());

        // 1. UPDATE dateAdd('permission denied', ...) over /api/v1/query -> 400, nobody stops.
        let (idx_rest, st_rest, body_rest) = propose_http_in_log(
            &nodes,
            "POST",
            "/api/v1/query",
            json_hdrs.clone(),
            update_json.as_bytes(),
        );
        assert_eq!(
            st_rest, 400,
            "level {level} REST UPDATE dateAdd must return 400: {body_rest}"
        );
        wait_all_applied(&nodes, idx_rest, Duration::from_secs(10));
        assert_all_healthy(&nodes, &format!("level {level} REST UPDATE dateAdd"));
        commit_span_write(&nodes, &format!("after_rest_dateadd_l{level}"));

        // 2. UPDATE dateAdd('permission denied', ...) over ClickHouse HTTP POST / -> 400, nobody stops.
        let mut ch_hdrs = BTreeMap::new();
        ch_hdrs.insert("content-type".into(), "text/plain".into());
        let (idx_ch, st_ch, body_ch) = propose_http_in_log(
            &nodes,
            "POST",
            "/",
            ch_hdrs,
            update_sql.as_bytes(),
        );
        assert_eq!(
            st_ch, 400,
            "level {level} ClickHouse HTTP UPDATE dateAdd must return 400: {body_ch}"
        );
        wait_all_applied(&nodes, idx_ch, Duration::from_secs(10));
        assert_all_healthy(&nodes, &format!("level {level} ClickHouse HTTP UPDATE dateAdd"));
        commit_span_write(&nodes, &format!("after_ch_dateadd_l{level}"));

        // 3. Flight policy with hybrid_pq_signature.version = "permission denied" -> 400, nobody stops.
        let (idx_pol, st_pol, body_pol) = propose_http_in_log(
            &nodes,
            "POST",
            "/api/v1/robotics/flight-recorder/policy",
            json_hdrs,
            bad_flight_policy_body(),
        );
        assert_eq!(
            st_pol, 400,
            "level {level} flight policy bad hybrid_pq_signature.version must return 400: {body_pol}"
        );
        wait_all_applied(&nodes, idx_pol, Duration::from_secs(10));
        assert_all_healthy(&nodes, &format!("level {level} flight policy"));
        commit_span_write(&nodes, &format!("after_flight_policy_l{level}"));

        // Verify nothing was modified on any server.
        for (i, db) in dbs.iter().enumerate() {
            let rows = db.query("SELECT ts FROM ev WHERE id = 1").unwrap();
            assert_eq!(
                rows.rows,
                vec![vec![JsonValue::Int(1000)]],
                "level {level} node {i}: ev.ts must remain unchanged"
            );
            assert!(
                db.list_flight_trigger_policies().is_empty(),
                "level {level} node {i}: no flight policy should be stored"
            );
        }

        for n in &nodes {
            n.stop();
        }
        drop(nodes);
        drop(dbs);
    }
}

#[cfg(unix)]
#[test]
fn test_follower_unreadable_lake_folder_stops_on_external_tables_in_log() {
    use std::os::unix::fs::PermissionsExt;

    use arrow_array::{Int64Array, RecordBatch};
    use arrow_schema::{DataType, Field, Schema};
    use parquet::arrow::ArrowWriter;
    use trajectdb::storage::external_lake::ExternalAccessPolicy;

    struct ChmodGuard(Vec<PathBuf>);
    impl Drop for ChmodGuard {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
            }
        }
    }

    // Verify chmod 0o000 actually enforces EACCES under the current UID (skip if running as root).
    {
        let probe_dir = TempDirGuard::new("eacces_probe");
        let parent = probe_dir.path().join("p");
        let child = parent.join("c");
        fs::create_dir_all(&child).unwrap();
        let mut guard = ChmodGuard(Vec::new());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o000)).unwrap();
        guard.0.push(parent.clone());
        let res = fs::canonicalize(&child);
        drop(guard);
        if res.is_ok() {
            return;
        }
    }

    let write_parquet = |path: &Path| {
        let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![Arc::new(Int64Array::from(vec![1i64, 2i64]))],
        )
        .unwrap();
        let file = fs::File::create(path).unwrap();
        let mut writer = ArrowWriter::try_new(file, schema, None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
    };

    for level in [1u32, 3u32] {
        let dir = TempDirGuard::new(&format!("follower_unreadable_lake_l{level}"));
        let addrs: Vec<(u64, String)> = (1..=3).map(|id| (id, free_addr())).collect();
        let (nodes, dbs) = spawn_three_nodes(dir.path(), &addrs, level);

        let mut lake_parents = Vec::with_capacity(3);
        let mut lake_roots = Vec::with_capacity(3);
        for (i, db) in dbs.iter().enumerate() {
            let parent = dir.path().join(format!("lake_n{i}_parent"));
            let root = parent.join("lake_root");
            fs::create_dir_all(&root).unwrap();
            write_parquet(&root.join("data.parquet"));
            db.set_external_access_policy(ExternalAccessPolicy::with_local_root(&root))
                .unwrap();
            lake_parents.push(parent);
            lake_roots.push(root);
        }

        let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(10));
        wait_for_apply_level(&nodes, level, Duration::from_secs(10));

        let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
        let good_follower = followers[0];
        let bad_follower = followers[1];

        let mut chmod_guard = ChmodGuard(Vec::new());
        fs::set_permissions(&lake_parents[bad_follower], fs::Permissions::from_mode(0o000))
            .unwrap();
        chmod_guard.0.push(lake_parents[bad_follower].clone());

        // Confirm the follower's allowed_local_root produces EACCES on canonicalize.
        let canon_err = fs::canonicalize(&lake_roots[bad_follower])
            .expect_err("canonicalize on unreadable lake parent must fail");
        assert_eq!(canon_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            canon_err
                .to_string()
                .to_ascii_lowercase()
                .ends_with("permission denied (os error 13)"),
            "unexpected EACCES display text: {canon_err}"
        );

        // Put POST /api/v1/lake/external-tables directly into the Raft log.
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".into(), "application/json".into());
        let body = br#"{"name":"ext_ev","format":"PARQUET","location":"data.parquet"}"#;
        let (entry_idx, status, resp_body) = propose_http_in_log(
            &nodes,
            "POST",
            "/api/v1/lake/external-tables",
            hdrs,
            body,
        );
        assert_eq!(
            status, 201,
            "level {level}: leader must register external table with HTTP 201: {resp_body}"
        );

        // Wait for the healthy follower to apply the entry.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st_good = nodes[good_follower].shard_status(0).unwrap();
            if st_good.last_applied >= entry_idx {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "level {level}: healthy follower did not apply entry {entry_idx}: {st_good:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            nodes[good_follower]
                .shard_group(0)
                .unwrap()
                .apply_halted_index()
                .is_none(),
            "level {level}: healthy follower must not halt"
        );
        let good_tables = dbs[good_follower].query("SHOW EXTERNAL TABLES").unwrap();
        assert!(
            !good_tables.rows.is_empty(),
            "level {level}: healthy follower must have registered ext_ev"
        );

        // The follower whose lake folder is unreadable MUST stop at entry_idx instead of skipping it.
        let halt_deadline = Instant::now() + Duration::from_secs(10);
        let bad_grp = nodes[bad_follower].shard_group(0).unwrap();
        loop {
            if bad_grp.apply_halted_index() == Some(entry_idx) {
                break;
            }
            let st_bad = nodes[bad_follower].shard_status(0).unwrap();
            assert!(
                st_bad.last_applied < entry_idx,
                "level {level}: unreadable-folder follower skipped entry {entry_idx} (last_applied={})",
                st_bad.last_applied
            );
            assert!(
                Instant::now() < halt_deadline,
                "level {level}: timed out waiting for unreadable-folder follower to halt at {entry_idx}; halted={:?}, st={st_bad:?}",
                bad_grp.apply_halted_index()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        let st_bad = nodes[bad_follower].shard_status(0).unwrap();
        assert!(
            st_bad.last_applied < entry_idx,
            "level {level}: halted follower must not advance last_applied past {entry_idx}: {st_bad:?}"
        );
        assert!(
            st_bad.last_apply_error.is_some(),
            "level {level}: halted follower must report last_apply_error"
        );

        for n in &nodes {
            n.stop();
        }
        drop(nodes);
        drop(dbs);
        drop(chmod_guard);
    }
}

#[test]
fn test_follower_missing_column_key_stops_on_vacuum_in_log() {
    use trajectdb::crypto::aead::KeyRing;
    use trajectdb::error::{
        SYSTEM_COMPACT_CUSTOM_TABLE_ERR_PREFIX, VACUUM_CUSTOM_TABLE_COMPACT_ERR_PREFIX,
    };

    for (stmt, expected_prefix) in [
        ("VACUUM", VACUUM_CUSTOM_TABLE_COMPACT_ERR_PREFIX),
        ("SYSTEM COMPACT", SYSTEM_COMPACT_CUSTOM_TABLE_ERR_PREFIX),
    ] {
        for level in [1u32, 3u32] {
            let tag = stmt.to_ascii_lowercase().replace(' ', "_");
            let dir = TempDirGuard::new(&format!("follower_missing_col_key_{tag}_l{level}"));
            let addrs: Vec<(u64, String)> = (1..=3).map(|id| (id, free_addr())).collect();
            let key_rings: Vec<KeyRing> = (0..3)
                .map(|_| {
                    let kr = KeyRing::new(1, [0x42u8; 32]);
                    kr.register_named_key("k_col", [0x11u8; 32]).unwrap();
                    kr
                })
                .collect();
            let (nodes, dbs) =
                spawn_three_nodes_with_keyrings(dir.path(), &addrs, level, Some(&key_rings));

            let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(10));
            wait_for_apply_level(&nodes, level, Duration::from_secs(10));

            commit_ddl(
                &nodes,
                "CREATE TABLE enc_vac (id Int64, secret String ENCRYPTED WITH KEY 'k_col') ENGINE = MergeTree ORDER BY id",
            );
            commit_ddl(&nodes, "INSERT INTO enc_vac VALUES (2, 'beta')");
            for db in &dbs {
                db.custom_tables().flush_all().unwrap();
            }
            commit_ddl(&nodes, "INSERT INTO enc_vac VALUES (1, 'alpha')");
            for db in &dbs {
                db.custom_tables().flush_all().unwrap();
            }

            let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
            let good_follower = followers[0];
            let bad_follower = followers[1];

            // Remove the named column key from one follower's in-memory ring without retiring it.
            assert!(
                key_rings[bad_follower].shred_named_key("k_col").unwrap(),
                "{stmt} level {level}: expected k_col to be removed from follower keyring"
            );

            // Send VACUUM / SYSTEM COMPACT as a replicated HTTP entry via POST /api/v1/query.
            let mut hdrs = BTreeMap::new();
            hdrs.insert("content-type".into(), "application/json".into());
            let body = format!(r#"{{"sql":"{stmt}"}}"#);
            let (entry_idx, status, resp_body) = propose_http_in_log(
                &nodes,
                "POST",
                "/api/v1/query",
                hdrs,
                body.as_bytes(),
            );
            assert_eq!(
                status, 200,
                "{stmt} level {level}: leader with k_col must complete compaction with HTTP 200: {resp_body}"
            );

            // Healthy follower applies the entry cleanly.
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let st_good = nodes[good_follower].shard_status(0).unwrap();
                if st_good.last_applied >= entry_idx {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "{stmt} level {level}: healthy follower did not apply entry {entry_idx}: {st_good:?}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                nodes[good_follower]
                    .shard_group(0)
                    .unwrap()
                    .apply_halted_index()
                    .is_none(),
                "{stmt} level {level}: healthy follower must not halt"
            );

            // Follower lacking the named column key must halt with an apply error rather than
            // recording HTTP 400 and skipping the compaction entry.
            let halt_deadline = Instant::now() + Duration::from_secs(10);
            let bad_grp = nodes[bad_follower].shard_group(0).unwrap();
            loop {
                if bad_grp.apply_halted_index() == Some(entry_idx) {
                    break;
                }
                let st_bad = nodes[bad_follower].shard_status(0).unwrap();
                assert!(
                    st_bad.last_applied < entry_idx,
                    "{stmt} level {level}: follower missing column key skipped entry {entry_idx} (last_applied={})",
                    st_bad.last_applied
                );
                assert!(
                    Instant::now() < halt_deadline,
                    "{stmt} level {level}: timed out waiting for follower missing column key to halt at {entry_idx}; halted={:?}, st={st_bad:?}",
                    bad_grp.apply_halted_index()
                );
                std::thread::sleep(Duration::from_millis(25));
            }
            let st_bad = nodes[bad_follower].shard_status(0).unwrap();
            assert!(
                st_bad.last_applied < entry_idx,
                "{stmt} level {level}: halted follower must not advance last_applied past {entry_idx}: {st_bad:?}"
            );
            let apply_err = st_bad
                .last_apply_error
                .as_deref()
                .expect("halted follower must report last_apply_error");
            assert!(
                apply_err.contains(expected_prefix),
                "{stmt} level {level}: expected apply error to include {expected_prefix:?}, got {apply_err:?}"
            );

            for n in &nodes {
                n.stop();
            }
            drop(nodes);
            drop(dbs);
        }
    }
}
