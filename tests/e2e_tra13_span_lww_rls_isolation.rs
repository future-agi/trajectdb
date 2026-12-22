//! `TRA-13` standalone E2E tests (shipped binaries and public library APIs):
//! 1. Single-node 33,000+ spans with `project_id='P'` + same-tenant live v1 (no `project_id`) AND
//!    live tombstone v2 (`project_id='P'`) both flushed to separate on-disk segments BEFORE
//!    `OPTIMIZE TABLE spans FINAL` -> count == 0 before AND after `OPTIMIZE TABLE spans FINAL`.
//! 2. Coordinator + 3-replica Multi-Raft with `ta`/`tb` `user_id` RLS policies -> `tb` cannot
//!    delete or replace `ta`'s span with the same `(trace_id, span_id)` on ANY of the 3 replicas.
//! 3. Stateless S3 `compact_once` with AND without `_version` -> RLS-stamped `ta` and `tb` rows
//!    sharing `(trace_id, span_id)` are NEVER dropped and NEVER merged by compaction.
//! 4. Multi-Raft snapshot install -> stopping replica 3, committing `ta` + `tb` same-id rows,
//!    forcing log compaction, restarting replica 3, and verifying `ta`'s stamp & row survive
//!    snapshot install AND subsequent `tb` higher-version tombstones.
//! 5. Live shard rebalance -> migrating traces containing same-id `ta` + `tb` spans onto a new
//!    shard preserves RLS stamps on the target shard so neither row collapses and subsequent `tb`
//!    tombstones cannot delete `ta`'s row, while they do delete `tb`'s own migrated rows.
//!
//! Each scenario runs with `user_id` RLS policies (a top-level span field). The in-process
//! scenarios (1, 3, 4) also run with `org_id` and `tenant_id` policies, and the spawned-binary
//! scenarios (2, 5) also run with `org_id` policies (`org_id` / `tenant_id` are span attributes).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ports::{
    ManagedChild, reserve_port, retry_on_addr_in_use, wait_ready_or_addr_in_use,
    wait_until_with_children,
};
use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftNodeConfig, ProposeOutcome};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::span::Span;
use trajectdb::storage::compactor::StatelessCompactor;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

fn free_port() -> u16 {
    reserve_port()
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_{prefix}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, String), String> {
    let mut s = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    s.write_all(raw.as_bytes()).map_err(|e| e.to_string())?;
    if !body.is_empty() {
        s.write_all(body).map_err(|e| e.to_string())?;
    }
    s.flush().map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_str))
}

fn sql_count(addr: &str, auth: &str, sql: &str) -> Result<i64, String> {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(m).to_canonical_string();
    let (code, resp) = http_req(
        addr,
        "POST",
        "/api/v1/query",
        &[("Authorization", auth), ("Content-Type", "application/json")],
        body.as_bytes(),
    )?;
    if code != 200 {
        return Err(format!("HTTP {code}: {resp}"));
    }
    let v = json::parse(&resp).map_err(|e| format!("parse {resp}: {e}"))?;
    let row0 = v
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|rows| rows.first())
        .ok_or_else(|| format!("missing row in {resp}"))?;
    match row0 {
        JsonValue::Array(cols) => cols.first().and_then(|c| c.as_i64()),
        JsonValue::Object(map) => map.values().next().and_then(|c| c.as_i64()),
        _ => None,
    }
    .ok_or_else(|| format!("missing count in {resp}"))
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, desc: &str, mut f: F) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {desc}");
}

/// Build a span whose RLS policy column `scope_col` holds `scope_val`. `user_id` is a top-level
/// span field; a top-level `org_id` / `tenant_id` is promoted into `attributes` by
/// `Span::from_json`.
#[allow(clippy::too_many_arguments)]
fn make_span_scoped(
    tid_hex: &str,
    sid_hex: &str,
    name: &str,
    scope_col: &str,
    scope_val: &str,
    ns: u64,
    proj: Option<&str>,
    ver: Option<i64>,
    deleted: bool,
) -> Span {
    let mut attrs = BTreeMap::new();
    if let Some(p) = proj {
        attrs.insert("project_id".into(), JsonValue::String(p.into()));
    }
    if let Some(v) = ver {
        attrs.insert("_version".into(), JsonValue::Int(v));
    }
    if deleted {
        attrs.insert("is_deleted".into(), JsonValue::Bool(true));
    }
    let mut obj = BTreeMap::new();
    obj.insert("trace_id".into(), JsonValue::String(tid_hex.into()));
    obj.insert("span_id".into(), JsonValue::String(sid_hex.into()));
    obj.insert("name".into(), JsonValue::String(name.into()));
    obj.insert(scope_col.into(), JsonValue::String(scope_val.into()));
    obj.insert("start_ns".into(), JsonValue::Int(ns as i64));
    obj.insert("end_ns".into(), JsonValue::Int((ns + 500) as i64));
    obj.insert("attributes".into(), JsonValue::Object(attrs));
    Span::from_json(&JsonValue::Object(obj)).unwrap()
}

#[test]
fn test_tra13_optimize_final_33k_same_tenant_mixed_project_id_no_resurrection() {
    optimize_final_33k_case("user_id");
}

#[test]
fn test_tra13_optimize_final_33k_same_tenant_mixed_project_id_no_resurrection_org_id_policy() {
    optimize_final_33k_case("org_id");
}

#[test]
fn test_tra13_optimize_final_33k_same_tenant_mixed_project_id_no_resurrection_tenant_id_policy() {
    optimize_final_33k_case("tenant_id");
}

fn optimize_final_33k_case(col: &str) {
    let dir = make_temp_dir(&format!("tra13_opt_final_33k_{col}"));
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    db.query("CREATE ROLE ta").unwrap();
    db.query("GRANT WRITE ON spans TO ta").unwrap();
    db.query(&format!(
        "CREATE POLICY ta_pol ON spans FOR ta USING ({col} = 'A')"
    ))
    .unwrap();

    // Ingest 33,000 `ta` spans with project_id='P' via `ingest_spans_as_role` (present on the
    // pre-fix baseline; appends without eager LWW deletion) so compaction splits across >32,768 rows
    // AND both v1 and v2 sit physically live on disk in separate `.tseg` segments before OPTIMIZE.
    let mut batch = Vec::with_capacity(5_000);
    let base_ns = 1_760_000_000_000_000_000u64;
    for i in 0..33_000u64 {
        let tid_hex = format!("{:032x}", 0xD000_0000_0000_0000u128 + (i as u128) + 1);
        let sid_hex = format!("{:016x}", 0x1000_0000u64 + i + 1);
        batch.push(make_span_scoped(
            &tid_hex,
            &sid_hex,
            &format!("bg_{i}"),
            col,
            "A",
            base_ns + i * 1000,
            Some("P"),
            None,
            false,
        ));
        if batch.len() == 5_000 {
            db.ingest_spans_as_role(std::mem::take(&mut batch), Some("ta"))
                .unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans_as_role(batch, Some("ta")).unwrap();
    }
    db.flush().unwrap();

    // Flush live v1 WITHOUT project_id into its own segment, then flush live tombstone v2 WITH
    // project_id='P' into a separate segment — neither is eagerly deleted before OPTIMIZE FINAL.
    let target_tid = format!("{:032x}", 0xEEEE_0000_0000_0001u128);
    let target_sid = format!("{:016x}", 0xEEEE_0000_0000_0001u64);
    let v1 = make_span_scoped(
        &target_tid,
        &target_sid,
        "target_should_stay_deleted",
        col,
        "A",
        base_ns + 99_000_000,
        None,
        Some(1),
        false,
    );
    db.ingest_spans_as_role(vec![v1], Some("ta")).unwrap();
    db.flush().unwrap();

    let v2 = make_span_scoped(
        &target_tid,
        &target_sid,
        "target_tombstone",
        col,
        "A",
        base_ns + 99_001_000,
        Some("P"),
        Some(2),
        true,
    );
    db.ingest_spans_as_role(vec![v2], Some("ta")).unwrap();
    db.flush().unwrap();

    let seg_files = fs::read_dir(dir.join("segments"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|ext| ext == "tseg")
        })
        .count();
    assert!(
        seg_files >= 3,
        "expected >= 3 flushed .tseg segments holding live bg, v1, and v2 rows before OPTIMIZE; got {seg_files}"
    );

    let before = db
        .query("SELECT count() FROM spans WHERE name = 'target_should_stay_deleted'")
        .unwrap();
    assert_eq!(
        before.rows[0][0],
        JsonValue::Int(0),
        "({col} policy) same-tenant v2 tombstone (project_id='P') MUST shadow v1 (no project_id) before OPTIMIZE FINAL"
    );

    db.query("OPTIMIZE TABLE spans FINAL").unwrap();

    let after = db
        .query("SELECT count() FROM spans WHERE name = 'target_should_stay_deleted'")
        .unwrap();
    assert_eq!(
        after.rows[0][0],
        JsonValue::Int(0),
        "({col} policy) deleted target row MUST NOT resurrect after OPTIMIZE TABLE spans FINAL"
    );
    let live_total = db.query("SELECT count() FROM spans").unwrap();
    assert_eq!(
        live_total.rows[0][0],
        JsonValue::Int(33_000),
        "({col} policy) all 33,000 live background spans MUST survive OPTIMIZE TABLE spans FINAL"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra13_coordinator_multiraft_cross_tenant_lww_isolation_all_replicas() {
    coordinator_multiraft_case("user_id");
}

#[test]
fn test_tra13_coordinator_multiraft_cross_tenant_lww_isolation_all_replicas_org_id_policy() {
    coordinator_multiraft_case("org_id");
}

fn coordinator_multiraft_case(col: &str) {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir(&format!("tra13_mr_rls_{col}"));

    let admin_key = "tra13_mr_admin_key";
    let ta_key = "tra13_mr_ta_key";
    let tb_key = "tra13_mr_tb_key";

    let coord_keys_file = dir.join("coord_keys.json");
    fs::write(
        &coord_keys_file,
        format!(
            r#"[
  {{"role":"admin","api_key":"{admin_key}","is_admin":true,"can_write":true}},
  {{"role":"ta","api_key":"{ta_key}","is_admin":false,"can_write":true,"tenant_scopes":{{"{col}":["A"]}}}},
  {{"role":"tb","api_key":"{tb_key}","is_admin":false,"can_write":true,"tenant_scopes":{{"{col}":["B"]}}}}
]"#
        ),
    )
    .unwrap();
    let shard_keys_file = dir.join("shard_keys.txt");
    fs::write(
        &shard_keys_file,
        format!("admin:{admin_key}\nta:{ta_key}\ntb:{tb_key}\n"),
    )
    .unwrap();

    let (http_addrs, coord_addr, mut procs) =
        retry_on_addr_in_use(3, "coordinator multiraft cluster startup", |attempt| {
            let run_dir = dir.join(format!("try_{attempt}"));
            let http_addrs: Vec<String> = (0..3)
                .map(|_| format!("127.0.0.1:{}", free_port()))
                .collect();
            let raft_addrs: Vec<String> = (0..3)
                .map(|_| format!("127.0.0.1:{}", free_port()))
                .collect();
            let coord_addr = format!("127.0.0.1:{}", free_port());

            let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
            let multi_raft_spec = format!(
                "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
                http_addrs[0],
                raft_addrs[0],
                http_addrs[1],
                raft_addrs[1],
                http_addrs[2],
                raft_addrs[2]
            );

            let mut procs = Vec::new();
            for idx in 0..3usize {
                let nid = idx + 1;
                let mut cmd = Command::new(bin);
                cmd.args([
                    "serve",
                    "--data",
                    run_dir.join(format!("n{nid}")).to_str().unwrap(),
                    "--bind",
                    &http_addrs[idx],
                    "--api-keys-file",
                    shard_keys_file.to_str().unwrap(),
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    &nid.to_string(),
                    "--multi-raft-bind",
                    &raft_addrs[idx],
                    "--multi-raft-peers",
                    &peers_spec,
                    "--multi-raft-heartbeat-ms",
                    "100",
                    "--multi-raft-election-timeout-ms",
                    "1000",
                ]);
                procs.push(
                    ManagedChild::spawn(
                        format!("replica_{nid}"),
                        &mut cmd,
                        run_dir.join(format!("replica_{nid}.stderr")),
                    )
                    .expect("spawn replica"),
                );
            }

            let mut coord_cmd = Command::new(bin);
            coord_cmd.args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--multi-raft-shards",
                &multi_raft_spec,
                "--api-keys-file",
                coord_keys_file.to_str().unwrap(),
                "--workers",
                "8",
                "--drain-secs",
                "0",
            ]);
            procs.push(
                ManagedChild::spawn("coord", &mut coord_cmd, run_dir.join("coord.stderr"))
                    .expect("spawn coord"),
            );

            for addr in &http_addrs {
                wait_ready_or_addr_in_use(
                    Duration::from_secs(10),
                    "replica healthy",
                    &mut procs,
                    || http_req(addr, "GET", "/health", &[], &[]).is_ok_and(|(c, _)| c == 200),
                )?;
            }
            wait_ready_or_addr_in_use(
                Duration::from_secs(10),
                "coord ready",
                &mut procs,
                || http_req(&coord_addr, "GET", "/readyz", &[], &[]).is_ok_and(|(c, _)| c == 200),
            )?;
            wait_ready_or_addr_in_use(
                Duration::from_secs(10),
                "raft leader elected",
                &mut procs,
                || {
                    raft_addrs.iter().any(|ra| {
                        http_req(ra, "GET", "/raft/group/0/status", &[], &[])
                            .is_ok_and(|(c, b)| c == 200 && b.contains("LEADER"))
                    })
                },
            )?;
            Ok((http_addrs, coord_addr, procs))
        });

    let admin_auth = format!("Bearer {admin_key}");
    let ta_auth = format!("Bearer {ta_key}");
    let tb_auth = format!("Bearer {tb_key}");

    for pol_sql in [
        format!("CREATE POLICY ta_pol ON spans FOR ta USING ({col} = 'A')"),
        format!("CREATE POLICY tb_pol ON spans FOR tb USING ({col} = 'B')"),
    ] {
        let mut m = BTreeMap::new();
        m.insert("query".into(), JsonValue::String(pol_sql));
        let (st, resp) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/query",
            &[("Authorization", &admin_auth), ("Content-Type", "application/json")],
            JsonValue::Object(m).to_canonical_string().as_bytes(),
        )
        .expect("create policy");
        assert_eq!(st, 200, "CREATE POLICY failed: {resp}");
    }

    let tid = "0000000000000000000000000000aa01";
    let sid = "000000000000aa01";
    let t0 = 1_760_000_000_000_000_000u64;

    let span_a = format!(
        r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"a_secret_row","{col}":"A","start_ns":{t0},"end_ns":{},"attributes":{{"_version":1}}}}]"#,
        t0 + 1000
    );
    let (st_a, resp_a) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[("Authorization", &ta_auth), ("Content-Type", "application/json")],
        span_a.as_bytes(),
    )
    .expect("ingest A");
    assert!(st_a == 200 || st_a == 201, "tenant A ingest failed ({st_a}): {resp_a}");

    let tomb_b = format!(
        r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"b_attack_tomb","{col}":"B","start_ns":{},"end_ns":{},"attributes":{{"_version":99,"is_deleted":true}}}}]"#,
        t0 + 2000,
        t0 + 3000
    );
    let (st_b, resp_b) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[("Authorization", &tb_auth), ("Content-Type", "application/json")],
        tomb_b.as_bytes(),
    )
    .expect("ingest B tomb");
    assert!(st_b == 200 || st_b == 201, "tenant B own-scoped tombstone failed ({st_b}): {resp_b}");

    let spoof_b = format!(
        r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"b_spoof","{col}":"A","start_ns":{},"end_ns":{},"attributes":{{"_version":100,"is_deleted":true}}}}]"#,
        t0 + 4000,
        t0 + 5000
    );
    let (st_spoof, _) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[("Authorization", &tb_auth), ("Content-Type", "application/json")],
        spoof_b.as_bytes(),
    )
    .expect("spoof B");
    assert_eq!(st_spoof, 403, "tenant B spoofing {col}='A' MUST be rejected with 403");

    wait_until_with_children(
        Duration::from_secs(5),
        "all 3 replicas hold A's row intact",
        &mut procs,
        || {
            http_addrs.iter().all(|addr| {
                sql_count(addr, &ta_auth, "SELECT count() FROM spans WHERE name = 'a_secret_row'")
                    .is_ok_and(|c| c == 1)
            })
        },
    );
    for (idx, addr) in http_addrs.iter().enumerate() {
        let cnt = sql_count(addr, &ta_auth, "SELECT count() FROM spans WHERE name = 'a_secret_row'")
            .expect("query replica");
        assert_eq!(cnt, 1, "({col} policy) replica {idx} lost tenant A's row after tenant B's tombstone!");
    }

    drop(procs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra13_stateless_compactor_preserves_rls_stamped_rows_with_and_without_version() {
    stateless_compactor_case("user_id");
}

#[test]
fn test_tra13_stateless_compactor_preserves_rls_stamped_rows_org_id_policy() {
    stateless_compactor_case("org_id");
}

#[test]
fn test_tra13_stateless_compactor_preserves_rls_stamped_rows_tenant_id_policy() {
    stateless_compactor_case("tenant_id");
}

fn stateless_compactor_case(col: &str) {
    for with_version in [true, false] {
        let label = if with_version {
            format!("{col}_lww")
        } else {
            format!("{col}_no_lww")
        };
        let dir = make_temp_dir(&format!("tra13_stateless_{label}"));
        let obj_dir = dir.join("obj");
        let scratch_dir = dir.join("scratch");
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&obj_dir).expect("local obj store"));
        let prefix = format!("tra13_sl_{label}");

        let mut cfg = DbConfig::new(dir.join("db1"));
        cfg.cold_store = Some(store.clone());
        cfg.object_store_primary = true;
        cfg.object_store_prefix = prefix.clone();
        let db = TrajectDb::open(cfg).expect("open object_store_primary db");
        db.query("CREATE ROLE ta").unwrap();
        db.query("GRANT SELECT, WRITE ON spans TO ta").unwrap();
        db.query("CREATE ROLE tb").unwrap();
        db.query("GRANT SELECT, WRITE ON spans TO tb").unwrap();
        db.query(&format!(
            "CREATE POLICY ta_pol ON spans FOR ta USING ({col} = 'A')"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE POLICY tb_pol ON spans FOR tb USING ({col} = 'B')"
        ))
        .unwrap();

        let tid = "0000000000000000000000000000cc01";
        let sid = "000000000000cc01";
        let t0 = 1_760_000_000_000_000_000u64;

        // Same `(trace_id, span_id)` AND identical `project_id="SHARED"` written by two distinct
        // `{col}` RLS tenants into two separate object-store segments.
        let sp_a = make_span_scoped(
            tid,
            sid,
            "ta_live_row",
            col,
            "A",
            t0,
            Some("SHARED"),
            if with_version { Some(1) } else { None },
            false,
        );
        let sp_b = make_span_scoped(
            tid,
            sid,
            "tb_live_row",
            col,
            "B",
            t0 + 1000,
            Some("SHARED"),
            if with_version { Some(5) } else { None },
            false,
        );
        db.ingest_spans_as_role(vec![sp_a], Some("ta")).unwrap();
        db.flush().unwrap();
        db.ingest_spans_as_role(vec![sp_b], Some("tb")).unwrap();
        db.flush().unwrap();

        let a_before = db
            .query_as_role("SELECT count() FROM spans WHERE name = 'ta_live_row'", Some("ta"))
            .unwrap();
        let b_before = db
            .query_as_role("SELECT count() FROM spans WHERE name = 'tb_live_row'", Some("tb"))
            .unwrap();
        assert_eq!(
            a_before.rows[0][0],
            JsonValue::Int(1),
            "TRA-13 stateless ({label}): ta row missing BEFORE compaction"
        );
        assert_eq!(
            b_before.rows[0][0],
            JsonValue::Int(1),
            "TRA-13 stateless ({label}): tb row missing BEFORE compaction"
        );

        let compactor = StatelessCompactor::new(
            format!("w_{label}"),
            store.clone(),
            &prefix,
            &scratch_dir,
            None,
        )
        .expect("compactor");
        let report = compactor.compact_once(16, 100_000).expect("compact_once");
        assert!(
            report.committed,
            "TRA-13 stateless ({label}): expected compaction to commit 2 input segments"
        );
        assert!(
            report.input_segments >= 2,
            "TRA-13 stateless ({label}): expected >= 2 compacted input segments, got {}",
            report.input_segments
        );
        let _ = compactor.gc_retired_segments(0);

        // Open a fresh DB mounting the compacted object-store manifest so we read the compacted output!
        drop(db);
        let mut cfg2 = DbConfig::new(dir.join("db2"));
        cfg2.cold_store = Some(store.clone());
        cfg2.object_store_primary = true;
        cfg2.object_store_prefix = prefix.clone();
        let db2 = TrajectDb::open(cfg2).expect("reopen compacted db");
        // Roles/policies may already be mounted from object-store rbac_state; ensure present idempotently.
        for sql in [
            "CREATE ROLE ta".to_string(),
            "GRANT SELECT ON spans TO ta".to_string(),
            "CREATE ROLE tb".to_string(),
            "GRANT SELECT ON spans TO tb".to_string(),
            format!("CREATE POLICY ta_pol ON spans FOR ta USING ({col} = 'A')"),
            format!("CREATE POLICY tb_pol ON spans FOR tb USING ({col} = 'B')"),
        ] {
            let _ = db2.query(&sql);
        }
        let a_after = db2
            .query_as_role("SELECT count() FROM spans WHERE name = 'ta_live_row'", Some("ta"))
            .unwrap();
        let b_after = db2
            .query_as_role("SELECT count() FROM spans WHERE name = 'tb_live_row'", Some("tb"))
            .unwrap();
        assert_eq!(
            a_after.rows[0][0],
            JsonValue::Int(1),
            "TRA-13 stateless ({label}): ta row dropped or merged during compact_once!"
        );
        assert_eq!(
            b_after.rows[0][0],
            JsonValue::Int(1),
            "TRA-13 stateless ({label}): tb row dropped or merged during compact_once!"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn test_tra13_multiraft_snapshot_install_preserves_rls_stamp() {
    multiraft_snapshot_install_case("user_id");
}

#[test]
fn test_tra13_multiraft_snapshot_install_preserves_rls_stamp_org_id_policy() {
    multiraft_snapshot_install_case("org_id");
}

#[test]
fn test_tra13_multiraft_snapshot_install_preserves_rls_stamp_tenant_id_policy() {
    multiraft_snapshot_install_case("tenant_id");
}

fn multiraft_snapshot_install_case(col: &str) {
    let dir = make_temp_dir(&format!("tra13_mr_snap_{col}"));
    let ports = [free_port(), free_port(), free_port()];
    let addrs: Vec<String> = ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let mut peers = HashMap::new();
    for (i, a) in addrs.iter().enumerate() {
        peers.insert((i + 1) as u64, a.clone());
    }

    let setup_db = |idx: usize| -> Arc<TrajectDb> {
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{idx}")))).unwrap());
        db.query("CREATE ROLE ta").unwrap();
        db.query("GRANT SELECT, WRITE ON spans TO ta").unwrap();
        db.query("CREATE ROLE tb").unwrap();
        db.query("GRANT SELECT, WRITE ON spans TO tb").unwrap();
        db.query(&format!(
            "CREATE POLICY ta_pol ON spans FOR ta USING ({col} = 'A')"
        ))
        .unwrap();
        db.query(&format!(
            "CREATE POLICY tb_pol ON spans FOR tb USING ({col} = 'B')"
        ))
        .unwrap();
        db
    };

    let dbs = [setup_db(1), setup_db(2), setup_db(3)];
    let spawn_node = |idx: usize, db: Arc<TrajectDb>| -> Arc<MultiRaftClusterNode> {
        let self_nid = (idx + 1) as u64;
        let mut cfg = MultiRaftNodeConfig::new(
            self_nid,
            &addrs[idx],
            dir.join(format!("raft_{self_nid}")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        cfg.snapshot_threshold = 0;
        let mut remote_peers = peers.clone();
        remote_peers.remove(&self_nid);
        let node = MultiRaftClusterNode::spawn(cfg).expect("spawn raft node");
        node.add_shard(0, remote_peers, db, None).expect("add shard");
        node
    };

    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = vec![
        Some(spawn_node(0, dbs[0].clone())),
        Some(spawn_node(1, dbs[1].clone())),
        Some(spawn_node(2, dbs[2].clone())),
    ];

    // Wait for leader election among n1/n2/n3
    let mut leader_idx = 0usize;
    wait_until(Duration::from_secs(10), "initial raft leader", || {
        for (i, n_opt) in nodes.iter().enumerate() {
            if let Some(n) = n_opt
                && n.shard_status(0)
                    .map(|s| s.role == RaftRole::Leader)
                    .unwrap_or(false)
            {
                leader_idx = i;
                return true;
            }
        }
        false
    });

    // Pick a follower (NOT the leader) to stop so it MUST catch up via InstallSnapshot
    let lag_idx = (leader_idx + 1) % 3;
    if let Some(lag_node) = nodes[lag_idx].take() {
        lag_node.stop();
    }

    let leader_db = &dbs[leader_idx];
    let lag_db = &dbs[lag_idx];

    let tid = "0000000000000000000000000000dd01";
    let sid = "000000000000dd01";
    let t0 = 1_760_000_000_000_000_000u64;

    let mut sp_a = vec![make_span_scoped(
        tid,
        sid,
        "a_snap_secret",
        col,
        "A",
        t0,
        Some("SHARED"),
        Some(1),
        false,
    )];
    let mut sp_b = vec![make_span_scoped(
        tid,
        sid,
        "b_snap_row",
        col,
        "B",
        t0 + 1000,
        Some("SHARED"),
        Some(5),
        false,
    )];
    leader_db
        .validate_span_write_scope(&mut sp_a, Some("ta"))
        .unwrap();
    leader_db
        .validate_span_write_scope(&mut sp_b, Some("tb"))
        .unwrap();

    let find_live_leader = |nodes: &[Option<Arc<MultiRaftClusterNode>>]| -> Option<usize> {
        for (i, n_opt) in nodes.iter().enumerate() {
            if let Some(n) = n_opt
                && n.shard_status(0)
                    .map(|s| s.role == RaftRole::Leader)
                    .unwrap_or(false)
            {
                return Some(i);
            }
        }
        None
    };

    let propose_quorum_retry =
        |nodes: &[Option<Arc<MultiRaftClusterNode>>], batch: Vec<Span>| -> usize {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(lidx) = find_live_leader(nodes)
                    && let Some(ln) = &nodes[lidx]
                    && let Ok(ProposeOutcome::Committed(_)) =
                        ln.propose_span_batch_quorum(0, batch.clone(), Duration::from_secs(5))
                {
                    return lidx;
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out proposing span batch to live Multi-Raft leader"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        };

    let mut active_leader_idx = leader_idx;
    for batch in [sp_a, sp_b] {
        active_leader_idx = propose_quorum_retry(&nodes, batch);
    }

    // Force log compaction on the active leader so the stopped follower MUST catch up via InstallSnapshot!
    let snap_idx = nodes[active_leader_idx]
        .as_ref()
        .unwrap()
        .force_compact_snapshot(0)
        .expect("force_compact_snapshot");
    assert!(snap_idx > 0, "expected non-zero snapshot index");

    // Restart the lagging follower on the same port/dir and wait for snapshot catchup
    let lag_restarted = spawn_node(lag_idx, lag_db.clone());
    nodes[lag_idx] = Some(lag_restarted);
    wait_until(Duration::from_secs(15), "lagging follower snapshot catchup", || {
        lag_db
            .query_as_role("SELECT count() FROM spans WHERE name = 'b_snap_row'", Some("tb"))
            .is_ok_and(|r| r.rows[0][0] == JsonValue::Int(1))
    });

    // Both `ta` and `tb` MUST see their respective rows on the lagging follower after InstallSnapshot!
    let a_on_lag = lag_db
        .query_as_role(
            "SELECT count() FROM spans WHERE name = 'a_snap_secret'",
            Some("ta"),
        )
        .unwrap();
    assert_eq!(
        a_on_lag.rows[0][0],
        JsonValue::Int(1),
        "TRA-13 ({col} policy) snapshot install dropped or collapsed tenant A's row on lagging follower!"
    );

    // Now tenant B sends a higher-version tombstone (v99) on the SAME (trace_id, span_id).
    // If snapshot install dropped A's RLS stamp, B's tombstone or LWW key will collide with A!
    let mut tomb_b = vec![make_span_scoped(
        tid,
        sid,
        "b_snap_tomb",
        col,
        "B",
        t0 + 2000,
        Some("SHARED"),
        Some(99),
        true,
    )];
    leader_db
        .validate_span_write_scope(&mut tomb_b, Some("tb"))
        .unwrap();
    let _ = propose_quorum_retry(&nodes, tomb_b);

    wait_until(Duration::from_secs(10), "lagging follower applies tb tombstone", || {
        lag_db
            .query_as_role("SELECT count() FROM spans WHERE name = 'b_snap_row'", Some("tb"))
            .is_ok_and(|r| r.rows[0][0] == JsonValue::Int(0))
    });
    let a_after_tomb = lag_db
        .query_as_role(
            "SELECT count() FROM spans WHERE name = 'a_snap_secret'",
            Some("ta"),
        )
        .unwrap();
    assert_eq!(
        a_after_tomb.rows[0][0],
        JsonValue::Int(1),
        "TRA-13 ({col} policy) lagging follower lost tenant A's row after post-snapshot tenant B tombstone (stamp lost in snapshot)!"
    );

    for n in nodes.into_iter().flatten() {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra13_live_rebalance_preserves_rls_stamp_on_target_shard() {
    live_rebalance_case("user_id");
}

#[test]
fn test_tra13_live_rebalance_preserves_rls_stamp_on_target_shard_org_id_policy() {
    live_rebalance_case("org_id");
}

fn live_rebalance_case(col: &str) {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir(&format!("tra13_rebal_rls_{col}"));

    let admin_key = "tra13_reb_admin_key";
    let ta_key = "tra13_reb_ta_key";
    let tb_key = "tra13_reb_tb_key";

    let coord_keys_file = dir.join("coord_keys.json");
    fs::write(
        &coord_keys_file,
        format!(
            r#"[
  {{"role":"admin","api_key":"{admin_key}","is_admin":true,"can_write":true}},
  {{"role":"ta","api_key":"{ta_key}","is_admin":false,"can_write":true,"tenant_scopes":{{"{col}":["A"]}}}},
  {{"role":"tb","api_key":"{tb_key}","is_admin":false,"can_write":true,"tenant_scopes":{{"{col}":["B"]}}}}
]"#
        ),
    )
    .unwrap();
    let shard_keys_file = dir.join("shard_keys.txt");
    fs::write(
        &shard_keys_file,
        format!("admin:{admin_key}\nta:{ta_key}\ntb:{tb_key}\n"),
    )
    .unwrap();

    let (s0_addr, s1_addr, coord_addr, _procs) =
        retry_on_addr_in_use(3, "rebalance shards + coordinator startup", |attempt| {
            let run_dir = dir.join(format!("try_{attempt}"));
            let s0_addr = format!("127.0.0.1:{}", free_port());
            let s1_addr = format!("127.0.0.1:{}", free_port());
            let coord_addr = format!("127.0.0.1:{}", free_port());

            let mut procs = Vec::new();
            for (idx, addr) in [&s0_addr, &s1_addr].iter().enumerate() {
                let mut cmd = Command::new(bin);
                cmd.args([
                    "serve",
                    "--data",
                    run_dir.join(format!("s{idx}")).to_str().unwrap(),
                    "--bind",
                    addr,
                    "--api-keys-file",
                    shard_keys_file.to_str().unwrap(),
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ]);
                procs.push(
                    ManagedChild::spawn(
                        format!("shard_{idx}"),
                        &mut cmd,
                        run_dir.join(format!("shard_{idx}.stderr")),
                    )
                    .expect("spawn shard"),
                );
            }

            let mut coord_cmd = Command::new(bin);
            coord_cmd.args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--shards",
                &format!("0=http://{s0_addr}"),
                "--state-dir",
                run_dir.join("coord_state").to_str().unwrap(),
                "--api-keys-file",
                coord_keys_file.to_str().unwrap(),
                "--workers",
                "8",
                "--drain-secs",
                "0",
            ]);
            procs.push(
                ManagedChild::spawn("coord", &mut coord_cmd, run_dir.join("coord.stderr"))
                    .expect("spawn coord"),
            );

            for addr in [&s0_addr, &s1_addr] {
                wait_ready_or_addr_in_use(
                    Duration::from_secs(10),
                    "shard healthy",
                    &mut procs,
                    || http_req(addr, "GET", "/health", &[], &[]).is_ok_and(|(c, _)| c == 200),
                )?;
            }
            wait_ready_or_addr_in_use(
                Duration::from_secs(10),
                "coord ready",
                &mut procs,
                || http_req(&coord_addr, "GET", "/readyz", &[], &[]).is_ok_and(|(c, _)| c == 200),
            )?;
            Ok((s0_addr, s1_addr, coord_addr, procs))
        });

    let admin_auth = format!("Bearer {admin_key}");
    let ta_auth = format!("Bearer {ta_key}");
    let tb_auth = format!("Bearer {tb_key}");

    // Install RLS policies on BOTH shards s0 and s1
    for addr in [&s0_addr, &s1_addr] {
        for pol_sql in [
            format!("CREATE POLICY ta_pol ON spans FOR ta USING ({col} = 'A')"),
            format!("CREATE POLICY tb_pol ON spans FOR tb USING ({col} = 'B')"),
        ] {
            let mut m = BTreeMap::new();
            m.insert("query".into(), JsonValue::String(pol_sql));
            let (st, resp) = http_req(
                addr,
                "POST",
                "/api/v1/query",
                &[("Authorization", &admin_auth), ("Content-Type", "application/json")],
                JsonValue::Object(m).to_canonical_string().as_bytes(),
            )
            .expect("create policy");
            assert_eq!(st, 200, "CREATE POLICY on {addr} failed: {resp}");
        }
    }

    // Ingest 24 traces onto shard 0 where BOTH `ta` (v1) and `tb` (v5) write the EXACT SAME
    // `(trace_id, span_id)` and `project_id="SHARED"`.
    let n_traces = 24usize;
    let t0 = 1_760_000_000_000_000_000u64;
    for i in 0..n_traces {
        let tid = format!("{:032x}", 0xAB00_0000_0000_0000u128 + (i as u128) + 1);
        let sid = format!("{:016x}", 0xAB00_0000u64 + (i as u64) + 1);
        let span_a = format!(
            r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"a_rebal_row","{col}":"A","start_ns":{},"end_ns":{},"attributes":{{"project_id":"SHARED","_version":1}}}}]"#,
            t0 + (i as u64) * 1000,
            t0 + (i as u64) * 1000 + 500
        );
        let (sa, ra) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans/batch",
            &[("Authorization", &ta_auth), ("Content-Type", "application/json")],
            span_a.as_bytes(),
        )
        .expect("ingest a");
        assert!(sa == 200 || sa == 201, "ta ingest failed ({sa}): {ra}");

        let span_b = format!(
            r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"b_rebal_row","{col}":"B","start_ns":{},"end_ns":{},"attributes":{{"project_id":"SHARED","_version":5}}}}]"#,
            t0 + (i as u64) * 1000 + 100,
            t0 + (i as u64) * 1000 + 600
        );
        let (sb, rb) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans/batch",
            &[("Authorization", &tb_auth), ("Content-Type", "application/json")],
            span_b.as_bytes(),
        )
        .expect("ingest b");
        assert!(sb == 200 || sb == 201, "tb ingest failed ({sb}): {rb}");
    }

    // Trigger live rebalance moving ~half the traces from shard 0 to shard 1
    let rebal_body = format!(
        r#"{{"shard_id":1,"endpoints":["http://{s1_addr}"],"prune_source":true}}"#
    );
    let (rs, rbody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[("Authorization", &admin_auth), ("Content-Type", "application/json")],
        rebal_body.as_bytes(),
    )
    .expect("rebalance");
    assert_eq!(rs, 200, "rebalance failed ({rs}): {rbody}");

    // Verify traces actually migrated to shard 1 AND that BOTH ta and tb rows survived intact on s1!
    let a_on_s1 = sql_count(&s1_addr, &ta_auth, "SELECT count() FROM spans WHERE name = 'a_rebal_row'")
        .expect("query ta on s1");
    let b_on_s1 = sql_count(&s1_addr, &tb_auth, "SELECT count() FROM spans WHERE name = 'b_rebal_row'")
        .expect("query tb on s1");
    assert!(
        b_on_s1 > 0,
        "expected at least 1 trace migrated to target shard s1; got b_on_s1={b_on_s1}"
    );
    assert_eq!(
        a_on_s1, b_on_s1,
        "TRA-13 rebalance import dropped/collapsed tenant A's rows on target shard s1! a_on_s1={a_on_s1}, b_on_s1={b_on_s1}"
    );

    let a_total = sql_count(
        &coord_addr,
        &ta_auth,
        "SELECT count() FROM spans WHERE name = 'a_rebal_row'",
    )
    .expect("query ta total");
    assert_eq!(
        a_total, n_traces as i64,
        "TRA-13 rebalance lost tenant A rows across cluster! got {a_total}/{n_traces}"
    );

    // Seed one live row for tenant B under the first colliding (trace_id, span_id) at v10,
    // then have tenant B send higher-version tombstones (v99) for ALL 24 traces; assert BOTH
    // that tenant B's own rows WERE tombstoned (the seed, and every migrated `b_rebal_row` on
    // s1) AND that tenant A's migrated rows on s1 remain untouched (proving
    // `__trajectdb_rls_scope` survived rebalance import)!
    {
        let tid0 = format!("{:032x}", 0xAB00_0000_0000_0000u128 + 1);
        let sid0 = format!("{:016x}", 0xAB00_0000u64 + 1);
        let seed_b = format!(
            r#"[{{"trace_id":"{tid0}","span_id":"{sid0}","name":"b_rebal_live","{col}":"B","start_ns":{},"end_ns":{},"attributes":{{"project_id":"SHARED","_version":10}}}}]"#,
            t0 + 100,
            t0 + 600
        );
        let (st, resp) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans/batch",
            &[("Authorization", &tb_auth), ("Content-Type", "application/json")],
            seed_b.as_bytes(),
        )
        .expect("tb seed live");
        assert!(st == 200 || st == 201, "tb seed failed ({st}): {resp}");
        let b_before = sql_count(
            &coord_addr,
            &tb_auth,
            "SELECT count() FROM spans WHERE name = 'b_rebal_live'",
        )
        .expect("query tb before tomb");
        assert_eq!(b_before, 1, "tenant B live row must exist before tombstone");
    }
    for i in 0..n_traces {
        let tid = format!("{:032x}", 0xAB00_0000_0000_0000u128 + (i as u128) + 1);
        let sid = format!("{:016x}", 0xAB00_0000u64 + (i as u64) + 1);
        let tomb_b = format!(
            r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"b_rebal_tomb","{col}":"B","start_ns":{},"end_ns":{},"attributes":{{"project_id":"SHARED","_version":99,"is_deleted":true}}}}]"#,
            t0 + (i as u64) * 1000 + 200,
            t0 + (i as u64) * 1000 + 700
        );
        let (st, resp) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans/batch",
            &[("Authorization", &tb_auth), ("Content-Type", "application/json")],
            tomb_b.as_bytes(),
        )
        .expect("tb tomb");
        assert!(st == 200 || st == 201, "tb tomb failed ({st}): {resp}");
    }

    let b_after = sql_count(
        &coord_addr,
        &tb_auth,
        "SELECT count() FROM spans WHERE name = 'b_rebal_live'",
    )
    .expect("query tb after tomb");
    assert_eq!(
        b_after, 0,
        "tenant B's v99 tombstone must have actually applied to tenant B's own row"
    );

    // Counting the seed by name alone would also reach 0 if the v99 write had landed as a live
    // row. The v99 writes MUST have applied as deletes: no live row named `b_rebal_tomb` may be
    // visible, and every one of tenant B's `b_rebal_row` rows that migrated to the target shard
    // s1 (b_on_s1 of them before the tombstones) MUST now be gone, as on the whole cluster.
    for (where_, addr) in [("cluster", &coord_addr), ("target shard s1", &s1_addr)] {
        let b_tomb_live = sql_count(
            addr,
            &tb_auth,
            "SELECT count() FROM spans WHERE name = 'b_rebal_tomb'",
        )
        .expect("query tb tombstone rows");
        assert_eq!(
            b_tomb_live, 0,
            "TRA-13 ({col} policy) tenant B's v99 is_deleted writes are visible as live rows on {where_}: {b_tomb_live}"
        );
    }
    let b_on_s1_after = sql_count(
        &s1_addr,
        &tb_auth,
        "SELECT count() FROM spans WHERE name = 'b_rebal_row'",
    )
    .expect("query tb on s1 after tomb");
    assert_eq!(
        b_on_s1_after, 0,
        "TRA-13 ({col} policy) tenant B's v99 tombstones did not delete its migrated rows on target shard s1 ({b_on_s1_after} of {b_on_s1} left)"
    );
    let b_total_after = sql_count(
        &coord_addr,
        &tb_auth,
        "SELECT count() FROM spans WHERE name = 'b_rebal_row'",
    )
    .expect("query tb total after tomb");
    assert_eq!(
        b_total_after, 0,
        "TRA-13 ({col} policy) tenant B's v99 tombstones left {b_total_after} of its b_rebal_row rows live across the cluster"
    );

    let a_on_s1_after = sql_count(&s1_addr, &ta_auth, "SELECT count() FROM spans WHERE name = 'a_rebal_row'")
        .expect("query ta on s1 after tomb");
    assert_eq!(
        a_on_s1_after, a_on_s1,
        "TRA-13 ({col} policy) target shard s1 lost tenant A's migrated rows after tenant B tombstone!"
    );
    let a_total_after = sql_count(
        &coord_addr,
        &ta_auth,
        "SELECT count() FROM spans WHERE name = 'a_rebal_row'",
    )
    .expect("query ta total after tomb");
    assert_eq!(
        a_total_after, n_traces as i64,
        "TRA-13 ({col} policy) tenant B's tombstones removed tenant A rows across the cluster! got {a_total_after}/{n_traces}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// A `user_id` policy stamps a span that carries no project or tenant attribute. Such a span
/// routes by its bound `user_id`, so live ingest counts it in a global (`tenant_id == ""`)
/// rollup view. WAL replay at open must feed the global view the same way, or the span drops
/// out of the view after a restart without a flush.
#[test]
fn test_tra13_user_id_stamped_span_counts_in_global_rollup_live_and_after_wal_replay() {
    let dir = make_temp_dir("tra13_global_rollup_replay");
    let global_rollup = |db: &TrajectDb| -> Vec<(String, i64, f64)> {
        db.query("SELECT model, count, sum_cost_usd FROM rollup('tra13_global')")
            .expect("query global rollup")
            .rows
            .iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap_or("").to_string(),
                    r[1].as_i64().unwrap_or(0),
                    r[2].as_f64().unwrap_or(0.0),
                )
            })
            .collect()
    };
    let expected = vec![("m1".to_string(), 1, 2.5)];
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        db.query("CREATE ROLE ta").unwrap();
        db.query("GRANT WRITE ON spans TO ta").unwrap();
        db.query("CREATE POLICY ta_pol ON spans FOR ta USING (user_id = 'A')")
            .unwrap();
        db.query(
            "CREATE ROLLUP VIEW tra13_global BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)",
        )
        .unwrap();
        let mut span = make_span_scoped(
            &format!("{:032x}", 0x7A13_0000_0000_0001u128),
            &format!("{:016x}", 0x7A13_0001u64),
            "user_bound_rollup",
            "user_id",
            "A",
            1_760_000_000_000_000_000,
            None,
            None,
            false,
        );
        span.model = "m1".into();
        span.cost_usd = 2.5;
        assert!(
            span.tenant_scope().is_empty(),
            "the span must be bound by its user_id only"
        );
        db.ingest_spans_as_role(vec![span], Some("ta")).unwrap();
        assert_eq!(global_rollup(&db), expected, "live ingest must feed the global view");
        // Dropped with no FLUSH, as after a kill, so the reopen replays the span from the WAL.
    }
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen without flush");
    assert_eq!(
        global_rollup(&db),
        expected,
        "WAL replay must feed the user_id-bound span into the global view"
    );
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// Legacy unstamped span rows (stored without `__trajectdb_rls_scope`) behave as documented on
/// upgrade:
/// 1. On LWW ingest paths, a policy-scoped writer can update and tombstone its own legacy
///    unstamped rows (in both memtable and flushed segments), while another tenant's LWW writes
///    with identical IDs never touch them (before or after `OPTIMIZE TABLE spans FINAL`).
/// 2. Two legacy unstamped rows from different tenants that share the same `(trace_id, span_id)`
///    and attribute scope share one fallback LWW key during `OPTIMIZE TABLE spans FINAL`, whereas
///    stamped rows written under RLS policies remain isolated across `OPTIMIZE TABLE spans FINAL`.
#[test]
fn test_legacy_unstamped_span_lww_upgrade_and_optimize_final() {
    let dir = make_temp_dir("legacy_unstamped_lww_upgrade");
    let count_for = |db: &TrajectDb, role: &str, tid: &str| -> i64 {
        db.query_as_role(
            &format!("SELECT COUNT(*) FROM spans WHERE trace_id = '{tid}'"),
            Some(role),
        )
        .expect("role count")
        .rows[0][0]
            .as_i64()
            .unwrap_or(0)
    };
    let name_for = |db: &TrajectDb, role: &str, tid: &str| -> Option<String> {
        let rows = db
            .query_as_role(
                &format!("SELECT name FROM spans WHERE trace_id = '{tid}'"),
                Some(role),
            )
            .expect("role name")
            .rows;
        rows.first()
            .and_then(|r| r.first())
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };

    let tid_a_own = format!("{:032x}", 0x7A13_9900_0000_0001u128);
    let sid_a_own = format!("{:016x}", 0x7A13_9901u64);
    let tid_legacy_collide = format!("{:032x}", 0x7A13_9900_0000_0002u128);
    let sid_legacy_collide = format!("{:016x}", 0x7A13_9902u64);
    let tid_stamped_collide = format!("{:032x}", 0x7A13_9900_0000_0003u128);
    let sid_stamped_collide = format!("{:016x}", 0x7A13_9903u64);

    // Phase 1: Seed pre-upgrade legacy unstamped rows (no `__trajectdb_rls_scope`) and flush.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open pre-upgrade");
        db.query("CREATE ROLE ta").unwrap();
        db.query("GRANT READ, WRITE ON spans TO ta").unwrap();
        db.query("CREATE POLICY ta_pol ON spans FOR ta USING (user_id = 'A')")
            .unwrap();
        db.query("CREATE ROLE tb").unwrap();
        db.query("GRANT READ, WRITE ON spans TO tb").unwrap();
        db.query("CREATE POLICY tb_pol ON spans FOR tb USING (user_id = 'B')")
            .unwrap();

        let legacy_a = make_span_scoped(
            &tid_a_own,
            &sid_a_own,
            "legacy_a_v0",
            "user_id",
            "A",
            1_760_000_000_000_000_000,
            None,
            None,
            false,
        );
        assert!(legacy_a.rls_tenant_scope().is_none());

        // Two legacy unstamped rows from distinct user_ids with identical IDs and empty attribute scope.
        let legacy_collide_a = make_span_scoped(
            &tid_legacy_collide,
            &sid_legacy_collide,
            "legacy_collide_a",
            "user_id",
            "A",
            1_760_000_000_001_000_000,
            None,
            Some(1),
            false,
        );
        let legacy_collide_b = make_span_scoped(
            &tid_legacy_collide,
            &sid_legacy_collide,
            "legacy_collide_b",
            "user_id",
            "B",
            1_760_000_000_002_000_000,
            None,
            Some(2),
            false,
        );
        assert!(legacy_collide_a.rls_tenant_scope().is_none());
        assert!(legacy_collide_b.rls_tenant_scope().is_none());

        // Plain unstamped ingest (simulating data written before RLS stamps existed).
        db.ingest_spans(vec![legacy_a, legacy_collide_a, legacy_collide_b])
            .unwrap();
        db.flush().unwrap();
    }

    // Phase 2: Reopen after upgrade and verify policy-scoped LWW operations on legacy & stamped rows.
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen upgraded");
    assert_eq!(count_for(&db, "ta", &tid_a_own), 1);
    assert_eq!(name_for(&db, "ta", &tid_a_own).as_deref(), Some("legacy_a_v0"));

    // Tenant B attempting an LWW tombstone or higher-version update with A's IDs must NOT touch A's legacy row.
    let b_tomb_on_a = make_span_scoped(
        &tid_a_own,
        &sid_a_own,
        "b_tomb",
        "user_id",
        "B",
        1_760_000_000_003_000_000,
        None,
        Some(10),
        true,
    );
    db.ingest_spans_dedup_as_role(vec![b_tomb_on_a], Some("tb"))
        .unwrap();
    assert_eq!(
        count_for(&db, "ta", &tid_a_own),
        1,
        "tenant B LWW tombstone must not delete tenant A's legacy unstamped row"
    );
    assert_eq!(name_for(&db, "ta", &tid_a_own).as_deref(), Some("legacy_a_v0"));

    // Tenant A can LWW-update its own legacy unstamped row (projected under A's stamp).
    let a_update = make_span_scoped(
        &tid_a_own,
        &sid_a_own,
        "legacy_a_updated_v2",
        "user_id",
        "A",
        1_760_000_000_004_000_000,
        None,
        Some(2),
        false,
    );
    db.ingest_spans_dedup_as_role(vec![a_update], Some("ta"))
        .unwrap();
    assert_eq!(count_for(&db, "ta", &tid_a_own), 1);
    assert_eq!(
        name_for(&db, "ta", &tid_a_own).as_deref(),
        Some("legacy_a_updated_v2")
    );

    // Tenant A can then LWW-tombstone its row cleanly.
    let a_tomb = make_span_scoped(
        &tid_a_own,
        &sid_a_own,
        "legacy_a_deleted_v3",
        "user_id",
        "A",
        1_760_000_000_005_000_000,
        None,
        Some(3),
        true,
    );
    db.ingest_spans_dedup_as_role(vec![a_tomb], Some("ta"))
        .unwrap();
    assert_eq!(
        count_for(&db, "ta", &tid_a_own),
        0,
        "owning tenant must be able to tombstone its own upgraded legacy row"
    );

    // Now write stamped rows for A and B with identical IDs so we contrast legacy vs stamped OPTIMIZE FINAL.
    let stamped_a = make_span_scoped(
        &tid_stamped_collide,
        &sid_stamped_collide,
        "stamped_a",
        "user_id",
        "A",
        1_760_000_000_006_000_000,
        None,
        Some(1),
        false,
    );
    let stamped_b = make_span_scoped(
        &tid_stamped_collide,
        &sid_stamped_collide,
        "stamped_b",
        "user_id",
        "B",
        1_760_000_000_007_000_000,
        None,
        Some(2),
        false,
    );
    db.ingest_spans_as_role(vec![stamped_a], Some("ta")).unwrap();
    db.ingest_spans_as_role(vec![stamped_b], Some("tb")).unwrap();
    db.flush().unwrap();

    db.query("OPTIMIZE TABLE spans FINAL").unwrap();

    // Stamped rows remain completely isolated across OPTIMIZE TABLE spans FINAL.
    assert_eq!(count_for(&db, "ta", &tid_stamped_collide), 1);
    assert_eq!(count_for(&db, "tb", &tid_stamped_collide), 1);

    // Legacy unstamped rows sharing the same IDs and empty attribute scope collapse to the single
    // winning version (v2, user_id='B') under OPTIMIZE TABLE spans FINAL, as documented.
    let total_legacy_after = db
        .query(&format!(
            "SELECT COUNT(*) FROM spans WHERE trace_id = '{tid_legacy_collide}'"
        ))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap_or(0);
    assert_eq!(total_legacy_after, 1);
    assert_eq!(count_for(&db, "tb", &tid_legacy_collide), 1);
    assert_eq!(count_for(&db, "ta", &tid_legacy_collide), 0);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
