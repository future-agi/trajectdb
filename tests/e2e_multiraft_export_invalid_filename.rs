//! Multi-Raft regression tests verifying that an overlong (>255-character) local export, backup,
//! or Iceberg schedule filename returns HTTP 400 without halting any shard replica, that subsequent
//! writes reach all three replicas before and after restart, and that an exact 255-character name
//! continues to succeed.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::cluster_http_common::{
    ChildGuard, free_port, http_raw, make_temp_dir, query_rows, wait_ready,
};
use trajectdb::codec::json;

const ADMIN_KEY: &str = "export-path-len-admin-key";

struct ThreeNodeCluster {
    dir: PathBuf,
    keys_arg: String,
    http_addrs: [String; 3],
    raft_addrs: [String; 3],
    peers: String,
    coord_addr: String,
    replicas: [Option<ChildGuard>; 3],
    _coord: ChildGuard,
}

impl ThreeNodeCluster {
    fn spawn(tag: &str) -> Self {
        let dir = make_temp_dir(tag);
        let keys_file = dir.join("api_keys.txt");
        fs::write(&keys_file, format!("admin:{ADMIN_KEY}\n")).expect("write api keys");
        let keys_arg = keys_file.to_str().unwrap().to_string();

        let http_addrs = [
            format!("127.0.0.1:{}", free_port()),
            format!("127.0.0.1:{}", free_port()),
            format!("127.0.0.1:{}", free_port()),
        ];
        let raft_addrs = [
            format!("127.0.0.1:{}", free_port()),
            format!("127.0.0.1:{}", free_port()),
            format!("127.0.0.1:{}", free_port()),
        ];
        let peers = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);

        let replicas = [
            Some(Self::spawn_replica(&dir, &keys_arg, &http_addrs[0], &raft_addrs[0], &peers, 1)),
            Some(Self::spawn_replica(&dir, &keys_arg, &http_addrs[1], &raft_addrs[1], &peers, 2)),
            Some(Self::spawn_replica(&dir, &keys_arg, &http_addrs[2], &raft_addrs[2], &peers, 3)),
        ];
        for addr in &http_addrs {
            wait_ready(addr, Duration::from_secs(30));
        }

        let coord_addr = format!("127.0.0.1:{}", free_port());
        let mr_spec = format!(
            "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
            http_addrs[0], raft_addrs[0],
            http_addrs[1], raft_addrs[1],
            http_addrs[2], raft_addrs[2],
        );
        let coord = ChildGuard(
            Command::new(env!("CARGO_BIN_EXE_trajectdb"))
                .args([
                    "coordinator",
                    "--bind",
                    &coord_addr,
                    "--multi-raft-shards",
                    &mr_spec,
                    "--api-keys-file",
                    &keys_arg,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator"),
        );
        wait_ready(&coord_addr, Duration::from_secs(30));

        let cluster = Self {
            dir,
            keys_arg,
            http_addrs,
            raft_addrs,
            peers,
            coord_addr,
            replicas,
            _coord: coord,
        };
        cluster.wait_all_readyz(Duration::from_secs(15));
        cluster.ingest_span_and_verify_all_three("bootstrap_span", 1);
        cluster
    }

    fn spawn_replica(
        dir: &std::path::Path,
        keys_arg: &str,
        http: &str,
        raft: &str,
        peers: &str,
        node_id: u64,
    ) -> ChildGuard {
        ChildGuard(
            Command::new(env!("CARGO_BIN_EXE_trajectdb"))
                .args([
                    "serve",
                    "--bind",
                    http,
                    "--data",
                    dir.join(format!("r{node_id}")).to_str().unwrap(),
                    "--api-keys-file",
                    keys_arg,
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    &node_id.to_string(),
                    "--multi-raft-bind",
                    raft,
                    "--multi-raft-peers",
                    peers,
                    "--multi-raft-heartbeat-ms",
                    "50",
                    "--multi-raft-election-timeout-ms",
                    "180",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn replica"),
        )
    }

    fn replica_data_dir(&self, idx: usize) -> PathBuf {
        self.dir.join(format!("r{}", idx + 1))
    }

    fn admin_req(&self, addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
        let (st, _, raw) = http_raw(
            addr,
            method,
            path,
            &[("X-API-Key", ADMIN_KEY)],
            body.as_bytes(),
        );
        (st, String::from_utf8_lossy(&raw).into_owned())
    }

    fn coord_admin(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        self.admin_req(&self.coord_addr, method, path, body)
    }

    fn wait_all_readyz(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let mut last_failure = None;
            let mut all_ok = true;
            for addr in &self.http_addrs {
                let (st, _, raw) = http_raw(addr, "GET", "/readyz", &[], b"");
                if st != 200 {
                    all_ok = false;
                    last_failure = Some(format!(
                        "{addr} /readyz HTTP {st}: {}",
                        String::from_utf8_lossy(&raw)
                    ));
                    break;
                }
            }
            if all_ok {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "replica not ready within {timeout:?}: {}",
                last_failure.unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn assert_all_readyz_now(&self) {
        for addr in &self.http_addrs {
            let (st, _, raw) = http_raw(addr, "GET", "/readyz", &[], b"");
            assert_eq!(
                st,
                200,
                "replica {addr} halted or not ready: {}",
                String::from_utf8_lossy(&raw)
            );
        }
    }

    fn ingest_span_and_verify_all_three(&self, name: &str, seq: u64) {
        self.ingest_span_with_tenant_and_verify_all_three(name, None, seq);
    }

    fn ingest_span_with_tenant_and_verify_all_three(
        &self,
        name: &str,
        tenant_id: Option<&str>,
        seq: u64,
    ) {
        let attrs = match tenant_id {
            Some(t) => format!(r#","attributes":{{"tenant_id":"{t}","project_id":"{t}"}}"#),
            None => String::new(),
        };
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{:032x}","span_id":"{:016x}","name":"{name}","kind":"llm","start_ns":{},"end_ns":{}{attrs}}}]}}"#,
            u128::from(seq) * 0x0101_0101_0101_0101_u128,
            seq,
            1_700_000_000_000_000_000u64 + seq * 10,
            1_700_000_000_000_000_000u64 + seq * 10 + 5,
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut last = (0u16, String::new());
        while Instant::now() < deadline {
            last = self.coord_admin("POST", "/api/v1/spans", &body);
            if (200..300).contains(&last.0) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(
            (200..300).contains(&last.0),
            "span ingest '{name}' through coordinator failed: HTTP {} {}",
            last.0,
            last.1
        );

        let query_body = format!(
            r#"{{"query":"SELECT count() AS c FROM spans WHERE name = '{name}'"}}"#
        );
        let rep_deadline = Instant::now() + Duration::from_secs(15);
        for addr in &self.http_addrs {
            loop {
                let (st, resp) = self.admin_req(addr, "POST", "/api/v1/query", &query_body);
                if st == 200 && query_rows(&resp) == vec![vec!["1".to_string()]] {
                    break;
                }
                assert!(
                    Instant::now() < rep_deadline,
                    "span '{name}' did not reach replica {addr}: HTTP {st} {resp}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    fn restart_all_three(&mut self) {
        for slot in &mut self.replicas {
            drop(slot.take());
        }
        for i in 0..3 {
            self.replicas[i] = Some(Self::spawn_replica(
                &self.dir,
                &self.keys_arg,
                &self.http_addrs[i],
                &self.raft_addrs[i],
                &self.peers,
                (i + 1) as u64,
            ));
        }
        for addr in &self.http_addrs {
            wait_ready(addr, Duration::from_secs(30));
        }
        self.wait_all_readyz(Duration::from_secs(15));
    }
}

impl Drop for ThreeNodeCluster {
    fn drop(&mut self) {
        for slot in &mut self.replicas {
            drop(slot.take());
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn iceberg_schedules_overlong_target_returns_400_without_halting_and_255_char_works() {
    let mut cluster = ThreeNodeCluster::spawn("mr_iceberg_sched_long_name");

    let overlong = "a".repeat(300);
    let bad_body = format!(r#"{{"schedule_id":"s1","target":"{overlong}"}}"#);
    let (st, resp) = cluster.coord_admin("POST", "/api/v1/iceberg/schedules", &bad_body);
    assert_eq!(st, 400, "expected 400 for 300-char schedule target, got {st}: {resp}");
    assert!(
        resp.contains("file name is too long"),
        "expected 'file name is too long' in body, got: {resp}"
    );
    assert!(
        !resp.to_ascii_lowercase().contains("i/o error:"),
        "response must not surface an I/O error prefix: {resp}"
    );

    cluster.assert_all_readyz_now();
    cluster.ingest_span_and_verify_all_three("after_overlong_schedule", 2);

    // An exact 255-character name still works and replicates to all three servers.
    let valid_255 = "a".repeat(255);
    let ok_body = format!(r#"{{"schedule_id":"s255","target":"{valid_255}"}}"#);
    let (st_ok, resp_ok) = cluster.coord_admin("POST", "/api/v1/iceberg/schedules", &ok_body);
    assert!(
        matches!(st_ok, 200 | 201),
        "expected 200/201 for 255-char schedule target, got {st_ok}: {resp_ok}"
    );
    let sched_deadline = Instant::now() + Duration::from_secs(15);
    for addr in &cluster.http_addrs {
        loop {
            let (st_l, body_l) = cluster.admin_req(addr, "GET", "/api/v1/iceberg/schedules", "");
            if st_l == 200 && body_l.contains("s255") {
                break;
            }
            assert!(
                Instant::now() < sched_deadline,
                "schedule s255 did not reach replica {addr}: HTTP {st_l} {body_l}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    // Restart all three servers: replaying the log past the 300-char entry must not halt.
    cluster.restart_all_three();
    cluster.assert_all_readyz_now();
    for addr in &cluster.http_addrs {
        let (st_l, body_l) = cluster.admin_req(addr, "GET", "/api/v1/iceberg/schedules", "");
        assert_eq!(st_l, 200, "list schedules after restart on {addr}: {body_l}");
        assert!(body_l.contains("s255"), "schedule s255 missing on {addr} after restart: {body_l}");
    }
    cluster.ingest_span_and_verify_all_three("after_restart_schedule", 3);
}

#[test]
fn admin_backup_overlong_name_returns_400_without_halting_and_255_char_works() {
    let mut cluster = ThreeNodeCluster::spawn("mr_backup_long_name");

    let overlong = "a".repeat(300);
    let bad_body = format!(r#"{{"out":"{overlong}"}}"#);
    let (st, resp) = cluster.coord_admin("POST", "/api/v1/admin/backup", &bad_body);
    assert_eq!(st, 400, "expected 400 for 300-char backup name, got {st}: {resp}");
    assert!(
        resp.contains("file name is too long"),
        "expected 'file name is too long' in body, got: {resp}"
    );

    cluster.assert_all_readyz_now();
    cluster.ingest_span_and_verify_all_three("after_overlong_backup", 2);

    // An exact 255-character backup name still works across all three servers.
    let valid_255 = "a".repeat(255);
    let ok_body = format!(r#"{{"out":"{valid_255}"}}"#);
    let (st_ok, resp_ok) = cluster.coord_admin("POST", "/api/v1/admin/backup", &ok_body);
    assert_eq!(st_ok, 200, "expected 200 for 255-char backup name, got {st_ok}: {resp_ok}");
    let parsed = json::parse(&resp_ok).expect("backup json");
    assert_eq!(
        parsed.get("shards_ok").and_then(|v| v.as_u64()),
        Some(1),
        "expected shards_ok=1: {resp_ok}"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    for idx in 0..3 {
        let manifest = cluster
            .replica_data_dir(idx)
            .join("backups")
            .join(&valid_255)
            .join("BACKUP_MANIFEST.json");
        while !manifest.is_file() {
            assert!(
                Instant::now() < deadline,
                "backup manifest missing on replica {} at {}",
                idx + 1,
                manifest.display()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    // A path whose parent below the backup root is a regular file must also return 400 without halting.
    let (st_snap, resp_snap) = cluster.coord_admin("POST", "/api/v1/admin/backup", r#"{"out":"snap-01"}"#);
    assert_eq!(st_snap, 200, "expected 200 for snap-01 backup, got {st_snap}: {resp_snap}");
    let snap_deadline = Instant::now() + Duration::from_secs(15);
    for idx in 0..3 {
        let manifest = cluster
            .replica_data_dir(idx)
            .join("backups")
            .join("snap-01")
            .join("BACKUP_MANIFEST.json");
        while !manifest.is_file() {
            assert!(
                Instant::now() < snap_deadline,
                "snap-01 manifest missing on replica {} at {}",
                idx + 1,
                manifest.display()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    let (st_file_parent, resp_file_parent) = cluster.coord_admin(
        "POST",
        "/api/v1/admin/backup",
        r#"{"out":"snap-01/BACKUP_MANIFEST.json/x"}"#,
    );
    assert_eq!(
        st_file_parent, 400,
        "expected 400 for backup path below regular file, got {st_file_parent}: {resp_file_parent}"
    );
    assert!(
        resp_file_parent.contains("the parent of this path is not a directory"),
        "expected non-directory parent error in body, got: {resp_file_parent}"
    );
    assert!(
        !resp_file_parent.to_ascii_lowercase().contains("i/o error:"),
        "response must not surface an I/O error prefix: {resp_file_parent}"
    );
    cluster.assert_all_readyz_now();
    cluster.ingest_span_and_verify_all_three("after_file_parent_backup", 3);

    cluster.restart_all_three();
    cluster.assert_all_readyz_now();
    cluster.ingest_span_and_verify_all_three("after_restart_backup", 4);
}

#[test]
fn iceberg_export_overlong_name_returns_400_without_halting_and_255_char_works() {
    let mut cluster = ThreeNodeCluster::spawn("mr_iceberg_export_long_name");

    let overlong = "a".repeat(300);
    let bad_body = format!(
        r#"{{"path":"{overlong}","table_name":"t_long","query":"SELECT * FROM spans"}}"#
    );
    let (st, resp) = cluster.coord_admin("POST", "/api/v1/iceberg/export", &bad_body);
    assert_eq!(st, 400, "expected 400 for 300-char iceberg export path, got {st}: {resp}");
    assert!(
        resp.contains("file name is too long"),
        "expected 'file name is too long' in body, got: {resp}"
    );

    cluster.assert_all_readyz_now();
    cluster.ingest_span_and_verify_all_three("after_overlong_iceberg_export", 2);

    // An exact 255-character Iceberg export path still works across all three servers.
    let valid_255 = "a".repeat(255);
    let ok_body = format!(
        r#"{{"path":"{valid_255}","table_name":"t_255","query":"SELECT * FROM spans"}}"#
    );
    let (st_ok, resp_ok) = cluster.coord_admin("POST", "/api/v1/iceberg/export", &ok_body);
    assert_eq!(
        st_ok, 200,
        "expected 200 for 255-char iceberg export path, got {st_ok}: {resp_ok}"
    );
    let parsed = json::parse(&resp_ok).expect("iceberg export json");
    assert_eq!(
        parsed.get("shards_ok").and_then(|v| v.as_u64()),
        Some(1),
        "expected shards_ok=1: {resp_ok}"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    for idx in 0..3 {
        let meta_dir = cluster
            .replica_data_dir(idx)
            .join("exports")
            .join(&valid_255)
            .join("metadata");
        while !meta_dir.is_dir() {
            assert!(
                Instant::now() < deadline,
                "iceberg export metadata dir missing on replica {} at {}",
                idx + 1,
                meta_dir.display()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    cluster.restart_all_three();
    cluster.assert_all_readyz_now();
    cluster.ingest_span_and_verify_all_three("after_restart_iceberg_export", 3);
}

#[test]
fn dlpack_export_overlong_name_returns_400_without_halting_and_255_char_works() {
    let mut cluster = ThreeNodeCluster::spawn("mr_dlpack_export_long_name");
    cluster.ingest_span_with_tenant_and_verify_all_three("dlpack_seed", Some("dlpack_tenant"), 2);

    let overlong = "a".repeat(300);
    let bad_body = format!(
        r#"{{"ring_path":"{overlong}","tenant_id":"dlpack_tenant","rank":0,"world_size":1,"batch_size":1}}"#
    );
    let (st, resp) = cluster.coord_admin("POST", "/api/v1/training/dlpack/export", &bad_body);
    assert_eq!(
        st, 400,
        "expected 400 for 300-char DLPack ring path, got {st}: {resp}"
    );
    assert!(
        resp.contains("file name is too long"),
        "expected 'file name is too long' in body, got: {resp}"
    );
    assert!(
        !resp.to_ascii_lowercase().contains("i/o error:"),
        "response must not surface an I/O error prefix: {resp}"
    );

    cluster.assert_all_readyz_now();
    cluster.ingest_span_with_tenant_and_verify_all_three(
        "after_overlong_dlpack",
        Some("dlpack_tenant"),
        3,
    );

    // An exact 255-character ring name still succeeds across all three servers because the
    // temporary file uses a short fixed prefix rather than embedding the ring name.
    let valid_255 = "a".repeat(255);
    let ok_body = format!(
        r#"{{"ring_path":"{valid_255}","tenant_id":"dlpack_tenant","rank":0,"world_size":1,"batch_size":1}}"#
    );
    let (st_ok, resp_ok) = cluster.coord_admin("POST", "/api/v1/training/dlpack/export", &ok_body);
    assert_eq!(
        st_ok, 200,
        "expected 200 for 255-char DLPack ring path, got {st_ok}: {resp_ok}"
    );
    let parsed = json::parse(&resp_ok).expect("dlpack export json");
    assert_eq!(
        parsed.get("shards_ok").and_then(|v| v.as_u64()),
        Some(1),
        "expected shards_ok=1: {resp_ok}"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    for idx in 0..3 {
        let ring_file = cluster
            .replica_data_dir(idx)
            .join("dlpack")
            .join(&valid_255);
        while !ring_file.is_file() {
            assert!(
                Instant::now() < deadline,
                "dlpack ring file missing on replica {} at {}",
                idx + 1,
                ring_file.display()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    cluster.restart_all_three();
    cluster.assert_all_readyz_now();
    cluster.ingest_span_with_tenant_and_verify_all_three(
        "after_restart_dlpack",
        Some("dlpack_tenant"),
        4,
    );
}
