//! `Standalone E2E tests (using ONLY APIs present on the pre-fix baseline) proving:
//! - Without a master `KeyRing`, `CREATE ENCRYPTION KEY`, `ROTATE ENCRYPTION KEY`, and
//!   `CREATE TABLE ... ENCRYPTED WITH KEY` fail closed with `PermissionDenied` and leave no
//!   `kms/named_keys.tae2` file behind.
//! - With a master `KeyRing` (positive control), both Case A (WAL-only reopen) and Case B
//!   (flushed `.ctseg` reopen) preserve `'CANARY'` across drop + reopen, and `ROTATE ENCRYPTION KEY`
//!   survives restart too.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use trajectdb::crypto::aead::{CipherSuite, KeyRing, derive_key_from_secret};
use trajectdb::storage::custom_tables::{
    AddColumnPosition, ColumnEncryption, CustomColDef, CustomColType, CustomTableEngine,
    CustomTableSchema,
};
use trajectdb::{DbConfig, DbError, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Exercise the complete restart lifecycle if CREATE succeeds: both WAL-only and flushed paths
// open with a fresh DbConfig and assert either CREATE was rejected naming a master key OR
// reopen + SELECT returns 'CANARY' intact.
fn restart_without_master(flush: bool) {
    let dir = DirGuard::new("tra16_restart");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert!(!db.has_key_ring());
    match db.query("CREATE ENCRYPTION KEY 'pii'") {
        Err(DbError::PermissionDenied(reason)) if reason.to_ascii_lowercase().contains("master") => {
            assert!(!dir.0.join("kms/named_keys.tae2").exists());
            assert!(db.list_named_encryption_keys().unwrap().is_empty());
            drop(db);
            let reopened = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            assert!(!reopened.has_key_ring());
            return;
        }
        Err(err) => panic!("unexpected CREATE error: {err}"),
        Ok(_) => {}
    }
    db.query("CREATE TABLE t (id UInt64, s String ENCRYPTED WITH KEY 'pii') ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t (id, s) VALUES (1, 'CANARY')")
        .unwrap();
    let select = "SELECT s FROM t WHERE id = 1";
    assert_eq!(
        db.query(select).unwrap().rows[0][0].as_str(),
        Some("CANARY")
    );
    if flush {
        db.custom_tables()
            .flush_table("t")
            .expect("flush table before reopen");
    }
    drop(db);
    let reopened = TrajectDb::open(DbConfig::new(&dir.0))
        .unwrap_or_else(|err| panic!("flush={flush}, reopen failed: {err}"));
    let row = reopened
        .query(select)
        .unwrap_or_else(|err| panic!("flush={flush}, read after reopen failed: {err}"));
    assert_eq!(row.rows[0][0].as_str(), Some("CANARY"));
}

#[test]
fn no_master_wal_restart() {
    restart_without_master(false);
}

#[test]
fn no_master_flushed_restart() {
    restart_without_master(true);
}

#[test]
fn no_master_sql_and_rust_rejections() {
    let dir = DirGuard::new("tra16_apis");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    assert!(!db.has_key_ring());
    let reject = |result: Result<(), DbError>| {
        assert!(
            matches!(result, Err(DbError::PermissionDenied(ref m)) if m.to_ascii_lowercase().contains("master")),
            "{result:?}"
        );
    };
    reject(
        db.query("CREATE ENCRYPTION KEY 'pii' FROM SECRET 'synthetic-test-input'")
            .map(drop),
    );
    reject(db.query("ROTATE ENCRYPTION KEY 'pii'").map(drop));
    reject(db.create_named_encryption_key("api", [2; 32]).map(drop));
    reject(
        db.create_named_encryption_key_with_cipher("named", [3; 32], CipherSuite::Aes256Gcm)
            .map(drop),
    );
    reject(db.rotate_named_encryption_key("pii", [4; 32]).map(drop));
    reject(
        db.query(
            "CREATE TABLE t (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE=MergeTree ORDER BY id",
        )
        .map(drop),
    );
    assert!(!dir.0.join("kms/named_keys.tae2").exists());
    assert!(db.list_named_encryption_keys().unwrap().is_empty());
}

#[test]
fn test_case_a_wal_reopen_with_master() {
    // Positive control (with master key): Case A (WAL-only, no flush) survives drop + reopen!
    let d_master = DirGuard::new("tra16_case_a_master");
    let master = derive_key_from_secret("tra16-case-a-master-secret");
    {
        let mut cfg = DbConfig::new(&d_master.0);
        cfg.key_ring = Some(KeyRing::new(1, master));
        let db = TrajectDb::open(cfg).expect("open with master");
        db.query("CREATE ENCRYPTION KEY 'pii'").expect("create pii");
        db.query(
            "CREATE TABLE t (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE=MergeTree ORDER BY id",
        )
        .expect("create t");
        db.query("INSERT INTO t VALUES (1, 'CANARY')")
            .expect("insert");
        assert!(
            d_master.0.join("kms").join("named_keys.tae2").exists(),
            "kms/named_keys.tae2 MUST be sealed on disk when master key is configured"
        );
    }
    {
        let mut cfg = DbConfig::new(&d_master.0);
        cfg.key_ring = Some(KeyRing::new(1, master));
        let db = TrajectDb::open(cfg).expect("reopen Case A with master");
        let r = db
            .query("SELECT s FROM t WHERE id = 1")
            .expect("select after Case A reopen");
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][0].as_str(), Some("CANARY"));
    }
}

#[test]
fn test_case_b_flushed_ctseg_reopen_with_master() {
    // Positive control (with master key): Case B (INSERT -> flush_table -> ROTATE -> INSERT -> flush -> drop -> reopen -> SELECT)
    let d_master = DirGuard::new("tra16_case_b_master");
    let master = derive_key_from_secret("tra16-case-b-master-secret");
    {
        let mut cfg = DbConfig::new(&d_master.0);
        cfg.key_ring = Some(KeyRing::new(1, master));
        let db = TrajectDb::open(cfg).expect("open with master");
        db.query("CREATE ENCRYPTION KEY 'pii'").expect("create pii");
        db.query(
            "CREATE TABLE t (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE=MergeTree ORDER BY id",
        )
        .expect("create t");
        db.query("INSERT INTO t VALUES (1, 'CANARY_V1')")
            .expect("insert v1");
        db.custom_tables().flush_table("t").expect("flush v1");
        db.query("ROTATE ENCRYPTION KEY 'pii'").expect("rotate pii");
        db.query("INSERT INTO t VALUES (2, 'CANARY_V2')")
            .expect("insert v2");
        db.custom_tables().flush_table("t").expect("flush v2");
    }
    {
        let mut cfg = DbConfig::new(&d_master.0);
        cfg.key_ring = Some(KeyRing::new(1, master));
        let db = TrajectDb::open(cfg).expect("reopen Case B with master");
        let r = db
            .query("SELECT id, s FROM t ORDER BY id")
            .expect("select after Case B reopen");
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[0][1].as_str(), Some("CANARY_V1"));
        assert_eq!(r.rows[1][1].as_str(), Some("CANARY_V2"));
    }
}

#[test]
fn test_vault_only_keyring_rejected_for_sql_ddl() {
    let d = DirGuard::new("tra16_vault_only_sql_ddl");
    let vault = KeyRing::new_named_vault_only();
    vault
        .register_named_key("pii", derive_key_from_secret("ephemeral-pii-key"))
        .expect("register in-memory named key");
    let mut cfg = DbConfig::new(&d.0);
    cfg.key_ring = Some(vault);
    let db = TrajectDb::open(cfg).expect("open with vault-only ring");
    assert!(!db.has_key_ring());

    let create_res = db.query(
        "CREATE TABLE t_sql (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE=MergeTree ORDER BY id",
    );
    assert!(
        matches!(create_res, Err(DbError::PermissionDenied(ref m)) if m.contains("SQL CREATE TABLE") && m.contains("master")),
        "SQL CREATE TABLE ENCRYPTED WITH KEY without master key MUST fail closed even on vault-only KeyRing, got: {create_res:?}"
    );

    db.query("CREATE TABLE t_plain (id Int64) ENGINE=MergeTree ORDER BY id")
        .expect("create plain table");
    let alter_res = db.query("ALTER TABLE t_plain ADD COLUMN s String ENCRYPTED WITH KEY 'pii'");
    assert!(
        matches!(alter_res, Err(DbError::PermissionDenied(ref m)) if m.contains("SQL ALTER TABLE") && m.contains("master")),
        "SQL ALTER TABLE ADD COLUMN ENCRYPTED WITH KEY without master key MUST fail closed, got: {alter_res:?}"
    );

    // Rust API (`db.custom_tables().create_table` / `add_column`) MUST also fail closed on
    // vault-only KeyRing so NamedKey columns never silently skip durable sealing!
    let rust_schema = CustomTableSchema::new(
        "t_rust",
        vec![
            CustomColDef::new("id", CustomColType::Int64),
            CustomColDef::new("s", CustomColType::String)
                .with_encryption(ColumnEncryption::NamedKey("pii".into())),
        ],
        CustomTableEngine::MergeTree,
        vec!["id".into()],
    );
    let rust_create_res = db.custom_tables().create_table(rust_schema, false);
    assert!(
        matches!(rust_create_res, Err(DbError::PermissionDenied(ref m)) if m.to_ascii_lowercase().contains("master")),
        "Rust API create_table with NamedKey on vault-only KeyRing MUST fail closed, got: {rust_create_res:?}"
    );

    let rust_add_res = db.custom_tables().add_column(
        "t_plain",
        CustomColDef::new("s_rust", CustomColType::String)
            .with_encryption(ColumnEncryption::NamedKey("pii".into())),
        AddColumnPosition::Last,
        false,
        None,
        true,
        None,
    );
    assert!(
        matches!(rust_add_res, Err(DbError::PermissionDenied(ref m)) if m.to_ascii_lowercase().contains("master")),
        "Rust API add_column with NamedKey on vault-only KeyRing MUST fail closed, got: {rust_add_res:?}"
    );
}

#[test]
fn test_save_failure_rolls_back_in_memory_named_key() {
    let d = DirGuard::new("tra16_rollback");
    let master = derive_key_from_secret("tra16-rollback-master-secret");

    let mut cfg = DbConfig::new(&d.0);
    cfg.key_ring = Some(KeyRing::new(1, master));
    let db = TrajectDb::open(cfg).expect("open with master key");
    assert!(db.has_key_ring());

    // Create `kms/named_keys.tae2` as a non-empty directory so atomic rename persistence fails!
    let blocker_dir = d.0.join("kms").join("named_keys.tae2").join("blocker");
    fs::create_dir_all(&blocker_dir).expect("create blocker dir");
    fs::write(blocker_dir.join("keep"), b"x").expect("populate blocker dir");

    let create_key_res = db.query("CREATE ENCRYPTION KEY 'pii'");
    assert!(
        create_key_res.is_err(),
        "CREATE ENCRYPTION KEY MUST fail when kms/named_keys.tae2 cannot be written"
    );

    // Rollback invariant: `'pii'` MUST NOT remain live in memory after persistence failure!
    let keys = db.list_named_encryption_keys().expect("list keys");
    assert!(
        !keys.iter().any(|k| k.name == "pii"),
        "failed CREATE ENCRYPTION KEY must roll back in-memory registration, got: {keys:?}"
    );

    let create_tbl_res = db.query(
        "CREATE TABLE t_fail (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE=MergeTree ORDER BY id",
    );
    assert!(
        matches!(create_tbl_res, Err(DbError::PermissionDenied(ref m)) if m.contains("pii") && (m.contains("not found") || m.contains("shredded"))),
        "subsequent CREATE TABLE ... WITH KEY 'pii' MUST fail after rollback, got: {create_tbl_res:?}"
    );

    // Positive control: remove blocker dir, create key cleanly, then block rotation and verify
    // failed rotation also rolls back active_kid!
    fs::remove_dir_all(d.0.join("kms").join("named_keys.tae2")).expect("remove blocker");
    db.query("CREATE ENCRYPTION KEY 'pii'")
        .expect("create pii after removing blocker");
    let keys_ok = db.list_named_encryption_keys().expect("list keys ok");
    let pii_v1 = keys_ok.iter().find(|k| k.name == "pii").expect("pii present");
    assert_eq!(pii_v1.active_kid, 1);

    let vault = d.0.join("kms").join("named_keys.tae2");
    let saved = d.0.join("kms").join("committed.tae2");
    fs::rename(&vault, &saved).expect("preserve committed vault");
    fs::create_dir_all(&blocker_dir).expect("recreate blocker dir");
    fs::write(blocker_dir.join("keep"), b"x").expect("populate blocker dir");
    let rot_err = db.query("ROTATE ENCRYPTION KEY 'pii'");
    assert!(
        rot_err.is_err(),
        "ROTATE ENCRYPTION KEY must fail when vault file is blocked by non-empty directory"
    );
    let keys_after_rot_err = db
        .list_named_encryption_keys()
        .expect("list keys after rot err");
    let pii_after = keys_after_rot_err
        .iter()
        .find(|k| k.name == "pii")
        .expect("pii still present at v1");
    assert_eq!(
        pii_after.active_kid, 1,
        "failed ROTATE ENCRYPTION KEY must roll back active_kid to 1"
    );
    fs::remove_dir_all(&vault).expect("remove blocker dir");
    fs::rename(&saved, &vault).expect("restore committed vault");
    db.query(
        "CREATE TABLE still_v1 (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE=MergeTree ORDER BY id",
    )
    .expect("create still_v1");
    db.query("INSERT INTO still_v1 VALUES (1, 'committed')")
        .expect("insert still_v1");
    drop(db);
    let mut cfg = DbConfig::new(&d.0);
    cfg.key_ring = Some(KeyRing::new(1, master));
    let reopened = TrajectDb::open(cfg).expect("reopen after failed rotate");
    let row = reopened
        .query("SELECT s FROM still_v1 WHERE id=1")
        .expect("select still_v1");
    assert_eq!(row.rows[0][0].as_str(), Some("committed"));
}

#[test]
fn stateless_scratch_cannot_acknowledge_named_ddl() {
    use std::sync::Arc;
    use trajectdb::storage::{
        object_store::InMemoryObjectStore, stateless_ingest::StatelessS3Config,
    };

    let dir = DirGuard::new("tra16_scratch");
    let mut cfg = DbConfig::new(&dir.0).with_stateless_s3(
        Arc::new(InMemoryObjectStore::default()),
        StatelessS3Config::new("local", dir.0.join("cache")),
    );
    cfg.key_ring = Some(KeyRing::new(1, [15; 32]));
    let db = TrajectDb::open(cfg).unwrap();
    assert!(db.has_key_ring());
    for sql in ["CREATE ENCRYPTION KEY 'pii'", "ROTATE ENCRYPTION KEY 'pii'"] {
        let res = db.query(sql);
        assert!(
            matches!(res, Err(DbError::PermissionDenied(ref m)) if m.contains("durable named-key vault")),
            "{res:?}"
        );
    }
    assert!(db.list_named_encryption_keys().unwrap().is_empty());
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http_sql(port: u16, sql: &str) -> (u16, String) {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let escaped = sql.replace('\\', "\\\\").replace('"', "\\\"");
    let body = format!(r#"{{"query":"{escaped}"}}"#);
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let txt = String::from_utf8_lossy(&raw).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = txt
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

fn wait_http_ready(port: u16, child: &mut ChildGuard) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Some(ref mut c) = child.0
            && let Ok(Some(st)) = c.try_wait()
        {
            panic!("trajectdb serve exited early ({st})");
        }
        if TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("timed out waiting for HTTP listener on {port}");
}

#[test]
fn shipped_serve_named_vault_no_master_and_durable_restart() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. No master key: named-key DDL fails closed with HTTP 403 naming "master" and clean reopen.
    {
        let root = DirGuard::new("tra16_cli_nomaster");
        let port = free_port();
        let mut child = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    root.0.to_str().unwrap(),
                    "--bind",
                    &format!("127.0.0.1:{port}"),
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn serve no-master"),
        ));
        wait_http_ready(port, &mut child);
        for ddl in [
            "CREATE ENCRYPTION KEY 'pii'",
            "ROTATE ENCRYPTION KEY 'pii'",
            "CREATE TABLE demo (id UInt64, s String ENCRYPTED WITH KEY 'pii') ENGINE=MergeTree ORDER BY id",
        ] {
            let (st, body) = http_sql(port, ddl);
            assert_eq!(st, 403, "expected 403 for {ddl}: {body}");
            assert!(
                body.to_ascii_lowercase().contains("master"),
                "expected master-key reason for {ddl}: {body}"
            );
        }
        child.stop();
        assert!(!root.0.join("kms/named_keys.tae2").exists());

        let port2 = free_port();
        let mut child2 = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    root.0.to_str().unwrap(),
                    "--bind",
                    &format!("127.0.0.1:{port2}"),
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("reopen serve no-master"),
        ));
        wait_http_ready(port2, &mut child2);
        let (st, body) = http_sql(port2, "SELECT 1");
        assert_eq!(st, 200, "reopen SELECT 1 failed: {body}");
        child2.stop();
    }

    // 2. With --kms-key-file: CREATE/INSERT/ROTATE/INSERT persist sealed kms/named_keys.tae2 and survive restart.
    {
        let root = DirGuard::new("tra16_cli_durable");
        let db_dir = root.0.join("db");
        fs::create_dir_all(&db_dir).unwrap();
        let master_file = root.0.join("synthetic-master.hex");
        fs::write(&master_file, "17".repeat(32)).unwrap();

        let port = free_port();
        let mut child = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    db_dir.to_str().unwrap(),
                    "--bind",
                    &format!("127.0.0.1:{port}"),
                    "--kms-key-file",
                    master_file.to_str().unwrap(),
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn serve durable"),
        ));
        wait_http_ready(port, &mut child);
        for ddl in [
            "CREATE ENCRYPTION KEY 'pii'",
            "CREATE TABLE demo (id UInt64, s String ENCRYPTED WITH KEY 'pii') ENGINE=MergeTree ORDER BY id",
            "INSERT INTO demo VALUES (1, 'before')",
            "ROTATE ENCRYPTION KEY 'pii'",
            "INSERT INTO demo VALUES (2, 'after')",
        ] {
            let (st, body) = http_sql(port, ddl);
            assert_eq!(st, 200, "durable step `{ddl}` failed ({st}): {body}");
        }
        child.stop();

        let sealed = fs::read(db_dir.join("kms/named_keys.tae2")).expect("read sealed named vault");
        assert!(
            sealed.starts_with(b"TAE2") || sealed.starts_with(b"TAE3"),
            "kms/named_keys.tae2 must start with TAE2/TAE3 magic"
        );

        let port2 = free_port();
        let mut child2 = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    db_dir.to_str().unwrap(),
                    "--bind",
                    &format!("127.0.0.1:{port2}"),
                    "--kms-key-file",
                    master_file.to_str().unwrap(),
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("reopen serve durable"),
        ));
        wait_http_ready(port2, &mut child2);
        let (st, body) = http_sql(port2, "SELECT s FROM demo ORDER BY id");
        assert_eq!(st, 200, "reopen SELECT failed ({st}): {body}");
        assert!(body.contains("before") && body.contains("after"), "unexpected rows: {body}");
        child2.stop();
    }
}
