//! Offline role configuration batch reconciliation checks.
use std::{collections::BTreeMap, fs, path::PathBuf, process::Command};
use trajectdb::{security::RoleOrigin, DbConfig, SpanId, TrajectDb};

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("tdb-cli-{}", SpanId::new_random().to_hex())))
    }
    fn open(&self, reader: bool) -> TrajectDb {
        TrajectDb::open(DbConfig::new(&self.0).with_read_only(reader)).unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Config<'a> = &'a [(Option<&'a str>, u32)];
fn reconcile(db: &TrajectDb, spec: Config<'_>) -> trajectdb::Result<()> {
    let fixtures = spec
        .iter()
        .map(|(name, id)| (name.map(String::from), format!("fixture-label-{id}")))
        .collect::<Vec<_>>();
    db.sync_cli_api_key_roles(&fixtures)
}

#[derive(Debug, PartialEq, Eq)]
struct Metadata {
    origin: RoleOrigin,
    created: u64,
    write: bool,
    admin: bool,
    tables: Vec<String>,
    write_tables: Vec<String>,
    write_exceptions: Vec<String>,
}

fn metadata(db: &TrajectDb) -> BTreeMap<String, Metadata> {
    db.list_roles_with_origin()
        .unwrap()
        .into_iter()
        .map(|(role, origin)| {
            let mut tables = role.definition.allowed_tables.into_iter().collect::<Vec<_>>();
            tables.sort();
            let mut write_tables = role.write_tables.into_iter().collect::<Vec<_>>();
            write_tables.sort();
            let mut write_exceptions = role.write_exceptions.into_iter().collect::<Vec<_>>();
            write_exceptions.sort();
            (
                role.definition.role_name,
                Metadata {
                    origin,
                    created: role.definition.created_ns,
                    write: role.definition.can_write,
                    admin: role.definition.is_superuser,
                    tables,
                    write_tables,
                    write_exceptions,
                },
            )
        })
        .collect()
}

/// Assert each fixture key resolves to the expected role (`None`: the key has no role).
fn assert_key_roles(db: &TrajectDb, keys: &[(u32, Option<&str>)], stage: &str) {
    for (id, role) in keys {
        assert_eq!(
            db.resolve_api_key_role(Some(&format!("fixture-label-{id}")))
                .as_deref(),
            *role,
            "{stage}: key {id}"
        );
    }
}

/// Returns the role metadata the writer committed for `after`.
fn renamed(
    before: Config<'_>,
    after: Config<'_>,
    expected: &[&str],
    keys: &[(u32, Option<&str>)],
) -> BTreeMap<String, Metadata> {
    let dir = Dir::new();
    {
        let db = dir.open(false);
        reconcile(&db, before).unwrap();
        db.flush().unwrap();
    }
    let names = |db: &TrajectDb| metadata(db).into_keys().collect::<Vec<_>>();
    {
        let reader = dir.open(true);
        reconcile(&reader, after).unwrap();
        assert_eq!(names(&reader), expected);
        assert_key_roles(&reader, keys, "reader");
        assert!(metadata(&reader)
            .values()
            .all(|r| !r.write && r.write_tables.is_empty()));
    }
    let committed = {
        let db = dir.open(false);
        let start = db.wal_last_lsn();
        reconcile(&db, after).unwrap();
        assert_eq!(names(&db), expected);
        assert_key_roles(&db, keys, "writer");
        let roles = metadata(&db);
        assert!(roles.values().all(|r| r.origin == RoleOrigin::CliManaged));
        assert_eq!(db.wal_last_lsn(), start + 1, "one configuration commit");
        roles
    };
    let reopened = dir.open(false);
    assert_eq!(metadata(&reopened), committed);
    assert_key_roles(&reopened, keys, "reopened");
    let start = reopened.wal_last_lsn();
    reconcile(&reopened, after).unwrap();
    assert_eq!(metadata(&reopened), committed);
    assert_eq!(reopened.wal_last_lsn(), start);
    committed
}

#[test]
fn normal_rename() {
    renamed(
        &[(Some("admin"), 1), (Some("ingest"), 2)],
        &[(Some("admin"), 1), (Some("otel_writer"), 2)],
        &["admin", "otel_writer"],
        &[(1, Some("admin")), (2, Some("otel_writer"))],
    );
}

#[test]
fn positional_to_named() {
    renamed(
        &[(None, 1), (None, 2)],
        &[(None, 1), (Some("etl"), 2)],
        &["admin", "etl"],
        &[(1, Some("admin")), (2, Some("etl"))],
    );
}

#[test]
fn positional_removal() {
    renamed(
        &[(None, 1), (None, 2)],
        &[(None, 2)],
        &["admin"],
        &[(1, None), (2, Some("admin"))],
    );
}

/// Check 4: swapping the keys of `admin` and `ingest` moves superuser with the key. Key 2 now
/// resolves to `admin` and key 1 to `ingest`, so key 1 has lost superuser.
#[test]
fn admin_ingest_swap() {
    let committed = renamed(
        &[(Some("admin"), 1), (Some("ingest"), 2)],
        &[(Some("admin"), 2), (Some("ingest"), 1)],
        &["admin", "ingest"],
        &[(1, Some("ingest")), (2, Some("admin"))],
    );
    assert!(committed["admin"].admin, "{committed:?}");
    assert!(!committed["ingest"].admin, "{committed:?}");
}

#[test]
fn swap_keeps_explicit_role_grants() {
    let dir = Dir::new();
    let before = [(Some("ingest"), 1), (Some("archive"), 2)];
    let after = [(Some("ingest"), 2), (Some("archive"), 1)];
    {
        let db = dir.open(false);
        reconcile(&db, &before).unwrap();
        db.query("REVOKE ALL ON * FROM ingest").unwrap();
        db.query("GRANT SELECT ON spans TO ingest").unwrap();
        db.query("GRANT WRITE ON scores TO ingest").unwrap();
        db.query("REVOKE WRITE ON spans FROM archive").unwrap();
        db.flush().unwrap();
    }
    for reader in [true, false] {
        let db = dir.open(reader);
        let original = metadata(&db);
        reconcile(&db, &after).unwrap();
        assert_key_roles(
            &db,
            &[(2, Some("ingest")), (1, Some("archive"))],
            if reader { "swap reader" } else { "swap writer" },
        );
        let current = metadata(&db);
        assert_eq!(current["ingest"].tables, ["scores", "spans"]);
        assert!(!current["ingest"].write);
        if reader {
            assert!(current["ingest"].write_tables.is_empty());
        } else {
            assert_eq!(current["ingest"].write_tables, ["scores"]);
        }
        assert_eq!(current["archive"].write, !reader);
        assert_eq!(current["archive"].write_exceptions, ["spans"]);
        for name in ["ingest", "archive"] {
            assert_ne!(original[name].created, current[name].created);
        }
    }
    let db = dir.open(false);
    let current = metadata(&db);
    reconcile(&db, &after).unwrap();
    assert_eq!(current, metadata(&db));
}

#[test]
fn invalid_target_never_partially_replaces_roles() {
    let dir = Dir::new();
    let before = [(Some("source"), 1), (Some("archive"), 2)];
    let saved = {
        let db = dir.open(false);
        reconcile(&db, &before).unwrap();
        db.query("CREATE ROLE independent").unwrap();
        db.flush().unwrap();
        metadata(&db)
    };
    for reader in [false, true] {
        let db = dir.open(reader);
        let initial = metadata(&db);
        let start = db.wal_last_lsn();
        for (bad, expected) in [
            (
                [(Some("prepared"), 5), (Some("second"), 5)],
                "API key is already bound to another role 'prepared'",
            ),
            (
                [(Some("prepared"), 5), (Some("PREPARED"), 6)],
                "duplicate CLI role 'prepared'",
            ),
            (
                [(Some("prepared"), 5), (Some("independent"), 6)],
                "CLI role 'independent' conflicts with a separately managed role",
            ),
        ] {
            let error = reconcile(&db, &bad).expect_err("invalid target");
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(metadata(&db), initial);
            assert_eq!(db.wal_last_lsn(), start);
        }
    }
    assert_eq!(saved, metadata(&dir.open(false)));
}

#[test]
fn sql_role_key_is_refused_and_roles_unchanged() {
    let dir = Dir::new();
    let db = dir.open(false);
    db.query("CREATE ROLE sqlrole API_KEY 'fixture-label-7'")
        .unwrap();
    let initial = metadata(&db);
    let start = db.wal_last_lsn();
    let error = reconcile(&db, &[(Some("etl"), 7)]).expect_err("SQL role key must be refused");
    assert!(
        error
            .to_string()
            .contains("already bound to another role 'sqlrole'"),
        "{error}"
    );
    assert_eq!(metadata(&db), initial);
    assert_eq!(db.wal_last_lsn(), start);
    assert_key_roles(&db, &[(7, Some("sqlrole"))], "after refusal");
}

#[test]
fn sql_role_name_conflict_error_names_origin_and_remedy() {
    let dir = Dir::new();
    let db = dir.open(false);
    db.query("CREATE ROLE independent").unwrap();
    db.flush().unwrap();
    let initial = metadata(&db);
    let start = db.wal_last_lsn();
    let error = reconcile(&db, &[(Some("admin"), 1), (Some("independent"), 2)])
        .expect_err("a keys-file line must never take over a SQL-created role");
    let msg = error.to_string();
    for expected in [
        "CLI role 'independent' conflicts with a separately managed role",
        "created by SQL",
        "no roles were changed",
        "DROP ROLE independent",
    ] {
        assert!(msg.contains(expected), "missing {expected:?}: {msg}");
    }
    assert_eq!(metadata(&db), initial, "roles unchanged");
    assert_eq!(db.wal_last_lsn(), start, "WAL unchanged");
    assert_key_roles(&db, &[(1, None), (2, None)], "after refusal");
}

#[test]
fn removed_role_stays_absent_after_flush() {
    let dir = Dir::new();
    let db = dir.open(false);
    reconcile(&db, &[(Some("keep"), 1), (Some("retire"), 2)]).unwrap();
    reconcile(&db, &[(Some("keep"), 1)]).unwrap();
    assert_eq!(metadata(&db).into_keys().collect::<Vec<_>>(), ["keep"]);
    db.flush().unwrap();
    drop(db);
    assert_eq!(
        metadata(&dir.open(false)).into_keys().collect::<Vec<_>>(),
        ["keep"]
    );
}

fn key_list(spec: Config<'_>) -> Vec<(Option<String>, String)> {
    spec.iter()
        .map(|(name, id)| (name.map(String::from), format!("fixture-label-{id}")))
        .collect()
}

/// A preview reports the binds, drops and warnings a start would apply, and the conflict that
/// would refuse it, without changing anything: no role, WAL record or latch file is written.
#[test]
fn roles_preview_reports_changes_without_applying_them() {
    let dir = Dir::new();
    {
        let db = dir.open(false);
        let preview = db
            .preview_cli_api_key_roles(&key_list(&[(Some("admin"), 1)]))
            .unwrap();
        assert_eq!(preview.binds, ["admin"]);
        assert!(
            !dir.0.join("cli_auth_latched").exists(),
            "a preview never writes the auth latch"
        );
        assert_key_roles(&db, &[(1, None)], "after the first preview");
        reconcile(&db, &[(Some("admin"), 1), (Some("retire"), 2)]).unwrap();
        db.query("CREATE ROLE independent").unwrap();
        db.flush().unwrap();
    }
    let db = dir.open(false);
    let roles = metadata(&db);
    let start = db.wal_last_lsn();

    let preview = db
        .preview_cli_api_key_roles(&key_list(&[(Some("admin"), 1), (Some("etl"), 3)]))
        .unwrap();
    assert_eq!(preview.binds, ["etl"], "{preview:?}");
    assert_eq!(preview.drops, ["retire"], "{preview:?}");
    assert!(preview.warnings.is_empty(), "{preview:?}");
    assert!(preview.privilege_changes.is_empty(), "{preview:?}");

    let error = db
        .preview_cli_api_key_roles(&key_list(&[(Some("admin"), 1), (Some("independent"), 4)]))
        .expect_err("a keys-file role named like a SQL role is a conflict");
    let msg = error.to_string();
    for expected in [
        "CLI role 'independent' conflicts with a separately managed role",
        "created by SQL",
        "DROP ROLE independent",
    ] {
        assert!(msg.contains(expected), "missing {expected:?}: {msg}");
    }

    assert_eq!(metadata(&db), roles, "a preview changes no role");
    assert_eq!(db.wal_last_lsn(), start, "a preview writes no WAL record");
    assert_key_roles(
        &db,
        &[(1, Some("admin")), (2, Some("retire")), (3, None), (4, None)],
        "after the previews",
    );
}

/// Removing the first bare key moves the next bare key's binding to `admin`. The preview reports
/// that promotion as the start would log it, and applies nothing.
#[test]
fn roles_preview_reports_positional_promotion() {
    let dir = Dir::new();
    let db = dir.open(false);
    reconcile(&db, &[(None, 1), (None, 2)]).unwrap();
    let roles = metadata(&db);
    let start = db.wal_last_lsn();
    let preview = db.preview_cli_api_key_roles(&key_list(&[(None, 2)])).unwrap();
    assert_eq!(preview.binds, ["admin"], "{preview:?}");
    assert_eq!(preview.drops, ["user_1"], "{preview:?}");
    assert!(
        preview.warnings.iter().any(|w| {
            w.contains("CLI binding moved from role 'user_1' to role 'admin' (superuser=true)")
        }),
        "{preview:?}"
    );
    assert_eq!(metadata(&db), roles);
    assert_eq!(db.wal_last_lsn(), start);
    assert_key_roles(&db, &[(1, Some("admin")), (2, Some("user_1"))], "after the preview");
}

/// Object-store prefix of [`primary_fixture`].
const PRIMARY_PREFIX: &str = "tra342-roles-check";

/// The data directory of an object-store primary writer (node ID `node-0`, the `DbConfig`
/// default) with the key-file role `admin` (key 1) and the SQL role `independent`, flushed so its
/// eval SSTs are published to a local object store. Returns that object store's directory.
fn primary_fixture(dir: &Dir) -> PathBuf {
    use std::sync::Arc;
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    let store_dir = dir.0.with_extension("store");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let mut cfg = DbConfig::new(&dir.0);
    cfg.cold_store = Some(store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = PRIMARY_PREFIX.to_string();
    let db = TrajectDb::open(cfg).unwrap();
    reconcile(&db, &[(Some("admin"), 1)]).unwrap();
    db.query("CREATE ROLE independent").unwrap();
    db.flush().unwrap();
    store_dir
}

/// The data directory of an object-store primary writer, opened without its object store, never
/// yields "no conflict" for a key list that conflicts with a SQL role: either its roles are still
/// local and the conflict is reported, or its eval SSTs have moved to the object store and the
/// preview refuses because that store is not attached.
#[test]
fn roles_preview_on_object_store_primary_directory_is_never_a_false_clean() {
    let dir = Dir::new();
    let store_dir = primary_fixture(&dir);
    let outcome = TrajectDb::open(DbConfig::new(&dir.0)).and_then(|db| {
        db.preview_cli_api_key_roles(&key_list(&[(Some("admin"), 1), (Some("independent"), 2)]))
    });
    let _ = fs::remove_dir_all(&store_dir);
    let error = outcome.expect_err("a key list that conflicts with a SQL role must never pass");
    let msg = error.to_string();
    assert!(
        msg.contains("conflicts with a separately managed role")
            || msg.contains("object store that is not attached"),
        "the refusal must name the conflict or the detached object store: {msg}"
    );
}

/// A data directory whose `LSM_MANIFEST` lists an eval SST in an object store that this handle
/// has not attached is refused by the preview and by `roles check`: its role catalog is
/// incomplete, so no result could be trusted.
#[test]
fn roles_preview_refuses_eval_ssts_in_a_detached_object_store() {
    let dir = Dir::new();
    drop(dir.open(false));
    let lsm_dir = dir.0.join("eval_lsm");
    fs::create_dir_all(&lsm_dir).unwrap();
    fs::write(
        lsm_dir.join("LSM_MANIFEST"),
        "next_id=2\nremote_sst=1|0|000001.tsst|tra342-detached/eval_lsm/000001.tsst|4096\n",
    )
    .unwrap();

    let db = dir.open(false);
    let error = db
        .preview_cli_api_key_roles(&key_list(&[(Some("admin"), 1)]))
        .expect_err("roles in a detached eval SST cannot be checked");
    assert!(
        error.to_string().contains("object store that is not attached"),
        "{error}"
    );
    drop(db);

    let out = roles_check(&dir, "admin:fixture-label-1\n");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("object store that is not attached"), "{stderr}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("no conflict"), "{out:?}");
}

/// Run `trajectdb roles check` on `dir` with `keys` as the keys file.
fn roles_check(dir: &Dir, keys: &str) -> std::process::Output {
    roles_check_with(dir, keys, &[])
}

/// Run `trajectdb roles check` on `dir` with `keys` as the keys file and `extra` arguments, with
/// none of the settings it reads from the environment.
fn roles_check_with(dir: &Dir, keys: &str, extra: &[&str]) -> std::process::Output {
    let file = dir.0.with_extension("keys");
    fs::write(&file, keys).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    command
        .args(["roles", "check", "--data"])
        .arg(&dir.0)
        .arg("--api-keys-file")
        .arg(&file)
        .args(extra);
    for var in [
        "TRAJECTDB_API_KEYS",
        "TRAJECTDB_API_KEYS_FILE",
        "TRAJECTDB_DATA_DIR",
        "TRAJECTDB_KMS_KEY_FILE",
        "TRAJECTDB_KMS_KEYS",
        "TRAJECTDB_KMS_KEY_HEX",
        "TRAJECTDB_KMS_PROVIDER",
        "TRAJECTDB_KMS_KEY_ID",
        "TRAJECTDB_KMS_LOCAL_SECRET",
        "TRAJECTDB_AUDIT_LOG_PATH",
        "TRAJECTDB_NODE_ID",
        "POD_NAME",
        "HOSTNAME",
        "TRAJECTDB_STATELESS_S3",
        "TRAJECTDB_OBJECT_STORE",
        "TRAJECTDB_OBJECT_STORE_DIR",
        "TRAJECTDB_OBJECT_STORE_PREFIX",
        "TRAJECTDB_OBJECT_STORE_PRIMARY",
        "TRAJECTDB_S3_BUCKET",
        "TRAJECTDB_S3_ENDPOINT",
    ] {
        command.env_remove(var);
    }
    let out = command.output().unwrap();
    let _ = fs::remove_file(&file);
    out
}

/// With the object-store settings `serve` uses, `roles check` mounts the eval SSTs an
/// object-store primary writer keeps in the object store: a conflicting key list exits 1 and names
/// the role and the keys-file line, and a clean key list exits 0.
#[test]
fn roles_check_reads_object_store_primary_roles_with_the_server_store_settings() {
    let dir = Dir::new();
    let store_dir = primary_fixture(&dir);
    let manifest =
        fs::read_to_string(dir.0.join("eval_lsm").join("LSM_MANIFEST")).unwrap_or_default();
    let store = store_dir.to_str().unwrap().to_owned();
    let store_args = [
        "--object-store-dir",
        store.as_str(),
        "--object-store-prefix",
        PRIMARY_PREFIX,
        "--object-store-primary",
        "--node-id",
        "node-0",
    ];
    let conflict = roles_check_with(
        &dir,
        "admin:fixture-label-1\nindependent:fixture-label-2\n",
        &store_args,
    );
    let clean = roles_check_with(&dir, "admin:fixture-label-1\netl:fixture-label-3\n", &store_args);
    let detached = roles_check(&dir, "admin:fixture-label-1\n");
    let _ = fs::remove_dir_all(&store_dir);

    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert_eq!(conflict.status.code(), Some(1), "{conflict:?}");
    for expected in [
        "CLI role 'independent' conflicts with a separately managed role",
        "line 2 of",
    ] {
        assert!(stderr.contains(expected), "missing {expected:?}: {stderr}");
    }
    assert!(!stderr.contains("not attached"), "{stderr}");

    let stdout = String::from_utf8_lossy(&clean.stdout);
    assert!(clean.status.success(), "{clean:?}");
    assert!(stdout.contains("bind etl"), "{stdout}");
    assert!(stdout.contains("no conflict"), "{stdout}");

    if manifest.contains("remote_sst=") {
        // The roles are only in the object store, so without its settings the check refuses.
        assert_eq!(detached.status.code(), Some(1), "{detached:?}");
        assert!(
            String::from_utf8_lossy(&detached.stderr).contains("object store that is not attached"),
            "{detached:?}"
        );
    }
}

/// `roles check` refuses a directory that is not empty and holds no TrajectDB data, such as the
/// parent of a data directory, without creating a database there. An empty directory, or one
/// that holds only the `lost+found` of a new volume, is checked as a fresh start.
#[test]
fn roles_check_refuses_a_directory_without_trajectdb_data() {
    let foreign = Dir::new();
    fs::create_dir_all(foreign.0.join("trajectdb_data")).unwrap();
    fs::write(foreign.0.join("notes.txt"), "not a data directory").unwrap();
    let out = roles_check(&foreign, "admin:fixture-label-1\n");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("holds no TrajectDB data"),
        "{out:?}"
    );
    for created in ["wal", "eval_lsm", ".trajectdb.lock"] {
        assert!(
            !foreign.0.join(created).exists(),
            "roles check must not create {created} in a foreign directory"
        );
    }

    for new_volume in [false, true] {
        let empty = Dir::new();
        fs::create_dir_all(&empty.0).unwrap();
        if new_volume {
            fs::create_dir(empty.0.join("lost+found")).unwrap();
        }
        let out = roles_check(&empty, "admin:fixture-label-1\n");
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("bind admin"), "{stdout}");
        assert!(stdout.contains("no conflict"), "{stdout}");
    }
}

/// `roles check` refuses a `--stateless-s3` node, whose roles are restored from the object store
/// at each start and are not in its data directory.
#[test]
fn roles_check_refuses_stateless_s3() {
    let dir = Dir::new();
    drop(dir.open(false));
    let out = roles_check_with(&dir, "admin:fixture-label-1\n", &["--stateless-s3"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot check a --stateless-s3 node"),
        "{out:?}"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("no conflict"), "{out:?}");
}

/// `roles check` takes the KMS provider settings of `serve`, so it opens a directory whose keys
/// come from a KMS provider and reports its roles.
#[test]
fn roles_check_opens_a_kms_provider_directory() {
    use std::sync::Arc;
    use trajectdb::security::LocalKmsProvider;

    const SECRET: &str = "tra342-roles-check-kms-secret";
    const KEY_ID: &str = "tra342-roles-check-key";
    let dir = Dir::new();
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.kms_provider = Some(Arc::new(LocalKmsProvider::from_secret(SECRET)));
        cfg.kms_key_id = Some(KEY_ID.into());
        let db = TrajectDb::open(cfg).unwrap();
        reconcile(&db, &[(Some("admin"), 1)]).unwrap();
        db.query("CREATE ROLE independent").unwrap();
        db.flush().unwrap();
    }
    let kms_args = [
        "--kms-provider",
        "local",
        "--kms-local-secret",
        SECRET,
        "--kms-key-id",
        KEY_ID,
    ];
    let clean = roles_check_with(&dir, "admin:fixture-label-1\netl:fixture-label-3\n", &kms_args);
    let stdout = String::from_utf8_lossy(&clean.stdout);
    assert!(clean.status.success(), "{clean:?}");
    assert!(stdout.contains("bind etl"), "{stdout}");

    let conflict = roles_check_with(
        &dir,
        "admin:fixture-label-1\nindependent:fixture-label-2\n",
        &kms_args,
    );
    assert_eq!(conflict.status.code(), Some(1), "{conflict:?}");
    assert!(
        String::from_utf8_lossy(&conflict.stderr)
            .contains("CLI role 'independent' conflicts with a separately managed role"),
        "{conflict:?}"
    );
}

/// `roles check --audit-log-path` opens the ledger the server uses, so it creates no second
/// ledger under the data directory.
#[test]
fn roles_check_uses_the_server_audit_log_path() {
    let dir = Dir::new();
    let ledger = dir.0.join("logs").join("events.jsonl");
    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.audit_log_path = Some(ledger.clone());
        let db = TrajectDb::open(cfg).unwrap();
        reconcile(&db, &[(Some("admin"), 1)]).unwrap();
        db.flush().unwrap();
    }
    assert!(!dir.0.join("audit").exists(), "fixture uses its own ledger path");
    let out = roles_check_with(
        &dir,
        "admin:fixture-label-1\n",
        &["--audit-log-path", ledger.to_str().unwrap()],
    );
    assert!(out.status.success(), "{out:?}");
    assert!(
        !dir.0.join("audit").exists(),
        "roles check must not open a second audit ledger under the data directory"
    );
}

/// `trajectdb roles check` exits 0 and lists binds and drops for a clean key list, prints the
/// promotion warning, exits 1 and names the role, its remedy and the keys-file line on a
/// conflict, and leaves the roles of the data directory unchanged.
#[test]
fn roles_check_command_previews_without_changing_roles() {
    let dir = Dir::new();
    let roles = {
        let db = dir.open(false);
        reconcile(&db, &[(None, 1), (None, 2)]).unwrap();
        db.query("CREATE ROLE independent").unwrap();
        db.flush().unwrap();
        metadata(&db)
    };

    let out = roles_check(&dir, "fixture-label-1\nreporting:fixture-label-3\n");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout.contains("bind reporting"), "{stdout}");
    assert!(stdout.contains("drop user_1"), "{stdout}");
    assert!(stdout.contains("no conflict"), "{stdout}");

    let out = roles_check(&dir, "fixture-label-2\n");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(
        stdout.contains(
            "[SECURITY WARNING] CLI binding moved from role 'user_1' to role 'admin' (superuser=true)"
        ),
        "{stdout}"
    );

    let out = roles_check(
        &dir,
        "fixture-label-1\n# reporting dashboards\nindependent:fixture-label-4\n",
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    for expected in [
        "CLI role 'independent' conflicts with a separately managed role",
        "DROP ROLE independent",
        "line 3 of",
    ] {
        assert!(stderr.contains(expected), "missing {expected:?}: {stderr}");
    }

    let db = dir.open(false);
    assert_eq!(metadata(&db), roles, "roles check changes no role");
    assert_key_roles(
        &db,
        &[(1, Some("admin")), (2, Some("user_1")), (3, None), (4, None)],
        "after roles check",
    );
    drop(db);

    // A directory without a key list history: no latch file and no role are written.
    let fresh = Dir::new();
    drop(fresh.open(false));
    let out = roles_check(&fresh, "admin:fixture-label-1\n");
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("bind admin"));
    assert!(
        !fresh.0.join("cli_auth_latched").exists(),
        "roles check never writes the auth latch"
    );
    assert_key_roles(&fresh.open(false), &[(1, None)], "after roles check on a fresh directory");

    // A missing data directory is refused, not created.
    let missing = Dir::new();
    let out = roles_check(&missing, "admin:fixture-label-1\n");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!missing.0.exists(), "roles check must not create a data directory");
}
