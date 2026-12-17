//! Offline role configuration batch reconciliation checks (TRA-342).
use std::{collections::BTreeMap, fs, path::PathBuf};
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

fn renamed(
    before: Config<'_>,
    after: Config<'_>,
    expected: &[&str],
    keys: &[(u32, Option<&str>)],
) {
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
}

#[test]
fn tra342_normal_rename() {
    renamed(
        &[(Some("admin"), 1), (Some("ingest"), 2)],
        &[(Some("admin"), 1), (Some("otel_writer"), 2)],
        &["admin", "otel_writer"],
        &[(1, Some("admin")), (2, Some("otel_writer"))],
    );
}

#[test]
fn tra342_positional_to_named() {
    renamed(
        &[(None, 1), (None, 2)],
        &[(None, 1), (Some("etl"), 2)],
        &["admin", "etl"],
        &[(1, Some("admin")), (2, Some("etl"))],
    );
}

#[test]
fn tra342_positional_removal() {
    renamed(
        &[(None, 1), (None, 2)],
        &[(None, 2)],
        &["admin"],
        &[(1, None), (2, Some("admin"))],
    );
}

#[test]
fn tra342_swap_keeps_explicit_role_grants() {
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
fn tra342_invalid_target_never_partially_replaces_roles() {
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
fn tra342_sql_role_key_is_refused_and_roles_unchanged() {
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
fn tra342_removed_role_stays_absent_after_flush() {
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
