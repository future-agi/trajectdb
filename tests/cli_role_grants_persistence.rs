//! Role metadata and restart-persistence checks for CLI-managed role grants.
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
};
use trajectdb::{
    security::RoleOrigin,
    server::{http::HttpRequest, routes::handle_request},
    DbConfig, SpanId, TrajectDb,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("tra340-{}", SpanId::new_random().to_hex())))
    }

    fn open(&self) -> TrajectDb {
        TrajectDb::open(DbConfig::new(&self.0)).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sync(db: &TrajectDb) {
    let bindings = [None, Some("etl"), None, Some("ro_etl")]
        .into_iter()
        .enumerate()
        .map(|(i, name)| (name.map(str::to_owned), format!("disposable-fixture-{i}")))
        .collect::<Vec<_>>();
    db.sync_cli_api_key_roles(&bindings).unwrap();
}

fn check(db: &TrajectDb, name: &str, write: bool, tables: &[&str]) {
    let (role, origin) = db
        .list_roles_with_origin()
        .unwrap()
        .into_iter()
        .find(|(role, _)| role.role_name == name)
        .unwrap();
    assert_eq!(origin, RoleOrigin::CliManaged);
    let expected: HashSet<_> = tables.iter().map(|t| t.to_string()).collect();
    assert_eq!(role.allowed_tables, expected, "{name} table grants");
    assert_eq!(role.has_global_write(), write, "{name} write grant");
    if !db.is_read_only() {
        let rows = db.query("SHOW ROLES").unwrap().rows;
        let row = rows.iter().find(|r| r[0].as_str() == Some(name)).unwrap();
        let show_global_write = row[2].as_bool() == Some(true)
            || row[4]
                .as_str()
                .is_some_and(|w| w.split(',').any(|t| t == "*"));
        assert_eq!(show_global_write, write, "{name} SHOW ROLES write");
        assert_eq!(row[3].as_str(), Some(tables.join(",").as_str()));
    }
}

fn post_span_status(db: &TrajectDb, api_key: &str) -> u16 {
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/spans".into(),
        query: String::new(),
        headers: HashMap::from([("x-api-key".into(), api_key.into())]),
        body: br#"{"trace_id":"0102030405060708090a0b0c0d0e0f10","span_id":"0102030405060708","name":"probe","start_ns":1,"end_ns":2}"#.to_vec(),
    };
    handle_request(db, &req).status
}

fn exercise(name: &str, revoke: &str, api_key: &str) {
    let root = Fixture::new();
    {
        let db = root.open();
        sync(&db);
        db.query("CREATE TABLE notes (id Int64) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        check(&db, "etl", true, &["*"]);
        check(&db, "user_1", true, &["*"]);
        check(&db, "ro_etl", false, &["*"]);
        db.query(&format!("REVOKE {revoke} ON * FROM {name}"))
            .unwrap();
        if revoke == "ALL" {
            check(&db, name, false, &[]);
            db.query(&format!("GRANT SELECT ON * TO {name}")).unwrap();
        }
        check(&db, name, false, &["*"]);
    }
    for restart in 1..=2 {
        let db = root.open();
        check(&db, name, false, &["*"]);
        sync(&db);
        check(&db, name, false, &["*"]);
        assert!(
            db.query_as_role("INSERT INTO notes (id) VALUES (1)", Some(name))
                .is_err(),
            "restart {restart}: revoked {name} must not INSERT"
        );
        assert_eq!(
            post_span_status(&db, api_key),
            403,
            "restart {restart}: revoked {name} must get 403 on POST /api/v1/spans"
        );
        check(
            &db,
            if name == "etl" { "user_1" } else { "etl" },
            true,
            &["*"],
        );
        if restart == 1 {
            db.flush().unwrap();
        }
    }
}

#[test]
fn named_revoke_all() {
    exercise("etl", "ALL", "disposable-fixture-1");
}

#[test]
fn named_revoke_write() {
    exercise("etl", "WRITE", "disposable-fixture-1");
}

#[test]
fn unnamed_revoke_all() {
    exercise("user_1", "ALL", "disposable-fixture-2");
}

#[test]
fn explicit_write_grant_overrides_readonly_name() {
    let root = Fixture::new();
    {
        let db = root.open();
        sync(&db);
        check(&db, "ro_etl", false, &["*"]);
        db.query("GRANT WRITE ON * TO ro_etl").unwrap();
        check(&db, "ro_etl", true, &["*"]);
        db.flush().unwrap();
    }
    let db = root.open();
    sync(&db);
    check(&db, "ro_etl", true, &["*"]);
    assert_eq!(post_span_status(&db, "disposable-fixture-3"), 201);
}

#[test]
fn narrow_and_empty_table_grants_survive_reopen() {
    let root = Fixture::new();
    {
        let db = root.open();
        sync(&db);
        db.query("CREATE TABLE notes (id Int64) ENGINE=MergeTree ORDER BY id")
            .unwrap();
        db.query("CREATE ROLE independent").unwrap();
        db.query("GRANT SELECT ON notes TO independent").unwrap();
        db.query("REVOKE SELECT ON * FROM etl").unwrap();
        db.query("GRANT SELECT ON notes TO etl").unwrap();
        db.query("REVOKE SELECT ON * FROM user_1").unwrap();
        db.flush().unwrap();
    }
    let db = root.open();
    sync(&db);
    check(&db, "etl", true, &["notes"]);
    check(&db, "user_1", true, &[]);
    let (other, origin) = db
        .list_roles_with_origin()
        .unwrap()
        .into_iter()
        .find(|(role, _)| role.role_name == "independent")
        .unwrap();
    assert_eq!(origin, RoleOrigin::SqlManaged);
    assert_eq!(other.allowed_tables, HashSet::from(["notes".to_owned()]));
}

#[test]
fn read_only_overlay_leaves_persisted_grants_intact() {
    let root = Fixture::new();
    {
        let db = root.open();
        sync(&db);
        db.flush().unwrap();
    }
    {
        let db = TrajectDb::open(DbConfig::new(&root.0).with_read_only(true)).unwrap();
        sync(&db);
        check(&db, "etl", false, &["*"]);
        check(&db, "user_1", false, &["*"]);
    }
    let db = root.open();
    check(&db, "etl", true, &["*"]);
    check(&db, "user_1", true, &["*"]);
}

#[test]
fn administrative_flag_changes_are_reported_once() {
    use trajectdb::security::RoleDef;

    let root = Fixture::new();
    {
        let db = root.open();
        db.create_role_cli_managed_or_replace(RoleDef {
            role_name: "etl".into(),
            is_superuser: false,
            can_admin: true,
            can_write: false,
            allowed_tables: HashSet::from(["notes".into()]),
            api_key: None,
            created_ns: 1,
        })
        .unwrap();
        db.flush().unwrap();
    }
    let db = root.open();
    sync(&db);
    check(&db, "etl", false, &["notes"]);
    sync(&db);
    let events = fs::read_to_string(root.0.join("audit/siem_audit.jsonl")).unwrap();
    let changes: Vec<_> = events
        .lines()
        .filter(|line| line.contains("rbac.cli_privileges_changed"))
        .collect();
    assert_eq!(changes.len(), 1);
    assert!(changes[0].contains("role=etl"));
    assert!(changes[0].contains("can_admin=true -> false"));
    assert!(!changes[0].contains("disposable-fixture"));
}
