//! `ReplacingMergeTree` implicit version and delete column resolution:
//! - Without engine arguments, only declared `_version` / `_peerdb_version` (version) and
//!   declared `_peerdb_is_deleted` (delete) are recognized implicitly; plain user `version` /
//!   `is_deleted` columns and undeclared JSON keys are ignored so write order decides.
//! - Explicit `ReplacingMergeTree(ver[, is_deleted])` keeps full explicit control semantics.
//! - `SHOW CREATE TABLE` / `system.tables` report the effective version (and delete) column.
//! - Multi-Raft apply levels 1 and 2 preserve earlier implicit behavior during rolling upgrades,
//!   while direct queries, standalone migrations, and apply level 3 use the safe declared-only rules.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::cluster::apply_level::{ApplyLevelScope, LEVEL_REPLACING_IMPLICIT_VERSION};
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::storage::custom_tables::CustomRow;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_rmt_implicit_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn replacing_without_version_arg_ignores_plain_version_semver_and_numeric_rollback() {
    let dir = temp_dir("semver_rollback");
    let _guard = DirGuard(dir.clone());

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE agents (agent_id String, version String, config String) \
             ENGINE = ReplacingMergeTree ORDER BY agent_id",
        )
        .unwrap();
        db.query("INSERT INTO agents VALUES ('a1', '1.9.0', 'old')")
            .unwrap();
        db.custom_tables().flush_table("agents").unwrap();
        db.query("INSERT INTO agents VALUES ('a1', '1.10.0', 'new')")
            .unwrap();

        let expected = vec![vec![
            JsonValue::String("a1".into()),
            JsonValue::String("1.10.0".into()),
            JsonValue::String("new".into()),
        ]];
        assert_eq!(
            db.query("SELECT agent_id, version, config FROM agents")
                .unwrap()
                .rows,
            expected,
            "SELECT must return the newest row rather than comparing plain version lexicographically"
        );
        assert_eq!(
            db.query("SELECT agent_id, version, config FROM agents FINAL")
                .unwrap()
                .rows,
            expected,
            "SELECT FINAL must return the newest row"
        );
        assert_eq!(
            db.query("SELECT agent_id, config FROM agents FINAL")
                .unwrap()
                .rows,
            vec![vec![
                JsonValue::String("a1".into()),
                JsonValue::String("new".into()),
            ]],
            "projected SELECT omitting plain version column must still return newest row"
        );

        let ddl = db.query("SHOW CREATE TABLE agents").unwrap().rows[0][0]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            ddl.contains("ENGINE = ReplacingMergeTree()"),
            "SHOW CREATE TABLE must not report plain version as engine version: {ddl}"
        );

        db.query("OPTIMIZE TABLE agents FINAL").unwrap();
        assert_eq!(
            db.query("SELECT agent_id, version, config FROM agents")
                .unwrap()
                .rows,
            expected,
            "OPTIMIZE TABLE FINAL must preserve the newest row"
        );
        let raw = db.custom_tables().scan_rows("agents", false).unwrap();
        assert_eq!(raw.len(), 1);
        assert_eq!(
            raw[0].get("version"),
            Some(&JsonValue::String("1.10.0".into()))
        );
        assert_eq!(raw[0].get("config"), Some(&JsonValue::String("new".into())));

        // Numeric version rollback: 5 -> 3 must keep 3 by write order.
        db.query(
            "CREATE TABLE releases (id Int64, version Int64, payload String) \
             ENGINE = ReplacingMergeTree ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO releases VALUES (1, 5, 'v5')")
            .unwrap();
        db.query("INSERT INTO releases VALUES (1, 3, 'v3-rollback')")
            .unwrap();
        let expected_rel = vec![vec![
            JsonValue::Int(1),
            JsonValue::Int(3),
            JsonValue::String("v3-rollback".into()),
        ]];
        assert_eq!(
            db.query("SELECT id, version, payload FROM releases FINAL")
                .unwrap()
                .rows,
            expected_rel
        );
        db.query("OPTIMIZE TABLE releases FINAL").unwrap();
        assert_eq!(
            db.query("SELECT id, version, payload FROM releases")
                .unwrap()
                .rows,
            expected_rel
        );
    }

    // Reopen from disk and confirm persistence.
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    assert_eq!(
        db.query("SELECT agent_id, version, config FROM agents FINAL")
            .unwrap()
            .rows,
        vec![vec![
            JsonValue::String("a1".into()),
            JsonValue::String("1.10.0".into()),
            JsonValue::String("new".into()),
        ]]
    );
    assert_eq!(
        db.query("SELECT id, version, payload FROM releases FINAL")
            .unwrap()
            .rows,
        vec![vec![
            JsonValue::Int(1),
            JsonValue::Int(3),
            JsonValue::String("v3-rollback".into()),
        ]]
    );
}

#[test]
fn replacing_without_delete_arg_ignores_plain_is_deleted_and_refuses_cleanup() {
    let dir = temp_dir("plain_is_deleted");
    let _guard = DirGuard(dir.clone());
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE items0 (id Int64, is_deleted UInt8, label String) \
         ENGINE = ReplacingMergeTree ORDER BY id \
         SETTINGS allow_experimental_replacing_merge_with_cleanup = 1",
    )
    .unwrap();
    db.query("INSERT INTO items0 VALUES (1, 1, 'flag-set')")
        .unwrap();
    assert_eq!(
        db.query("SELECT id, is_deleted, label FROM items0 FINAL")
            .unwrap()
            .rows,
        vec![vec![
            JsonValue::Int(1),
            JsonValue::Int(1),
            JsonValue::String("flag-set".into()),
        ]]
    );
    db.query("OPTIMIZE TABLE items0 FINAL").unwrap();
    assert_eq!(
        db.query("SELECT id, is_deleted, label FROM items0")
            .unwrap()
            .rows
            .len(),
        1
    );
    let err0 = db
        .query("OPTIMIZE TABLE items0 FINAL CLEANUP")
        .unwrap_err()
        .to_string();
    assert!(
        err0.contains("only for ReplacingMergeTree"),
        "FINAL CLEANUP must be refused without an active delete column: {err0}"
    );
    let ddl0 = db.query("SHOW CREATE TABLE items0").unwrap().rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(ddl0.contains("ENGINE = ReplacingMergeTree()"), "{ddl0}");

    // Single-argument ReplacingMergeTree(ver) with a plain `is_deleted` user column also ignores
    // `is_deleted` unless passed as the second engine argument.
    db.query(
        "CREATE TABLE items1 (id Int64, ver UInt64, is_deleted UInt8, label String) \
         ENGINE = ReplacingMergeTree(ver) ORDER BY id \
         SETTINGS allow_experimental_replacing_merge_with_cleanup = 1",
    )
    .unwrap();
    db.query("INSERT INTO items1 VALUES (1, 10, 1, 'flagged')")
        .unwrap();
    assert_eq!(
        db.query("SELECT id, ver, is_deleted, label FROM items1 FINAL")
            .unwrap()
            .rows,
        vec![vec![
            JsonValue::Int(1),
            JsonValue::Int(10),
            JsonValue::Int(1),
            JsonValue::String("flagged".into()),
        ]]
    );
    db.query("OPTIMIZE TABLE items1 FINAL").unwrap();
    assert_eq!(
        db.query("SELECT id FROM items1").unwrap().rows,
        vec![vec![JsonValue::Int(1)]]
    );
    let err1 = db
        .query("OPTIMIZE TABLE items1 FINAL CLEANUP")
        .unwrap_err()
        .to_string();
    assert!(
        err1.contains("only for ReplacingMergeTree"),
        "FINAL CLEANUP must be refused on ReplacingMergeTree(ver) with plain is_deleted: {err1}"
    );
    let ddl1 = db.query("SHOW CREATE TABLE items1").unwrap().rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(ddl1.contains("ENGINE = ReplacingMergeTree(ver)"), "{ddl1}");
}

#[test]
fn replacing_without_args_ignores_undeclared_json_keys() {
    let dir = temp_dir("undeclared_json");
    let _guard = DirGuard(dir.clone());
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE flex (id String, payload String) \
         ENGINE = ReplacingMergeTree ORDER BY id \
         SETTINGS allow_extra_columns = 1",
    )
    .unwrap();

    let mut r1: CustomRow = BTreeMap::new();
    r1.insert("id".into(), JsonValue::String("k1".into()));
    r1.insert("payload".into(), JsonValue::String("first".into()));
    r1.insert("version".into(), JsonValue::Int(999));
    r1.insert("_version".into(), JsonValue::Int(999));
    r1.insert("_peerdb_version".into(), JsonValue::Int(999));

    let mut r2: CustomRow = BTreeMap::new();
    r2.insert("id".into(), JsonValue::String("k1".into()));
    r2.insert("payload".into(), JsonValue::String("second".into()));
    r2.insert("version".into(), JsonValue::Int(1));
    r2.insert("_version".into(), JsonValue::Int(1));
    r2.insert("_peerdb_version".into(), JsonValue::Int(1));

    let mut r3: CustomRow = BTreeMap::new();
    r3.insert("id".into(), JsonValue::String("k2".into()));
    r3.insert("payload".into(), JsonValue::String("alive".into()));
    r3.insert("is_deleted".into(), JsonValue::Int(1));
    r3.insert("_peerdb_is_deleted".into(), JsonValue::Int(1));

    db.custom_tables()
        .insert_rows("flex", vec![r1, r2, r3])
        .unwrap();

    let expected = vec![
        vec![
            JsonValue::String("k1".into()),
            JsonValue::String("second".into()),
        ],
        vec![
            JsonValue::String("k2".into()),
            JsonValue::String("alive".into()),
        ],
    ];
    assert_eq!(
        db.query("SELECT id, payload FROM flex FINAL ORDER BY id")
            .unwrap()
            .rows,
        expected,
        "undeclared version/_version/_peerdb_version/is_deleted/_peerdb_is_deleted JSON keys must be ignored"
    );
    db.query("OPTIMIZE TABLE flex FINAL").unwrap();
    assert_eq!(
        db.query("SELECT id, payload FROM flex ORDER BY id")
            .unwrap()
            .rows,
        expected
    );
}

#[test]
fn explicit_args_and_declared_implicit_underscore_columns_work_and_show_create() {
    let dir = temp_dir("explicit_and_implicit_declared");
    let _guard = DirGuard(dir.clone());
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 1. Explicit ReplacingMergeTree(version)
    db.query(
        "CREATE TABLE exp_ver (id Int64, version UInt64, val String) \
         ENGINE = ReplacingMergeTree(version) ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO exp_ver VALUES (1, 10, 'v10'), (1, 5, 'v5-stale')")
        .unwrap();
    assert_eq!(
        db.query("SELECT version, val FROM exp_ver FINAL")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(10), JsonValue::String("v10".into())]]
    );
    db.query("OPTIMIZE TABLE exp_ver FINAL").unwrap();
    assert_eq!(
        db.query("SELECT version, val FROM exp_ver").unwrap().rows,
        vec![vec![JsonValue::Int(10), JsonValue::String("v10".into())]]
    );
    let ddl_exp = db.query("SHOW CREATE TABLE exp_ver").unwrap().rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        ddl_exp.contains("ENGINE = ReplacingMergeTree(version)"),
        "{ddl_exp}"
    );

    // 2. Explicit ReplacingMergeTree(ver, is_deleted)
    db.query(
        "CREATE TABLE exp_both (id Int64, ver UInt64, is_deleted UInt8, val String) \
         ENGINE = ReplacingMergeTree(ver, is_deleted) ORDER BY id \
         SETTINGS allow_experimental_replacing_merge_with_cleanup = 1",
    )
    .unwrap();
    db.query("INSERT INTO exp_both VALUES (1, 10, 0, 'live'), (1, 10, 1, 'gone'), (2, 1, 0, 'keep')")
        .unwrap();
    assert_eq!(
        db.query("SELECT id, val FROM exp_both FINAL ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(2), JsonValue::String("keep".into())]]
    );
    db.query("OPTIMIZE TABLE exp_both FINAL CLEANUP").unwrap();
    assert_eq!(
        db.custom_tables().scan_rows("exp_both", false).unwrap().len(),
        1
    );
    let ddl_both = db.query("SHOW CREATE TABLE exp_both").unwrap().rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        ddl_both.contains("ENGINE = ReplacingMergeTree(ver, is_deleted)"),
        "{ddl_both}"
    );

    // 3. Declared `_version` with argless ReplacingMergeTree
    db.query(
        "CREATE TABLE imp_ver (id Int64, _version UInt64, val String) \
         ENGINE = ReplacingMergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO imp_ver VALUES (1, 20, 'v20'), (1, 10, 'v10-stale')")
        .unwrap();
    assert_eq!(
        db.query("SELECT _version, val FROM imp_ver FINAL")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(20), JsonValue::String("v20".into())]]
    );
    db.query("OPTIMIZE TABLE imp_ver FINAL").unwrap();
    assert_eq!(
        db.query("SELECT _version, val FROM imp_ver").unwrap().rows,
        vec![vec![JsonValue::Int(20), JsonValue::String("v20".into())]]
    );
    let ddl_imp_ver = db.query("SHOW CREATE TABLE imp_ver").unwrap().rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        ddl_imp_ver.contains("ENGINE = ReplacingMergeTree(_version)"),
        "SHOW CREATE TABLE must show effective implicit _version: {ddl_imp_ver}"
    );

    // 4. Declared `_peerdb_version` + `_peerdb_is_deleted` with argless ReplacingMergeTree
    db.query(
        "CREATE TABLE imp_peer (id Int64, _peerdb_version Int64, _peerdb_is_deleted UInt8, val String) \
         ENGINE = ReplacingMergeTree ORDER BY id \
         SETTINGS allow_experimental_replacing_merge_with_cleanup = 1",
    )
    .unwrap();
    db.query(
        "INSERT INTO imp_peer VALUES (1, 10, 0, 'v10'), (1, 5, 0, 'v5'), (1, 10, 1, 'del'), (2, 1, 0, 'ok')",
    )
    .unwrap();
    assert_eq!(
        db.query("SELECT id, val FROM imp_peer FINAL ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(2), JsonValue::String("ok".into())]]
    );
    let ddl_imp_peer = db.query("SHOW CREATE TABLE imp_peer").unwrap().rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        ddl_imp_peer.contains("ENGINE = ReplacingMergeTree(_peerdb_version, _peerdb_is_deleted)"),
        "SHOW CREATE TABLE must show effective implicit PeerDB columns: {ddl_imp_peer}"
    );
    db.query("OPTIMIZE TABLE imp_peer FINAL").unwrap();
    assert_eq!(
        db.custom_tables().scan_rows("imp_peer", false).unwrap().len(),
        2,
        "kept delete row must survive OPTIMIZE FINAL"
    );
    db.query("OPTIMIZE TABLE imp_peer FINAL CLEANUP").unwrap();
    assert_eq!(
        db.custom_tables().scan_rows("imp_peer", false).unwrap().len(),
        1,
        "FINAL CLEANUP must drop kept _peerdb_is_deleted row"
    );

    // 5. Declared `_peerdb_is_deleted` alone (no version col) still hides deleted rows and keeps
    //    valid runnable DDL in SHOW CREATE TABLE.
    db.query(
        "CREATE TABLE imp_peer_del_only (id Int64, _peerdb_is_deleted UInt8, val String) \
         ENGINE = ReplacingMergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO imp_peer_del_only VALUES (1, 0, 'a'), (1, 1, 'gone'), (2, 0, 'live')")
        .unwrap();
    assert_eq!(
        db.query("SELECT id, val FROM imp_peer_del_only FINAL ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(2), JsonValue::String("live".into())]]
    );
    let ddl_del_only = db
        .query("SHOW CREATE TABLE imp_peer_del_only")
        .unwrap()
        .rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        ddl_del_only.contains("ENGINE = ReplacingMergeTree()"),
        "without a version col, DDL must remain valid ReplacingMergeTree(): {ddl_del_only}"
    );
}

#[test]
fn apply_level_2_vs_3_and_standalone_migration_parity() {
    let dir = temp_dir("apply_level_parity");
    let _guard = DirGuard(dir.clone());
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    assert_eq!(LEVEL_REPLACING_IMPLICIT_VERSION, 3);

    db.query(
        "CREATE TABLE agents (agent_id String, version String, config String) \
         ENGINE = ReplacingMergeTree ORDER BY agent_id",
    )
    .unwrap();
    db.query("INSERT INTO agents VALUES ('a1', '1.9.0', 'old')")
        .unwrap();
    db.query("INSERT INTO agents VALUES ('a1', '1.10.0', 'new')")
        .unwrap();

    db.query(
        "CREATE TABLE plain_del (id Int64, is_deleted UInt8, label String) \
         ENGINE = ReplacingMergeTree ORDER BY id \
         SETTINGS allow_experimental_replacing_merge_with_cleanup = 1",
    )
    .unwrap();
    db.query("INSERT INTO plain_del VALUES (1, 1, 'flagged')")
        .unwrap();

    db.query(
        "CREATE TABLE flex (id String, payload String) \
         ENGINE = ReplacingMergeTree ORDER BY id \
         SETTINGS allow_extra_columns = 1",
    )
    .unwrap();
    let mut f1: CustomRow = BTreeMap::new();
    f1.insert("id".into(), JsonValue::String("k".into()));
    f1.insert("payload".into(), JsonValue::String("old".into()));
    f1.insert("version".into(), JsonValue::Int(99));
    let mut f2: CustomRow = BTreeMap::new();
    f2.insert("id".into(), JsonValue::String("k".into()));
    f2.insert("payload".into(), JsonValue::String("new".into()));
    f2.insert("version".into(), JsonValue::Int(1));
    db.custom_tables().insert_rows("flex", vec![f1, f2]).unwrap();

    db.query(
        "CREATE TABLE imp_u (id Int64, _version UInt64) \
         ENGINE = ReplacingMergeTree ORDER BY id",
    )
    .unwrap();

    for tbl in ["out_l2", "out_l3", "out_mig"] {
        db.query(&format!(
            "CREATE TABLE {tbl} (agent_id String, status String) ENGINE = MergeTree ORDER BY agent_id"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES ('a1', 'init')"))
            .unwrap();
    }

    // Level 2 Multi-Raft apply: preserves exact v1.13.2 behavior across SELECT, DML subqueries,
    // plain is_deleted, undeclared JSON version, CLEANUP check, and SHOW CREATE TABLE / system.tables.
    {
        let _l2 = ApplyLevelScope::enter(LEVEL_REPLACING_IMPLICIT_VERSION - 1);
        assert_eq!(
            db.query("SELECT version, config FROM agents FINAL")
                .unwrap()
                .rows,
            vec![vec![
                JsonValue::String("1.9.0".into()),
                JsonValue::String("old".into()),
            ]],
            "level 2 must preserve v1.13.2 implicit plain version ordering"
        );
        db.query(
            "ALTER TABLE out_l2 UPDATE status = 'saw_1_9'              WHERE agent_id IN (SELECT agent_id FROM agents FINAL WHERE version = '1.9.0')",
        )
        .unwrap();
        assert!(
            db.query("SELECT id FROM plain_del FINAL")
                .unwrap()
                .rows
                .is_empty(),
            "level 2 must preserve v1.13.2 implicit plain is_deleted hiding"
        );
        assert!(
            db.custom_tables().check_cleanup_allowed("plain_del").is_ok(),
            "level 2 must preserve v1.13.2 CLEANUP eligibility for plain is_deleted"
        );
        assert_eq!(
            db.query("SELECT payload FROM flex FINAL").unwrap().rows,
            vec![vec![JsonValue::String("old".into())]],
            "level 2 must preserve v1.13.2 undeclared JSON version fallback"
        );
        let ddl_l2 = db.query("SHOW CREATE TABLE imp_u").unwrap().rows[0][0]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            ddl_l2.contains("ENGINE = ReplacingMergeTree()"),
            "level 2 SHOW CREATE TABLE must match v1.13.2: {ddl_l2}"
        );
        let sys_l2 = db
            .query("SELECT create_table_query FROM system.tables WHERE name = 'imp_u'")
            .unwrap()
            .rows[0][0]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            sys_l2.contains("ENGINE = ReplacingMergeTree()"),
            "level 2 system.tables must match v1.13.2: {sys_l2}"
        );
    }
    assert_eq!(
        db.query("SELECT status FROM out_l2").unwrap().rows,
        vec![vec![JsonValue::String("saw_1_9".into())]]
    );

    // Standalone migration (replicated apply entry point WITHOUT ApplyLevelScope): must use new
    // safe semantics (write order wins, plain is_deleted ignored).
    db.query_as_role_replicated_apply(
        "ALTER TABLE out_mig UPDATE status = 'saw_1_10'          WHERE agent_id IN (SELECT agent_id FROM agents FINAL WHERE version = '1.10.0')",
        None,
    )
    .unwrap();
    assert_eq!(
        db.query("SELECT status FROM out_mig").unwrap().rows,
        vec![vec![JsonValue::String("saw_1_10".into())]],
        "standalone migration must use new write-order semantics"
    );

    // Level 3 Multi-Raft apply: uses new safe semantics across SELECT, DML subqueries, plain
    // is_deleted, undeclared JSON, CLEANUP refusal, and SHOW CREATE TABLE / system.tables.
    {
        let _l3 = ApplyLevelScope::enter(LEVEL_REPLACING_IMPLICIT_VERSION);
        assert_eq!(
            db.query("SELECT version, config FROM agents FINAL")
                .unwrap()
                .rows,
            vec![vec![
                JsonValue::String("1.10.0".into()),
                JsonValue::String("new".into()),
            ]]
        );
        db.query(
            "ALTER TABLE out_l3 UPDATE status = 'saw_1_10'              WHERE agent_id IN (SELECT agent_id FROM agents FINAL WHERE version = '1.10.0')",
        )
        .unwrap();
        assert_eq!(
            db.query("SELECT id, label FROM plain_del FINAL")
                .unwrap()
                .rows,
            vec![vec![
                JsonValue::Int(1),
                JsonValue::String("flagged".into()),
            ]]
        );
        assert!(db.custom_tables().check_cleanup_allowed("plain_del").is_err());
        assert_eq!(
            db.query("SELECT payload FROM flex FINAL").unwrap().rows,
            vec![vec![JsonValue::String("new".into())]]
        );
        let ddl_l3 = db.query("SHOW CREATE TABLE imp_u").unwrap().rows[0][0]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            ddl_l3.contains("ENGINE = ReplacingMergeTree(_version)"),
            "level 3 SHOW CREATE TABLE must show effective implicit _version: {ddl_l3}"
        );
        let sys_l3 = db
            .query("SELECT create_table_query FROM system.tables WHERE name = 'imp_u'")
            .unwrap()
            .rows[0][0]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            sys_l3.contains("ENGINE = ReplacingMergeTree(_version)"),
            "level 3 system.tables must show effective implicit _version: {sys_l3}"
        );
    }
    assert_eq!(
        db.query("SELECT status FROM out_l3").unwrap().rows,
        vec![vec![JsonValue::String("saw_1_10".into())]]
    );

    // Verify OPTIMIZE + UPDATE + DELETE parity on separate tables under level 2 vs level 3.
    for (suffix, lvl, expected_ver) in [
        ("l2", LEVEL_REPLACING_IMPLICIT_VERSION - 1, "1.9.0"),
        ("l3", LEVEL_REPLACING_IMPLICIT_VERSION, "1.10.0"),
    ] {
        let opt_tbl = format!("agents_opt_{suffix}");
        let upd_tbl = format!("agents_upd_{suffix}");
        let del_tbl = format!("agents_del_{suffix}");
        for tbl in [&opt_tbl, &upd_tbl, &del_tbl] {
            db.query(&format!(
                "CREATE TABLE {tbl} (agent_id String, version String, config String) \
                 ENGINE = ReplacingMergeTree ORDER BY agent_id"
            ))
            .unwrap();
            db.query(&format!(
                "INSERT INTO {tbl} VALUES ('a1', '1.9.0', 'old'), ('a1', '1.10.0', 'new')"
            ))
            .unwrap();
        }
        {
            let _scope = ApplyLevelScope::enter(lvl);
            db.query(&format!("OPTIMIZE TABLE {opt_tbl} FINAL")).unwrap();
            db.query(&format!(
                "ALTER TABLE {upd_tbl} UPDATE config = 'touched' WHERE agent_id = 'a1'"
            ))
            .unwrap();
            db.query(&format!(
                "ALTER TABLE {del_tbl} DELETE WHERE version = '1.9.0'"
            ))
            .unwrap();
        }
        assert_eq!(
            db.query(&format!("SELECT version FROM {opt_tbl}"))
                .unwrap()
                .rows,
            vec![vec![JsonValue::String(expected_ver.into())]],
            "OPTIMIZE at level {lvl}"
        );
        assert_eq!(
            db.query(&format!("SELECT version, config FROM {upd_tbl}"))
                .unwrap()
                .rows,
            vec![vec![
                JsonValue::String(expected_ver.into()),
                JsonValue::String("touched".into()),
            ]],
            "UPDATE at level {lvl}"
        );
        let del_rows = db
            .query(&format!("SELECT version FROM {del_tbl}"))
            .unwrap()
            .rows;
        if lvl < LEVEL_REPLACING_IMPLICIT_VERSION {
            assert!(
                del_rows.is_empty(),
                "level 2 DELETE WHERE version = 1.9.0 must delete the level-2 winning row"
            );
        } else {
            assert_eq!(
                del_rows,
                vec![vec![JsonValue::String("1.10.0".into())]],
                "level 3 DELETE WHERE version = 1.9.0 must not delete winning 1.10.0 row"
            );
        }
    }
}
