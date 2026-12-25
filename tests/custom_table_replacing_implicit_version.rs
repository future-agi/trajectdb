//! `ReplacingMergeTree` write-order default and implicit version/delete column resolution:
//! - Newly created standalone bare `ReplacingMergeTree()` tables default to write-order
//!   deduplication (`write_order_from_seq = Some(0)`) unless a declared `_version` or
//!   `_peerdb_version` column is present. Plain user `version` / `is_deleted` columns and
//!   undeclared JSON keys are ignored; only declared `_peerdb_is_deleted` acts as an implicit
//!   delete flag, and write order beats an earlier delete row.
//! - Explicit `ReplacingMergeTree(ver)` and `ReplacingMergeTree(ver, is_deleted)` preserve their
//!   explicit arguments (and single-arg `ReplacingMergeTree(ver)` keeps legacy `is_deleted`
//!   support).
//! - Unmarked existing tables (no `write_order_from_seq` in `catalog.json`) keep legacy behavior
//!   identically across `SELECT`, `UPDATE`, `DELETE`, and `OPTIMIZE`.
//! - `SHOW CREATE TABLE` keeps the original engine clause unchanged and exposes
//!   `replacing_write_order_from_seq` in `detail` for marked tables so multi-shard coordinators
//!   avoid broadcasting plain `is_deleted = 1` rows across shards.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use trajectdb::cluster::coordinator::{
    CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::{DbConfig, TrajectDb};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_rmt_implicit_{}_{}_{}",
        tag,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn http_post_query(addr: &str, sql: &str) -> (u16, String) {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let mut stream = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sql}",
        sql.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

#[test]
fn replacing_without_args_uses_write_order_for_plain_version_column() {
    let dir = temp_dir("plain_version");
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
        db.query("INSERT INTO agents VALUES ('a1', '1.10.0', 'new')")
            .unwrap();

        let expected = vec![vec![
            JsonValue::String("a1".into()),
            JsonValue::String("1.10.0".into()),
            JsonValue::String("new".into()),
        ]];
        assert_eq!(
            db.query("SELECT agent_id, version, config FROM agents FINAL")
                .unwrap()
                .rows,
            expected,
            "SELECT FINAL must return the newest row regardless of semver lex ordering"
        );
        assert_eq!(
            db.query("SELECT agent_id, version, config FROM agents")
                .unwrap()
                .rows,
            expected,
            "SELECT without FINAL must return the newest row"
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

        let show = db.query("SHOW CREATE TABLE agents").unwrap();
        let ddl = show.rows[0][0].as_str().unwrap().to_string();
        assert!(
            ddl.contains("ENGINE = ReplacingMergeTree()"),
            "SHOW CREATE TABLE must keep bare engine clause unchanged: {ddl}"
        );
        assert_eq!(
            show.extra_json
                .as_ref()
                .and_then(|v| v.get("replacing_write_order_from_seq"))
                .and_then(|v| v.as_u64()),
            Some(0),
            "SHOW CREATE TABLE detail must report replacing_write_order_from_seq = 0"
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
fn replacing_without_delete_arg_ignores_plain_is_deleted_while_single_arg_keeps_legacy() {
    let dir = temp_dir("plain_is_deleted");
    let _guard = DirGuard(dir.clone());
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Bare ReplacingMergeTree with plain `is_deleted` ignores `is_deleted` and refuses CLEANUP.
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

    // Single-argument ReplacingMergeTree(ver) keeps legacy `is_deleted` behavior so existing
    // `ReplacingMergeTree(_version)` tables with an `is_deleted` column are never broken.
    db.query(
        "CREATE TABLE items1 (id Int64, ver UInt64, is_deleted UInt8, label String) \
         ENGINE = ReplacingMergeTree(ver) ORDER BY id \
         SETTINGS allow_experimental_replacing_merge_with_cleanup = 1",
    )
    .unwrap();
    db.query("INSERT INTO items1 VALUES (1, 10, 1, 'deleted'), (2, 1, 0, 'live')")
        .unwrap();
    assert_eq!(
        db.query("SELECT id, label FROM items1 FINAL ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(2), JsonValue::String("live".into())]],
        "ReplacingMergeTree(ver) must preserve legacy is_deleted hiding"
    );
    db.query("OPTIMIZE TABLE items1 FINAL").unwrap();
    assert_eq!(
        db.custom_tables().scan_rows("items1", false).unwrap().len(),
        2,
        "ReplacingMergeTree(ver) must keep winning delete row on OPTIMIZE FINAL"
    );
    db.query("OPTIMIZE TABLE items1 FINAL CLEANUP").unwrap();
    assert_eq!(
        db.custom_tables().scan_rows("items1", false).unwrap().len(),
        1,
        "ReplacingMergeTree(ver) must allow FINAL CLEANUP for legacy is_deleted"
    );
    let show1 = db.query("SHOW CREATE TABLE items1").unwrap();
    let ddl1 = show1.rows[0][0].as_str().unwrap().to_string();
    assert!(ddl1.contains("ENGINE = ReplacingMergeTree(ver)"), "{ddl1}");
    assert!(
        show1.extra_json.is_none(),
        "explicit engine args must not emit replacing_write_order_from_seq"
    );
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
fn explicit_args_and_declared_underscore_columns_work_and_show_create_stays_unchanged() {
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
    db.query(
        "INSERT INTO exp_both VALUES (1, 10, 0, 'live'), (1, 10, 1, 'gone'), (2, 1, 0, 'keep')",
    )
    .unwrap();
    assert_eq!(
        db.query("SELECT id, val FROM exp_both FINAL ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(2), JsonValue::String("keep".into())]]
    );
    db.query("OPTIMIZE TABLE exp_both FINAL CLEANUP").unwrap();
    assert_eq!(
        db.custom_tables()
            .scan_rows("exp_both", false)
            .unwrap()
            .len(),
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

    // 3. Declared `_version` with argless ReplacingMergeTree: uses `_version` AND leaves
    //    `SHOW CREATE TABLE` unchanged (`ENGINE = ReplacingMergeTree()`).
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
        ddl_imp_ver.contains("ENGINE = ReplacingMergeTree()"),
        "SHOW CREATE TABLE must keep bare engine clause unchanged: {ddl_imp_ver}"
    );

    // 4. Declared `_peerdb_version` + `_peerdb_is_deleted` with argless ReplacingMergeTree.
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
        ddl_imp_peer.contains("ENGINE = ReplacingMergeTree()"),
        "SHOW CREATE TABLE must keep bare engine clause unchanged: {ddl_imp_peer}"
    );
    db.query("OPTIMIZE TABLE imp_peer FINAL").unwrap();
    assert_eq!(
        db.custom_tables()
            .scan_rows("imp_peer", false)
            .unwrap()
            .len(),
        2,
        "kept delete row must survive OPTIMIZE FINAL"
    );
    db.query("OPTIMIZE TABLE imp_peer FINAL CLEANUP").unwrap();
    assert_eq!(
        db.custom_tables()
            .scan_rows("imp_peer", false)
            .unwrap()
            .len(),
        1,
        "FINAL CLEANUP must drop kept _peerdb_is_deleted row"
    );
}

#[test]
fn update_of_other_key_keeps_newest() {
    let dir = temp_dir("update_other_key");
    let _guard = DirGuard(dir.clone());
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE agents (agent_id String, version Int64, status String) \
         ENGINE = ReplacingMergeTree ORDER BY agent_id",
    )
    .unwrap();
    db.query("INSERT INTO agents VALUES ('a1', 5, 'v5')")
        .unwrap();
    db.query("INSERT INTO agents VALUES ('a1', 3, 'v3-newest')")
        .unwrap();
    db.query("INSERT INTO agents VALUES ('a2', 1, 'init')")
        .unwrap();

    // Updating another key rewrites the table via `update_where_fallible_in`: `a1` must keep 3.
    db.query("ALTER TABLE agents UPDATE status = 'updated' WHERE agent_id = 'a2'")
        .unwrap();
    assert_eq!(
        db.query("SELECT agent_id, version, status FROM agents ORDER BY agent_id")
            .unwrap()
            .rows,
        vec![
            vec![
                JsonValue::String("a1".into()),
                JsonValue::Int(3),
                JsonValue::String("v3-newest".into()),
            ],
            vec![
                JsonValue::String("a2".into()),
                JsonValue::Int(1),
                JsonValue::String("updated".into()),
            ],
        ],
        "UPDATE of another key must preserve the newest write-order row for untouched keys"
    );

    // DELETE WHERE must also resolve active winners by write order: deleting version = 5 must
    // match 0 live rows when a newer version = 3 row exists for the same key.
    db.query("INSERT INTO agents VALUES ('a3', 5, 'old'), ('a3', 3, 'new')")
        .unwrap();
    db.query("ALTER TABLE agents DELETE WHERE version = 5")
        .unwrap();
    assert_eq!(
        db.query("SELECT agent_id, version, status FROM agents WHERE agent_id = 'a3'")
            .unwrap()
            .rows,
        vec![vec![
            JsonValue::String("a3".into()),
            JsonValue::Int(3),
            JsonValue::String("new".into()),
        ]],
        "DELETE WHERE must evaluate against write-order winners"
    );
}

#[test]
fn insert_after_delete_is_visible() {
    let dir = temp_dir("insert_after_delete");
    let _guard = DirGuard(dir.clone());

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE items (id Int64, _peerdb_is_deleted UInt8, label String) \
             ENGINE = ReplacingMergeTree ORDER BY id",
        )
        .unwrap();

        // Key 1: delete first, then live insert -> must be visible!
        db.query("INSERT INTO items VALUES (1, 1, 'deleted-first')")
            .unwrap();
        db.query("INSERT INTO items VALUES (1, 0, 'reborn')")
            .unwrap();

        // Key 2: live first, then delete -> must be hidden!
        db.query("INSERT INTO items VALUES (2, 0, 'initially-live')")
            .unwrap();
        db.query("INSERT INTO items VALUES (2, 1, 'now-deleted')")
            .unwrap();

        // Key 3: live -> delete -> live -> must be visible!
        db.query("INSERT INTO items VALUES (3, 0, 'v1')").unwrap();
        db.query("INSERT INTO items VALUES (3, 1, 'del')").unwrap();
        db.query("INSERT INTO items VALUES (3, 0, 'v2')").unwrap();

        let expected = vec![
            vec![JsonValue::Int(1), JsonValue::String("reborn".into())],
            vec![JsonValue::Int(3), JsonValue::String("v2".into())],
        ];
        assert_eq!(
            db.query("SELECT id, label FROM items FINAL ORDER BY id")
                .unwrap()
                .rows,
            expected,
            "live row written after delete must be visible on bare ReplacingMergeTree"
        );
        db.query("OPTIMIZE TABLE items FINAL").unwrap();
        assert_eq!(
            db.query("SELECT id, label FROM items ORDER BY id")
                .unwrap()
                .rows,
            expected,
            "OPTIMIZE FINAL must preserve insert-after-delete visibility"
        );
    }

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    assert_eq!(
        db.query("SELECT id, label FROM items ORDER BY id")
            .unwrap()
            .rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String("reborn".into())],
            vec![JsonValue::Int(3), JsonValue::String("v2".into())],
        ]
    );
}

#[test]
fn unmarked_existing_table_preserves_legacy_rules_across_select_update_delete_optimize() {
    let dir = temp_dir("unmarked_existing");
    let _guard = DirGuard(dir.clone());

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE legacy_t (id Int64, version Int64, is_deleted UInt8, val String) \
             ENGINE = ReplacingMergeTree ORDER BY id \
             SETTINGS allow_experimental_replacing_merge_with_cleanup = 1",
        )
        .unwrap();
        db.query("INSERT INTO legacy_t VALUES (1, 5, 0, 'v5'), (1, 3, 0, 'v3')")
            .unwrap();
        db.query("INSERT INTO legacy_t VALUES (2, 10, 1, 'hidden')")
            .unwrap();
        db.query("INSERT INTO legacy_t VALUES (3, 1, 0, 'other')")
            .unwrap();
    }

    // Strip `write_order_from_seq` from catalog.json to simulate a table created before this PR.
    let cat_path = dir.join("custom_tables").join("catalog.json");
    let mut cat: JsonValue =
        trajectdb::codec::json::parse(&std::fs::read_to_string(&cat_path).unwrap()).unwrap();
    if let JsonValue::Object(ref mut root) = cat
        && let Some(JsonValue::Array(tables)) = root.get_mut("tables")
    {
        for t in tables.iter_mut() {
            if let JsonValue::Object(obj) = t {
                obj.remove("write_order_from_seq");
            }
        }
    }
    std::fs::write(&cat_path, cat.to_string()).unwrap();

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    assert_eq!(
        db.custom_tables()
            .describe_table("legacy_t")
            .unwrap()
            .write_order_from_seq,
        None
    );

    // SELECT preserves legacy version 5 > 3 and hides plain is_deleted = 1.
    assert_eq!(
        db.query("SELECT id, version, val FROM legacy_t FINAL ORDER BY id")
            .unwrap()
            .rows,
        vec![
            vec![
                JsonValue::Int(1),
                JsonValue::Int(5),
                JsonValue::String("v5".into()),
            ],
            vec![
                JsonValue::Int(3),
                JsonValue::Int(1),
                JsonValue::String("other".into()),
            ],
        ]
    );

    // SHOW CREATE TABLE does not emit replacing_write_order_from_seq for unmarked tables.
    assert!(
        db.query("SHOW CREATE TABLE legacy_t")
            .unwrap()
            .extra_json
            .is_none()
    );

    // OPTIMIZE FINAL keeps delete row; CLEANUP is allowed on unmarked legacy tables.
    db.query("OPTIMIZE TABLE legacy_t FINAL").unwrap();
    assert_eq!(
        db.custom_tables()
            .scan_rows("legacy_t", false)
            .unwrap()
            .len(),
        3
    );
    db.query("OPTIMIZE TABLE legacy_t FINAL CLEANUP").unwrap();
    assert_eq!(
        db.custom_tables()
            .scan_rows("legacy_t", false)
            .unwrap()
            .len(),
        2
    );

    // UPDATE of key 3 keeps legacy winner (version 5) on key 1.
    db.query("INSERT INTO legacy_t VALUES (1, 2, 0, 'v2-stale')")
        .unwrap();
    db.query("ALTER TABLE legacy_t UPDATE val = 'other-upd' WHERE id = 3")
        .unwrap();
    assert_eq!(
        db.query("SELECT id, version, val FROM legacy_t ORDER BY id")
            .unwrap()
            .rows,
        vec![
            vec![
                JsonValue::Int(1),
                JsonValue::Int(5),
                JsonValue::String("v5".into()),
            ],
            vec![
                JsonValue::Int(3),
                JsonValue::Int(1),
                JsonValue::String("other-upd".into()),
            ],
        ]
    );
}

#[test]
fn standalone_migration_sets_write_order_mark_and_uses_new_rules() {
    let dir = temp_dir("standalone_mig");
    let _guard = DirGuard(dir.clone());
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Standalone single-server migration uses query_as_role_replicated_apply without ApplyLevelScope.
    db.query_as_role_replicated_apply(
        "CREATE TABLE mig_agents (agent_id String, version String, config String) \
         ENGINE = ReplacingMergeTree ORDER BY agent_id",
        None,
    )
    .unwrap();
    assert_eq!(
        db.custom_tables()
            .describe_table("mig_agents")
            .unwrap()
            .write_order_from_seq,
        Some(0),
        "standalone migration without ApplyLevelScope must set write_order_from_seq = Some(0)"
    );
    db.query_as_role_replicated_apply(
        "INSERT INTO mig_agents VALUES ('a1', '1.9.0', 'old'), ('a1', '1.10.0', 'new')",
        None,
    )
    .unwrap();
    assert_eq!(
        db.query_as_role_replicated_apply("SELECT version, config FROM mig_agents FINAL", None)
            .unwrap()
            .rows,
        vec![vec![
            JsonValue::String("1.10.0".into()),
            JsonValue::String("new".into()),
        ]]
    );
}

#[test]
fn alter_table_add_rename_drop_column_invalidates_clean_deduped_and_updates_rules() {
    let dir = temp_dir("alter_invalidate");
    let _guard = DirGuard(dir.clone());
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE evo (id Int64, flag UInt8, val String) \
         ENGINE = ReplacingMergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO evo VALUES (1, 1, 'one'), (2, 0, 'two')")
        .unwrap();
    // Compact so `clean_deduped` becomes true.
    db.query("OPTIMIZE TABLE evo FINAL").unwrap();
    assert_eq!(
        db.query("SELECT id FROM evo ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]
    );

    // Renaming `flag` -> `_peerdb_is_deleted` changes the implicit delete column signature,
    // so `clean_deduped` must be invalidated and row 1 must be hidden immediately.
    db.query("ALTER TABLE evo RENAME COLUMN flag TO _peerdb_is_deleted")
        .unwrap();
    assert_eq!(
        db.query("SELECT id FROM evo ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(2)]],
        "RENAME COLUMN to _peerdb_is_deleted must invalidate clean_deduped"
    );

    // Dropping `_peerdb_is_deleted` makes row 1 visible again (before any compaction purged it).
    db.query("ALTER TABLE evo DROP COLUMN _peerdb_is_deleted")
        .unwrap();
    assert_eq!(
        db.query("SELECT id FROM evo ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]],
        "DROP COLUMN _peerdb_is_deleted must restore visibility when row still exists"
    );
}

#[test]
fn multishard_coordinator_does_not_broadcast_plain_is_deleted_on_marked_bare_table() {
    let dir = temp_dir("coord_plain_is_deleted");
    let _guard = DirGuard(dir.clone());

    let s0_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
    let s1_db = TrajectDb::open(DbConfig::new(dir.join("shard1"))).unwrap();
    let s0_srv = spawn_server(s0_db.clone(), "127.0.0.1:0", 4).unwrap();
    let s1_srv = spawn_server(s1_db.clone(), "127.0.0.1:0", 4).unwrap();
    let ring = parse_shard_spec(&format!(
        "0=http://{},1=http://{}",
        s0_srv.addr, s1_srv.addr
    ))
    .unwrap();
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();

    // 1. Bare ReplacingMergeTree with plain `is_deleted` (no `trace_id`): inserting a row with
    //    `is_deleted = 1` must route ONLY to shard 0, NOT broadcast to both shards!
    let (st, body) = http_post_query(
        &coord_addr,
        "CREATE TABLE plain_flags (id Int64, is_deleted UInt8, label String) \
         ENGINE = ReplacingMergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "CREATE TABLE failed: {body}");

    let (st, body) = http_post_query(
        &coord_addr,
        "INSERT INTO plain_flags FORMAT JSONEachRow\n{\"id\":1,\"is_deleted\":1,\"label\":\"flagged\"}\n",
    );
    assert_eq!(st, 200, "INSERT failed: {body}");

    assert_eq!(
        s0_db
            .query("SELECT id FROM plain_flags")
            .unwrap()
            .rows
            .len(),
        1,
        "shard 0 must own the unkeyed plain is_deleted = 1 row"
    );
    assert_eq!(
        s1_db
            .query("SELECT id FROM plain_flags")
            .unwrap()
            .rows
            .len(),
        0,
        "shard 1 must NOT receive a broadcast duplicate of plain is_deleted = 1 on a marked bare table"
    );

    // 2. Bare ReplacingMergeTree with BOTH plain `is_deleted` and declared `_peerdb_is_deleted`:
    //    plain `is_deleted = 1` does NOT broadcast, whereas `_peerdb_is_deleted = 1` DOES broadcast.
    let (st, body) = http_post_query(
        &coord_addr,
        "CREATE TABLE peerdb_flags (id Int64, is_deleted UInt8, _peerdb_is_deleted UInt8, label String) \
         ENGINE = ReplacingMergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "CREATE TABLE peerdb_flags failed: {body}");

    let (st, body) = http_post_query(
        &coord_addr,
        "INSERT INTO peerdb_flags FORMAT JSONEachRow\n{\"id\":10,\"is_deleted\":1,\"_peerdb_is_deleted\":0,\"label\":\"live-flag\"}\n",
    );
    assert_eq!(st, 200, "INSERT live-flag failed: {body}");
    assert_eq!(
        s0_db
            .query("SELECT id FROM peerdb_flags")
            .unwrap()
            .rows
            .len(),
        1
    );
    assert_eq!(
        s1_db
            .query("SELECT id FROM peerdb_flags")
            .unwrap()
            .rows
            .len(),
        0,
        "plain is_deleted = 1 must not broadcast when _peerdb_is_deleted = 0"
    );

    let (st, body) = http_post_query(
        &coord_addr,
        "INSERT INTO peerdb_flags FORMAT JSONEachRow\n{\"id\":10,\"is_deleted\":0,\"_peerdb_is_deleted\":1,\"label\":\"tombstone\"}\n",
    );
    assert_eq!(st, 200, "INSERT tombstone failed: {body}");
    assert_eq!(
        s0_db
            .custom_tables()
            .scan_rows("peerdb_flags", false)
            .unwrap()
            .len(),
        2,
        "shard 0 should have original row + tombstone"
    );
    assert_eq!(
        s1_db
            .custom_tables()
            .scan_rows("peerdb_flags", false)
            .unwrap()
            .len(),
        1,
        "shard 1 should receive the broadcast _peerdb_is_deleted = 1 tombstone"
    );
}
