//! End-to-end regression tests for:
//! 1. Migration SQL splitter nested block comments (offline, online, and apply-level gating).
//! 2. Incremental custom-table materialized view crash recovery across WAL commit and `.ctseg` flush.
//! 3. Span retention expiry on main when copy-on-write branches pin expired segments.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::TrajectDb;
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::migrations::{split_sql_statements, split_sql_statements_checked};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfQuantBits, IvfVectorItem};
use trajectdb::storage::tiering::{RetentionPolicy, RetentionRule};
use trajectdb::storage::vector::DistanceMetric;
use trajectdb::DbConfig;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_storage_ret_mv_mig_{label}_{}_{}_{}",
        std::process::id(),
        now_unix_nanos(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(project_id: &str, output_text: &str, start_ns: u64) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(project_id.into()));
    attrs.insert("output_text".into(), JsonValue::String(output_text.into()));
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: format!("span_{project_id}"),
        start_ns,
        end_ns: start_ns + 1_000_000,
        status: SpanStatus::Ok,
        attributes: attrs,
        ..Span::default()
    }
}

fn http_req(method: &str, path: &str, api_key: &str, body: Vec<u8>) -> HttpRequest {
    let mut headers = HashMap::new();
    headers.insert("authorization".into(), format!("Bearer {api_key}"));
    headers.insert("content-type".into(), "application/json".into());
    HttpRequest {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers,
        body,
    }
}

fn add_tenant_write_role(db: &TrajectDb, role_name: &str, api_key: &str, project_id: &str) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key(role_name, Some(api_key)).unwrap();
    db.create_policy(RlsPolicy {
        policy_name: format!("pol_{role_name}"),
        table_name: "spans".into(),
        role_name: role_name.into(),
        filter_column: "project_id".into(),
        filter_value: project_id.into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

// =================================================================================================
// 1. Migration SQL Splitter Nested Block Comments (Offline, Online, and Apply-Level Gating)
// =================================================================================================

#[test]
fn migration_nested_block_comments_preserve_commented_out_ddl_offline_and_online() {
    let data_dir = temp_dir("mig_nested_data");
    let mig_dir = temp_dir("mig_nested_files");

    // 001: create and populate `keep`.
    fs::write(
        mig_dir.join("001_keep.sql"),
        "CREATE TABLE keep (id UInt64) ENGINE = MergeTree ORDER BY id;\n\
         INSERT INTO keep VALUES (1), (2), (3);\n",
    )
    .unwrap();

    // 002: dashdash-prefixed closing delimiter inside nested block comment.
    let sql_002 = "\
CREATE TABLE note (id UInt64) ENGINE = MergeTree ORDER BY id;
/* disabled: /* old */ DROP TABLE keep;
-- */
INSERT INTO note VALUES (1);
";
    fs::write(mig_dir.join("002_note.sql"), sql_002).unwrap();

    // 003: multiline nested block comment wrapping a DROP TABLE statement.
    let sql_003 = "\
CREATE TABLE note2 (id UInt64) ENGINE = MergeTree ORDER BY id;
/* disabled for now:
 /* old: rebuild keep */
 DROP TABLE keep;
*/
INSERT INTO note2 VALUES (2);
";
    fs::write(mig_dir.join("003_note2.sql"), sql_003).unwrap();

    assert_eq!(split_sql_statements_checked(sql_002).unwrap().len(), 2);
    assert_eq!(split_sql_statements_checked(sql_003).unwrap().len(), 2);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.api_keys = vec!["admin_mig_key".into()];
    let db = TrajectDb::open(cfg).unwrap();

    let applied = db.apply_migrations_dir(&mig_dir, None).unwrap();
    assert_eq!(applied.len(), 3);
    assert_eq!(applied[1].statements_count, 2);
    assert_eq!(applied[2].statements_count, 2);

    // `keep` must remain intact with all 3 rows, and general queries with `/*` globs inside
    // standard flat block comments continue to work identically.
    let keep_cnt = db.query("SELECT count() FROM keep").unwrap();
    assert_eq!(keep_cnt.rows[0][0], JsonValue::Int(3));
    let glob_query = db.query("SELECT 1 /* logs/*.json */").unwrap();
    assert_eq!(glob_query.rows[0][0], JsonValue::Int(1));
    assert_eq!(
        split_sql_statements("SELECT 1; /* logs/*.json */ SELECT 2;"),
        vec!["SELECT 1".to_string(), "SELECT 2".to_string()]
    );
    let note_cnt = db.query("SELECT count() FROM note").unwrap();
    assert_eq!(note_cnt.rows[0][0], JsonValue::Int(1));
    let note2_cnt = db.query("SELECT count() FROM note2").unwrap();
    assert_eq!(note2_cnt.rows[0][0], JsonValue::Int(1));

    // Inline nested comment inside a migration statement executes cleanly.
    let inline_nested_sql = "CREATE TABLE /* outer /* inner */ */ inline_note (id UInt64) ENGINE = MergeTree ORDER BY id;\nINSERT INTO inline_note VALUES (9);";
    fs::write(mig_dir.join("003b_inline_nested.sql"), inline_nested_sql).unwrap();
    db.apply_migrations_dir(&mig_dir, None).unwrap();
    assert_eq!(
        db.query("SELECT count() FROM inline_note").unwrap().rows[0][0],
        JsonValue::Int(1)
    );

    // Online HTTP route must also preserve `keep` when applying nested block comments.
    let online_sql = "\
CREATE TABLE note_online (id UInt64) ENGINE = MergeTree ORDER BY id;
/* disabled: /* old */ DROP TABLE keep;
-- */
INSERT INTO note_online VALUES (7);
";
    fs::write(mig_dir.join("004_online.sql"), online_sql).unwrap();
    let mut payload = BTreeMap::new();
    payload.insert("version".into(), JsonValue::String("004_online".into()));
    payload.insert("name".into(), JsonValue::String("online".into()));
    payload.insert("sql".into(), JsonValue::String(online_sql.into()));
    let resp = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/admin/migrations/record",
            "admin_mig_key",
            JsonValue::Object(payload).to_canonical_string().into_bytes(),
        ),
    );
    assert_eq!(resp.status, 200, "online nested-comment migration failed: {:?}", String::from_utf8_lossy(&resp.body));
    let keep_after_online = db.query("SELECT count() FROM keep").unwrap();
    assert_eq!(keep_after_online.rows[0][0], JsonValue::Int(3));
    let online_cnt = db.query("SELECT count() FROM note_online").unwrap();
    assert_eq!(online_cnt.rows[0][0], JsonValue::Int(1));

    // Unterminated nested block comment must fail BEFORE any statement in the file executes
    // (both offline and online).
    let bad_sql = "\
CREATE TABLE should_not_exist (id UInt64) ENGINE = MergeTree ORDER BY id;
/* outer /* inner */
INSERT INTO should_not_exist VALUES (1);
";
    fs::write(mig_dir.join("005_unterminated.sql"), bad_sql).unwrap();
    let err = db.apply_migrations_dir(&mig_dir, None).unwrap_err();
    assert!(
        err.to_string().contains("unterminated block comment"),
        "expected unterminated block comment error, got: {err}"
    );
    assert!(
        db.query("SELECT count() FROM should_not_exist").is_err(),
        "no statement from a migration with an unterminated comment may execute"
    );

    let mut bad_payload = BTreeMap::new();
    bad_payload.insert("version".into(), JsonValue::String("005_online_bad".into()));
    bad_payload.insert("name".into(), JsonValue::String("online_bad".into()));
    bad_payload.insert("sql".into(), JsonValue::String(bad_sql.into()));
    let bad_resp = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/admin/migrations/record",
            "admin_mig_key",
            JsonValue::Object(bad_payload)
                .to_canonical_string()
                .into_bytes(),
        ),
    );
    assert_eq!(
        bad_resp.status,
        400,
        "online migration with unterminated nested comment must return 400, got {}: {}",
        bad_resp.status,
        String::from_utf8_lossy(&bad_resp.body)
    );
    assert!(db.query("SELECT count() FROM should_not_exist").is_err());

    // Apply-level gate: level 1 keeps legacy non-nested splitting in replicated apply (so a
    // `/* logs/*.json */` path glob inside a block comment closes flat at `*/` and succeeds),
    // while level 2 enforces nested block-comment depth (rejecting `/* logs/*.json */` as an
    // unterminated nested comment before any statement executes) across both offline and HTTP.
    let glob_mig_sql_http = "\
CREATE TABLE lvl1_glob_http (id UInt64) ENGINE = MergeTree ORDER BY id;
/* logs/*.json */
INSERT INTO lvl1_glob_http VALUES (11);
";
    let glob_mig_sql_dir = "\
CREATE TABLE lvl1_glob_dir (id UInt64) ENGINE = MergeTree ORDER BY id;
/* logs/*.json */
INSERT INTO lvl1_glob_dir VALUES (22);
";
    let mig_dir_lvl1 = temp_dir("mig_nested_lvl1");
    fs::write(mig_dir_lvl1.join("010_lvl1_glob.sql"), glob_mig_sql_dir).unwrap();
    let data_dir_lvl1 = temp_dir("mig_nested_data_lvl1");
    let db_lvl1 = TrajectDb::open(DbConfig::new(&data_dir_lvl1)).unwrap();
    let mig_dir_lvl2 = temp_dir("mig_nested_lvl2");
    fs::write(mig_dir_lvl2.join("011_lvl2_glob.sql"), glob_mig_sql_dir).unwrap();
    let data_dir_lvl2 = temp_dir("mig_nested_data_lvl2");
    let db_lvl2 = TrajectDb::open(DbConfig::new(&data_dir_lvl2)).unwrap();
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        let mut p1 = BTreeMap::new();
        p1.insert("version".into(), JsonValue::String("006_lvl1_glob".into()));
        p1.insert("name".into(), JsonValue::String("lvl1_glob".into()));
        p1.insert("sql".into(), JsonValue::String(glob_mig_sql_http.into()));
        let r1 = handle_request(
            &db,
            &http_req(
                "POST",
                "/api/v1/admin/migrations/record",
                "admin_mig_key",
                JsonValue::Object(p1).to_canonical_string().into_bytes(),
            ),
        );
        assert_eq!(
            r1.status,
            200,
            "level 1 must keep flat block-comment splitting for HTTP migrations: {}",
            String::from_utf8_lossy(&r1.body)
        );
        assert_eq!(
            db.query("SELECT count() FROM lvl1_glob_http").unwrap().rows[0][0],
            JsonValue::Int(1)
        );

        let dir_applied = db_lvl1.apply_migrations_dir(&mig_dir_lvl1, None).unwrap();
        assert_eq!(dir_applied.len(), 1);
        assert_eq!(
            db_lvl1
                .query("SELECT count() FROM lvl1_glob_dir")
                .unwrap()
                .rows[0][0],
            JsonValue::Int(1)
        );
    }
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let mut p2 = BTreeMap::new();
        p2.insert("version".into(), JsonValue::String("007_lvl2_glob".into()));
        p2.insert("name".into(), JsonValue::String("lvl2_glob".into()));
        p2.insert("sql".into(), JsonValue::String(glob_mig_sql_http.into()));
        let r2 = handle_request(
            &db,
            &http_req(
                "POST",
                "/api/v1/admin/migrations/record",
                "admin_mig_key",
                JsonValue::Object(p2).to_canonical_string().into_bytes(),
            ),
        );
        assert_eq!(
            r2.status, 400,
            "level 2 must reject unterminated nested comment on HTTP migrations"
        );

        let err2 = db_lvl2
            .apply_migrations_dir(&mig_dir_lvl2, None)
            .unwrap_err();
        assert!(
            err2.to_string().contains("unterminated block comment"),
            "level 2 apply_migrations_dir must reject unterminated nested comment, got: {err2}"
        );
    }

    drop(db);
    drop(db_lvl1);
    drop(db_lvl2);
    let _ = fs::remove_dir_all(&data_dir);
    let _ = fs::remove_dir_all(&data_dir_lvl1);
    let _ = fs::remove_dir_all(&data_dir_lvl2);
    let _ = fs::remove_dir_all(&mig_dir);
    let _ = fs::remove_dir_all(&mig_dir_lvl1);
    let _ = fs::remove_dir_all(&mig_dir_lvl2);
}

// =================================================================================================
// 2. Custom-Table INSERT + Incremental MV Crash Recovery (WAL + Flushed .ctseg + Idempotency + TDE)
// =================================================================================================

fn make_ct_batch(start_id: i64, count: i64) -> Vec<BTreeMap<String, JsonValue>> {
    (start_id..start_id + count)
        .map(|id| {
            let mut row = BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            row.insert("bucket".into(), JsonValue::Int(id % 7));
            row.insert("marker".into(), JsonValue::String(format!("m_{id}")));
            row.insert("secret".into(), JsonValue::String(format!("s_{id}")));
            row
        })
        .collect()
}

fn assert_mv_equals_base(db: &TrajectDb, expected_total: i64) {
    let base = db
        .query("SELECT bucket, count() FROM ct GROUP BY bucket ORDER BY bucket")
        .unwrap();
    let mv = db
        .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket ORDER BY bucket")
        .unwrap();
    assert_eq!(
        mv.rows, base.rows,
        "incremental MV diverged from base custom table: mv={:?}, base={:?}",
        mv.rows, base.rows
    );
    let total: i64 = base
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(total, expected_total);
}

fn run_custom_mv_crash_recovery_scenario(with_tde: bool) {
    let label = if with_tde { "mv_crash_tde" } else { "mv_crash_plain" };
    let dir = temp_dir(label);
    let master_key = [0x5Au8; 32];

    let open_db = || {
        let mut cfg = DbConfig::new(&dir);
        if with_tde {
            cfg.key_ring = Some(KeyRing::new(1, master_key));
        }
        TrajectDb::open(cfg).unwrap()
    };

    {
        let db = open_db();
        let create_sql = if with_tde {
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String, secret String ENCRYPTED) ENGINE = MergeTree ORDER BY id"
        } else {
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String, secret String) ENGINE = MergeTree ORDER BY id"
        };
        db.query(create_sql).unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_ct ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
        )
        .unwrap();

        // Batch 1 (1..=10): normal acknowledged insert.
        let (n1, rep1) = db
            .insert_custom_rows_idempotent("ct", make_ct_batch(1, 10), Some("op_normal_1"))
            .unwrap();
        assert_eq!((n1, rep1), (10, false));
        assert_mv_equals_base(&db, 10);

        // Batch 2 (11..=20): inject crash right AFTER base-table WAL commit and BEFORE MV feed,
        // with an Idempotency-Key so we can verify client retry after recovery does not double-count.
        let (n2, rep2) = db
            .custom_tables()
            .insert_rows_idempotent("ct", make_ct_batch(11, 10), Some("op_interrupted_2"))
            .unwrap();
        assert_eq!((n2, rep2), (10, false));

        // Batch 3 (21..=30): inject crash AFTER base-table flush to `.ctseg` and BEFORE MV feed.
        db.custom_tables()
            .insert_rows("ct", make_ct_batch(21, 10))
            .unwrap();
        db.custom_tables().flush_table("ct").unwrap();

        // Batch 4 (31..=40): another unflushed WAL batch after the flushed segment, also missing from MV.
        db.custom_tables()
            .insert_rows("ct", make_ct_batch(31, 10))
            .unwrap();
        // Simulate abrupt process loss (no MV feed for batches 2, 3, and 4).
    }

    // Restart 1: startup recovery must reconcile batches 2, 3, and 4 into `mv_ct`.
    {
        let db = open_db();
        assert_mv_equals_base(&db, 40);

        // Client retries the interrupted batch with the same Idempotency-Key: MUST NOT double-count.
        let (n_retry, replayed) = db
            .insert_custom_rows_idempotent("ct", make_ct_batch(11, 10), Some("op_interrupted_2"))
            .unwrap();
        assert_eq!((n_retry, replayed), (10, true));
        assert_mv_equals_base(&db, 40);

        // Normal post-recovery insert continues advancing both base table and MV identically.
        let (n5, rep5) = db
            .insert_custom_rows_idempotent("ct", make_ct_batch(41, 10), Some("op_after_5"))
            .unwrap();
        assert_eq!((n5, rep5), (10, false));
        assert_mv_equals_base(&db, 50);

        db.query("OPTIMIZE TABLE ct FINAL").unwrap();
        assert_mv_equals_base(&db, 50);
    }

    // Restart 2: clean restart keeps exact equality (no duplicate replay on subsequent open).
    {
        let db = open_db();
        assert_mv_equals_base(&db, 50);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_reconciles_crash_between_table_wal_and_mv_wal_plain() {
    run_custom_mv_crash_recovery_scenario(false);
}

#[test]
fn custom_table_mv_reconciles_crash_between_table_wal_and_mv_wal_with_tde() {
    run_custom_mv_crash_recovery_scenario(true);
}

#[test]
fn custom_table_non_populate_mv_does_not_replay_pre_creation_rows_on_restart() {
    let dir = temp_dir("mv_non_populate_seq");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String, secret String) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        // 5 rows exist BEFORE the non-POPULATE MV is created.
        db.insert_custom_rows("ct", make_ct_batch(1, 5)).unwrap();

        db.query(
            "CREATE MATERIALIZED VIEW mv_after ENGINE = AggregatingMergeTree ORDER BY bucket AS \
             SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
        )
        .unwrap();

        // 3 rows inserted normally after creation.
        db.insert_custom_rows("ct", make_ct_batch(6, 3)).unwrap();
        // 4 rows committed to table WAL before simulated crash (missed MV feed).
        db.custom_tables()
            .insert_rows("ct", make_ct_batch(9, 4))
            .unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mv_total: i64 = db
        .query("SELECT bucket, countMerge(c) FROM mv_after GROUP BY bucket")
        .unwrap()
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(
        mv_total, 7,
        "non-POPULATE MV must reconcile only post-creation rows (3 + 4 = 7), not pre-creation rows"
    );
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_upgrade_from_pre_cursor_checkpoint_does_not_double_count() {
    let dir = temp_dir("mv_upgrade_no_double_count");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String, secret String) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.insert_custom_rows("ct", make_ct_batch(1, 20)).unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_ct ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
        )
        .unwrap();
        assert_mv_equals_base(&db, 20);
    }

    // Rewrite the MV state file to strip `applied_custom_seq`, simulating a pre-upgrade checkpoint.
    let state_path = dir.join("mv_states").join("mv_ct.bin");
    let raw = fs::read(&state_path).unwrap();
    assert_eq!(&raw[0..4], b"TMVS");
    let version = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let hdr_len = if version >= 2 { 28usize } else { 20usize };
    let payload_str = std::str::from_utf8(&raw[hdr_len..]).unwrap();
    let mut parsed = json::parse(payload_str).unwrap();
    if let JsonValue::Object(ref mut m) = parsed {
        m.remove("applied_custom_seq");
        m.remove("applied_custom_ranges");
    }
    let new_payload = parsed.to_canonical_string().into_bytes();
    let new_crc = trajectdb::crypto::crc32c::crc32c(&new_payload);
    let mut rebuilt = Vec::with_capacity(hdr_len + new_payload.len());
    rebuilt.extend_from_slice(&raw[..16]);
    if version >= 2 {
        rebuilt.extend_from_slice(&(new_payload.len() as u64).to_le_bytes());
    }
    rebuilt.extend_from_slice(&new_crc.to_le_bytes());
    rebuilt.extend_from_slice(&new_payload);
    fs::write(&state_path, &rebuilt).unwrap();

    // Open upgraded DB, insert 10 new rows, then restart again: pre-upgrade 20 rows must NOT be replayed.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_mv_equals_base(&db, 20);
        db.insert_custom_rows("ct", make_ct_batch(21, 10)).unwrap();
        assert_mv_equals_base(&db, 30);
    }
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        assert_mv_equals_base(&db, 30);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_alter_table_update_does_not_inflate_across_restart() {
    for (label, engine_ddl) in [
        ("mergetree", "ENGINE = MergeTree ORDER BY id"),
        ("replacing", "ENGINE = ReplacingMergeTree ORDER BY id"),
    ] {
        let dir = temp_dir(&format!("mv_update_{label}"));
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.query(&format!(
                "CREATE TABLE ct (id UInt64, bucket UInt8, marker String, secret String) {engine_ddl}"
            ))
            .unwrap();
            db.query(
                "CREATE MATERIALIZED VIEW mv_ct ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
                 SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
            )
            .unwrap();
            db.insert_custom_rows("ct", make_ct_batch(1, 20)).unwrap();
            assert_mv_equals_base(&db, 20);

            // In-place UPDATE rewrites rows with fresh write_seq values; MV must not inflate on restart.
            db.query("ALTER TABLE ct UPDATE marker = 'edited' WHERE id <= 5")
                .unwrap();
        }
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            assert_mv_equals_base(&db, 20);

            // A subsequent crash-interrupted insert after UPDATE still reconciles accurately.
            db.custom_tables()
                .insert_rows("ct", make_ct_batch(21, 5))
                .unwrap();
        }
        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            assert_mv_equals_base(&db, 25);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn custom_table_mv_reconcile_projects_columns_and_never_bricks_open() {
    let dir = temp_dir("mv_open_avail");
    let master_key = [0x6Bu8; 32];
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE ENCRYPTION KEY 'k1'").unwrap();
        db.query(
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String, secret String ENCRYPTED WITH KEY 'k1') \
             ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_ct ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
        )
        .unwrap();
        db.insert_custom_rows("ct", make_ct_batch(1, 10)).unwrap();
        // Inject an un-reconciled batch and flush, then shred 'k1' (which MV does not read).
        db.custom_tables()
            .insert_rows("ct", make_ct_batch(11, 5))
            .unwrap();
        db.custom_tables().flush_table("ct").unwrap();
        db.query("SHRED ENCRYPTION KEY 'k1'").unwrap();
    }

    // Opening WITH master key succeeds AND reconciles `bucket` via column projection even though
    // `secret`'s named key 'k1' is shredded.
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        let mv_total: i64 = db
            .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket")
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(mv_total, 15);
    }

    // Even when an MV directly references a column whose key is shredded (so reconciling that MV
    // cannot decrypt the column), TrajectDb::open MUST still succeed instead of bricking startup.
    let dir2 = temp_dir("mv_open_avail_shredded_mv_col");
    {
        let mut cfg = DbConfig::new(&dir2);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE ENCRYPTION KEY 'k2'").unwrap();
        db.query(
            "CREATE TABLE ct2 (id UInt64, bucket UInt8, marker String, secret String ENCRYPTED WITH KEY 'k2') \
             ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_secret ENGINE = AggregatingMergeTree ORDER BY secret POPULATE AS \
             SELECT secret, countState() AS c FROM ct2 GROUP BY secret",
        )
        .unwrap();
        db.insert_custom_rows("ct2", make_ct_batch(1, 5)).unwrap();
        db.custom_tables()
            .insert_rows("ct2", make_ct_batch(6, 5))
            .unwrap();
        db.custom_tables().flush_table("ct2").unwrap();
        db.query("SHRED ENCRYPTION KEY 'k2'").unwrap();
    }
    {
        let mut cfg = DbConfig::new(&dir2);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        // Base table non-shredded column remains readable and database opened cleanly.
        let cnt = db.query("SELECT count(id) FROM ct2").unwrap();
        assert_eq!(cnt.rows[0][0], JsonValue::Int(10));
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn custom_table_mv_reconcile_preserves_tenant_scope_and_blocks_cross_tenant_rows() {
    // Part A: A tenant-scoped role (tenant_scope = Some("t1"), empty table RLS) creates an MV
    // whose SELECT does not mention the tenant column (`Project_ID`, mixed case). Reconcile must
    // project the tenant column case-insensitively so `t1` rows recover while `t2` rows are
    // excluded, and an unrelated shredded ENCRYPTED column does not block reconciliation.
    let dir = temp_dir("mv_tenant_reconcile");
    let master_key = [0x61u8; 32];
    let make_tenant_rows = |start_id: i64, n: i64, proj: &str, env: &str| {
        (start_id..start_id + n)
            .map(|id| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("Project_ID".into(), JsonValue::String(proj.into()));
                r.insert("Env".into(), JsonValue::String(env.into()));
                r.insert("bucket".into(), JsonValue::Int(id % 3));
                r.insert("secret".into(), JsonValue::String(format!("s-{id}")));
                r
            })
            .collect::<Vec<_>>()
    };

    {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        add_tenant_write_role(&db, "role_t1", "k_t1", "t1");
        db.query("CREATE ENCRYPTION KEY 'kt1'").unwrap();
        db.query_as_role(
            "CREATE TABLE ct_t1 (id UInt64, Project_ID String, Env String, bucket UInt8, \
             secret String ENCRYPTED WITH KEY 'kt1') ENGINE = MergeTree ORDER BY id",
            Some("role_t1"),
        )
        .unwrap();
        db.query_as_role(
            "CREATE MATERIALIZED VIEW mv_t1 ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct_t1 GROUP BY bucket",
            Some("role_t1"),
        )
        .unwrap();

        // Live insert for t1 (5 rows).
        db.insert_custom_rows("ct_t1", make_tenant_rows(1, 5, "t1", "prod"))
            .unwrap();
        // Simulated crash window: commit 5 more t1 rows and 5 t2 rows to base table only.
        db.custom_tables()
            .insert_rows("ct_t1", make_tenant_rows(6, 5, "t1", "prod"))
            .unwrap();
        db.custom_tables()
            .insert_rows("ct_t1", make_tenant_rows(11, 5, "t2", "prod"))
            .unwrap();
        db.custom_tables().flush_table("ct_t1").unwrap();
        db.query("SHRED ENCRYPTION KEY 'kt1'").unwrap();
    }

    {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        let mv_total: i64 = db
            .query_as_role(
                "SELECT bucket, countMerge(c) FROM mv_t1 GROUP BY bucket",
                Some("role_t1"),
            )
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_total, 10,
            "tenant-scoped MV must reconcile all 10 t1 rows and 0 t2 rows"
        );
    }

    // Part B: Tenant-scoped role WITH an additional non-tenant RLS policy (`env = 'prod'`) on a
    // default `allow_extra_columns = true` table that declares an `ENCRYPTED` column (`secret`)
    // and declared `env`, while the tenant key arrives as an UNDECLARED mixed-case extra
    // (`Project_ID`). Because an ENCRYPTED column exists, startup reconcile takes the projected
    // scan branch (NOT full rows) and MUST still project undeclared mixed-case `Project_ID`
    // across both WAL memtable and flushed `.ctseg` segments while excluding shredded `secret`,
    // rejecting trailing `t2/prod` rows after restart.
    let dir2 = temp_dir("mv_tenant_rls_no_cross_tenant");
    let make_extra_tenant_rows = |start_id: i64, n: i64, proj: &str, env: &str| {
        (start_id..start_id + n)
            .map(|id| {
                let mut r = BTreeMap::new();
                r.insert("id".into(), JsonValue::Int(id));
                r.insert("Project_ID".into(), JsonValue::String(proj.into()));
                r.insert("env".into(), JsonValue::String(env.into()));
                r.insert("bucket".into(), JsonValue::Int(id % 3));
                r.insert("secret".into(), JsonValue::String(format!("s-{id}")));
                r
            })
            .collect::<Vec<_>>()
    };
    {
        let mut cfg = DbConfig::new(&dir2);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        add_tenant_write_role(&db, "role_t1_rls", "k_t1_rls", "t1");
        db.create_policy(RlsPolicy {
            policy_name: "pol_ct_env".into(),
            table_name: "ct_rls".into(),
            role_name: "role_t1_rls".into(),
            filter_column: "env".into(),
            filter_value: "prod".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.query("CREATE ENCRYPTION KEY 'krls'").unwrap();
        db.query(
            "CREATE TABLE ct_rls (id UInt64, env String, bucket UInt8, \
             secret String ENCRYPTED WITH KEY 'krls') ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query_as_role(
            "CREATE MATERIALIZED VIEW mv_rls ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct_rls GROUP BY bucket",
            Some("role_t1_rls"),
        )
        .unwrap();

        // Insert 4 matching t1/prod rows, then a flushed trailing batch of 3 t2/prod rows and an
        // unflushed WAL memtable trailing batch of 3 t2/prod rows (live path rejects both so
        // matched == 0 and cursor stays at 4 on disk). Because `ct_rls` declares an ENCRYPTED
        // column (`secret`), reconcile takes the projected scan branch (not full rows) across both
        // flushed `.ctseg` segments and WAL memtable rows.
        db.insert_custom_rows("ct_rls", make_extra_tenant_rows(1, 4, "t1", "prod"))
            .unwrap();
        db.insert_custom_rows("ct_rls", make_extra_tenant_rows(5, 3, "t2", "prod"))
            .unwrap();
        db.custom_tables().flush_table("ct_rls").unwrap();
        db.insert_custom_rows("ct_rls", make_extra_tenant_rows(8, 3, "t2", "prod"))
            .unwrap();
    }

    {
        let mut cfg = DbConfig::new(&dir2);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        let mv_total: i64 = db
            .query_as_role(
                "SELECT bucket, countMerge(c) FROM mv_rls GROUP BY bucket",
                Some("role_t1_rls"),
            )
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_total, 4,
            "projected reconcile over allow_extra + ENCRYPTED table must reject t2 rows carrying undeclared Project_ID (flushed + memtable)"
        );

        // Now add another trailing batch of t2/prod rows, flush to `.ctseg`, and shred 'krls'
        // to prove projection excludes shredded `secret` while still projecting undeclared
        // `Project_ID` and rejecting `t2/prod` rows on reopen.
        db.insert_custom_rows("ct_rls", make_extra_tenant_rows(11, 3, "t2", "prod"))
            .unwrap();
        db.custom_tables().flush_table("ct_rls").unwrap();
        db.query("SHRED ENCRYPTION KEY 'krls'").unwrap();
    }

    {
        let mut cfg = DbConfig::new(&dir2);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        let mv_total: i64 = db
            .query_as_role(
                "SELECT bucket, countMerge(c) FROM mv_rls GROUP BY bucket",
                Some("role_t1_rls"),
            )
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_total, 4,
            "projected reconcile with shredded unrelated ENCRYPTED column must still reject t2 rows carrying undeclared Project_ID"
        );
    }

    // Part C: Tenant-scoped role (empty table RLS) on an `allow_extra_columns = true` table with
    // an ENCRYPTED column where the tenant key is an undeclared mixed-case extra (`Project_ID`):
    // startup reconcile must recover both flushed `.ctseg` and WAL memtable `t1` rows (10 total)
    // and exclude `t2` rows.
    let dir3 = temp_dir("mv_tenant_extra_recover");
    {
        let mut cfg = DbConfig::new(&dir3);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        add_tenant_write_role(&db, "role_t1_ex", "k_t1_ex", "t1");
        db.query("CREATE ENCRYPTION KEY 'kex'").unwrap();
        db.query_as_role(
            "CREATE TABLE ct_ex (id UInt64, bucket UInt8, \
             secret String ENCRYPTED WITH KEY 'kex') ENGINE = MergeTree ORDER BY id",
            Some("role_t1_ex"),
        )
        .unwrap();
        db.query_as_role(
            "CREATE MATERIALIZED VIEW mv_ex ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct_ex GROUP BY bucket",
            Some("role_t1_ex"),
        )
        .unwrap();

        db.insert_custom_rows("ct_ex", make_extra_tenant_rows(1, 4, "t1", "prod"))
            .unwrap();
        // Simulated crash window: commit 3 flushed t1 rows, 3 memtable t1 rows, and 4 t2 rows
        // directly to base table without feeding MV.
        db.custom_tables()
            .insert_rows("ct_ex", make_extra_tenant_rows(5, 3, "t1", "prod"))
            .unwrap();
        db.custom_tables().flush_table("ct_ex").unwrap();
        db.custom_tables()
            .insert_rows("ct_ex", make_extra_tenant_rows(8, 3, "t1", "prod"))
            .unwrap();
        db.custom_tables()
            .insert_rows("ct_ex", make_extra_tenant_rows(11, 4, "t2", "prod"))
            .unwrap();
    }

    {
        let mut cfg = DbConfig::new(&dir3);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        let mv_total: i64 = db
            .query_as_role(
                "SELECT bucket, countMerge(c) FROM mv_ex GROUP BY bucket",
                Some("role_t1_ex"),
            )
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_total, 10,
            "tenant-scoped MV over allow_extra + ENCRYPTED table must recover all 10 t1 rows (flushed + memtable) carrying undeclared Project_ID"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir3);
}

#[test]
fn custom_table_mv_does_not_absorb_preexisting_rows_after_rename_table() {
    let dir = temp_dir("mv_rename_table_no_absorb");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE ct (id UInt64, bucket UInt8, marker String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_ct ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
        )
        .unwrap();
        db.insert_custom_rows("ct", make_ct_batch(1, 4)).unwrap();

        // Populate a separate table `ct_new` with 10 pre-existing rows, then swap it into `ct`.
        db.query(
            "CREATE TABLE ct_new (id UInt64, bucket UInt8, marker String) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.insert_custom_rows("ct_new", make_ct_batch(100, 10))
            .unwrap();

        db.query("DROP TABLE ct").unwrap();
        db.query("RENAME TABLE ct_new TO ct").unwrap();
    }

    // Reopen with no new inserts: MV must keep its 4 pre-swap rows and NOT absorb `ct_new`'s 10.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mv_total: i64 = db
            .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket")
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_total, 4,
            "reopen after DROP + RENAME TABLE must not absorb renamed table's pre-existing rows"
        );

        // Post-rename inserts into `ct` still flow incrementally into `mv_ct`.
        db.insert_custom_rows("ct", make_ct_batch(200, 3)).unwrap();
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mv_total: i64 = db
            .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket")
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(mv_total, 7);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_reconciles_recreated_table_after_rename_away_and_drop_crash() {
    // Part A: `RENAME TABLE ct TO ct_old` + `CREATE TABLE ct` + simulated crash before MV WAL.
    // The MV previously had cursor 20 on old `ct`; renaming away and recreating `ct` must reset
    // the cursor so startup reconciliation recovers rows 1..=6 of the recreated table.
    let dir = temp_dir("mv_rename_away_recreate_crash");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_ct ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
        )
        .unwrap();
        db.insert_custom_rows("ct", make_ct_batch(1, 20)).unwrap();

        db.query("RENAME TABLE ct TO ct_old").unwrap();
        db.query(
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();

        // Simulate crash between base-table WAL commit and MV WAL commit on the recreated table.
        db.custom_tables()
            .insert_rows("ct", make_ct_batch(101, 6))
            .unwrap();
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mv_total: i64 = db
            .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket")
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_total, 26,
            "reconcile must recover all 6 rows of recreated `ct` after RENAME TABLE ct TO ct_old"
        );
    }

    // Part B: Simulate a crash AFTER `drop_table_checked_in` committed and BEFORE MV cursor reset
    // persisted (leaving stale high cursor `50` on disk), followed by direct table recreation
    // with 5 committed rows (`max_write_seq = 5 < 50`). Startup self-heal must detect
    // `mv_cursor > table_max_write_seq`, reset the stale cursor, and reconcile all 5 rows.
    let dir2 = temp_dir("mv_drop_crash_stale_cursor_heal");
    {
        let db = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
        db.query(
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_ct ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
        )
        .unwrap();
        db.insert_custom_rows("ct", make_ct_batch(1, 50)).unwrap();
        let schema = db.custom_tables().describe_table("ct").unwrap();

        // Skip SQL DROP/CREATE MV cursor hooks to simulate a crash between table drop/create
        // and MV cursor reset: `mv_ct` still has durable cursor 50 while recreated `ct` starts at 1.
        db.custom_tables().drop_table("ct").unwrap();
        db.custom_tables().create_table(schema, false).unwrap();
        db.custom_tables()
            .insert_rows("ct", make_ct_batch(201, 5))
            .unwrap();
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
        let mv_total: i64 = db
            .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket")
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_total, 55,
            "open-time stale-cursor self-heal must reset cursor 50 > max_seq 5 and reconcile all 5 rows"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn custom_table_mv_rust_api_drop_recreate_live_insert_and_crash_no_double_count() {
    // Reproduces drop+recreate directly through the public `db.custom_tables()` Rust API (with no
    // SQL DROP/CREATE MV hooks):
    // 1. Live `db.insert_custom_rows` after direct drop+recreate must immediately detect the new
    //    `table_uuid`, reset cursor to 0 -> 5, and NOT double-count those 5 rows on a clean reopen!
    // 2. A subsequent crash-injected write before MV WAL on another direct drop+recreate must
    //    still self-heal via `table_uuid` mismatch at open and reconcile all 5 rows!
    let dir = temp_dir("mv_rust_api_recreate_uuid");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE ct (id UInt64, bucket UInt8, marker String) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_ct ENGINE = AggregatingMergeTree ORDER BY bucket POPULATE AS \
             SELECT bucket, countState() AS c FROM ct GROUP BY bucket",
        )
        .unwrap();
        db.insert_custom_rows("ct", make_ct_batch(1, 20)).unwrap();
        let schema = db.custom_tables().describe_table("ct").unwrap();

        // Direct Rust-API drop & recreate (no SQL hooks), then live insert of 5 rows.
        db.custom_tables().drop_table("ct").unwrap();
        db.custom_tables().create_table(schema, false).unwrap();
        db.insert_custom_rows("ct", make_ct_batch(101, 5)).unwrap();

        let mv_live: i64 = db
            .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket")
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(mv_live, 25);
    }

    // Clean reopen MUST keep exact 25 (NOT 30 from double-counting the 5 live-folded rows!).
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mv_after_clean_reopen: i64 = db
            .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket")
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_after_clean_reopen, 25,
            "clean reopen after Rust-API drop+recreate + live insert must not double-count"
        );

        // Now drop+recreate directly again and simulate a crash before MV WAL (5 rows committed
        // to base table only).
        let schema = db.custom_tables().describe_table("ct").unwrap();
        db.custom_tables().drop_table("ct").unwrap();
        db.custom_tables().create_table(schema, false).unwrap();
        db.custom_tables()
            .insert_rows("ct", make_ct_batch(201, 5))
            .unwrap();
    }

    // Reopen detects the new `table_uuid`, resets cursor to 0, and reconciles all 5 rows (30 total).
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mv_after_crash_reopen: i64 = db
            .query("SELECT bucket, countMerge(c) FROM mv_ct GROUP BY bucket")
            .unwrap()
            .rows
            .iter()
            .map(|r| r[1].as_i64().unwrap_or(0))
            .sum();
        assert_eq!(
            mv_after_crash_reopen, 30,
            "reopen after Rust-API drop+recreate + crash before MV WAL must reconcile all 5 rows"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 3. Branch-Pinned Segments Do Not Suspend Span Retention Expiry on Main
// =================================================================================================

#[test]
fn branch_pinned_expired_segments_hide_rows_on_main_and_report_pinned_retention() {
    let dir = temp_dir("branch_retention_main");
    let now = now_unix_nanos();
    let day_ns = 86_400u64 * 1_000_000_000;
    let old_ns = now.saturating_sub(400 * day_ns);
    let recent_ns = now.saturating_sub(day_ns);
    let cutoff_ns = now.saturating_sub(365 * day_ns);

    let open_db = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["admin_ret_key".into()];
        TrajectDb::open(cfg).unwrap()
    };

    let expired_seg_path: PathBuf;
    {
        let db = open_db();
        add_tenant_write_role(&db, "ta", "key_ta", "t-A");
        add_tenant_write_role(&db, "tb", "key_tb", "t-B");

        // Segment 1: expired spans (400 days old) for both tenants t-A and t-B.
        let mut old_spans = Vec::with_capacity(200);
        for i in 0..100 {
            old_spans.push(make_span("t-A", &format!("OLDA_{i}"), old_ns + i as u64));
            old_spans.push(make_span("t-B", &format!("OLDB_{i}"), old_ns + 1000 + i as u64));
        }
        db.ingest_spans(old_spans).unwrap();
        db.flush().unwrap();

        // Segment 2: recent spans (1 day old) for both tenants t-A and t-B.
        let mut new_spans = Vec::with_capacity(40);
        for i in 0..20 {
            new_spans.push(make_span("t-A", &format!("NEWA_{i}"), recent_ns + i as u64));
            new_spans.push(make_span("t-B", &format!("NEWB_{i}"), recent_ns + 1000 + i as u64));
        }
        db.ingest_spans(new_spans).unwrap();
        db.flush().unwrap();

        // Tenant role `ta` creates branch `a1` pinning segments [1, 2].
        let br_meta = db.create_branch("a1", None, "t-A", "tenant branch").unwrap();
        assert_eq!(br_meta.base_segment_ids.len(), 2);
        let expired_sid = br_meta.base_segment_ids[0];
        expired_seg_path = dir
            .join("segments")
            .join(format!("seg_{expired_sid:08}.tseg"));
        assert!(expired_seg_path.exists());

        // Set 365-day retention expiry policy.
        db.set_retention_policy(RetentionPolicy {
            policy_id: "default_retention".into(),
            warm_after_secs: Some(7 * 86_400),
            cold_after_secs: Some(30 * 86_400),
            tape_after_secs: Some(90 * 86_400),
            expire_after_secs: Some(365 * 86_400),
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .unwrap();

        // Run SQL APPLY RETENTION, OPTIMIZE TABLE spans FINAL, and VACUUM.
        let ret_sql = db.query("APPLY RETENTION").unwrap();
        let ret_extra = ret_sql.extra_json.as_ref().unwrap();
        assert_eq!(
            ret_extra.get("expired").and_then(JsonValue::as_i64),
            Some(1),
            "expected expired=1 on first APPLY RETENTION, got {ret_extra:?}"
        );
        assert_eq!(
            ret_extra
                .get("pinned_expired_segments")
                .and_then(JsonValue::as_i64),
            Some(1),
            "expected pinned_expired_segments=1, got {ret_extra:?}"
        );
        assert!(
            ret_extra
                .get("pinned_expired_bytes")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                > 0,
            "expected pinned_expired_bytes > 0, got {ret_extra:?}"
        );
        assert!(
            expired_seg_path.exists(),
            "pinned .tseg file must remain intact on disk while branch exists"
        );

        db.query("OPTIMIZE TABLE spans FINAL").unwrap();
        db.query("VACUUM").unwrap();

        // Main must return 0 expired rows for admin AND for every tenant role (`ta`, `tb`).
        let admin_old = db
            .query(&format!(
                "SELECT count() FROM spans WHERE start_ns < {cutoff_ns}"
            ))
            .unwrap();
        assert_eq!(admin_old.rows[0][0], JsonValue::Int(0));

        let tb_old = db
            .query_as_role(
                "SELECT count() FROM spans WHERE output_text LIKE 'OLDB%'",
                Some("tb"),
            )
            .unwrap();
        assert_eq!(tb_old.rows[0][0], JsonValue::Int(0));

        let ta_old = db
            .query_as_role(
                "SELECT count() FROM spans WHERE output_text LIKE 'OLDA%'",
                Some("ta"),
            )
            .unwrap();
        assert_eq!(ta_old.rows[0][0], JsonValue::Int(0));

        // Recent spans remain queryable for every tenant.
        let tb_new = db
            .query_as_role("SELECT count() FROM spans", Some("tb"))
            .unwrap();
        assert_eq!(tb_new.rows[0][0], JsonValue::Int(20));
        let ta_new = db
            .query_as_role("SELECT count() FROM spans", Some("ta"))
            .unwrap();
        assert_eq!(ta_new.rows[0][0], JsonValue::Int(20));
    }

    // Restart and re-verify via REST `POST /api/v1/admin/retention` and SQL queries.
    {
        let db = open_db();
        let rest_resp = handle_request(
            &db,
            &http_req("POST", "/api/v1/admin/retention", "admin_ret_key", Vec::new()),
        );
        assert_eq!(rest_resp.status, 200);
        let rest_json = json::parse(std::str::from_utf8(&rest_resp.body).unwrap()).unwrap();
        assert_eq!(
            rest_json
                .get("pinned_expired_segments")
                .and_then(JsonValue::as_i64),
            Some(1),
            "REST retention must report pinned_expired_segments=1 after restart: {rest_json:?}"
        );
        assert!(
            rest_json
                .get("pinned_expired_bytes")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                > 0
        );

        let admin_old = db
            .query(&format!(
                "SELECT count() FROM spans WHERE start_ns < {cutoff_ns}"
            ))
            .unwrap();
        assert_eq!(admin_old.rows[0][0], JsonValue::Int(0));
        let tb_old = db
            .query_as_role(
                "SELECT count() FROM spans WHERE output_text LIKE 'OLDB%'",
                Some("tb"),
            )
            .unwrap();
        assert_eq!(tb_old.rows[0][0], JsonValue::Int(0));

        // Drop the tenant branch and re-run APPLY RETENTION -> pinned segment is now unlinked.
        db.drop_branch("a1", "t-A").unwrap();
        let after_drop = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(
            after_drop
                .get("pinned_expired_segments")
                .and_then(JsonValue::as_i64),
            Some(0)
        );
        assert_eq!(
            after_drop
                .get("pinned_expired_bytes")
                .and_then(JsonValue::as_i64),
            Some(0)
        );
        assert!(
            !expired_seg_path.exists(),
            "expired segment must be unlinked once the last pinning branch is dropped"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn branch_pinned_retention_respects_apply_level_gate() {
    let dir = temp_dir("branch_retention_apply_level");
    let now = now_unix_nanos();
    let day_ns = 86_400u64 * 1_000_000_000;
    let old_ns = now.saturating_sub(400 * day_ns);
    let cutoff_ns = now.saturating_sub(365 * day_ns);

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.ingest_spans(vec![make_span("t-A", "OLDA", old_ns)]).unwrap();
    db.flush().unwrap();
    db.create_branch("pin1", None, "t-A", "pin").unwrap();
    db.set_retention_policy(RetentionPolicy {
        policy_id: "default_retention".into(),
        warm_after_secs: Some(7 * 86_400),
        cold_after_secs: Some(30 * 86_400),
        tape_after_secs: Some(90 * 86_400),
        expire_after_secs: Some(365 * 86_400),
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: now,
    })
    .unwrap();

    // Level-1 replicated apply preserves pre-level-2 skip of pinned expired segments.
    {
        let _lvl1 = ApplyLevelScope::enter(1);
        let r1 = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(r1.get("expired").and_then(JsonValue::as_i64), Some(0));
        let cnt = db
            .query(&format!("SELECT count() FROM spans WHERE start_ns < {cutoff_ns}"))
            .unwrap();
        assert_eq!(cnt.rows[0][0], JsonValue::Int(1));
    }

    // Level-2 replicated apply activates pinned-segment soft-deletion on main.
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let r2 = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(r2.get("expired").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            r2.get("pinned_expired_segments").and_then(JsonValue::as_i64),
            Some(1)
        );
        let cnt = db
            .query(&format!("SELECT count() FROM spans WHERE start_ns < {cutoff_ns}"))
            .unwrap();
        assert_eq!(cnt.rows[0][0], JsonValue::Int(0));
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn branch_pinned_retention_rule_eval_read_error_fails_without_soft_deleting() {
    let dir = temp_dir("branch_retention_rule_eval_err");
    let now = now_unix_nanos();
    let day_ns = 86_400u64 * 1_000_000_000;
    let old_ns = now.saturating_sub(400 * day_ns);

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut protected = make_span("t-A", "KEEP_ME", old_ns);
    protected.attributes.insert(
        "retention_tag".into(),
        JsonValue::String("legal_hold".into()),
    );
    db.ingest_spans(vec![protected]).unwrap();
    db.flush().unwrap();
    let br = db.create_branch("pin_err", None, "t-A", "pin").unwrap();
    let pinned_sid = br.base_segment_ids[0];
    let seg_path = dir
        .join("segments")
        .join(format!("seg_{pinned_sid:08}.tseg"));
    let tdv_path = dir
        .join("segments")
        .join(format!("seg_{pinned_sid:08}.tdv"));

    db.set_retention_policy(RetentionPolicy {
        policy_id: "rule_hold".into(),
        warm_after_secs: Some(7 * 86_400),
        cold_after_secs: Some(30 * 86_400),
        tape_after_secs: Some(90 * 86_400),
        expire_after_secs: Some(365 * 86_400),
        keep_eval_scores_forever: true,
        rules: vec![RetentionRule {
            rule_id: "legal_hold_rule".into(),
            match_field: "retention_tag".into(),
            match_value: Some("legal_hold".into()),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(2000 * 86_400),
            never_expire: true,
        }],
        created_ns: now,
    })
    .unwrap();

    // Corrupt the pinned segment's bytes in-place (preserving file length while footer metadata
    // stays loaded in memory) so `visit_live_span_bytes` returns a CRC/decode error during
    // level-2 rule evaluation.
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut bytes = fs::read(&seg_path).unwrap();
        assert!(bytes.len() > 64);
        for b in &mut bytes {
            *b ^= 0xFF;
        }
        let mut f = fs::OpenOptions::new().write(true).open(&seg_path).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&bytes).unwrap();
        f.sync_data().unwrap();
    }

    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let res = db.apply_retention(None, None, Some(now));
        assert!(
            res.is_err(),
            "level-2 APPLY RETENTION must propagate pinned-segment read error instead of soft-deleting: {res:?}"
        );
    }
    assert!(
        !tdv_path.exists(),
        "pinned segment must NOT be soft-deleted when rule evaluation fails to read it"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_reconcile_projects_arg_max_and_expression_filters() {
    let dir = temp_dir("mv_reconcile_argmax_expr");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE ct_am (k String, val String, ts Int64, a Int64, b Int64) \
             ENGINE = MergeTree ORDER BY ts",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_am ENGINE = AggregatingMergeTree ORDER BY k AS \
             SELECT k, argMaxState(val, ts) AS latest_val, countState() AS c \
             FROM ct_am WHERE a + b > 10 GROUP BY k",
        )
        .unwrap();
        // Seed initial matching row so MV persists a checkpoint/WAL at seq 1.
        let mut r1 = BTreeMap::new();
        r1.insert("k".into(), JsonValue::String("g1".into()));
        r1.insert("val".into(), JsonValue::String("v1".into()));
        r1.insert("ts".into(), JsonValue::Int(100));
        r1.insert("a".into(), JsonValue::Int(6));
        r1.insert("b".into(), JsonValue::Int(6));
        db.insert_custom_rows("ct_am", vec![r1]).unwrap();
        db.flush().unwrap();
    }

    // Snapshot MV state at seq 1, then insert 2 more rows (one matching `a+b > 10` with higher
    // `ts`, one non-matching) and roll MV files back to seq 1 to simulate crash before MV WAL.
    let mv_dir = dir.join("mv_states");
    let snap = dir.join("mv_snap_seq1");
    fs::create_dir_all(&snap).unwrap();
    for entry in fs::read_dir(&mv_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            fs::copy(&p, snap.join(p.file_name().unwrap())).unwrap();
        }
    }
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let mut r2 = BTreeMap::new();
        r2.insert("k".into(), JsonValue::String("g1".into()));
        r2.insert("val".into(), JsonValue::String("v2_latest".into()));
        r2.insert("ts".into(), JsonValue::Int(200));
        r2.insert("a".into(), JsonValue::Int(7));
        r2.insert("b".into(), JsonValue::Int(8));
        let mut r3 = BTreeMap::new();
        r3.insert("k".into(), JsonValue::String("g1".into()));
        r3.insert("val".into(), JsonValue::String("v3_filtered".into()));
        r3.insert("ts".into(), JsonValue::Int(300));
        r3.insert("a".into(), JsonValue::Int(1));
        r3.insert("b".into(), JsonValue::Int(2));
        db.insert_custom_rows("ct_am", vec![r2, r3]).unwrap();
        db.custom_tables().flush_table("ct_am").unwrap();
    }
    for entry in fs::read_dir(&mv_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
    for entry in fs::read_dir(&snap).unwrap() {
        let p = entry.unwrap().path();
        fs::copy(&p, mv_dir.join(p.file_name().unwrap())).unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let res = db
        .query("SELECT k, argMaxMerge(latest_val), countMerge(c) FROM mv_am GROUP BY k")
        .unwrap();
    assert_eq!(res.rows.len(), 1, "expected 1 group, got {:?}", res.rows);
    assert_eq!(res.rows[0][0], JsonValue::String("g1".into()));
    assert_eq!(res.rows[0][1], JsonValue::String("v2_latest".into()));
    assert_eq!(res.rows[0][2], JsonValue::Int(2));
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_upgrade_rollback_reupgrade_no_double_count() {
    let dir = temp_dir("mv_rollback_reupgrade");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE ct_rb (k String, v Int64) ENGINE = MergeTree ORDER BY k")
            .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_rb ENGINE = AggregatingMergeTree ORDER BY k AS \
             SELECT k, sumState(v) AS s, countState() AS c FROM ct_rb GROUP BY k",
        )
        .unwrap();
        let make_kv = |k: &str, start: i64, count: i64| -> Vec<BTreeMap<String, JsonValue>> {
            (start..start + count)
                .map(|v| {
                    let mut m = BTreeMap::new();
                    m.insert("k".into(), JsonValue::String(k.into()));
                    m.insert("v".into(), JsonValue::Int(v));
                    m
                })
                .collect()
        };
        // Batch 1 + flush -> writes `.bin` checkpoint carrying `applied_custom_seq = 2`.
        db.insert_custom_rows("ct_rb", make_kv("a", 1, 2)).unwrap();
        db.flush().unwrap();
        // Batch 2 -> writes a WAL delta on top of the `.bin` checkpoint.
        db.insert_custom_rows("ct_rb", make_kv("a", 3, 2)).unwrap();
    }

    // Rewrite `mv_rb.wal` stripping `applied_custom_seq` / `applied_custom_ranges` /
    // `applied_custom_table_uuid` from every frame to match an older build (v1.12.0/dev)
    // that wrote deltas after a rollback from this build's `.bin` checkpoint.
    let wal_path = dir.join("mv_states").join("mv_rb.wal");
    let raw = fs::read(&wal_path).unwrap();
    assert!(raw.len() > 8, "expected MV WAL frames after batch 2");
    let mut rewritten = raw[..8].to_vec();
    let mut off = 8usize;
    let mut frames_stripped = 0usize;
    while off < raw.len() {
        let seq = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        let len = u32::from_le_bytes(raw[off + 8..off + 12].try_into().unwrap()) as usize;
        let payload = &raw[off + 16..off + 16 + len];
        let mut parsed =
            trajectdb::codec::json::parse(std::str::from_utf8(payload).unwrap()).unwrap();
        if let JsonValue::Object(ref mut obj) = parsed {
            obj.remove("applied_custom_seq");
            obj.remove("applied_custom_ranges");
            obj.remove("applied_custom_table_uuid");
        }
        let new_payload = parsed.to_canonical_string().into_bytes();
        let new_crc = trajectdb::crypto::crc32c::crc32c(&new_payload);
        rewritten.extend_from_slice(&seq.to_le_bytes());
        rewritten.extend_from_slice(&(new_payload.len() as u32).to_le_bytes());
        rewritten.extend_from_slice(&new_crc.to_le_bytes());
        rewritten.extend_from_slice(&new_payload);
        off += 16 + len;
        frames_stripped += 1;
    }
    assert!(frames_stripped >= 1);
    fs::write(&wal_path, &rewritten).unwrap();

    // Re-open on current build: must NOT double-count Batch 2 (expected sum=10, count=4).
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let res = db
        .query("SELECT k, sumMerge(s), countMerge(c) FROM mv_rb GROUP BY k")
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][1].as_f64(), Some(10.0));
    assert_eq!(res.rows[0][2].as_i64(), Some(4));
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_unmatched_batches_persist_cursor_on_flush_and_threshold() {
    use trajectdb::storage::materialized_views::MaterializedViewCatalog;

    let read_disk_watermark = |dir: &PathBuf| -> u64 {
        // Load MV state files directly from disk WITHOUT running TrajectDb::open's startup
        // reconcile loop, so this strictly observes what was durably persisted.
        let cat = MaterializedViewCatalog::open_with_keyring_opts(dir, None, true).unwrap();
        cat.custom_table_watermarks()
            .into_iter()
            .find(|(t, _)| t == "ct_sel")
            .map(|(_, s)| s)
            .unwrap_or(0)
    };

    let dir = temp_dir("mv_unmatched_cursor_persist");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE ct_sel (k String, tag String, v Int64) ENGINE = MergeTree ORDER BY k")
            .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_sel ENGINE = AggregatingMergeTree ORDER BY k AS \
             SELECT k, countState() AS c FROM ct_sel WHERE tag = 'hot' GROUP BY k",
        )
        .unwrap();
        // Insert 70 non-matching batches (> default checkpoint_every = 64) without calling flush().
        for i in 0..70i64 {
            let mut r = BTreeMap::new();
            r.insert("k".into(), JsonValue::String("g".into()));
            r.insert("tag".into(), JsonValue::String("cold".into()));
            r.insert("v".into(), JsonValue::Int(i));
            db.insert_custom_rows("ct_sel", vec![r]).unwrap();
        }
    }
    // Directly verify on-disk MV checkpoint advanced at the 64-batch threshold (and did not
    // magically include the 6 unpersisted tail batches).
    let wm_after_threshold = read_disk_watermark(&dir);
    assert!(
        (64..70).contains(&wm_after_threshold),
        "selective MV on-disk cursor must checkpoint at 64-batch threshold (expected 64..70, got {wm_after_threshold})"
    );

    // Insert 5 more non-matching batches WITHOUT flush(): on-disk cursor must stay below max_seq
    // until flush() is called, proving the disk assertion is non-vacuous.
    let expected_max;
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        for i in 70..75i64 {
            let mut r = BTreeMap::new();
            r.insert("k".into(), JsonValue::String("g".into()));
            r.insert("tag".into(), JsonValue::String("cold".into()));
            r.insert("v".into(), JsonValue::Int(i));
            db.insert_custom_rows("ct_sel", vec![r]).unwrap();
        }
        expected_max = db.custom_tables().current_max_write_seq("ct_sel").unwrap();
        let wm_before_flush = read_disk_watermark(&dir);
        assert!(
            wm_before_flush < expected_max,
            "on-disk MV cursor should lag max_seq ({expected_max}) before flush(), got {wm_before_flush}"
        );
        db.flush().unwrap();
    }
    let wm_after_flush = read_disk_watermark(&dir);
    assert_eq!(
        wm_after_flush, expected_max,
        "flush() must persist zero-match MV cursor to exact max_write_seq on disk"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn custom_table_mv_real_sigkill_subprocess_durability() {
    use std::process::Command;
    use std::time::Duration;

    // Child worker mode: opens DB, continuously inserts batches, prints acked count per batch,
    // until parent sends real SIGKILL.
    if let Ok(worker_dir) = std::env::var("TDB_MV_SIGKILL_WORKER_DIR") {
        let use_tde = std::env::var("TDB_MV_SIGKILL_TDE").as_deref() == Ok("1");
        let mut cfg = DbConfig::new(&worker_dir);
        if use_tde {
            cfg.key_ring = Some(KeyRing::new(1, [0x5Au8; 32]));
        }
        let db = TrajectDb::open(cfg).unwrap();
        for b in 0..200i64 {
            let mut rows = Vec::with_capacity(5);
            for j in 0..5i64 {
                let mut r = BTreeMap::new();
                r.insert("k".into(), JsonValue::String("k0".into()));
                r.insert("v".into(), JsonValue::Int(1));
                r.insert("seq_tag".into(), JsonValue::Int(b * 5 + j));
                rows.push(r);
            }
            db.insert_custom_rows("ct_kill", rows).unwrap();
            println!("ACK:{b}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        return;
    }

    let trials_per_mode: usize = std::env::var("TDB_MV_SIGKILL_TRIALS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    let exe = std::env::current_exe().unwrap();

    for use_tde in [false, true] {
        let dir = temp_dir(if use_tde {
            "mv_real_sigkill_tde"
        } else {
            "mv_real_sigkill_plain"
        });
        let mk_cfg = || {
            let mut cfg = DbConfig::new(&dir);
            if use_tde {
                cfg.key_ring = Some(KeyRing::new(1, [0x5Au8; 32]));
            }
            cfg
        };
        {
            let db = TrajectDb::open(mk_cfg()).unwrap();
            db.query(
                "CREATE TABLE ct_kill (k String, v Int64, seq_tag Int64) ENGINE = MergeTree ORDER BY seq_tag",
            )
            .unwrap();
            db.query(
                "CREATE MATERIALIZED VIEW mv_kill ENGINE = AggregatingMergeTree ORDER BY k AS \
                 SELECT k, sumState(v) AS s, countState() AS c FROM ct_kill GROUP BY k",
            )
            .unwrap();
            db.flush().unwrap();
        }

        let mut total_acked_batches = 0i64;
        let mut last_base_cnt = 0i64;
        for trial in 0..trials_per_mode {
            let mut child = Command::new(&exe)
                .args([
                    "e2e_storage_retention_mv_migrations::custom_table_mv_real_sigkill_subprocess_durability",
                    "--exact",
                    "--nocapture",
                ])
                .env("TDB_MV_SIGKILL_WORKER_DIR", dir.to_str().unwrap())
                .env("TDB_MV_SIGKILL_TDE", if use_tde { "1" } else { "0" })
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let delay_ms = 15 + ((trial as u64 * 17) % 65);
            std::thread::sleep(Duration::from_millis(delay_ms));
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            let acked_batches = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| l.starts_with("ACK:"))
                .count() as i64;
            total_acked_batches += acked_batches;

            let db = TrajectDb::open(mk_cfg()).unwrap();
            let base_res = db
                .query("SELECT COUNT(*), COALESCE(SUM(v), 0) FROM ct_kill")
                .unwrap();
            let base_cnt = base_res.rows[0][0].as_i64().unwrap();
            let base_sum = base_res.rows[0][1].as_i64().unwrap();
            let mv_res = db
                .query("SELECT countMerge(c), sumMerge(s) FROM mv_kill")
                .unwrap();
            let (mv_cnt, mv_sum) = if mv_res.rows.is_empty() {
                (0, 0)
            } else {
                (
                    mv_res.rows[0][0].as_i64().unwrap(),
                    mv_res.rows[0][1].as_i64().unwrap(),
                )
            };
            assert_eq!(
                base_cnt, mv_cnt,
                "tde={use_tde} trial={trial}: base_cnt={base_cnt} != mv_cnt={mv_cnt}"
            );
            assert_eq!(
                base_sum, mv_sum,
                "tde={use_tde} trial={trial}: base_sum={base_sum} != mv_sum={mv_sum}"
            );
            assert!(
                base_cnt >= total_acked_batches * 5,
                "tde={use_tde} trial={trial}: lost acknowledged rows base_cnt={base_cnt} < acked={}",
                total_acked_batches * 5
            );
            last_base_cnt = base_cnt;
        }
        eprintln!(
            "SIGKILL durability summary: tde={use_tde} trials={trials_per_mode} divergences=0 \
             acked_batches={total_acked_batches} final_rows={last_base_cnt}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn custom_table_mv_reconcile_streams_multi_tile_segment() {
    // 40,000 rows span 2 CT_TILE_ROWS (32,768) tiles inside a single flushed TDE `.ctseg`,
    // proving tile-by-tile chunk-bounded reconciliation recovers missed rows across tile
    // boundaries and skips update ranges accurately.
    let dir = temp_dir("mv_multi_tile_stream");
    let mk_cfg = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, [0x33u8; 32]));
        cfg
    };
    let saved_mv_bin;
    {
        let db = TrajectDb::open(mk_cfg()).unwrap();
        db.query(
            "CREATE TABLE ct_tile (id Int64, k String, payload String, v Int64) \
             ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_tile ENGINE = AggregatingMergeTree ORDER BY k AS \
             SELECT k, sumState(v) AS s, countState() AS c FROM ct_tile GROUP BY k",
        )
        .unwrap();
        // Batch 1: 1,000 rows committed to both table and MV, then checkpoint MV.
        let b1: Vec<BTreeMap<String, JsonValue>> = (0..1_000i64)
            .map(|i| {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::Int(i));
                m.insert("k".into(), JsonValue::String(format!("g{}", i % 4)));
                m.insert("payload".into(), JsonValue::String(format!("p-{i:06}")));
                m.insert("v".into(), JsonValue::Int(1));
                m
            })
            .collect();
        db.insert_custom_rows("ct_tile", b1).unwrap();
        db.flush().unwrap();
        saved_mv_bin = fs::read(dir.join("mv_states").join("mv_tile.bin")).unwrap();

        // Batch 2: 39,000 more rows (total 40,000 > CT_TILE_ROWS = 32,768) flushed into a single
        // compacted multi-tile `.ctseg` segment.
        let b2: Vec<BTreeMap<String, JsonValue>> = (1_000..40_000i64)
            .map(|i| {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::Int(i));
                m.insert("k".into(), JsonValue::String(format!("g{}", i % 4)));
                m.insert("payload".into(), JsonValue::String(format!("p-{i:06}")));
                m.insert("v".into(), JsonValue::Int(1));
                m
            })
            .collect();
        db.insert_custom_rows("ct_tile", b2).unwrap();
        db.flush().unwrap();
        db.custom_tables().compact_table("ct_tile").unwrap();
    }
    // Roll MV state back to after Batch 1 (simulating crash where 39,000 rows across 2 tiles
    // were flushed to `.ctseg` before MV persisted them).
    fs::write(dir.join("mv_states").join("mv_tile.bin"), &saved_mv_bin).unwrap();
    let _ = fs::remove_file(dir.join("mv_states").join("mv_tile.wal"));

    let db = TrajectDb::open(mk_cfg()).unwrap();
    let mv_res = db
        .query("SELECT k, sumMerge(s), countMerge(c) FROM mv_tile GROUP BY k ORDER BY k")
        .unwrap();
    assert_eq!(mv_res.rows.len(), 4);
    for row in &mv_res.rows {
        assert_eq!(row[1].as_f64(), Some(10_000.0));
        assert_eq!(row[2].as_i64(), Some(10_000));
    }
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_rollback_update_reupgrade_no_inflation() {
    // Simulates: upgrade to this build -> flush table & MV -> roll back to older build that runs
    // `ALTER TABLE ... UPDATE` (writing higher write_seq rows and rewriting `manifest.json`
    // WITHOUT `update_seq_tracking` / `update_seq_ranges`, and writing no MV delta) -> re-upgrade.
    // Re-upgrade must NOT replay the untracked older-build rewrite rows into the MV, while new
    // post-reupgrade inserts still reconcile normally.
    let dir = temp_dir("mv_rollback_update_reupgrade");
    let saved_mv_bin;
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE ct_rbu (k String, v Int64) ENGINE = MergeTree ORDER BY k")
            .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_rbu ENGINE = AggregatingMergeTree ORDER BY k AS \
             SELECT k, sumState(v) AS s, countState() AS c FROM ct_rbu GROUP BY k",
        )
        .unwrap();
        let rows: Vec<BTreeMap<String, JsonValue>> = (1..=4i64)
            .map(|v| {
                let mut m = BTreeMap::new();
                m.insert("k".into(), JsonValue::String("a".into()));
                m.insert("v".into(), JsonValue::Int(v));
                m
            })
            .collect();
        db.insert_custom_rows("ct_rbu", rows).unwrap();
        db.flush().unwrap();
        saved_mv_bin = fs::read(dir.join("mv_states").join("mv_rbu.bin")).unwrap();

        // Perform an in-place UPDATE (allocates higher write_seq values and rewrites manifest).
        db.query("ALTER TABLE ct_rbu UPDATE v = 99 WHERE k = 'a'")
            .unwrap();
    }
    // Restore MV to pre-UPDATE state (older build wrote no MV delta on UPDATE) and strip
    // `update_seq_tracking` + `update_seq_ranges` from `manifest.json` to match an older build.
    fs::write(dir.join("mv_states").join("mv_rbu.bin"), &saved_mv_bin).unwrap();
    let _ = fs::remove_file(dir.join("mv_states").join("mv_rbu.wal"));
    let manifest_path = dir
        .join("custom_tables")
        .join("ct_rbu")
        .join("manifest.json");
    let mraw = fs::read_to_string(&manifest_path).unwrap();
    let mut mparsed = trajectdb::codec::json::parse(&mraw).unwrap();
    if let JsonValue::Object(ref mut obj) = mparsed {
        obj.remove("update_seq_tracking");
        obj.remove("update_seq_ranges");
        obj.remove("payload_crc32c");
    }
    fs::write(&manifest_path, mparsed.to_canonical_string()).unwrap();

    // Re-open on current build: MV must stay at original sum=10, count=4 (zero inflation!).
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let res = db
            .query("SELECT k, sumMerge(s), countMerge(c) FROM mv_rbu GROUP BY k")
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][1].as_f64(), Some(10.0));
        assert_eq!(res.rows[0][2].as_i64(), Some(4));

        // Manifest is now upgraded to track updates again, and new inserts still reconcile cleanly.
        let mut r = BTreeMap::new();
        r.insert("k".into(), JsonValue::String("a".into()));
        r.insert("v".into(), JsonValue::Int(5));
        db.insert_custom_rows("ct_rbu", vec![r]).unwrap();
    }
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let res = db
        .query("SELECT k, sumMerge(s), countMerge(c) FROM mv_rbu GROUP BY k")
        .unwrap();
    assert_eq!(res.rows[0][1].as_f64(), Some(15.0));
    assert_eq!(res.rows[0][2].as_i64(), Some(5));
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_http_idempotency_key_survives_restart_retry() {
    use std::collections::HashMap;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let dir = temp_dir("mv_http_idem_restart");
    let mk_sql_req = |key: &str, sql: &str| {
        let mut headers = HashMap::new();
        headers.insert("content-type".into(), "application/json".into());
        headers.insert("idempotency-key".into(), key.into());
        let mut body = BTreeMap::new();
        body.insert("query".into(), JsonValue::String(sql.into()));
        HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers,
            body: JsonValue::Object(body).to_canonical_string().into_bytes(),
        }
    };
    let mk_ch_req = |key: &str, payload: &str| {
        let mut headers = HashMap::new();
        headers.insert("content-type".into(), "text/plain".into());
        headers.insert("idempotency-key".into(), key.into());
        HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20ct_idem%20FORMAT%20JSONEachRow".into(),
            headers,
            body: payload.as_bytes().to_vec(),
        }
    };

    let sql_insert = "INSERT INTO ct_idem (k, v) VALUES ('a', 10), ('a', 20)";
    let ch_payload = "{\"k\":\"a\",\"v\":30}\n{\"k\":\"a\",\"v\":40}\n";
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE ct_idem (k String, v Int64) ENGINE = MergeTree ORDER BY k")
            .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_idem ENGINE = AggregatingMergeTree ORDER BY k AS \
             SELECT k, sumState(v) AS s, countState() AS c FROM ct_idem GROUP BY k",
        )
        .unwrap();
        let r1 = handle_request(&db, &mk_sql_req("idem-sql-1", sql_insert));
        assert_eq!(r1.status, 200, "initial SQL INSERT failed: {}", r1.status);
        let r2 = handle_request(&db, &mk_ch_req("idem-ch-1", ch_payload));
        assert_eq!(r2.status, 200, "initial CH INSERT failed: {}", r2.status);
    }

    // Reopen fresh TrajectDb (empty in-memory HTTP receipt cache!) and retry both writes with
    // the exact same Idempotency-Keys: neither base table nor MV may double-count.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let r1 = handle_request(&db, &mk_sql_req("idem-sql-1", sql_insert));
        assert_eq!(r1.status, 200, "retried SQL INSERT failed: {}", r1.status);
        let r2 = handle_request(&db, &mk_ch_req("idem-ch-1", ch_payload));
        assert_eq!(r2.status, 200, "retried CH INSERT failed: {}", r2.status);

        let base = db
            .query("SELECT COUNT(*), SUM(v) FROM ct_idem")
            .unwrap();
        assert_eq!(base.rows[0][0].as_i64(), Some(4));
        assert_eq!(base.rows[0][1].as_f64().or_else(|| base.rows[0][1].as_i64().map(|n| n as f64)), Some(100.0));
        let mv = db
            .query("SELECT countMerge(c), sumMerge(s) FROM mv_idem")
            .unwrap();
        assert_eq!(mv.rows[0][0].as_i64(), Some(4));
        assert_eq!(mv.rows[0][1].as_f64().or_else(|| mv.rows[0][1].as_i64().map(|n| n as f64)), Some(100.0));
    }
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn custom_table_mv_http_sql_idempotency_key_survives_sigkill_retry() {
    use std::collections::HashMap;
    use std::process::Command;
    use std::time::Duration;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let mk_sql_req = |batch: i64| {
        let mut headers = HashMap::new();
        headers.insert("content-type".into(), "application/json".into());
        headers.insert("idempotency-key".into(), format!("sigkill-idem-{batch}"));
        let mut body = BTreeMap::new();
        body.insert(
            "query".into(),
            JsonValue::String("INSERT INTO ct_kill_idem (k, v) VALUES ('k0', 7)".into()),
        );
        HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers,
            body: JsonValue::Object(body).to_canonical_string().into_bytes(),
        }
    };

    if let Ok(worker_dir) = std::env::var("TDB_IDEM_SIGKILL_WORKER_DIR") {
        let db = TrajectDb::open(DbConfig::new(&worker_dir)).unwrap();
        for b in 0..80i64 {
            println!("START:{b}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            let resp = handle_request(&db, &mk_sql_req(b));
            assert_eq!(resp.status, 200);
            println!("ACK:{b}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        return;
    }

    let dir = temp_dir("mv_http_idem_sigkill");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE ct_kill_idem (k String, v Int64) ENGINE = MergeTree ORDER BY k")
            .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_kill_idem ENGINE = AggregatingMergeTree ORDER BY k AS \
             SELECT k, sumState(v) AS s, countState() AS c FROM ct_kill_idem GROUP BY k",
        )
        .unwrap();
        db.flush().unwrap();
    }

    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(&exe)
        .args([
            "e2e_storage_retention_mv_migrations::custom_table_mv_http_sql_idempotency_key_survives_sigkill_retry",
            "--exact",
            "--nocapture",
        ])
        .env("TDB_IDEM_SIGKILL_WORKER_DIR", dir.to_str().unwrap())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let stdout_pipe = child.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout_pipe);
    let mut line = String::new();
    let mut max_started: Option<i64> = None;
    let mut acks_seen = 0usize;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        line.clear();
        let n = std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if let Some(b) = trimmed.strip_prefix("START:").and_then(|s| s.parse::<i64>().ok()) {
            max_started = Some(max_started.map_or(b, |prev| prev.max(b)));
            if acks_seen >= 3 {
                // Kill right after a new batch starts so at least 3 acked batches plus an
                // active in-flight batch are interrupted by real SIGKILL.
                let _ = child.kill();
                break;
            }
        } else if trimmed.starts_with("ACK:") {
            acks_seen += 1;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    // Drain any buffered lines emitted before SIGKILL took effect.
    loop {
        line.clear();
        if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
            break;
        }
        if let Some(b) = line
            .trim()
            .strip_prefix("START:")
            .and_then(|s| s.parse::<i64>().ok())
        {
            max_started = Some(max_started.map_or(b, |prev| prev.max(b)));
        }
    }
    let max_started = max_started.expect("worker must have started at least one keyed batch before SIGKILL");

    // Restart and retry EVERY started batch 0..=max_started (both acked and in-flight at SIGKILL)
    // with their exact original Idempotency-Keys: each batch must exist EXACTLY once!
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for b in 0..=max_started {
        let resp = handle_request(&db, &mk_sql_req(b));
        assert_eq!(resp.status, 200, "retry of batch {b} failed: {}", resp.status);
    }
    let expected = max_started + 1;
    let base = db
        .query("SELECT COUNT(*), SUM(v) FROM ct_kill_idem")
        .unwrap();
    let mv = db
        .query("SELECT countMerge(c), sumMerge(s) FROM mv_kill_idem")
        .unwrap();
    assert_eq!(base.rows[0][0].as_i64(), Some(expected));
    assert_eq!(
        base.rows[0][1].as_f64().or_else(|| base.rows[0][1].as_i64().map(|n| n as f64)),
        Some((expected * 7) as f64)
    );
    assert_eq!(mv.rows[0][0].as_i64(), Some(expected));
    assert_eq!(
        mv.rows[0][1].as_f64().or_else(|| mv.rows[0][1].as_i64().map(|n| n as f64)),
        Some((expected * 7) as f64)
    );
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn custom_table_mv_reconcile_reversed_order_by_segment_no_repeat_inflation() {
    // Partitioned flush sorts each partition's `.ctseg` rows by `ORDER BY k`, so inserting
    // descending `k = 5..=1` produces strictly descending physical `write_seq` order
    // (`[6, 5, 4, 3, 2]`). Startup reconciliation must record every reconciled sequence
    // regardless of physical row order so subsequent restarts never re-apply rows and inflate
    // the view.
    let dir = temp_dir("mv_reversed_order_by_seq");
    let saved_mv_bin;
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query(
            "CREATE TABLE ct_rev (p Int64, k Int64, g String, v Int64) \
             ENGINE = MergeTree PARTITION BY p ORDER BY k",
        )
        .unwrap();
        db.query(
            "CREATE MATERIALIZED VIEW mv_rev ENGINE = AggregatingMergeTree ORDER BY g AS \
             SELECT g, sumState(v) AS s, countState() AS c FROM ct_rev GROUP BY g",
        )
        .unwrap();
        let mut seed = BTreeMap::new();
        seed.insert("p".into(), JsonValue::Int(0));
        seed.insert("k".into(), JsonValue::Int(100));
        seed.insert("g".into(), JsonValue::String("a".into()));
        seed.insert("v".into(), JsonValue::Int(1));
        db.insert_custom_rows("ct_rev", vec![seed]).unwrap();
        db.flush().unwrap();
        saved_mv_bin = fs::read(dir.join("mv_states").join("mv_rev.bin")).unwrap();

        // Insert k = 5, 4, 3, 2, 1 in partition p = 0 so write_seq is 2..=6 while physical
        // ORDER BY k order in the flushed/compacted `.ctseg` is strictly descending write_seq:
        // 6, 5, 4, 3, 2.
        for k in (1..=5i64).rev() {
            let mut r = BTreeMap::new();
            r.insert("p".into(), JsonValue::Int(0));
            r.insert("k".into(), JsonValue::Int(k));
            r.insert("g".into(), JsonValue::String("a".into()));
            r.insert("v".into(), JsonValue::Int(10));
            db.insert_custom_rows("ct_rev", vec![r]).unwrap();
        }
        db.flush().unwrap();
        db.custom_tables().flush_table("ct_rev").unwrap();
        db.custom_tables().compact_table("ct_rev").unwrap();

        // Directly verify that the streaming scanner emits strictly descending `write_seq`
        // order from disk so this regression test cannot pass vacuously on ascending input.
        let mut streamed_seqs = Vec::new();
        db.custom_tables()
            .scan_rows_after_write_seq_batched("ct_rev", 1, None, 10_000, |batch| {
                streamed_seqs.extend(batch.iter().map(|(seq, _)| *seq));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            streamed_seqs,
            vec![6, 5, 4, 3, 2],
            "expected flushed partitioned `.ctseg` to stream descending write_seq order"
        );
    }
    // Simulate crash where the 5 rows flushed to `.ctseg` without MV persistence.
    fs::write(dir.join("mv_states").join("mv_rev.bin"), &saved_mv_bin).unwrap();
    let _ = fs::remove_file(dir.join("mv_states").join("mv_rev.wal"));

    // Reopen 3 times in a row: first open reconciles all 5 rows (count=6, sum=51); second and
    // third opens must NOT re-apply any row (zero repeat inflation).
    for reopen in 1..=3 {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let res = db
            .query("SELECT g, countMerge(c), sumMerge(s) FROM mv_rev GROUP BY g")
            .unwrap();
        assert_eq!(res.rows.len(), 1, "reopen {reopen}");
        assert_eq!(res.rows[0][1].as_i64(), Some(6), "reopen {reopen} count");
        assert_eq!(
            res.rows[0][2]
                .as_f64()
                .or_else(|| res.rows[0][2].as_i64().map(|n| n as f64)),
            Some(51.0),
            "reopen {reopen} sum"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}


struct FailDeleteStore {
    inner: Arc<InMemoryObjectStore>,
    fail_delete: AtomicBool,
}

impl FailDeleteStore {
    fn new(inner: Arc<InMemoryObjectStore>, fail_delete: bool) -> Self {
        Self {
            inner,
            fail_delete: AtomicBool::new(fail_delete),
        }
    }
}

impl ObjectStore for FailDeleteStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        if self.fail_delete.load(Ordering::Acquire) {
            return Err(DbError::Storage(format!(
                "simulated 403 AccessDenied on DELETE {key}"
            )));
        }
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn make_unversioned_retention_span(user_id: &str, idx: u64, start_ns: u64) -> Span {
    let sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: user_id.into(),
        name: format!("ret_{user_id}_{idx}"),
        start_ns,
        end_ns: start_ns + 500,
        ..Span::default()
    };
    assert!(
        !sp.attributes.contains_key("_version"),
        "retention test spans must not carry _version"
    );
    sp
}

fn retention_keep_policy(now: u64) -> RetentionPolicy {
    RetentionPolicy {
        policy_id: "default_retention".into(),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(86_400),
        keep_eval_scores_forever: true,
        rules: vec![RetentionRule {
            rule_id: "keep_user".into(),
            match_field: "user_id".into(),
            match_value: Some("keep".into()),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: None,
            never_expire: true,
        }],
        created_ns: now,
    }
}

fn count_tseg_files(dir: &Path) -> usize {
    fs::read_dir(dir.join("segments"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("tseg"))
        .count()
}

fn query_user_count(db: &TrajectDb, user_id: &str) -> i64 {
    db.query(&format!(
        "SELECT count() FROM spans WHERE user_id = '{user_id}'"
    ))
    .unwrap()
    .rows[0][0]
        .as_i64()
        .unwrap()
}

fn ingest_two_mixed_retention_segments(db: &TrajectDb, start_ns: u64) {
    for batch in 0..2u64 {
        let mut spans = Vec::with_capacity(10);
        for i in 0..5u64 {
            spans.push(make_unversioned_retention_span(
                "keep",
                batch * 10 + i,
                start_ns + (batch * 10 + i) * 1_000,
            ));
        }
        for i in 0..5u64 {
            spans.push(make_unversioned_retention_span(
                "old",
                batch * 10 + 5 + i,
                start_ns + (batch * 10 + 5 + i) * 1_000,
            ));
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }
}

fn assert_dir_create_io_error(err: &DbError, label: &str) {
    assert!(
        matches!(
            err,
            DbError::Io(io_err)
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::IsADirectory | std::io::ErrorKind::PermissionDenied
                )
        ),
        "{label}: expected IsADirectory/PermissionDenied I/O error, got {err:?}"
    );
}

fn run_retention_tier_manifest_error_scenario(apply_level: Option<u32>) {
    let label = match apply_level {
        Some(lvl) => format!("ret_tier_err_lvl{lvl}"),
        None => "ret_tier_err_direct".to_string(),
    };
    let dir = temp_dir(&label);
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.auto_sketch_embeddings = false;

    let db = TrajectDb::open(cfg.clone()).unwrap();
    ingest_two_mixed_retention_segments(&db, old_ns);
    assert_eq!(count_tseg_files(&dir), 2);
    assert!(!dir.join("lww_unreconciled").exists());
    db.set_retention_policy(retention_keep_policy(now)).unwrap();

    // Block `TIER_MANIFEST.json.tmp` writes by creating a directory at that path.
    let tier_tmp = dir.join("TIER_MANIFEST.json.tmp");
    fs::create_dir(&tier_tmp).unwrap();

    for attempt in 1..=2 {
        let _scope = apply_level.map(ApplyLevelScope::enter);
        let err = db
            .apply_retention(None, None, Some(now))
            .expect_err("apply_retention must fail while TIER_MANIFEST.json.tmp is a directory");
        assert_dir_create_io_error(&err, &format!("{label} attempt {attempt}"));
        assert_eq!(
            query_user_count(&db, "keep"),
            10,
            "{label} attempt {attempt}: failed retention must not duplicate kept spans"
        );
        assert_eq!(
            query_user_count(&db, "old"),
            10,
            "{label} attempt {attempt}: failed retention must leave old spans intact"
        );
        assert_eq!(
            count_tseg_files(&dir),
            2,
            "{label} attempt {attempt}: failed retention must leave exactly 2 .tseg files"
        );
    }

    // Remove the blocking directory and run retention cleanly.
    fs::remove_dir(&tier_tmp).unwrap();
    {
        let _scope = apply_level.map(ApplyLevelScope::enter);
        let rep = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(
            rep.get("expired").and_then(JsonValue::as_i64),
            Some(2),
            "{label}: expected expired=2, got {rep:?}"
        );
    }
    assert_eq!(query_user_count(&db, "keep"), 10, "{label} post-run keep");
    assert_eq!(query_user_count(&db, "old"), 0, "{label} post-run old");
    assert_eq!(count_tseg_files(&dir), 2, "{label} post-run .tseg count");
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    assert!(
        !dir.join("lww_unreconciled").exists(),
        "{label}: store must remain unmarked so duplicates are not hidden by LWW dedup"
    );
    assert_eq!(query_user_count(&reopened, "keep"), 10, "{label} reopen keep");
    assert_eq!(query_user_count(&reopened, "old"), 0, "{label} reopen old");
    assert_eq!(count_tseg_files(&dir), 2, "{label} reopen .tseg count");
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_retention_tier_manifest_error_does_not_duplicate_kept_spans() {
    run_retention_tier_manifest_error_scenario(None);
    for level in 1..=3 {
        run_retention_tier_manifest_error_scenario(Some(level));
    }
}

fn setup_two_cold_mixed_segments(
    label: &str,
    now: u64,
) -> (PathBuf, DbConfig, Arc<InMemoryObjectStore>, Arc<FailDeleteStore>, TrajectDb, Vec<String>) {
    let dir = temp_dir(label);
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(FailDeleteStore::new(Arc::clone(&mem), false));

    let mut cfg = DbConfig::new(&dir);
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.enable_query_cache = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.auto_sketch_embeddings = false;

    let db = TrajectDb::open(cfg.clone()).unwrap();
    ingest_two_mixed_retention_segments(&db, old_ns);
    assert_eq!(count_tseg_files(&dir), 2);
    assert!(!dir.join("lww_unreconciled").exists());

    // Tier both segments to the attached cold store first.
    db.set_retention_policy(RetentionPolicy {
        policy_id: "tier_to_cold".into(),
        warm_after_secs: None,
        cold_after_secs: Some(60),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: now,
    })
    .unwrap();
    let cold_rep = db.apply_retention(None, None, Some(now)).unwrap();
    assert_eq!(
        cold_rep.get("moved_cold").and_then(JsonValue::as_i64),
        Some(2),
        "{label}: expected both segments tiered to cold, got {cold_rep:?}"
    );
    let cold_keys = mem.list("cold/").unwrap();
    assert_eq!(
        cold_keys.len(),
        2,
        "{label}: expected 2 cold objects in object store, got {cold_keys:?}"
    );
    assert_eq!(count_tseg_files(&dir), 0);
    assert_eq!(query_user_count(&db, "keep"), 10);
    assert_eq!(query_user_count(&db, "old"), 10);

    // Install the expiry + keep-rule policy.
    db.set_retention_policy(retention_keep_policy(now)).unwrap();
    (dir, cfg, mem, store, db, cold_keys)
}

#[test]
fn apply_retention_cold_segments_delete_error_and_manifest_guards() {
    let now = now_unix_nanos();

    // 1. Cold delete fails: returns error, completes all segment replacements without duplicating
    //    kept spans (10 keep, 0 old), and persists cleanly across reopen.
    {
        let (dir, cfg, mem, store, db, cold_keys) =
            setup_two_cold_mixed_segments("ret_cold_del_err", now);
        store.fail_delete.store(true, Ordering::Release);
        let err = db
            .apply_retention(None, None, Some(now))
            .expect_err("apply_retention must report cold object delete failure");
        assert!(
            err.to_string().contains("simulated 403 AccessDenied"),
            "unexpected cold delete error: {err:?}"
        );
        assert_eq!(
            query_user_count(&db, "keep"),
            10,
            "cold delete error must not leave kept spans duplicated"
        );
        assert_eq!(
            query_user_count(&db, "old"),
            0,
            "cold delete error must not stop rewriting subsequent expired segments"
        );
        assert_eq!(count_tseg_files(&dir), 2);
        for key in &cold_keys {
            assert!(
                mem.exists(key).unwrap(),
                "failed delete must leave cold object {key} in backing store"
            );
        }
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert!(!dir.join("lww_unreconciled").exists());
        assert_eq!(query_user_count(&reopened, "keep"), 10);
        assert_eq!(query_user_count(&reopened, "old"), 0);
        assert_eq!(count_tseg_files(&dir), 2);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Guard: a healthy run deletes both old cold objects.
    {
        let (dir, cfg, mem, _store, db, cold_keys) =
            setup_two_cold_mixed_segments("ret_cold_good", now);
        let rep = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(
            rep.get("expired").and_then(JsonValue::as_i64),
            Some(2),
            "expected expired=2 on healthy cold retention, got {rep:?}"
        );
        for key in &cold_keys {
            assert!(
                !mem.exists(key).unwrap(),
                "healthy retention must delete replaced cold object {key}"
            );
        }
        assert_eq!(query_user_count(&db, "keep"), 10);
        assert_eq!(query_user_count(&db, "old"), 0);
        assert_eq!(count_tseg_files(&dir), 2);
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert!(!dir.join("lww_unreconciled").exists());
        assert_eq!(query_user_count(&reopened, "keep"), 10);
        assert_eq!(query_user_count(&reopened, "old"), 0);
        assert_eq!(count_tseg_files(&dir), 2);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    // 3. Guard: if `segments/MANIFEST.tmp` is a directory, MANIFEST swap fails immediately and
    //    both old cold objects stay untouched in the bucket with no unlisted local `.tseg` left.
    {
        let (dir, cfg, mem, _store, db, cold_keys) =
            setup_two_cold_mixed_segments("ret_cold_manifest_block", now);
        let manifest_tmp = dir.join("segments").join("MANIFEST.tmp");
        fs::create_dir(&manifest_tmp).unwrap();

        let err = db
            .apply_retention(None, None, Some(now))
            .expect_err("apply_retention must fail when segments/MANIFEST.tmp is a directory");
        assert_dir_create_io_error(&err, "ret_cold_manifest_block");
        for key in &cold_keys {
            assert!(
                mem.exists(key).unwrap(),
                "failed MANIFEST swap must keep old cold object {key} intact"
            );
        }
        assert_eq!(query_user_count(&db, "keep"), 10);
        assert_eq!(query_user_count(&db, "old"), 10);
        assert_eq!(
            count_tseg_files(&dir),
            0,
            "failed MANIFEST swap must clean up unlisted replacement .tseg"
        );

        // Once unblocked, retention completes cleanly and deletes both old cold objects.
        fs::remove_dir(&manifest_tmp).unwrap();
        let rep = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(rep.get("expired").and_then(JsonValue::as_i64), Some(2));
        for key in &cold_keys {
            assert!(
                !mem.exists(key).unwrap(),
                "recovered retention must delete replaced cold object {key}"
            );
        }
        assert_eq!(query_user_count(&db, "keep"), 10);
        assert_eq!(query_user_count(&db, "old"), 0);
        assert_eq!(count_tseg_files(&dir), 2);
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert!(!dir.join("lww_unreconciled").exists());
        assert_eq!(query_user_count(&reopened, "keep"), 10);
        assert_eq!(query_user_count(&reopened, "old"), 0);
        assert_eq!(count_tseg_files(&dir), 2);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }
}


fn ret_unit_vec(dim: usize, hot_idx: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; dim];
    v[hot_idx % dim] = 1.0;
    v
}

fn make_indexed_retention_span(
    user_id: &str,
    token: &str,
    vec: Vec<f32>,
    start_ns: u64,
) -> Span {
    let sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: user_id.into(),
        name: format!("idx_{token}"),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        output_text: format!("body {token}"),
        embedding: Some(vec),
        start_ns,
        end_ns: start_ns + 500,
        ..Span::default()
    };
    assert!(
        !sp.attributes.contains_key("_version"),
        "indexed retention test spans must not carry _version"
    );
    sp
}

#[test]
fn apply_retention_mid_loop_replace_failure_rebuilds_indexes_and_rolls_back_zero_expired_ivf_journal() {
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let dim = 8usize;
    let ivf_cfg = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 2,
        kmeans_iters: 3,
        store_exact_f32: true,
        seed: 7,
        rabitq_bits: IvfQuantBits::Bits1,
        rot_seed: 13,
        key_ring: None,
    };

    // Part A: segment 1 commits (`expired == 1`) and segment 2 fails in `replace_segment`.
    // BM25, HNSW, and IVF must exclude segment 1's expired span immediately AND after a
    // subsequent flush + reopen, while keeping segment 1's protected span searchable.
    {
        let dir = temp_dir("ret_mid_loop_replace_fail");
        let mut cfg = DbConfig::new(&dir);
        cfg.vector_dim = dim;
        cfg.enable_query_cache = false;
        cfg.auto_tenant_compaction.enabled = false;
        cfg.auto_sketch_embeddings = false;

        let db = TrajectDb::open(cfg.clone()).unwrap();
        let keep1 = make_indexed_retention_span(
            "keep",
            "alpha_keep_seg1_tok",
            ret_unit_vec(dim, 0),
            old_ns,
        );
        let old1 = make_indexed_retention_span(
            "old",
            "zeta_expired_seg1_tok",
            ret_unit_vec(dim, 1),
            old_ns + 1_000,
        );
        db.ingest_spans(vec![keep1.clone(), old1.clone()]).unwrap();
        db.flush().unwrap();

        let keep2 = make_indexed_retention_span(
            "keep",
            "alpha_keep_seg2_tok",
            ret_unit_vec(dim, 2),
            old_ns + 2_000,
        );
        let old2 = make_indexed_retention_span(
            "old",
            "omega_expired_seg2_tok",
            ret_unit_vec(dim, 3),
            old_ns + 3_000,
        );
        db.ingest_spans(vec![keep2.clone(), old2.clone()]).unwrap();
        db.flush().unwrap();

        let ivf_items = vec![
            IvfVectorItem {
                trace_id: keep1.trace_id,
                span_id: keep1.span_id,
                tenant_id: String::new(),
                vector: ret_unit_vec(dim, 0),
            },
            IvfVectorItem {
                trace_id: old1.trace_id,
                span_id: old1.span_id,
                tenant_id: String::new(),
                vector: ret_unit_vec(dim, 1),
            },
            IvfVectorItem {
                trace_id: keep2.trace_id,
                span_id: keep2.span_id,
                tenant_id: String::new(),
                vector: ret_unit_vec(dim, 2),
            },
            IvfVectorItem {
                trace_id: old2.trace_id,
                span_id: old2.span_id,
                tenant_id: String::new(),
                vector: ret_unit_vec(dim, 3),
            },
        ];
        db.build_ivf_vector_index(&ivf_items, &ivf_cfg).unwrap();

        // Confirm `old1` is indexed in BM25, HNSW, and IVF before retention.
        assert!(
            db.search_fulltext("zeta_expired_seg1_tok", 10)
                .unwrap()
                .iter()
                .any(|h| h.doc_ref.span_id == old1.span_id)
        );
        assert!(
            db.search_vector_raw(&ret_unit_vec(dim, 1), 10)
                .unwrap()
                .iter()
                .any(|h| h.span_id == old1.span_id)
        );
        assert!(
            db.search_vector_ivf(&ret_unit_vec(dim, 1), 10, 0, None)
                .unwrap()
                .0
                .iter()
                .any(|h| h.span_id == old1.span_id)
        );

        db.set_retention_policy(retention_keep_policy(now)).unwrap();

        // Segment 1 rewrites into `seg_00000003.tseg`; block segment 2's write into
        // `seg_00000004.tseg.tmp` with a directory so `replace_segment` fails mid-loop.
        let seg4_tmp = dir.join("segments").join("seg_00000004.tseg.tmp");
        fs::create_dir(&seg4_tmp).unwrap();

        let err = db
            .apply_retention(None, None, Some(now))
            .expect_err("mid-loop replace_segment on segment 2 must fail");
        assert_dir_create_io_error(&err, "mid_loop_replace_seg2");

        // Segment 1 committed without duplicating kept spans; segment 2 remains intact.
        assert_eq!(query_user_count(&db, "keep"), 2);
        assert_eq!(query_user_count(&db, "old"), 1);

        // BM25, HNSW, and IVF must exclude `old1` immediately after the mid-loop error!
        assert!(
            !db.search_fulltext("zeta_expired_seg1_tok", 10)
                .unwrap()
                .iter()
                .any(|h| h.doc_ref.span_id == old1.span_id),
            "BM25 must exclude committed segment 1's expired span after mid-loop replace failure"
        );
        assert!(
            db.search_fulltext("alpha_keep_seg1_tok", 10)
                .unwrap()
                .iter()
                .any(|h| h.doc_ref.span_id == keep1.span_id),
            "BM25 must keep segment 1's protected span searchable"
        );
        assert!(
            !db.search_vector_raw(&ret_unit_vec(dim, 1), 10)
                .unwrap()
                .iter()
                .any(|h| h.span_id == old1.span_id),
            "HNSW must exclude committed segment 1's expired span after mid-loop replace failure"
        );
        assert!(
            db.search_vector_raw(&ret_unit_vec(dim, 0), 10)
                .unwrap()
                .iter()
                .any(|h| h.span_id == keep1.span_id),
            "HNSW must keep segment 1's protected span searchable"
        );
        assert!(
            !db.search_vector_ivf(&ret_unit_vec(dim, 1), 10, 0, None)
                .unwrap()
                .0
                .iter()
                .any(|h| h.span_id == old1.span_id),
            "IVF must exclude committed segment 1's expired span after mid-loop replace failure"
        );
        assert!(
            db.search_vector_ivf(&ret_unit_vec(dim, 0), 10, 0, None)
                .unwrap()
                .0
                .iter()
                .any(|h| h.span_id == keep1.span_id),
            "IVF must keep segment 1's protected span searchable"
        );

        // Remove the blocker, ingest + flush a fresh span so secondary index snapshots advance
        // past the retention WAL entry, then reopen and verify `old1` stays absent from BM25,
        // HNSW, and IVF across restart.
        fs::remove_dir(&seg4_tmp).unwrap();
        let fresh = make_indexed_retention_span(
            "keep",
            "gamma_fresh_post_fail_tok",
            ret_unit_vec(dim, 4),
            now,
        );
        db.ingest_span(fresh.clone()).unwrap();
        db.flush().unwrap();
        drop(db);

        let reopened = TrajectDb::open(cfg).unwrap();
        assert!(
            !reopened
                .search_fulltext("zeta_expired_seg1_tok", 10)
                .unwrap()
                .iter()
                .any(|h| h.doc_ref.span_id == old1.span_id),
            "BM25 must keep segment 1's expired span excluded after flush + reopen"
        );
        assert!(
            reopened
                .search_fulltext("alpha_keep_seg1_tok", 10)
                .unwrap()
                .iter()
                .any(|h| h.doc_ref.span_id == keep1.span_id)
        );
        assert!(
            !reopened
                .search_vector_raw(&ret_unit_vec(dim, 1), 10)
                .unwrap()
                .iter()
                .any(|h| h.span_id == old1.span_id),
            "HNSW must keep segment 1's expired span excluded after flush + reopen"
        );
        assert!(
            reopened
                .search_vector_raw(&ret_unit_vec(dim, 0), 10)
                .unwrap()
                .iter()
                .any(|h| h.span_id == keep1.span_id)
        );
        assert!(
            !reopened
                .search_vector_ivf(&ret_unit_vec(dim, 1), 10, 0, None)
                .unwrap()
                .0
                .iter()
                .any(|h| h.span_id == old1.span_id),
            "IVF must keep segment 1's expired span excluded after flush + reopen"
        );
        assert!(
            reopened
                .search_vector_ivf(&ret_unit_vec(dim, 0), 10, 0, None)
                .unwrap()
                .0
                .iter()
                .any(|h| h.span_id == keep1.span_id)
        );
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    // Part B: segment 1 fails `replace_segment` (`expired == 0`). `prev_ivf_journal_snap` must
    // be restored so `ivf_exclusions.bin` does not leave still-live spans excluded.
    {
        let dir = temp_dir("ret_first_seg_replace_fail_ivf_rollback");
        let mut cfg = DbConfig::new(&dir);
        cfg.vector_dim = dim;
        cfg.enable_query_cache = false;
        cfg.auto_tenant_compaction.enabled = false;
        cfg.auto_sketch_embeddings = false;

        let db = TrajectDb::open(cfg).unwrap();
        let keep1 = make_indexed_retention_span(
            "keep",
            "beta_keep_only_tok",
            ret_unit_vec(dim, 0),
            old_ns,
        );
        let old1 = make_indexed_retention_span(
            "old",
            "delta_still_live_tok",
            ret_unit_vec(dim, 1),
            old_ns + 1_000,
        );
        db.ingest_spans(vec![keep1.clone(), old1.clone()]).unwrap();
        db.flush().unwrap();

        let ivf_items = vec![
            IvfVectorItem {
                trace_id: keep1.trace_id,
                span_id: keep1.span_id,
                tenant_id: String::new(),
                vector: ret_unit_vec(dim, 0),
            },
            IvfVectorItem {
                trace_id: old1.trace_id,
                span_id: old1.span_id,
                tenant_id: String::new(),
                vector: ret_unit_vec(dim, 1),
            },
        ];
        db.build_ivf_vector_index(&ivf_items, &ivf_cfg).unwrap();
        assert!(
            !dir.join("ivf_exclusions.bin").exists(),
            "ivf_exclusions.bin should not exist before failed retention"
        );
        db.set_retention_policy(retention_keep_policy(now)).unwrap();

        let manifest_tmp = dir.join("segments").join("MANIFEST.tmp");
        fs::create_dir(&manifest_tmp).unwrap();
        let err = db
            .apply_retention(None, None, Some(now))
            .expect_err("segment 1 replace_segment must fail when MANIFEST.tmp is a directory");
        assert_dir_create_io_error(&err, "first_seg_replace_fail");

        assert!(
            !dir.join("ivf_exclusions.bin").exists(),
            "expired == 0 replace_segment failure must restore prev_ivf_journal_snap (clearing ivf_exclusions.bin)"
        );
        assert_eq!(query_user_count(&db, "keep"), 1);
        assert_eq!(query_user_count(&db, "old"), 1);
        assert!(
            db.search_vector_ivf(&ret_unit_vec(dim, 1), 10, 0, None)
                .unwrap()
                .0
                .iter()
                .any(|h| h.span_id == old1.span_id),
            "still-live span must remain searchable in IVF after zero-expired failure"
        );

        // Once unblocked, retention succeeds and excludes `old1` cleanly.
        fs::remove_dir(&manifest_tmp).unwrap();
        let rep = db.apply_retention(None, None, Some(now)).unwrap();
        assert_eq!(rep.get("expired").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(query_user_count(&db, "keep"), 1);
        assert_eq!(query_user_count(&db, "old"), 0);
        assert!(
            !db.search_vector_ivf(&ret_unit_vec(dim, 1), 10, 0, None)
                .unwrap()
                .0
                .iter()
                .any(|h| h.span_id == old1.span_id)
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn apply_retention_object_store_primary_retires_old_remote_segment() {
    let dir = temp_dir("ret_osp_deletes_old_remote");
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let mem = Arc::new(InMemoryObjectStore::new());
    let prefix = "ret_osp_delete_old";

    let mut cfg = DbConfig::new(&dir);
    cfg.cold_store = Some(Arc::clone(&mem) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.enable_query_cache = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.auto_sketch_embeddings = false;

    let db = TrajectDb::open(cfg).unwrap();
    let mut spans = Vec::with_capacity(10);
    for i in 0..5u64 {
        spans.push(make_unversioned_retention_span(
            "keep",
            i,
            old_ns + i * 1_000,
        ));
    }
    for i in 0..5u64 {
        spans.push(make_unversioned_retention_span(
            "old",
            5 + i,
            old_ns + (5 + i) * 1_000,
        ));
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let remote_tseg_keys: Vec<String> = mem
        .list(&format!("{prefix}/segments/"))
        .unwrap()
        .into_iter()
        .filter(|k| k.ends_with(".tseg"))
        .collect();
    assert_eq!(
        remote_tseg_keys.len(),
        1,
        "object_store_primary flush must publish one remote .tseg, got {remote_tseg_keys:?}"
    );

    db.set_retention_policy(retention_keep_policy(now)).unwrap();
    let rep = db.apply_retention(None, None, Some(now)).unwrap();
    assert_eq!(rep.get("expired").and_then(JsonValue::as_i64), Some(1));
    assert_eq!(query_user_count(&db, "keep"), 5);
    assert_eq!(query_user_count(&db, "old"), 0);

    // Shared manifest commits the replacement segment before retiring and deleting the old remote
    // segment object so expired spans cannot silently return alongside the rewritten segment.
    for key in &remote_tseg_keys {
        assert!(
            !mem.exists(key).unwrap(),
            "apply_retention must delete replaced remote segment object {key}"
        );
    }
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_retention_fully_expired_cold_delete_error_continues_and_bumps_generation() {
    let dir = temp_dir("ret_full_exp_cold_del_err");
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(FailDeleteStore::new(Arc::clone(&mem), false));

    // Keep query cache ENABLED so we verify `data_generation` bumps even when cold delete fails!
    let mut cfg = DbConfig::new(&dir);
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.enable_query_cache = true;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.auto_sketch_embeddings = false;

    let db = TrajectDb::open(cfg.clone()).unwrap();
    // Segment 1: all expired (`old`).
    let seg1_spans: Vec<Span> = (0..5u64)
        .map(|i| make_unversioned_retention_span("old", i, old_ns + i * 1_000))
        .collect();
    db.ingest_spans(seg1_spans).unwrap();
    db.flush().unwrap();
    // Segment 2: all expired (`old`).
    let seg2_spans: Vec<Span> = (0..5u64)
        .map(|i| make_unversioned_retention_span("old", 10 + i, old_ns + (10 + i) * 1_000))
        .collect();
    db.ingest_spans(seg2_spans).unwrap();
    db.flush().unwrap();
    // Segment 3: mixed (`keep` + `old`).
    let mut seg3_spans = Vec::with_capacity(6);
    for i in 0..3u64 {
        seg3_spans.push(make_unversioned_retention_span(
            "keep",
            20 + i,
            old_ns + (20 + i) * 1_000,
        ));
    }
    for i in 0..3u64 {
        seg3_spans.push(make_unversioned_retention_span(
            "old",
            30 + i,
            old_ns + (30 + i) * 1_000,
        ));
    }
    db.ingest_spans(seg3_spans).unwrap();
    db.flush().unwrap();

    // Tier all 3 segments to the attached cold store.
    db.set_retention_policy(RetentionPolicy {
        policy_id: "tier_cold".into(),
        warm_after_secs: None,
        cold_after_secs: Some(60),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: now,
    })
    .unwrap();
    let cold_rep = db.apply_retention(None, None, Some(now)).unwrap();
    assert_eq!(cold_rep.get("moved_cold").and_then(JsonValue::as_i64), Some(3));
    assert_eq!(mem.list("cold/").unwrap().len(), 3);

    // Prime the query cache BEFORE running retention.
    assert_eq!(query_user_count(&db, "old"), 13);
    assert_eq!(query_user_count(&db, "keep"), 3);

    db.set_retention_policy(retention_keep_policy(now)).unwrap();
    store.fail_delete.store(true, Ordering::Release);

    let err = db
        .apply_retention(None, None, Some(now))
        .expect_err("apply_retention must return cold delete error");
    assert!(
        err.to_string().contains("simulated 403 AccessDenied"),
        "unexpected error: {err:?}"
    );

    // Even with query cache enabled AND refused cold deletes on both fully-expired cold files,
    // all 3 segments must have transitioned (loop did not abort on seg 1!) and `data_generation`
    // must have bumped so cached query results are invalidated immediately.
    assert_eq!(query_user_count(&db, "old"), 0);
    assert_eq!(query_user_count(&db, "keep"), 3);
    assert_eq!(count_tseg_files(&dir), 1);
    drop(db);

    let reopened = TrajectDb::open(cfg).unwrap();
    assert_eq!(query_user_count(&reopened, "old"), 0);
    assert_eq!(query_user_count(&reopened, "keep"), 3);
    assert_eq!(count_tseg_files(&dir), 1);
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}
