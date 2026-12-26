//! Unified End-to-End v1.11.0 SQL, Engine & Coordinator Integration Suite (Wave 2A).
//!
//! Verifies all –7 primitives wired end-to-end through `TrajectDb`, SQL (`query` /
//! `query_as_role`), and `CoordinatorHandle`:
//! 1. `VERIFY COMPLIANCE` SQL + `run_crypto_post_on_open` + 100% offline Hybrid PQ
//!    (`ML-DSA-65 + Ed25519`) verification against `SHOW ATTESTATION PUBLIC KEY` + zero-secret
//!    hygiene + tamper rejection + RBAC superuser enforcement.
//! 2. Zero-ETL External Parquet & Iceberg v2 Lakehouse Federation: fail-closed default sandbox,
//!    path-traversal / symlink / destination-host validation rejection, `CREATE EXTERNAL TABLE ... FORMAT PARQUET|ICEBERG`,
//!    `SHOW EXTERNAL TABLES`, `DROP EXTERNAL TABLE`, KMS-encrypted `TEXT01` catalog restart,
//!    inline `parquet('<uri>')` + `WHERE` pushdown, inline `iceberg('<uri>') AS OF SNAPSHOT`,
//!    and live federated `SELECT ... FROM spans s [INNER|LEFT] JOIN parquet('<uri>') e ON ...`.
//! 3. O(1) Incremental Rollup Materialized Views: `CREATE ROLLUP VIEW` -> ingest 1,000 spans ->
//!    `SELECT * FROM rollup('...')` verifying exact `COUNT`/`SUM`/`MIN`/`MAX`/`AVG`/DDSketch/HLL
//!    parity, `SHOW ROLLUP VIEWS`, `DROP ROLLUP VIEW`, tenant isolation, and TDE crash-restart
//!    persistence without calling `flush()`.
//! 4. Cross-Region Geo-Residency Policy Engine: `SET GEO RESIDENCY POLICY 'eu-corp' REGION 'eu-west-1'`
//!    on a `us-east-1` node -> `ingest_spans` & `ingest_spans_lww` fail closed with
//!    `geo_residency_violation` while `'us-corp'` and `'global-corp'` succeed -> `SHOW GEO RESIDENCY
//!    POLICIES` & `SHOW REPLICATION STATUS` + TDE restart persistence + RBAC rejection.
//! 5. Streaming Admin SQL (`SHOW STREAM SOURCES`, `SHOW CDC SINKS` with strict secret redaction),
//!    and `CoordinatorHandle` cost-based distributed join planner (`BroadcastJoin` vs
//!    `RepartitionedGraceShuffleJoin`), bounded-RAM KMS-encrypted `DistributedSpillAggregator`,
//!    and `SkewDetector` hot-shard split recommendation + anti-oscillation cooldown.


use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::cluster::rebalancer::{ShardLoadSample, SkewDetectorConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::cluster::shuffle::{
    BroadcastSide, DistributedAggSpec, DistributedJoinStrategy, RelationStats, ShuffleJoinKind,
};
use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::proofs::HybridPqVerifyingKey;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::spill::{AggKind, SortSpec};
use trajectdb::security::compliance::{verify_compliance_bundle, ComplianceEvidenceBundle};
use trajectdb::security::tee_attestation::{TeeAttestationBundle, TeePlatform};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::external_lake::ExternalAccessPolicy;
use trajectdb::storage::iceberg::{
    append_iceberg_v2_data_local, export_iceberg_v2_local, write_iceberg_v2_position_deletes_local,
    IcebergPositionDelete,
};
use trajectdb::streaming::cdc_sink::{CdcSinkDef, CdcSinkTarget};
use trajectdb::streaming::kafka_nats::{
    KafkaSaslPlain, PayloadFormat, StreamSourceDef, StreamSourceKind,
};
use trajectdb::streaming::SecretString;
use trajectdb::{
    spawn_coordinator_with_config, CoordinatorConfig, DbConfig, DbError, TrajectDb,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb-v111-e2e-{tag}-{}-{seq}-{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn create_role(db: &TrajectDb, name: &str, is_superuser: bool, can_admin: bool, can_write: bool) {
    db.create_role(RoleDef {
        role_name: name.into(),
        is_superuser,
        can_write,
        can_admin,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

fn create_tenant_rls_role(db: &TrajectDb, role_name: &str, tenant_id: &str, can_write: bool) {
    create_role(db, role_name, false, false, can_write);
    db.create_policy(RlsPolicy {
        policy_name: format!("rls_{role_name}"),
        table_name: "spans".into(),
        role_name: role_name.into(),
        filter_column: "tenant_id".into(),
        filter_value: tenant_id.into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

// =================================================================================================
// TEST 1: VERIFY COMPLIANCE SQL, Power-On Self-Tests, Offline Hybrid PQ Verify, Zero Secrets & RBAC
// =================================================================================================

#[test]
fn test_v111_e2e_01_verify_compliance_sql_offline_pq_zero_secrets_rbac() {
    let dir = temp_dir("verify_compliance");
    let master_secret = [0x4Au8; 32];
    let ring = KeyRing::new(1, master_secret);
    let named_secret = [0x9Bu8; 32];
    ring.register_named_key("eu_pii", named_secret).unwrap();

    // Open with `run_crypto_post_on_open = true` so all 11 POST KATs execute fail-closed at startup!
    let mut cfg = DbConfig::new(&dir).with_run_crypto_post_on_open(true);
    cfg.key_ring = Some(ring);
    let db = TrajectDb::open(cfg).unwrap();

    // Configure roles (superuser + non-superuser can_admin + tenant analyst) and RLS policy.
    create_role(&db, "super_auditor", true, true, true);
    create_role(&db, "ops_admin", false, true, true);
    create_tenant_rls_role(&db, "tenant_reader", "acme", false);

    // Attach a TEE attestation quote bound to this node's PQ public key.
    let vk = db.attestation_verifying_key().unwrap();
    db.set_tee_attestation_bundle(Some(TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        b"synthetic-tdx-v4-quote-v111".to_vec(),
        vk.to_bytes(),
        b"v111-compliance-nonce".to_vec(),
    )));

    // 1. Fetch public key via SQL `SHOW ATTESTATION PUBLIC KEY` (zero server secrets!).
    let pk_res = db.query("SHOW ATTESTATION PUBLIC KEY").unwrap();
    assert_eq!(pk_res.rows.len(), 1);
    let pk_json = pk_res.rows[0][4].as_str().unwrap();
    let offline_vk = HybridPqVerifyingKey::from_json(pk_json).unwrap();
    assert_eq!(offline_vk, vk);

    // 2. Execute `VERIFY COMPLIANCE` via SQL (unscoped admin & superuser role).
    let comp_res = db
        .query_as_role("VERIFY COMPLIANCE", Some("super_auditor"))
        .unwrap();
    assert_eq!(
        comp_res.columns,
        vec![
            "all_passed",
            "primitives_tested",
            "elapsed_us",
            "report_digest",
            "signature_scheme",
            "bundle_json",
        ]
    );
    assert_eq!(comp_res.rows.len(), 1);
    assert_eq!(comp_res.rows[0][0], JsonValue::Bool(true));
    assert_eq!(comp_res.rows[0][1], JsonValue::Int(11));
    assert!(comp_res.rows[0][2].as_u64().is_some());
    let report_digest = comp_res.rows[0][3].as_str().unwrap();
    assert_eq!(report_digest.len(), 64);
    assert_eq!(comp_res.rows[0][4].as_str().unwrap(), "ML-DSA-65+Ed25519");
    let bundle_json = comp_res.rows[0][5].as_str().unwrap();

    // 3. Offline third-party verification using ONLY `offline_vk`!
    let bundle = ComplianceEvidenceBundle::from_json(bundle_json).unwrap();
    assert_eq!(bundle.crypto_self_test.passed_count, 11);
    assert_eq!(bundle.crypto_self_test.total_count, 11);
    assert_eq!(bundle.crypto_self_test.report_digest, report_digest);
    assert!(bundle.security_posture.tde_enabled);
    assert!(bundle.security_posture.rls_enabled);
    assert!(!bundle.security_posture.tee_attestation_verified);
    assert_eq!(bundle.security_posture.active_key_versions.get("master"), Some(&1));
    assert_eq!(bundle.security_posture.active_key_versions.get("eu_pii"), Some(&1));
    assert_eq!(bundle.controls.len(), 6);
    assert!(
        verify_compliance_bundle(&bundle, &offline_vk).unwrap(),
        "external auditor must verify VERIFY COMPLIANCE bundle 100% offline"
    );

    // 4. Tamper 1 field -> offline verification MUST return false!
    let mut tampered = bundle.clone();
    tampered.security_posture.geo_residency_policies_count += 1;
    assert!(
        !verify_compliance_bundle(&tampered, &offline_vk).unwrap(),
        "tampered compliance bundle MUST fail offline verification"
    );

    // 5. Strict ZERO-SECRET hygiene check on `bundle_json`!
    let master_hex = trajectdb::codec::base64::hex_encode(&master_secret);
    let named_hex = trajectdb::codec::base64::hex_encode(&named_secret);
    assert!(!bundle_json.contains(&master_hex), "master key leaked!");
    assert!(!bundle_json.contains(&named_hex), "named KMS key leaked!");
    assert!(!bundle_json.contains("secret_key"), "secret_key label leaked!");

    // 6. RBAC: non-superuser roles (even `can_admin: true`!) MUST be rejected with PermissionDenied!
    let err_ops = db
        .query_as_role("VERIFY COMPLIANCE", Some("ops_admin"))
        .unwrap_err();
    assert!(
        matches!(err_ops, DbError::PermissionDenied(_)),
        "non-superuser ops_admin must get PermissionDenied, got {err_ops:?}"
    );
    let err_reader = db
        .query_as_role("VERIFY COMPLIANCE", Some("tenant_reader"))
        .unwrap_err();
    assert!(
        matches!(err_reader, DbError::PermissionDenied(_)),
        "tenant_reader must get PermissionDenied, got {err_reader:?}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 2: External Parquet & Iceberg v2 Federation, Time-Travel, Live JOIN, Sandbox & TDE Restart
// =================================================================================================

#[test]
fn test_v111_e2e_02_external_parquet_iceberg_federated_join_and_sandbox() {
    let dir = temp_dir("external_lake");
    let db_dir = dir.join("db");
    let lake_root = dir.join("lake");
    let outside_dir = dir.join("outside_secret");
    fs::create_dir_all(&db_dir).unwrap();
    fs::create_dir_all(&lake_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    // Build an external Parquet table of customer CRM tiers inside `lake_root`.
    let users_pq = lake_root.join("crm_users.parquet");
    let user_cols = vec!["user_id".to_string(), "tier".to_string(), "score".to_string()];
    let user_rows = vec![
        vec![
            JsonValue::String("u_alice".into()),
            JsonValue::String("enterprise".into()),
            JsonValue::Int(95),
        ],
        vec![
            JsonValue::String("u_bob".into()),
            JsonValue::String("starter".into()),
            JsonValue::Int(40),
        ],
        vec![
            JsonValue::String("u_carol".into()),
            JsonValue::String("enterprise".into()),
            JsonValue::Int(88),
        ],
    ];
    write_zstd_parquet_file(&users_pq, &user_cols, &user_rows).unwrap();

    // Also place a forbidden Parquet file outside `lake_root` for sandbox escape tests.
    let outside_pq = outside_dir.join("secret.parquet");
    write_zstd_parquet_file(&outside_pq, &user_cols, &user_rows).unwrap();

    // Build a multi-snapshot Apache Iceberg v2 table with Position Delete inside `lake_root`.
    let ice_dir = lake_root.join("iceberg_evals");
    let ice_cols = vec!["user_id".to_string(), "verdict".to_string(), "grade".to_string()];
    let snap1_rows = vec![
        vec![
            JsonValue::String("u_alice".into()),
            JsonValue::String("pass".into()),
            JsonValue::Int(100),
        ],
        vec![
            JsonValue::String("u_bob".into()),
            JsonValue::String("fail".into()),
            JsonValue::Int(30),
        ],
    ];
    let exp1 = export_iceberg_v2_local(&ice_dir, "iceberg_evals", &ice_cols, &snap1_rows).unwrap();
    let snap1_id = exp1.snapshot_id;

    let snap2_rows = vec![vec![
        JsonValue::String("u_carol".into()),
        JsonValue::String("pass".into()),
        JsonValue::Int(92),
    ]];
    let exp2 = append_iceberg_v2_data_local(&ice_dir, "lake_events", &ice_cols, &snap2_rows).unwrap();
    let snap2_id = exp2.snapshot_id;

    // Position-delete row 1 (`u_bob`) from snap1's data file in snap3!
    let _exp3 = write_iceberg_v2_position_deletes_local(
        &ice_dir,
        &[IcebergPositionDelete {
            file_path: exp1.data_file_path.clone(),
            pos: 1,
        }],
    )
    .unwrap();

    // 1. Default fail-closed sandbox (`external_access_policy: None` -> empty `allowed_local_roots`)!
    {
        let locked_dir = dir.join("db_locked");
        let db_locked = TrajectDb::open(DbConfig::new(&locked_dir)).unwrap();
        let err_scan = db_locked
            .query(&format!("SELECT * FROM parquet('file://{}')", users_pq.display()))
            .unwrap_err();
        assert!(
            matches!(err_scan, DbError::PermissionDenied(_)),
            "default fail-closed sandbox must deny local parquet scan, got {err_scan:?}"
        );
        let err_ddl = db_locked
            .query(&format!(
                "CREATE EXTERNAL TABLE t_fail FORMAT PARQUET LOCATION 'file://{}'",
                users_pq.display()
            ))
            .unwrap_err();
        assert!(
            matches!(err_ddl, DbError::PermissionDenied(_)),
            "default fail-closed sandbox must deny CREATE EXTERNAL TABLE, got {err_ddl:?}"
        );
    }

    // 2. Open TDE-enabled DB with explicit `ExternalAccessPolicy::with_local_root(&lake_root)`!
    let ring = KeyRing::new(1, [0x55u8; 32]);
    let make_cfg = || {
        let mut cfg = DbConfig::new(&db_dir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
        cfg.key_ring = Some(ring.clone());
        cfg
    };
    let db = TrajectDb::open(make_cfg()).unwrap();

    // 3. Hardening sandbox path-traversal, outside-root, symlink escape, and destination-host validation checks!
    assert!(db
        .query("SELECT * FROM parquet('../../etc/passwd')")
        .is_err());
    assert!(db
        .query(&format!(
            "SELECT * FROM parquet('file://{}')",
            outside_pq.display()
        ))
        .is_err());
    assert!(db
        .query("CREATE EXTERNAL TABLE evil_ssrf FORMAT PARQUET LOCATION 'http://169.254.169.254/latest/meta-data/'")
        .is_err());
    #[cfg(unix)]
    {
        let sym_escape = lake_root.join("escape_link.parquet");
        std::os::unix::fs::symlink(&outside_pq, &sym_escape).unwrap();
        let err_sym = db
            .query(&format!("SELECT * FROM parquet('file://{}')", sym_escape.display()))
            .unwrap_err();
        assert!(
            matches!(err_sym, DbError::PermissionDenied(_)),
            "symlink escape must fail closed, got {err_sym:?}"
        );
    }

    // 4. DDL: `CREATE EXTERNAL TABLE ... FORMAT PARQUET|ICEBERG LOCATION '...'` + `SHOW EXTERNAL TABLES`
    db.query(&format!(
        "CREATE EXTERNAL TABLE crm_users FORMAT PARQUET LOCATION 'file://{}'",
        users_pq.display()
    ))
    .unwrap();
    // Idempotent `IF NOT EXISTS`
    db.query(&format!(
        "CREATE EXTERNAL TABLE IF NOT EXISTS crm_users FORMAT PARQUET LOCATION 'file://{}'",
        users_pq.display()
    ))
    .unwrap();
    db.query(&format!(
        "CREATE EXTERNAL TABLE eval_lake FORMAT ICEBERG LOCATION 'file://{}'",
        ice_dir.display()
    ))
    .unwrap();

    let show_ext = db.query("SHOW EXTERNAL TABLES").unwrap();
    assert_eq!(show_ext.rows.len(), 2);
    let names: HashSet<&str> = show_ext
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert!(names.contains("crm_users"));
    assert!(names.contains("eval_lake"));

    // Verify encrypted `TEXT01` catalog on disk contains ZERO plaintext URI or table names!
    let cat_bytes = fs::read(db_dir.join("external_tables.text01")).unwrap();
    assert_eq!(&cat_bytes[0..6], b"TEXT01");
    assert_eq!(cat_bytes[6], 0x01, "TEXT01 catalog must be KMS-encrypted");
    assert!(!cat_bytes.windows(9).any(|w| w == b"crm_users"));

    // 5. Inline `parquet('<uri>')` scan with `WHERE` pushdown + `ORDER BY` + `LIMIT`!
    let pq_res = db
        .query(&format!(
            "SELECT user_id, tier, score FROM parquet('file://{}') WHERE tier = 'enterprise' AND score >= 85 ORDER BY score DESC LIMIT 5",
            users_pq.display()
        ))
        .unwrap();
    assert_eq!(pq_res.rows.len(), 2);
    assert_eq!(pq_res.rows[0][0], JsonValue::String("u_alice".into()));
    assert_eq!(pq_res.rows[0][2], JsonValue::Int(95));
    assert_eq!(pq_res.rows[1][0], JsonValue::String("u_carol".into()));
    assert_eq!(pq_res.rows[1][2], JsonValue::Int(88));

    // 6. Inline `iceberg('<uri>') AS OF SNAPSHOT <id>` + latest (after position delete)!
    let ice_s1 = db
        .query(&format!(
            "SELECT user_id, verdict FROM iceberg('file://{}') AS OF SNAPSHOT {} ORDER BY user_id ASC",
            ice_dir.display(),
            snap1_id
        ))
        .unwrap();
    assert_eq!(ice_s1.rows.len(), 2);
    assert_eq!(ice_s1.rows[0][0], JsonValue::String("u_alice".into()));
    assert_eq!(ice_s1.rows[1][0], JsonValue::String("u_bob".into()));

    let ice_s2 = db
        .query(&format!(
            "SELECT user_id FROM iceberg('file://{}') AS OF SNAPSHOT {} ORDER BY user_id ASC",
            ice_dir.display(),
            snap2_id
        ))
        .unwrap();
    assert_eq!(ice_s2.rows.len(), 3);

    // Latest snapshot (snap3) applies position delete of `u_bob` -> only `u_alice` and `u_carol`!
    let ice_latest = db
        .query("SELECT user_id, grade FROM eval_lake ORDER BY user_id ASC")
        .unwrap();
    assert_eq!(ice_latest.rows.len(), 2);
    assert_eq!(ice_latest.rows[0][0], JsonValue::String("u_alice".into()));
    assert_eq!(ice_latest.rows[1][0], JsonValue::String("u_carol".into()));

    // 7. LIVE FEDERATED JOIN: `spans s INNER/LEFT JOIN parquet('...') e ON s.user_id = e.user_id`!
    let base_ns = now_unix_nanos();
    let mut live_spans = Vec::new();
    for (idx, (uid, name)) in [
        ("u_alice", "plan_alice"),
        ("u_bob", "plan_bob"),
        ("u_carol", "plan_carol"),
        ("u_orphan", "plan_orphan"),
    ]
    .iter()
    .enumerate()
    {
        live_spans.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: (*name).to_string(),
            user_id: (*uid).to_string(),
            model: "gpt-5".to_string(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: base_ns + (idx as u64) * 1_000_000,
            end_ns: base_ns + (idx as u64) * 1_000_000 + 15_000_000,
            cost_usd: 0.05,
            ..Span::default()
        });
    }
    db.ingest_spans(live_spans).unwrap();

    // INNER JOIN with inline `parquet('<uri>')` + WHERE on external column!
    let inner_join = db
        .query(&format!(
            "SELECT s.name, s.user_id, e.tier, e.score \
             FROM spans s INNER JOIN parquet('file://{}') e ON s.user_id = e.user_id \
             WHERE e.tier = 'enterprise' ORDER BY e.score DESC",
            users_pq.display()
        ))
        .unwrap();
    assert_eq!(inner_join.rows.len(), 2);
    assert_eq!(inner_join.rows[0][0], JsonValue::String("plan_alice".into()));
    assert_eq!(inner_join.rows[0][2], JsonValue::String("enterprise".into()));
    assert_eq!(inner_join.rows[0][3], JsonValue::Int(95));
    assert_eq!(inner_join.rows[1][0], JsonValue::String("plan_carol".into()));
    assert_eq!(inner_join.rows[1][3], JsonValue::Int(88));

    // LEFT JOIN with registered external table `crm_users` preserves unmatched `u_orphan`!
    let left_join = db
        .query(
            "SELECT s.user_id, e.tier FROM spans s LEFT JOIN crm_users e ON s.user_id = e.user_id ORDER BY s.user_id ASC",
        )
        .unwrap();
    assert_eq!(left_join.rows.len(), 4);
    let orphan_row = left_join
        .rows
        .iter()
        .find(|r| r[0] == JsonValue::String("u_orphan".into()))
        .unwrap();
    assert_eq!(orphan_row[1], JsonValue::Null);

    // LIVE FEDERATED JOIN with inline `iceberg('<uri>') AS OF SNAPSHOT <snap1_id>`!
    let ice_join = db
        .query(&format!(
            "SELECT s.name, e.verdict FROM spans s INNER JOIN iceberg('file://{}') AS OF SNAPSHOT {} e ON s.user_id = e.user_id ORDER BY s.user_id ASC",
            ice_dir.display(),
            snap1_id
        ))
        .unwrap();
    assert_eq!(ice_join.rows.len(), 2);
    assert_eq!(ice_join.rows[0][0], JsonValue::String("plan_alice".into()));
    assert_eq!(ice_join.rows[0][1], JsonValue::String("pass".into()));
    assert_eq!(ice_join.rows[1][0], JsonValue::String("plan_bob".into()));
    assert_eq!(ice_join.rows[1][1], JsonValue::String("fail".into()));

    // 8. RBAC: non-superuser tenant role cannot create external tables or run direct URI scans!
    create_tenant_rls_role(&db, "ext_tenant_a", "tenant_a", true);
    assert!(matches!(
        db.query_as_role(
            &format!(
                "CREATE EXTERNAL TABLE forbidden_t FORMAT PARQUET LOCATION 'file://{}'",
                users_pq.display()
            ),
            Some("ext_tenant_a")
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.query_as_role(
            &format!("SELECT * FROM parquet('file://{}')", users_pq.display()),
            Some("ext_tenant_a")
        ),
        Err(DbError::PermissionDenied(_))
    ));

    // 9. Restart persistence of encrypted `TEXT01` catalog & clean `DROP EXTERNAL TABLE`!
    drop(db);
    let db2 = TrajectDb::open(make_cfg()).unwrap();
    let after_restart = db2
        .query("SELECT user_id FROM crm_users ORDER BY user_id ASC")
        .unwrap();
    assert_eq!(after_restart.rows.len(), 3);

    db2.query("DROP EXTERNAL TABLE crm_users").unwrap();
    assert!(users_pq.exists(), "DROP EXTERNAL TABLE must never delete data files");
    let show_after_drop = db2.query("SHOW EXTERNAL TABLES").unwrap();
    assert_eq!(show_after_drop.rows.len(), 1);
    assert_eq!(
        show_after_drop.rows[0][0],
        JsonValue::String("eval_lake".into())
    );

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 3: O(1) Incremental Rollup MVs — 1,000 Spans Exact Parity, DDSketch/HLL, Restart & Isolation
// =================================================================================================

#[test]
fn test_v111_e2e_03_incremental_rollup_mv_1000_spans_parity_and_restart() {
    let dir = temp_dir("rollup_mv");
    let ring = KeyRing::new(1, [0x22u8; 32]);
    let make_cfg = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(ring.clone());
        cfg
    };

    let db = TrajectDb::open(make_cfg()).unwrap();

    // 1. Create an O(1) incremental rollup MV covering ALL 7 aggregate kinds!
    db.query(
        "CREATE ROLLUP VIEW model_sla \
         BUCKET 60s \
         GROUP BY model \
         METRICS COUNT, SUM(cost_usd), MIN(duration_ms), MAX(duration_ms), AVG(duration_ms), DDSKETCH(duration_ms), HLL(trace_id)",
    )
    .unwrap();

    // 2. Ingest 1,000 spans across 4 models inside a single 60s time bucket.
    let bucket_base_ns: u64 = 1_760_000_040_000_000_000; // aligned to 60s boundary (divisible by 60e9)
    assert_eq!(bucket_base_ns % 60_000_000_000, 0);
    let models = ["claude-4", "gemini-2.5", "gpt-5", "llama-4"];

    struct GroundTruth {
        count: u64,
        sum_cost: f64,
        durations: Vec<f64>,
        traces: HashSet<String>,
    }
    let mut truth: BTreeMap<String, GroundTruth> = BTreeMap::new();
    let mut batch = Vec::with_capacity(1_000);
    // Use 200 distinct trace_ids per model (total 800 distinct traces across 1,000 spans).
    let mut trace_pool: Vec<TraceId> = (0..800).map(|_| TraceId::new_random()).collect();

    for i in 0..1_000usize {
        let m_idx = i % 4;
        let model = models[m_idx];
        let local_i = i / 4; // 0..250 per model
        let trace_id = trace_pool[m_idx * 200 + (local_i % 200)];
        let duration_ms = 10.0 + ((local_i as f64) * 3.5) + (m_idx as f64) * 5.0;
        let duration_ns = (duration_ms * 1_000_000.0).round() as u64;
        let cost_usd = 0.002 * ((local_i % 25) as f64 + 1.0);
        let start_ns = bucket_base_ns + (i as u64) * 10_000_000; // within [base, base + 10s]

        let entry = truth.entry(model.to_string()).or_insert_with(|| GroundTruth {
            count: 0,
            sum_cost: 0.0,
            durations: Vec::new(),
            traces: HashSet::new(),
        });
        entry.count += 1;
        entry.sum_cost += cost_usd;
        entry.durations.push(duration_ns as f64 / 1_000_000.0);
        entry.traces.insert(trace_id.to_hex());

        batch.push(Span {
            trace_id,
            span_id: SpanId::new_random(),
            name: "llm_call".into(),
            model: model.to_string(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns,
            end_ns: start_ns + duration_ns,
            cost_usd,
            input_tokens: 120,
            output_tokens: 60,
            ..Span::default()
        });
    }
    trace_pool.clear();
    db.ingest_spans(batch).unwrap();

    // 3. Query via SQL `SELECT * FROM rollup('model_sla') ORDER BY model ASC` and verify exact parity!
    let verify_rollup_parity = |inst: &TrajectDb, expected_multiplier: u64| {
        let res = inst
            .query("SELECT * FROM rollup('model_sla') ORDER BY model ASC")
            .unwrap();
        assert_eq!(res.rows.len(), 4);
        let col_idx = |name: &str| res.columns.iter().position(|c| c == name).unwrap();

        for (row, (model, gt)) in res.rows.iter().zip(truth.iter()) {
            assert_eq!(row[col_idx("model")].as_str().unwrap(), model);
            assert_eq!(
                row[col_idx("count")].as_u64().unwrap(),
                gt.count * expected_multiplier
            );

            let got_sum = row[col_idx("sum_cost_usd")].as_f64().unwrap();
            assert!(
                (got_sum - gt.sum_cost * (expected_multiplier as f64)).abs() < 1e-6,
                "SUM(cost_usd) mismatch for {model}: got {got_sum}, expected {}",
                gt.sum_cost * (expected_multiplier as f64)
            );

            let mut sorted = gt.durations.clone();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let true_min = sorted[0];
            let true_max = *sorted.last().unwrap();
            let true_avg: f64 = sorted.iter().sum::<f64>() / (sorted.len() as f64);
            let true_p50 = sorted[(sorted.len() as f64 * 0.50) as usize];
            let true_p95 = sorted[((sorted.len() - 1) as f64 * 0.95) as usize];
            let true_p99 = sorted[((sorted.len() - 1) as f64 * 0.99) as usize];

            assert!((row[col_idx("min_duration_ms")].as_f64().unwrap() - true_min).abs() < 1e-6);
            assert!((row[col_idx("max_duration_ms")].as_f64().unwrap() - true_max).abs() < 1e-6);
            assert!((row[col_idx("avg_duration_ms")].as_f64().unwrap() - true_avg).abs() < 1e-6);

            let got_p50 = row[col_idx("quantiles_duration_ms_p50")].as_f64().unwrap();
            let got_p95 = row[col_idx("quantiles_duration_ms_p95")].as_f64().unwrap();
            let got_p99 = row[col_idx("quantiles_duration_ms_p99")].as_f64().unwrap();
            assert!(
                ((got_p50 - true_p50).abs() / true_p50) < 0.02,
                "DDSketch p50 out of 2% bound for {model}: got {got_p50}, true {true_p50}"
            );
            assert!(
                ((got_p95 - true_p95).abs() / true_p95) < 0.02,
                "DDSketch p95 out of 2% bound for {model}: got {got_p95}, true {true_p95}"
            );
            assert!(
                ((got_p99 - true_p99).abs() / true_p99) < 0.02,
                "DDSketch p99 out of 2% bound for {model}: got {got_p99}, true {true_p99}"
            );

            let got_hll = row[col_idx("uniq_trace_id")].as_u64().unwrap() as f64;
            let true_uniq = gt.traces.len() as f64;
            assert!(
                ((got_hll - true_uniq).abs() / true_uniq) < 0.05,
                "HLL uniq_trace_id out of 5% bound for {model}: got {got_hll}, true {true_uniq}"
            );
        }
    };

    verify_rollup_parity(&db, 1);

    // 4. `SHOW ROLLUP VIEWS` reflects exact ingested span & group counts.
    let show_mv = db.query("SHOW ROLLUP VIEWS").unwrap();
    assert_eq!(show_mv.rows.len(), 1);
    assert_eq!(show_mv.rows[0][0], JsonValue::String("model_sla".into()));
    assert_eq!(show_mv.rows[0][6], JsonValue::Int(4)); // active_groups
    assert_eq!(show_mv.rows[0][7], JsonValue::Int(1_000)); // ingested_spans

    // 5. Verify tenant-isolated rollup view access!
    create_tenant_rls_role(&db, "role_mv_a", "tenant_a", true);
    create_tenant_rls_role(&db, "role_mv_b", "tenant_b", true);
    db.query_as_role(
        "CREATE ROLLUP VIEW secret_a_mv BUCKET 60s GROUP BY model METRICS COUNT",
        Some("role_mv_a"),
    )
    .unwrap();
    let err_cross = db
        .query_as_role("SELECT * FROM rollup('secret_a_mv')", Some("role_mv_b"))
        .unwrap_err();
    assert!(
        matches!(err_cross, DbError::PermissionDenied(_)),
        "cross-tenant rollup query must fail closed with PermissionDenied, got {err_cross:?}"
    );

    // 6. Crash-restart persistence (drop WITHOUT `flush()`!) + TDE zero-plaintext verification!
    let timv_path = dir.join("streaming").join("incremental_mvs.timv");
    assert!(timv_path.exists());
    let timv_disk = fs::read(&timv_path).unwrap();
    assert_eq!(&timv_disk[0..6], b"TIMV01");
    assert_eq!(timv_disk[6], 0x01, "incremental_mvs.timv must be KMS-encrypted");
    assert!(
        !timv_disk.windows(9).any(|w| w == b"model_sla"),
        "zero plaintext view names allowed in TDE incremental_mvs.timv"
    );

    drop(db);
    let db_reopened = TrajectDb::open(make_cfg()).unwrap();
    verify_rollup_parity(&db_reopened, 1);

    // 7. `DROP ROLLUP VIEW` + idempotent `IF EXISTS`.
    let drop_res = db_reopened.query("DROP ROLLUP VIEW model_sla").unwrap();
    assert_eq!(drop_res.rows[0][1], JsonValue::Bool(true));
    let drop_again = db_reopened
        .query("DROP ROLLUP VIEW IF EXISTS model_sla")
        .unwrap();
    assert_eq!(drop_again.rows[0][1], JsonValue::Bool(false));
    assert!(db_reopened
        .query("SELECT * FROM rollup('model_sla')")
        .is_err());

    drop(db_reopened);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 4: Cross-Region Geo-Residency Enforcement (`SET GEO RESIDENCY POLICY`, Fail-Closed Ingest)
// =================================================================================================

#[test]
fn test_v111_e2e_04_geo_residency_policy_fail_closed_ingest_and_restart() {
    let dir = temp_dir("geo_residency");
    let ring = KeyRing::new(1, [0x33u8; 32]);
    let make_cfg = || {
        let mut cfg = DbConfig::new(&dir).with_region_id("us-east-1");
        cfg.key_ring = Some(ring.clone());
        cfg
    };

    let db = TrajectDb::open(make_cfg()).unwrap();
    assert_eq!(db.local_region().map(|r| r.as_str()), Some("us-east-1"));

    // 1. Pin `'eu-corp'` strictly to `'eu-west-1'` and allow `'global-corp'` across EU + US + AP.
    db.query("SET GEO RESIDENCY POLICY 'eu-corp' REGION 'eu-west-1'")
        .unwrap();
    db.query(
        "SET GEO RESIDENCY POLICY 'global-corp' REGION 'eu-west-1' REPLICAS 'us-east-1,ap-south-1'",
    )
    .unwrap();

    // Non-superuser role MUST be rejected on `SET GEO RESIDENCY POLICY`!
    create_role(&db, "geo_non_super", false, true, true);
    assert!(matches!(
        db.query_as_role(
            "SET GEO RESIDENCY POLICY 'evil' REGION 'us-east-1'",
            Some("geo_non_super")
        ),
        Err(DbError::PermissionDenied(_))
    ));

    let make_org_span = |org: &str, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("org_id".into(), JsonValue::String(org.into()));
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: name.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 5_000_000,
            attributes: attrs,
            ..Span::default()
        }
    };

    // 2. Writes for `'eu-corp'` on this `us-east-1` node MUST FAIL CLOSED before WAL/memtable!
    let err_ingest = db
        .ingest_spans(vec![make_org_span("eu-corp", "forbidden_eu_write")])
        .unwrap_err();
    assert!(
        matches!(&err_ingest, DbError::PermissionDenied(m) if m.contains("geo_residency_violation")),
        "expected geo_residency_violation PermissionDenied, got {err_ingest:?}"
    );
    let err_lww = db
        .ingest_spans_lww(vec![make_org_span("eu-corp", "forbidden_eu_lww")])
        .unwrap_err();
    assert!(
        matches!(&err_lww, DbError::PermissionDenied(m) if m.contains("geo_residency_violation")),
        "expected geo_residency_violation on ingest_spans_lww, got {err_lww:?}"
    );

    // 3. Writes for `'us-corp'` (unregistered) and `'global-corp'` (authorized in `us-east-1`) SUCCEED!
    db.ingest_spans(vec![
        make_org_span("us-corp", "allowed_us_write"),
        make_org_span("global-corp", "allowed_global_write"),
    ])
    .unwrap();

    // Confirm ZERO `'eu-corp'` spans were written while the 2 allowed spans exist!
    let eu_cnt = db
        .query("SELECT COUNT(*) FROM spans WHERE attributes->'org_id' = 'eu-corp'")
        .unwrap();
    assert_eq!(eu_cnt.rows[0][0], JsonValue::Int(0));
    let total_cnt = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(total_cnt.rows[0][0], JsonValue::Int(2));

    // 4. `SHOW GEO RESIDENCY POLICIES` & `SHOW REPLICATION STATUS`
    let show_pols = db.query("SHOW GEO RESIDENCY POLICIES").unwrap();
    assert_eq!(show_pols.rows.len(), 2);
    assert_eq!(show_pols.rows[0][0], JsonValue::String("eu-corp".into()));
    assert_eq!(
        show_pols.rows[0][1],
        JsonValue::String("strict_pinned".into())
    );
    assert_eq!(show_pols.rows[0][2], JsonValue::String("eu-west-1".into()));
    assert_eq!(
        show_pols.rows[1][0],
        JsonValue::String("global-corp".into())
    );
    assert_eq!(
        show_pols.rows[1][1],
        JsonValue::String("active_active".into())
    );

    let rep_status = db.query("SHOW REPLICATION STATUS").unwrap();
    assert_eq!(rep_status.rows.len(), 1);
    assert_eq!(rep_status.rows[0][0], JsonValue::String("us-east-1".into()));
    assert_eq!(rep_status.rows[0][1], JsonValue::Int(2)); // policies_count
    assert_eq!(rep_status.rows[0][2], JsonValue::Int(2)); // violations_blocked (ingest + lww)
    assert_eq!(rep_status.rows[0][3], JsonValue::Bool(true)); // audit_chain_valid
    assert_eq!(rep_status.rows[0][4], JsonValue::Int(2)); // audit_events_count

    // 5. Verify `cluster/geo_residency.tgeo` is KMS-encrypted & survives restart!
    let tgeo_bytes = fs::read(dir.join("cluster").join("geo_residency.tgeo")).unwrap();
    assert_eq!(&tgeo_bytes[0..6], b"TGEO01");
    assert_eq!(tgeo_bytes[6], 0x01, "TGEO01 must be KMS-encrypted under TDE");
    assert!(!tgeo_bytes.windows(7).any(|w| w == b"eu-corp"));

    drop(db);
    let db2 = TrajectDb::open(make_cfg()).unwrap();
    let err_after_restart = db2
        .ingest_spans(vec![make_org_span("eu-corp", "post_restart_eu")])
        .unwrap_err();
    assert!(
        matches!(&err_after_restart, DbError::PermissionDenied(m) if m.contains("geo_residency_violation")),
        "geo residency policy must persist and fail closed after restart"
    );

    // 6. `MODE` overrides the clause defaults: `REPLICAS` alone replicates and a policy without
    //    `REPLICAS` pins, so each statement returns its expected mode only if `MODE` is applied.
    for (sql, mode) in [
        (
            "SET GEO RESIDENCY POLICY 'mode-strict' REGION 'eu-west-1' REPLICAS 'us-east-1' MODE STRICT",
            "StrictPinned",
        ),
        (
            "SET GEO RESIDENCY POLICY 'mode-active' REGION 'eu-west-1' ALLOWED 'eu-central-1' MODE ACTIVE_ACTIVE",
            "ActiveActiveReplicated",
        ),
    ] {
        let set = db2.query(sql).unwrap();
        assert_eq!(set.columns[2], "mode", "{sql}");
        assert_eq!(set.rows[0][2], JsonValue::String(mode.into()), "{sql}");
    }

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 5: SHOW STREAM SOURCES / SHOW CDC SINKS (Redacted) + Coordinator Spill & SkewDetector Wiring
// =================================================================================================

#[test]
fn test_v111_e2e_05_streaming_admin_sql_and_coordinator_spill_skew_integration() {
    let dir = temp_dir("stream_coord");
    let db_dir = dir.join("db");
    let coord_dir = dir.join("coord");
    fs::create_dir_all(&db_dir).unwrap();
    fs::create_dir_all(&coord_dir).unwrap();

    // Part A: `SHOW STREAM SOURCES` & `SHOW CDC SINKS` with strict secret redaction & TDE persistence!
    let ring = KeyRing::new(1, [0x77u8; 32]);
    let mut cfg = DbConfig::new(&db_dir);
    cfg.key_ring = Some(ring.clone());
    let db = TrajectDb::open(cfg.clone()).unwrap();

    let kafka_secret = "super-secret-kafka-pw-v111";
    let webhook_hmac = "super-secret-webhook-hmac-v111";

    db.register_stream_source(StreamSourceDef {
        source_id: "kafka_prod_spans".into(),
        tenant_id: "acme".into(),
        org_id: Some("acme-org".into()),
        payload_format: PayloadFormat::OtlpJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec!["broker.example.com:9092".into()],
            topic: "agent.spans.v1".into(),
            partitions: vec![0, 1],
            consumer_group: "trajectdb-cg".into(),
            sasl_plain: Some(KafkaSaslPlain {
                username: "tdb_ingest".into(),
                password: SecretString::new(kafka_secret),
            }),
            use_tls: true,
            tls_server_name: Some("broker.example.com".into()),
            timeout_ms: 5_000,
            allow_private_endpoints_for_test: false,
        },
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    db.register_cdc_sink(CdcSinkDef {
        sink_id: "webhook_alerts".into(),
        tenant_id: "acme".into(),
        target: CdcSinkTarget::Webhook {
            url: "https://hooks.example.com/trajectdb/cdc".into(),
            hmac_secret: Some(SecretString::new(webhook_hmac)),
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 5_000,
            max_retries: 3,
            initial_backoff_ms: 50,
            allow_private_endpoints_for_test: false,
        },
        batch_size: 100,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let show_src = db.query("SHOW STREAM SOURCES").unwrap();
    assert_eq!(show_src.rows.len(), 1);
    assert_eq!(
        show_src.rows[0][0],
        JsonValue::String("kafka_prod_spans".into())
    );
    assert_eq!(show_src.rows[0][1], JsonValue::String("acme".into()));
    assert_eq!(show_src.rows[0][2], JsonValue::String("kafka".into()));
    let src_extra = show_src.extra_json.unwrap().to_canonical_string();
    assert!(!src_extra.contains(kafka_secret), "Kafka password leaked in SHOW STREAM SOURCES!");

    let show_cdc = db.query("SHOW CDC SINKS").unwrap();
    assert_eq!(show_cdc.rows.len(), 1);
    assert_eq!(
        show_cdc.rows[0][0],
        JsonValue::String("webhook_alerts".into())
    );
    assert_eq!(show_cdc.rows[0][1], JsonValue::String("acme".into()));
    assert_eq!(show_cdc.rows[0][2], JsonValue::String("webhook".into()));
    let cdc_extra = show_cdc.extra_json.unwrap().to_canonical_string();
    assert!(!cdc_extra.contains(webhook_hmac), "Webhook HMAC leaked in SHOW CDC SINKS!");

    let stats = db.cdc_sink_stats().unwrap();
    assert_eq!(stats.get("sink_count"), Some(&JsonValue::Int(1)));
    assert!(!stats.to_canonical_string().contains(webhook_hmac));

    // Verify encrypted files on disk contain zero plaintext secrets and survive restart!
    let tsof_disk = fs::read(db_dir.join("streaming").join("stream_sources.tsof")).unwrap();
    assert!(!tsof_disk.windows(kafka_secret.len()).any(|w| w == kafka_secret.as_bytes()));
    let tcdc_disk = fs::read(db_dir.join("streaming").join("cdc_sinks.tcdc")).unwrap();
    assert!(!tcdc_disk.windows(webhook_hmac.len()).any(|w| w == webhook_hmac.as_bytes()));

    drop(db);
    let db_re = TrajectDb::open(cfg).unwrap();
    assert_eq!(db_re.list_stream_sources(None).unwrap().len(), 1);
    assert_eq!(db_re.list_cdc_sinks(None).unwrap().len(), 1);
    // Cross-tenant drop denied fail-closed!
    assert!(matches!(
        db_re.drop_stream_source("kafka_prod_spans", "other_tenant"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(db_re.drop_stream_source("kafka_prod_spans", "acme").unwrap());
    assert!(db_re.drop_cdc_sink("webhook_alerts", "acme").unwrap());
    drop(db_re);

    // Part B: Coordinator Wiring (`coordinator_memory_limit_bytes`, `broadcast_join_threshold_bytes`,
    // `choose_distributed_join_strategy`, KMS-encrypted `DistributedSpillAggregator`, & `SkewDetector`)!
    let mut ring_shards = ConsistentHashRing::new(64);
    ring_shards.add_shard(0, vec!["127.0.0.1:19100".to_string()]);
    ring_shards.add_shard(1, vec!["127.0.0.1:19101".to_string()]);
    ring_shards.add_shard(2, vec!["127.0.0.1:19102".to_string()]);
    let skew_cfg = SkewDetectorConfig {
        skew_ratio_threshold: 1.5,
        min_shard_bytes: 1_024,
        min_cluster_spans: 100,
        cooldown_secs: 300,
        ..SkewDetectorConfig::default()
    };
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_state_dir(&coord_dir)
        .with_coordinator_memory_limit_bytes(64 * 1024)
        .with_broadcast_join_threshold_bytes(8 * 1024 * 1024)
        .with_spill_key_ring(ring)
        .with_skew_detector_config(skew_cfg);

    let coord = spawn_coordinator_with_config(ring_shards, coord_cfg).unwrap();
    assert_eq!(coord.coordinator_memory_limit_bytes(), 64 * 1024);
    assert_eq!(coord.broadcast_join_threshold_bytes(), 8 * 1024 * 1024);

    // 1. Cost-based distributed join planner: Broadcast vs RepartitionedGraceShuffleJoin!
    let small_right = RelationStats::new(1_000, 16 * 1024, 3);
    let large_left = RelationStats::new(500_000, 128 * 1024 * 1024, 3);
    let strat_bcast =
        coord.choose_distributed_join_strategy(&large_left, &small_right, ShuffleJoinKind::Inner);
    assert!(
        matches!(
            strat_bcast,
            DistributedJoinStrategy::BroadcastJoin {
                broadcast_side: BroadcastSide::Right,
                ..
            }
        ),
        "expected BroadcastJoin(Right), got {strat_bcast:?}"
    );

    let large_right = RelationStats::new(400_000, 96 * 1024 * 1024, 3);
    let strat_grace =
        coord.choose_distributed_join_strategy(&large_left, &large_right, ShuffleJoinKind::Inner);
    assert!(
        matches!(
            strat_grace,
            DistributedJoinStrategy::RepartitionedGraceShuffleJoin {
                will_spill: true,
                ..
            }
        ),
        "expected RepartitionedGraceShuffleJoin with spill, got {strat_grace:?}"
    );

    // 2. Bounded-RAM KMS-encrypted `DistributedSpillAggregator` across 3 simulated shards!
    let mut agg = coord
        .new_spill_aggregator(
            vec![0],
            vec!["group_key".into()],
            vec![
                DistributedAggSpec::count_star("cnt"),
                DistributedAggSpec::raw("sum_cost", AggKind::Sum, 1),
            ],
            vec![SortSpec::asc(0)],
            Some(50),
            0,
        )
        .unwrap();

    let pad = "p".repeat(120);
    let mut expected_sums: HashMap<String, (i64, f64)> = HashMap::new();
    for shard in 0..3usize {
        let mut shard_rows = Vec::with_capacity(600);
        for g in 0..600usize {
            let key = format!("grp_{g:04}_{pad}");
            let cost = ((g % 17) as f64 + 1.0) * 0.25 + (shard as f64);
            let e = expected_sums.entry(key.clone()).or_insert((0, 0.0));
            e.0 += 1;
            e.1 += cost;
            shard_rows.push(vec![JsonValue::String(key), JsonValue::Float(cost)]);
        }
        agg.ingest_shard_rows(shard_rows).unwrap();
    }

    let (cols, rows, metrics) = agg.finish().unwrap();
    assert_eq!(cols, vec!["group_key", "cnt", "sum_cost"]);
    assert_eq!(rows.len(), 50);
    assert!(
        metrics.spill_runs > 0 && metrics.spilled_bytes > 0,
        "tight 64 KiB Coordinator memory budget MUST trigger real NVMe spill, got {metrics:?}"
    );
    for (idx, row) in rows.iter().enumerate() {
        let expected_key = format!("grp_{idx:04}_{pad}");
        let (exp_cnt, exp_sum) = expected_sums[&expected_key];
        assert_eq!(row[0], JsonValue::String(expected_key));
        assert_eq!(row[1], JsonValue::Int(exp_cnt));
        assert!((row[2].as_f64().unwrap() - exp_sum).abs() < 1e-6);
    }

    // 3. `SkewDetector` integration (`evaluate_shard_skew` + cooldown anti-oscillation)!
    let t0 = 1_760_000_000_000_000_000u64;
    let balanced = vec![
        ShardLoadSample {
            shard_id: 0,
            span_count: 10_000,
            disk_bytes: 10 * 1024 * 1024,
            ingest_qps: 1000.0,
            p99_latency_ms: 12.0,
            sampled_at_ns: t0,
        },
        ShardLoadSample {
            shard_id: 1,
            span_count: 10_500,
            disk_bytes: 10 * 1024 * 1024,
            ingest_qps: 1050.0,
            p99_latency_ms: 13.0,
            sampled_at_ns: t0,
        },
        ShardLoadSample {
            shard_id: 2,
            span_count: 9_800,
            disk_bytes: 10 * 1024 * 1024,
            ingest_qps: 980.0,
            p99_latency_ms: 11.0,
            sampled_at_ns: t0,
        },
    ];
    let rep_bal = coord.evaluate_shard_skew_at(&balanced, t0);
    assert!(
        rep_bal.recommended_plan.is_none(),
        "balanced cluster must not recommend split"
    );

    let skewed = vec![
        ShardLoadSample {
            shard_id: 0,
            span_count: 5_000,
            disk_bytes: 5 * 1024 * 1024,
            ingest_qps: 200.0,
            p99_latency_ms: 10.0,
            sampled_at_ns: t0,
        },
        ShardLoadSample {
            shard_id: 1,
            span_count: 5_000,
            disk_bytes: 5 * 1024 * 1024,
            ingest_qps: 200.0,
            p99_latency_ms: 10.0,
            sampled_at_ns: t0,
        },
        ShardLoadSample {
            shard_id: 2,
            span_count: 90_000,
            disk_bytes: 90 * 1024 * 1024,
            ingest_qps: 4_500.0,
            p99_latency_ms: 240.0,
            sampled_at_ns: t0,
        },
    ];
    let rep_skew = coord.evaluate_shard_skew_at(&skewed, t0);
    assert_eq!(rep_skew.hottest_shard_id, Some(2));
    assert!(rep_skew.effective_skew_ratio > 1.5);
    let plan = rep_skew
        .recommended_plan
        .expect("hot shard 2 must trigger a SplitPlan recommendation");
    assert_eq!(plan.source_shard_id, 2);

    // Record split completed -> anti-oscillation cooldown suppresses immediate repeat split!
    coord.record_shard_split_completed(2, t0);
    let rep_cool = coord.evaluate_shard_skew_at(&skewed, t0 + 10_000_000_000);
    assert!(rep_cool.cooldown_active);
    assert!(rep_cool.recommended_plan.is_none());

    coord.stop();
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn rollup_refused() {
    use super::cluster_http_common::*;
    use trajectdb::codec::json;

    let dir = make_temp_dir("coord_rollup_refused");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    for name in ["v", "a", "b"] {
        let create_body = format!(
            r#"{{"name":"{name}","bucket_secs":60,"group_by":["model"],"metrics":["COUNT"]}}"#
        );
        let (st_cr, body_cr) =
            http_request(&coord, "POST", "/api/v1/streaming/rollups", &create_body);
        assert!(
            st_cr == 200 || st_cr == 201,
            "create streaming rollup '{name}' failed ({st_cr}): {body_cr}"
        );
    }

    // Ingest same-minute spans of model 'm1' across both shards so each shard holds a partial bucket.
    let now_ns = now_unix_nanos();
    let bucket_ns = (now_ns / 60_000_000_000) * 60_000_000_000 + 1_000_000_000;
    let spans: Vec<String> = (1..=24u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"r_{i}","model":"m1","start_ns":{bucket_ns},"end_ns":{}}}"#,
                u128::from(i) * 0x9e37_79b9_7f4a_7c15_u128,
                i,
                bucket_ns + 1_000
            )
        })
        .collect();
    let batch = format!("[{}]", spans.join(","));
    let (st_ing, body_ing) = http_request(&coord, "POST", "/api/v1/spans/batch", &batch);
    assert!(
        (200..=299).contains(&st_ing),
        "ingest spans failed ({st_ing}): {body_ing}"
    );

    let query = |addr: &str, sql: &str| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.into()).to_canonical_string()
        );
        http_request(addr, "POST", "/api/v1/query", &body)
    };

    // Confirm both shards have partial rows in rollup('v').
    for (idx, sa) in [&a0, &a1].iter().enumerate() {
        let (st, b) = query(sa, "SELECT * FROM rollup('v')");
        assert_eq!(st, 200, "shard {idx} rollup failed: {b}");
        let v = json::parse(&b).unwrap();
        let rows = v.get("rows").and_then(JsonValue::as_array).unwrap();
        assert!(!rows.is_empty(), "shard {idx} must have partial rollup rows: {b}");
    }

    // Raw SELECT * FROM rollup('v') through coordinator must return 400.
    let (st_raw, body_raw) = query(&coord, "SELECT * FROM rollup('v')");
    assert_eq!(
        st_raw, 400,
        "SELECT * FROM rollup('v') through coordinator must return 400, got {st_raw}: {body_raw}"
    );

    // JOIN with rollup('v') through coordinator must return 400.
    let (st_join, body_join) = query(
        &coord,
        "SELECT r.model, s.name FROM rollup('v') r JOIN spans s ON r.model = s.model",
    );
    assert_eq!(
        st_join, 400,
        "JOIN with rollup('v') through coordinator must return 400, got {st_join}: {body_join}"
    );

    // Window function without GROUP BY/aggregate over rollup('v') must return 400.
    let (st_win, body_win) = query(
        &coord,
        "SELECT model, SUM(count) OVER () FROM rollup('v')",
    );
    assert_eq!(
        st_win, 400,
        "window over rollup('v') through coordinator must return 400, got {st_win}: {body_win}"
    );

    // Re-aggregating additive counts (direct and via derived table) remains supported and exact (24).
    for sql in [
        "SELECT model, SUM(count) AS total FROM rollup('v') GROUP BY model",
        "SELECT model, SUM(count) AS total FROM (SELECT * FROM rollup('v')) t GROUP BY model",
    ] {
        let (st_ok, body_ok) = query(&coord, sql);
        assert_eq!(st_ok, 200, "summed rollup `{sql}` failed ({st_ok}): {body_ok}");
        let v = json::parse(&body_ok).unwrap();
        let rows = v.get("rows").and_then(JsonValue::as_array).unwrap();
        assert_eq!(rows.len(), 1, "expected 1 merged model row for `{sql}`: {body_ok}");
        let total = rows[0]
            .get("total")
            .and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64)));
        assert_eq!(total, Some(24), "expected summed count 24 for `{sql}`: {body_ok}");
    }

    // HAVING on an alias over rollup('v') stays allowed (200), matching v1.13.2.
    let (st_hav, body_hav) = query(
        &coord,
        "SELECT model, SUM(count) AS n FROM rollup('v') GROUP BY model HAVING n > 100",
    );
    assert_eq!(
        st_hav, 200,
        "rollup GROUP BY ... HAVING n > 100 must return 200, got {st_hav}: {body_hav}"
    );
    let hav_v = json::parse(&body_hav).unwrap();
    let hav_rows = hav_v.get("rows").and_then(JsonValue::as_array).unwrap();
    assert!(
        hav_rows.is_empty(),
        "expected 0 rows for HAVING n > 100 when total is 24: {body_hav}"
    );
    let (st_hav23, body_hav23) = query(
        &coord,
        "SELECT model, SUM(count) AS n FROM rollup('v') GROUP BY model HAVING n > 23",
    );
    assert_eq!(
        st_hav23, 200,
        "rollup GROUP BY ... HAVING n > 23 must return 200, got {st_hav23}: {body_hav23}"
    );
    let hav23_v = json::parse(&body_hav23).unwrap();
    let hav23_rows = hav23_v.get("rows").and_then(JsonValue::as_array).unwrap();
    assert_eq!(
        hav23_rows.len(),
        1,
        "expected 1 row for HAVING n > 23 when total is 24: {body_hav23}"
    );
    let hav23_n = hav23_rows[0]
        .get("n")
        .and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64)));
    assert_eq!(hav23_n, Some(24), "expected n=24 for HAVING n > 23: {body_hav23}");

    // Aggregating over a UNION ALL of rollups stays allowed (200) with exact total (24 + 24 = 48),
    // while a raw UNION ALL of rollups without an outer aggregate returns 400.
    let (st_ua_ok, body_ua_ok) = query(
        &coord,
        "SELECT model, SUM(count) AS n FROM (SELECT model, count FROM rollup('a') UNION ALL SELECT model, count FROM rollup('b')) t GROUP BY model",
    );
    assert_eq!(
        st_ua_ok, 200,
        "aggregated UNION ALL of rollups must return 200, got {st_ua_ok}: {body_ua_ok}"
    );
    let ua_v = json::parse(&body_ua_ok).unwrap();
    let ua_rows = ua_v.get("rows").and_then(JsonValue::as_array).unwrap();
    assert_eq!(
        ua_rows.len(),
        1,
        "expected 1 merged model row for aggregated UNION ALL of rollups: {body_ua_ok}"
    );
    let ua_total = ua_rows[0]
        .get("n")
        .and_then(|x| x.as_i64().or_else(|| x.as_f64().map(|f| f as i64)));
    assert_eq!(
        ua_total,
        Some(48),
        "expected summed count 48 across rollup('a') UNION ALL rollup('b'): {body_ua_ok}"
    );
    let (st_ua_bad, body_ua_bad) = query(
        &coord,
        "SELECT * FROM rollup('a') UNION ALL SELECT * FROM rollup('b')",
    );
    assert_eq!(
        st_ua_bad, 400,
        "raw UNION ALL of rollups must return 400, got {st_ua_bad}: {body_ua_bad}"
    );

    // Caller permission check runs before the multi-shard 400 refusal: an ungranted role gets 403.
    let query_with_key = |addr: &str, key: &str, sql: &str| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.into()).to_canonical_string()
        );
        let (st, _, b) = http_raw(
            addr,
            "POST",
            "/api/v1/query",
            &[("X-API-Key", key)],
            body.as_bytes(),
        );
        (st, String::from_utf8_lossy(&b).into_owned())
    };
    for sa in [&a0, &a1] {
        let (st, b) = query(sa, "CREATE ROLE owner_su SUPERUSER API_KEY 'sk-su'");
        assert_eq!(st, 200, "create superuser on {sa} failed ({st}): {b}");
        let (st, b) = query_with_key(sa, "sk-su", "CREATE ROLE no_spans_reader API_KEY 'sk-denied'");
        assert_eq!(st, 200, "create ungranted role on {sa} failed ({st}): {b}");
    }
    let (st_unauth, body_unauth) = query(&coord, "SELECT * FROM rollup('v')");
    assert_eq!(
        st_unauth, 401,
        "unauthenticated query on raw rollup('v') must get 401, got {st_unauth}: {body_unauth}"
    );
    let (st_dn, body_dn) = query_with_key(&coord, "sk-denied", "SELECT * FROM rollup('v')");
    assert_eq!(
        st_dn, 403,
        "ungranted role querying raw rollup('v') must get 403, got {st_dn}: {body_dn}"
    );
    let (st_su, body_su) = query_with_key(&coord, "sk-su", "SELECT * FROM rollup('v')");
    assert_eq!(
        st_su, 400,
        "authorized role querying raw rollup('v') must still get 400, got {st_su}: {body_su}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn second_name_policy_filters_two_shard_coordinator() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use trajectdb::cluster::coordinator::CoordinatorApiKeyPolicy;
    use trajectdb::model::eval::{EvalScore, ScoreSource};
    use trajectdb::server::http::spawn_server;

    let dir = temp_dir("second_name_two_shard_coord");
    let admin_key = "sn-coord-admin-key-0123456789";
    let obs_key = "sn-coord-obs-key-0123456789";
    let ann_key = "sn-coord-ann-key-0123456789";
    let usr_key = "sn-coord-usr-key-0123456789";

    let mut shard_handles = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    let now = now_unix_nanos();

    for shard_id in 0..2u32 {
        let sdir = dir.join(format!("shard_{shard_id}"));
        let mut scfg = DbConfig::new(&sdir);
        scfg.api_keys = vec![admin_key.to_string()];
        let db = TrajectDb::open(scfg).unwrap();

        let tid_a = TraceId::new_random();
        let tid_b = TraceId::new_random();
        let mut attrs_a = BTreeMap::new();
        attrs_a.insert("project_id".into(), JsonValue::String("a".into()));
        attrs_a.insert("user_id".into(), JsonValue::String(format!("ua_{shard_id}")));
        attrs_a.insert("session_id".into(), JsonValue::String("sess_a".into()));
        let mut attrs_b = BTreeMap::new();
        attrs_b.insert("project_id".into(), JsonValue::String("b".into()));
        attrs_b.insert("user_id".into(), JsonValue::String(format!("ub_{shard_id}")));
        attrs_b.insert("session_id".into(), JsonValue::String("sess_b".into()));

        db.ingest_spans(vec![
            Span {
                trace_id: tid_a,
                span_id: SpanId::new_random(),
                name: format!("sp_a_{shard_id}"),
                session_id: "sess_a".into(),
                conversation_id: "sess_a".into(),
                user_id: format!("ua_{shard_id}"),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: now,
                end_ns: now + 100,
                attributes: attrs_a,
                ..Span::default()
            },
            Span {
                trace_id: tid_b,
                span_id: SpanId::new_random(),
                name: format!("sp_b_{shard_id}"),
                session_id: "sess_b".into(),
                conversation_id: "sess_b".into(),
                user_id: format!("ub_{shard_id}"),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: now + 10,
                end_ns: now + 110,
                attributes: attrs_b,
                ..Span::default()
            },
        ])
        .unwrap();

        for (sid, tid, proj) in [
            (format!("sc_a_{shard_id}"), tid_a, "a"),
            (format!("sc_b_{shard_id}"), tid_b, "b"),
        ] {
            db.put_score(EvalScore {
                score_id: sid,
                trace_id: tid,
                span_id: None,
                name: "quality".into(),
                value_num: Some(0.9),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::Api,
                evaluator_version: "1".into(),
                rationale: format!(r#"{{"project_id":"{proj}"}}"#),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: now,
                version_ns: now,
            })
            .unwrap();
        }

        for sql in [
            format!("CREATE ROLE r_obs_c API_KEY '{obs_key}'"),
            "GRANT SELECT ON spans TO r_obs_c".to_string(),
            "CREATE POLICY p_obs_c ON observations FOR r_obs_c USING (project_id = 'a')"
                .to_string(),
            format!("CREATE ROLE r_ann_c API_KEY '{ann_key}'"),
            "GRANT SELECT ON scores TO r_ann_c".to_string(),
            "CREATE POLICY p_ann_c ON annotations FOR r_ann_c USING (project_id = 'a')"
                .to_string(),
            format!("CREATE ROLE r_usr_c API_KEY '{usr_key}'"),
            "GRANT SELECT ON conversations TO r_usr_c".to_string(),
            "CREATE POLICY p_usr_c ON trace_sessions FOR r_usr_c USING (session_id = 'sess_a')"
                .to_string(),
        ] {
            db.query(&sql).unwrap_or_else(|e| panic!("shard {shard_id} `{sql}`: {e}"));
        }

        let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
        ring.add_shard(shard_id, vec![format!("http://{}", srv.addr)]);
        shard_handles.push(srv);
    }

    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_state_dir(dir.join("coord"))
        .with_api_key_policies(vec![
            CoordinatorApiKeyPolicy::new("admin", admin_key, true, true, BTreeMap::new()),
            CoordinatorApiKeyPolicy::new("r_obs_c", obs_key, false, false, BTreeMap::new()),
            CoordinatorApiKeyPolicy::new("r_ann_c", ann_key, false, false, BTreeMap::new()),
            CoordinatorApiKeyPolicy::new("r_usr_c", usr_key, false, false, BTreeMap::new()),
        ]);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).unwrap();

    let post_sql = |key: &str, sql: &str| -> (u16, String) {
        let body = JsonValue::Object(BTreeMap::from([(
            "query".to_string(),
            JsonValue::String(sql.to_string()),
        )]))
        .to_canonical_string();
        let mut s = TcpStream::connect(&coord.addr).expect("connect coordinator");
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        let req = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAuthorization: Bearer {key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            coord.addr,
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        let raw = String::from_utf8_lossy(&resp);
        let st = raw
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (st, resp_body)
    };

    for sql in [
        "SELECT project_id, count(*) FROM observations GROUP BY project_id",
        "SELECT project_id, count(*) FROM spans GROUP BY project_id",
    ] {
        let (st, body) = post_sql(obs_key, sql);
        assert_eq!(st, 200, "coordinator `{sql}` failed: {body}");
        let parsed = trajectdb::codec::json::parse(&body).unwrap();
        let rows = parsed.get("rows").unwrap().as_array().unwrap();
        assert_eq!(
            rows.len(),
            1,
            "coordinator `{sql}` across 2 shards must return 1 project row: {body}"
        );
        assert_eq!(
            rows[0].get("project_id").and_then(|v| v.as_str()),
            Some("a"),
            "coordinator `{sql}` must return only project a: {body}"
        );
        assert_eq!(
            rows[0].get("COUNT(*)").and_then(|v| v.as_i64()),
            Some(2),
            "coordinator `{sql}` count across 2 shards must be 2: {body}"
        );
    }

    let (st, body) = post_sql(ann_key, "SELECT score_id FROM scores ORDER BY score_id");
    assert_eq!(st, 200, "coordinator scores failed: {body}");
    let parsed = trajectdb::codec::json::parse(&body).unwrap();
    let score_ids: Vec<&str> = parsed
        .get("rows")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r.get("score_id").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(
        score_ids,
        vec!["sc_a_0", "sc_a_1"],
        "coordinator scores across 2 shards must filter via annotations policy: {body}"
    );

    // Coordinator distributed conversations shuffle path.
    let (st, body) = post_sql(
        usr_key,
        "SELECT session_id FROM conversations ORDER BY session_id",
    );
    assert_eq!(st, 200, "coordinator conversations failed: {body}");
    let parsed = trajectdb::codec::json::parse(&body).unwrap();
    let sessions: Vec<&str> = parsed
        .get("rows")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r.get("session_id").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(
        sessions,
        vec!["sess_a"],
        "coordinator conversations shuffle must filter via trace_sessions policy: {body}"
    );

    coord.stop();
    drop(shard_handles);
    let _ = fs::remove_dir_all(&dir);
}
