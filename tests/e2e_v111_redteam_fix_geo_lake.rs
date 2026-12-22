//! Adversarial Red-Team 4 & RT5-P1-2 Regression Test Suite for TrajectDB v1.11.0
//! (Tracks 5 & 6: Cross-Region Geo-Residency/WAN Replication & External Iceberg v2/Parquet Lakehouse).
//!
//! Permanently verifies EVERY SINGLE ONE of the 24 Red-Team 4 findings (`14 P0 + 10 P1`)
//! PLUS both `RT5-P1-2` `reencrypt_with_keyring` helpers:
//!
//! Part A (`src/cluster/geo_replication.rs`):
//! - RT4-P0-1: Dual/conflicting tenant attributes on `Span` & inbound `SpanUpsert` tenant mismatch
//! - RT4-P0-2: Self-region replication (`src == dst`) blocked in policy & `apply_decoded_batch`
//! - RT4-P0-3: `FederatedGeoReadRouter` read-only SQL, mandatory role, & strict RLS/superuser scoping
//! - RT4-P0-4: Canonical `tenant_id` (case/whitespace) & fail-closed empty tenant regardless of `default_deny`
//! - RT4-P0-5: HMAC downgrade rejection when key present & ACK peer/batch_seq/HMAC validation
//! - RT4-P0-6: HLC 60s future drift bound, `<= i64::MAX`, authorized origin region, & VC size cap
//! - RT4-P1-1: Bounded 64 KiB incremental frame reading under single per-frame wall-clock deadline
//! - RT4-P1-2: `batch_seq == 0` and `> i64::MAX` rejected (zero `u64 -> i64` wrap replay across restart)
//! - RT4-P1-3: Violation audit cap/eviction (`chain_anchor_hash`) & persist-before-swap policy mutation
//! - RT4-P1-4: Atomic staged `apply_decoded_batch` & durable monotonic `_version` across restarts
//! - RT4-P1-5: Re-checking policy & TLS on queued batches before send & dynamic `< MAX_WAN_FRAME_BYTES` split
//! - RT4-P1-6: Column-name remapping in `merge_regional_results` for reordered regional schemas
//! - RT5-P1-2 Helper A: `GeoResidencyRegistry::reencrypt_with_keyring` full-state rotation
//!
//! Part B (`src/storage/external_lake.rs`, `object_store.rs`, `gcs_store.rs`):
//! - RT4-P0-7: Cross-bucket `allowed_buckets` isolation & Iceberg `metadata/` direct-child prefix guard
//! - RT4-P0-8: Intermediate-directory symlink TOCTOU elimination via Unix `openat` (`O_DIRECTORY | O_NOFOLLOW`)
//! - RT4-P0-9: 3-valued Kleene NULL logic for `Not(...)` in Arrow batches, partitions, & row-group stats
//! - RT4-P0-10: Nested `Struct`/`List` columns never misclassified as absent NULL columns
//! - RT4-P0-11: Iceberg v2 Equality Deletes partition-tuple scoping, `NaN`/`+Inf`/`-Inf` vs `Null`, & missing `equality_ids` col
//! - RT4-P0-12: Real loopback HTTP S3 & GCS small files (`head_size` + `get_bounded` + lazy range reads)
//! - RT4-P0-13: Policy-bound `tenant_id`/`is_admin` enforcement & pre-validation before `hot_rows.is_empty()`
//! - RT4-P0-14: Numeric/bool Hive partition pruning & Iceberg identity-only partition-spec pruning
//! - RT4-P1-7: Multi-byte UTF-8 `file://` URI & delete-path slice panic immunity
//! - RT4-P1-8: Exact `cmp_i64_f64` in float eval, finite RG bounds, & NaN-safe float RG stats (never `AllTrue`)
//! - RT4-P1-9: Projected `uncompressed_size()`, `safe_batch_rows` down to 1, `batch.get_array_memory_size()`,
//!   bounded predicate/eq-delete cell budgets, 4 KiB remote `version-hint.text`, & listing cap
//! - RT4-P1-10: Full schema preservation & `LEFT JOIN` NULL padding when all Parquet files prune by partition
//! - RT5-P1-2 Helper B: `ExternalTableCatalog::reencrypt_with_keyring` verbatim entry preservation

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::builder::{Float64Builder, Int64Builder, ListBuilder, StringBuilder, StructBuilder};
use arrow_array::RecordBatch;
use arrow_schema::{DataType, Field, Fields, Schema};
use parquet::arrow::{ArrowWriter, PARQUET_FIELD_ID_META_KEY};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};

use trajectdb::cluster::geo_replication::{
    decode_wan_frame, encode_wan_frame, ConflictKey, FederatedAggOp, FederatedAggSpec,
    FederatedGeoReadRouter, FederatedMergeStrategy, FederatedReadRequest, GeoResidencyPolicy,
    GeoResidencyRegistry, HlcTimestamp, HybridLogicalClock, LwwStamp, RegionId, RegionVectorClock,
    WanAuthConfig, WanBatchAck, WanCheckpointStore, WanCompression, WanFrameMeta, WanFrameType,
    WanRecordOp, WanReplicationMesh, WanReplicationStream, WanStreamConfig, WanTcpSender,
    WanTcpServer, WanWalRecord, MAX_WAN_FRAME_BYTES, TWAN_FRAME_MAGIC,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::QueryResult;
use trajectdb::storage::external_lake::{
    ExternalAccessPolicy, ExternalIcebergScanner, ExternalParquetScanner, ExternalPredicate,
    ExternalScanOptions, ExternalTableCatalog, ExternalTableFormat, ExternalTimeTravel,
    FederatedExternalSource, FederatedJoinSpec, FederatedLakeExecutor,
};
use trajectdb::storage::gcs_store::{GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore};
use trajectdb::storage::iceberg::{
    export_iceberg_v2_local, export_iceberg_v2_object_store,
    write_iceberg_v2_position_deletes_local, IcebergPositionDelete,
};
use trajectdb::storage::object_store::{
    InMemoryObjectStore, ObjectStore, S3HttpConfig, S3HttpObjectStore,
};

static RT4_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = RT4_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v111_rt4_{label}_{}_{}_{}",
            std::process::id(),
            seq,
            now_unix_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mk_span(tenant: &str, tid: TraceId, sid: SpanId, name: &str, out: &str) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(tenant.to_string()));
    Span {
        trace_id: tid,
        span_id: sid,
        user_id: "u1".into(),
        agent_name: "rt4-agent".into(),
        name: name.into(),
        kind: SpanKind::Llm,
        provider: "anthropic".into(),
        model: "claude-opus-4".into(),
        start_ns: 1_750_000_000_000_000_000,
        end_ns: 1_750_000_000_100_000_000,
        status: SpanStatus::Ok,
        input_tokens: 100,
        output_tokens: 50,
        cost_usd: 0.1,
        output_text: out.into(),
        attributes: attrs,
        ..Span::default()
    }
}

fn encode_batch_records(records: &[WanWalRecord]) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(
        "records".into(),
        JsonValue::Array(records.iter().map(|r| r.to_json()).collect()),
    );
    JsonValue::Object(root).to_canonical_string().into_bytes()
}

fn write_parquet_bytes(
    schema: Arc<Schema>,
    batches: &[RecordBatch],
    compression: Compression,
    max_rg_rows: usize,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let props = WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_compression(compression)
        .set_statistics_enabled(EnabledStatistics::Chunk)
        .set_max_row_group_row_count(Some(max_rg_rows))
        .build();
    let mut writer = ArrowWriter::try_new(&mut buf, schema, Some(props)).unwrap();
    for b in batches {
        writer.write(b).unwrap();
    }
    writer.close().unwrap();
    buf
}

fn write_parquet_file(
    path: &Path,
    schema: Arc<Schema>,
    batches: &[RecordBatch],
    compression: Compression,
    max_rg_rows: usize,
) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    let bytes = write_parquet_bytes(schema, batches, compression, max_rg_rows);
    fs::write(path, bytes).unwrap();
}

// Minimal pure-Rust Avro OCF encoder for constructing adversarial Iceberg v2 manifests in tests.
fn avro_zigzag(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}
fn avro_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}
fn avro_long(v: i64, out: &mut Vec<u8>) {
    avro_varint(avro_zigzag(v), out);
}
fn avro_int(v: i32, out: &mut Vec<u8>) {
    avro_long(v as i64, out);
}
fn avro_bytes(b: &[u8], out: &mut Vec<u8>) {
    avro_long(b.len() as i64, out);
    out.extend_from_slice(b);
}
fn avro_str(s: &str, out: &mut Vec<u8>) {
    avro_bytes(s.as_bytes(), out);
}
fn avro_ocf(schema_json: &str, datums: &[Vec<u8>]) -> Vec<u8> {
    let sync16 = *b"0123456789abcdef";
    let mut out = Vec::new();
    out.extend_from_slice(b"Obj\x01");
    avro_long(2, &mut out);
    avro_str("avro.schema", &mut out);
    avro_bytes(schema_json.as_bytes(), &mut out);
    avro_str("avro.codec", &mut out);
    avro_bytes(b"null", &mut out);
    out.push(0x00);
    out.extend_from_slice(&sync16);
    if !datums.is_empty() {
        let body_len: usize = datums.iter().map(|d| d.len()).sum();
        avro_long(datums.len() as i64, &mut out);
        avro_long(body_len as i64, &mut out);
        for d in datums {
            out.extend_from_slice(d);
        }
        out.extend_from_slice(&sync16);
    }
    out
}

// ============================================================================
// PART A: Geo-Residency & WAN Replication Adversarial Regression Tests
// ============================================================================

#[test]
fn test_rt4_p0_1_dual_tenant_span_and_inbound_mismatch_rejected() {
    let dir = TempDirGuard::new("p0_1");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("us_db"))).unwrap());
    let us_stream = WanReplicationStream::new(
        Arc::clone(&us_db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()),
    )
    .unwrap();

    // 1. Local write with conflicting dual tenant attributes (`project_id` vs `TENANT_ID`) -> REJECTED!
    let mut dual_span = mk_span("global-saas", TraceId::new_random(), SpanId::new_random(), "dual", "leak");
    dual_span
        .attributes
        .insert("TENANT_ID".into(), JsonValue::String("eu-bank".into()));
    let err = us_stream.local_write_span(dual_span, None).unwrap_err();
    assert!(
        matches!(err, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation:")),
        "dual-tenant span MUST fail closed, got {err:?}"
    );

    // Matching case-insensitive duplicates across `project_id` + `org_id` -> ALLOWED!
    let mut matching_span = mk_span(
        "Global-SaaS",
        TraceId::new_random(),
        SpanId::new_random(),
        "ok",
        "safe",
    );
    matching_span
        .attributes
        .insert("ORG_ID".into(), JsonValue::String("global-saas".into()));
    us_stream.local_write_span(matching_span, None).unwrap();

    // 2. Inbound SpanUpsert with `rec.tenant_id = "global-saas"` smuggling `span.project_id = "eu-bank"` -> REJECTED!
    let now_ns = now_unix_nanos();
    let forged_span = mk_span(
        "eu-bank",
        TraceId::new_random(),
        SpanId::new_random(),
        "smuggled",
        "EU-SECRET",
    );
    let forged_rec = WanWalRecord {
        lsn: 1,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(forged_span),
        },
    };
    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: eu.clone(),
        target_region: us.clone(),
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 1,
        timestamp_ns: now_ns,
    };
    let (wire, _, _) = encode_wan_frame(
        &meta,
        &encode_batch_records(&[forged_rec]),
        WanCompression::None,
        None,
    )
    .unwrap();
    let err_in = us_stream.apply_incoming_frame(&wire, true).unwrap_err();
    assert!(
        matches!(err_in, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation:")),
        "forged SpanUpsert tenant mismatch MUST fail closed, got {err_in:?}"
    );

    // 3. Inbound SpanUpsert with NO tenant attribute at all -> REJECTED!
    let mut empty_tenant_span = mk_span("global-saas", TraceId::new_random(), SpanId::new_random(), "notenant", "x");
    empty_tenant_span.attributes.clear();
    let rec_no_tenant = WanWalRecord {
        lsn: 2,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 1,
            region_id: eu.clone(),
            lsn: 2,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(empty_tenant_span),
        },
    };
    let (wire2, _, _) = encode_wan_frame(
        &meta,
        &encode_batch_records(&[rec_no_tenant]),
        WanCompression::None,
        None,
    )
    .unwrap();
    let err_no = us_stream.apply_incoming_frame(&wire2, true).unwrap_err();
    assert!(matches!(err_no, DbError::PermissionDenied(_)));
    assert_eq!(
        us_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'eu-bank'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0)
    );
}

#[test]
fn test_rt4_p0_2_self_region_replication_blocked() {
    let dir = TempDirGuard::new("p0_2");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let pinned = GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap();
    let aa = GeoResidencyPolicy::active_active("global-saas", eu.clone(), vec![us.clone()]).unwrap();
    assert!(!pinned.allows_replication(&eu, &eu), "self-region replication MUST be false");
    assert!(!aa.allows_replication(&eu, &eu), "self-region replication MUST be false");
    assert!(aa.allows_replication(&eu, &us));

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(aa).unwrap();
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("eu_db"))).unwrap());
    let eu_stream = WanReplicationStream::new(
        eu_db,
        reg,
        WanStreamConfig::new(eu.clone()),
    )
    .unwrap();

    let now_ns = now_unix_nanos();
    let sp = mk_span("global-saas", TraceId::new_random(), SpanId::new_random(), "loop", "x");
    let rec = WanWalRecord {
        lsn: 1,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert { span: Box::new(sp) },
    };
    let self_meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: eu.clone(),
        target_region: eu.clone(),
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 1,
        timestamp_ns: now_ns,
    };
    let (wire, _, _) = encode_wan_frame(
        &self_meta,
        &encode_batch_records(&[rec]),
        WanCompression::None,
        None,
    )
    .unwrap();
    let err = eu_stream.apply_incoming_frame(&wire, true).unwrap_err();
    assert!(
        matches!(err, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation:")),
        "self-region frame MUST fail closed with geo_residency_violation, got {err:?}"
    );
}

#[test]
fn test_rt4_p0_3_federated_router_dml_ddl_role_and_rls_enforcement() {
    let dir = TempDirGuard::new("p0_3");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("us_db"))).unwrap());
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("eu_db"))).unwrap());

    for db in [&us_db, &eu_db] {
        db.query("CREATE ROLE role_global API_KEY 'g1'").unwrap();
        db.query("GRANT SELECT ON spans TO role_global").unwrap();
        db.query("CREATE POLICY p_g ON spans FOR role_global USING (project_id = 'global-saas')")
            .unwrap();

        db.query("CREATE ROLE role_eu_only API_KEY 'e1'").unwrap();
        db.query("GRANT SELECT ON spans TO role_eu_only").unwrap();
        db.query("CREATE POLICY p_e ON spans FOR role_eu_only USING (project_id = 'eu-bank')")
            .unwrap();

        db.query("CREATE ROLE role_unscoped API_KEY 'u1'").unwrap();
        db.query("GRANT SELECT ON spans TO role_unscoped").unwrap();

        db.query("CREATE ROLE role_super SUPERUSER API_KEY 's1'")
            .unwrap();
    }
    us_db
        .ingest_spans(vec![mk_span(
            "global-saas",
            TraceId::new_random(),
            SpanId::new_random(),
            "g1",
            "ok",
        )])
        .unwrap();
    eu_db
        .ingest_spans(vec![mk_span(
            "eu-bank",
            TraceId::new_random(),
            SpanId::new_random(),
            "e1",
            "secret",
        )])
        .unwrap();

    let router = FederatedGeoReadRouter::new(reg);
    router.register_local_db(us.clone(), Arc::clone(&us_db)).unwrap();
    router.register_local_db(eu.clone(), Arc::clone(&eu_db)).unwrap();

    // 1. DML/DDL rejected even with valid role!
    for bad_sql in [
        "DELETE FROM spans",
        "DROP TABLE spans",
        "CREATE ROLE hacked API_KEY 'k'",
        "TRUNCATE TABLE spans",
    ] {
        let req = FederatedReadRequest::local_read("global-saas", bad_sql, us.clone())
            .with_role("role_global");
        assert!(
            matches!(router.execute(&req), Err(DbError::PermissionDenied(_))),
            "non-SELECT statement '{bad_sql}' MUST be rejected!"
        );
    }

    // 2. Missing or empty role rejected!
    let no_role = FederatedReadRequest::local_read("global-saas", "SELECT COUNT(*) FROM spans", us.clone());
    assert!(matches!(router.execute(&no_role), Err(DbError::PermissionDenied(_))));
    let empty_role = no_role.with_role("   ");
    assert!(matches!(router.execute(&empty_role), Err(DbError::PermissionDenied(_))));

    // 3. Unscoped non-superuser role rejected!
    let unscoped = FederatedReadRequest::local_read("global-saas", "SELECT COUNT(*) FROM spans", us.clone())
        .with_role("role_unscoped");
    assert!(matches!(router.execute(&unscoped), Err(DbError::PermissionDenied(_))));

    // 4. Mismatched-tenant role (`role_eu_only` querying `global-saas`) rejected!
    let mismatched = FederatedReadRequest::local_read("global-saas", "SELECT COUNT(*) FROM spans", us.clone())
        .with_role("role_eu_only");
    assert!(matches!(router.execute(&mismatched), Err(DbError::PermissionDenied(_))));

    // 5. Superuser role REJECTED on cross-region global read!
    let super_global = FederatedReadRequest::local_read(
        "global-saas",
        "SELECT COUNT(*) AS cnt FROM spans",
        us.clone(),
    )
    .with_role("role_super")
    .with_global_control_plane(FederatedMergeStrategy::AggregateMerge {
        group_by_columns: vec![],
        aggs: vec![FederatedAggSpec {
            column: "cnt".into(),
            op: FederatedAggOp::Count,
        }],
        order_by: None,
        limit: None,
    });
    assert!(
        matches!(router.execute(&super_global), Err(DbError::PermissionDenied(_))),
        "superuser role MUST be rejected on cross-region federated reads!"
    );

    // 6. Superuser role ALLOWED ONLY on explicit same-region 1-hop local read!
    let super_local = FederatedReadRequest::local_read(
        "global-saas",
        "SELECT COUNT(*) AS cnt FROM spans",
        us.clone(),
    )
    .with_role("role_super");
    let local_ok = router.execute(&super_local).expect("same-region local superuser allowed");
    assert!(local_ok.local_one_hop && !local_ok.cross_region_egress);

    // 7. Properly tenant-scoped role ALLOWED on cross-region global read!
    let scoped_global = super_global.with_role("role_global");
    let global_ok = router.execute(&scoped_global).expect("tenant-scoped global read allowed");
    assert_eq!(global_ok.result.rows[0][0].as_i64(), Some(1));
}

#[test]
fn test_rt4_p0_4_canonical_tenant_case_whitespace_and_empty_fail_closed() {
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let reg = GeoResidencyRegistry::new();
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("  EU-Bank  ", eu.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    // Canonical lookup matches regardless of case & whitespace!
    assert!(reg.get_policy("eu-bank").unwrap().is_some());
    assert!(reg.get_policy("  EU-BANK ").unwrap().is_some());
    assert!(reg.authorize_write("EU-Bank", &eu).is_ok());
    assert!(reg.authorize_write("  eu-bank ", &us).is_err());

    // Even when `default_deny_unregistered` is FALSE, empty/whitespace tenant MUST STILL FAIL CLOSED!
    reg.set_default_deny_unregistered(false).unwrap();
    assert!(matches!(
        reg.authorize_write("", &eu),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reg.authorize_write("   ", &eu),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reg.authorize_read("", &eu, &eu),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        reg.authorize_read("\t\n ", &eu, &eu),
        Err(DbError::PermissionDenied(_))
    ));

    // WanWalRecord::from_json canonicalizes tenant_id and rejects empty/whitespace tenant!
    let now_ns = now_unix_nanos();
    let rec = WanWalRecord {
        lsn: 1,
        tenant_id: "  Global-SaaS ".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::TableRowDelete {
            table: "t".into(),
            pk: "k".into(),
        },
    };
    let parsed = WanWalRecord::from_json(&rec.to_json()).unwrap();
    assert_eq!(parsed.tenant_id, "global-saas");

    let mut bad_json = rec.to_json();
    if let JsonValue::Object(ref mut m) = bad_json {
        m.insert("tenant_id".into(), JsonValue::String("   ".into()));
    }
    assert!(WanWalRecord::from_json(&bad_json).is_err());
}

#[test]
fn test_rt4_p0_5_hmac_downgrade_and_ack_peer_seq_verification() {
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    let ap = RegionId::new("ap-south-1").unwrap();
    let hmac_key = [0xABu8; 32];

    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: us.clone(),
        target_region: eu.clone(),
        batch_seq: 7,
        min_lsn: 1,
        max_lsn: 1,
        timestamp_ns: now_unix_nanos(),
    };
    let (unsigned_wire, _, _) =
        encode_wan_frame(&meta, b"{\"records\":[]}", WanCompression::None, None).unwrap();

    // 1. decode_wan_frame MUST reject unsigned frame when expected_hmac_key is Some, EVEN if require_hmac == false!
    let downgrade_err = decode_wan_frame(&unsigned_wire, Some(&hmac_key), false).unwrap_err();
    assert!(
        matches!(downgrade_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied on HMAC downgrade, got {downgrade_err:?}"
    );

    let (signed_wire, _, _) = encode_wan_frame(
        &meta,
        b"{\"records\":[]}",
        WanCompression::None,
        Some(&hmac_key),
    )
    .unwrap();

    // 2. Mock rogue TCP peer responding with: (a) unsigned ACK, (b) wrong source_region ACK,
    //    (c) wrong batch_seq ACK, (d) valid signed ACK!
    let spawn_mock_ack_server = |ack_source: RegionId, ack_seq: u64, sign_key: Option<[u8; 32]>| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut sink = [0u8; 4096];
                let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                let _ = s.read(&mut sink);
                let ack = WanBatchAck {
                    accepted: true,
                    duplicate: false,
                    batch_seq: ack_seq,
                    applied_records: 0,
                    conflicts_resolved: 0,
                    violations_blocked: 0,
                    blocked_tenants: Vec::new(),
                    high_water_seq: ack_seq,
                    ack_timestamp_ns: now_unix_nanos(),
                    error: None,
                };
                let ack_meta = WanFrameMeta {
                    msg_type: WanFrameType::BatchAck,
                    source_region: ack_source,
                    target_region: RegionId::new("us-east-1").unwrap(),
                    batch_seq: ack_seq,
                    min_lsn: 1,
                    max_lsn: 1,
                    timestamp_ns: now_unix_nanos(),
                };
                let (wire, _, _) = encode_wan_frame(
                    &ack_meta,
                    ack.to_json().to_canonical_string().as_bytes(),
                    WanCompression::None,
                    sign_key.as_ref(),
                )
                .unwrap();
                let _ = s.write_all(&wire);
                let _ = s.flush();
            }
        });
        addr
    };

    let mut auth = WanAuthConfig::default();
    auth.hmac_secret = Some(hmac_key);
    auth.require_hmac = false; // Even with require_hmac=false, hmac_secret.is_some() MUST enforce ACK HMAC!

    // (a) Unsigned ACK -> REJECTED!
    let addr_unsigned = spawn_mock_ack_server(eu.clone(), 7, None);
    let sender_a = WanTcpSender::new(addr_unsigned.to_string(), auth.clone())
        .with_expected_peer(eu.clone());
    assert!(matches!(
        sender_a.send_raw_frame(&signed_wire),
        Err(DbError::PermissionDenied(_))
    ));

    // (b) Wrong source_region (`ap-south-1` != `eu-west-1`) -> REJECTED!
    let addr_wrong_peer = spawn_mock_ack_server(ap, 7, Some(hmac_key));
    let sender_b = WanTcpSender::new(addr_wrong_peer.to_string(), auth.clone())
        .with_expected_peer(eu.clone());
    assert!(matches!(
        sender_b.send_raw_frame(&signed_wire),
        Err(DbError::PermissionDenied(_))
    ));

    // (c) Wrong batch_seq (`999` != `7`) -> REJECTED!
    let addr_wrong_seq = spawn_mock_ack_server(eu.clone(), 999, Some(hmac_key));
    let sender_c = WanTcpSender::new(addr_wrong_seq.to_string(), auth.clone())
        .with_expected_peer(eu.clone());
    assert!(matches!(
        sender_c.send_raw_frame(&signed_wire),
        Err(DbError::PermissionDenied(_))
    ));

    // (d) Matching signed ACK -> ACCEPTED!
    let addr_ok = spawn_mock_ack_server(eu.clone(), 7, Some(hmac_key));
    let sender_d = WanTcpSender::new(addr_ok.to_string(), auth).with_expected_peer(eu);
    let (ack, _) = sender_d.send_raw_frame(&signed_wire).unwrap();
    assert!(ack.accepted && ack.batch_seq == 7);
}

#[test]
fn test_rt4_p0_6_hlc_future_drift_origin_region_vc_and_i64_bounds() {
    let dir = TempDirGuard::new("p0_6");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    let ap = RegionId::new("ap-south-1").unwrap();

    // 1. HybridLogicalClock clamps receive_at to <= wall + 60s and <= i64::MAX
    let mut hlc = HybridLogicalClock::new();
    let wall = 1_750_000_000_000_000_000u64;
    let clamped = hlc.receive_at(wall, HlcTimestamp::new(wall + 300_000_000_000, 5));
    assert!(clamped.physical_ns <= wall + 60_000_000_000);
    let clamped_max = hlc.receive_at(wall, HlcTimestamp::new(u64::MAX, 0));
    assert!(clamped_max.physical_ns <= i64::MAX as u64);

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("us_db"))).unwrap());
    let us_stream =
        WanReplicationStream::new(us_db, reg, WanStreamConfig::new(us.clone())).unwrap();
    let now_ns = now_unix_nanos();

    let send_rec = |seq: u64, rec: WanWalRecord| {
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: eu.clone(),
            target_region: us.clone(),
            batch_seq: seq,
            min_lsn: 1,
            max_lsn: 1,
            timestamp_ns: now_ns,
        };
        let (wire, _, _) = encode_wan_frame(
            &meta,
            &encode_batch_records(&[rec]),
            WanCompression::None,
            None,
        )
        .unwrap();
        us_stream.apply_incoming_frame(&wire, true)
    };

    // 2. Future HLC drift > 60s (+120s) -> REJECTED!
    let drift_rec = WanWalRecord {
        lsn: 1,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns + 120_000_000_000,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::TableRowDelete {
            table: "t".into(),
            pk: "k".into(),
        },
    };
    assert!(send_rec(1, drift_rec).is_err(), "HLC +120s drift MUST be rejected");

    // 3. Unauthorized stamp.region_id (`ap-south-1` for `us/eu` tenant) -> REJECTED!
    let bad_origin = WanWalRecord {
        lsn: 2,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 0,
            region_id: ap,
            lsn: 2,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::TableRowDelete {
            table: "t".into(),
            pk: "k".into(),
        },
    };
    assert!(
        matches!(send_rec(2, bad_origin), Err(DbError::PermissionDenied(_))),
        "unauthorized stamp.region_id MUST fail closed!"
    );

    // 4. Oversized vector_clock (> 256 entries) -> REJECTED!
    let mut huge_vc = RegionVectorClock::new();
    for i in 0..260u32 {
        huge_vc.observe(&RegionId::new(&format!("r-{i:04}")).unwrap(), 1);
    }
    let vc_rec = WanWalRecord {
        lsn: 3,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 3,
            is_deleted: false,
        },
        vector_clock: huge_vc,
        op: WanRecordOp::TableRowDelete {
            table: "t".into(),
            pk: "k".into(),
        },
    };
    assert!(send_rec(3, vc_rec).is_err(), "oversized vector_clock MUST be rejected");

    // 5. u64 > i64::MAX in JSON rejected (never wrapped via `as i64`)!
    let mut bad_stamp = LwwStamp {
        hlc_ts_ns: now_ns,
        hlc_logical: 0,
        region_id: eu,
        lsn: 1,
        is_deleted: false,
    }
    .to_json();
    if let JsonValue::Object(ref mut m) = bad_stamp {
        m.insert("hlc_ts_ns".into(), JsonValue::Int(-1));
    }
    assert!(LwwStamp::from_json(&bad_stamp).is_err());
}

#[test]
fn test_rt4_p1_1_chunked_bounded_frame_read_and_overall_deadline() {
    let dir = TempDirGuard::new("p1_1");
    let us = RegionId::new("us-east-1").unwrap();
    let reg = Arc::new(GeoResidencyRegistry::new());
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("db"))).unwrap());
    let stream = Arc::new(WanReplicationStream::new(db, reg, WanStreamConfig::new(us)).unwrap());

    let mut auth = WanAuthConfig::default();
    auth.io_timeout = Duration::from_millis(250);
    let mut server = WanTcpServer::spawn("127.0.0.1:0", stream, auth).unwrap();
    let addr = server.local_addr();

    // Slowloris attack: declare a 12 MiB frame body, then trickle 1 byte every 50ms!
    // Must terminate quickly around overall deadline (~250ms), NEVER wait minutes or allocate 12 MiB!
    let t0 = Instant::now();
    let mut client = TcpStream::connect(addr).unwrap();
    let mut prefix = Vec::with_capacity(10);
    prefix.extend_from_slice(TWAN_FRAME_MAGIC);
    prefix.extend_from_slice(&(12 * 1024 * 1024u32).to_le_bytes());
    client.write_all(&prefix).unwrap();
    client.flush().unwrap();

    let mut closed = false;
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(50));
        if client.write_all(&[0u8]).is_err() || client.flush().is_err() {
            closed = true;
            break;
        }
        // Check if server already closed our connection (read EOF)
        let _ = client.set_nonblocking(true);
        let mut probe = [0u8; 8];
        match client.read(&mut probe) {
            Ok(0) => {
                closed = true;
                break;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {
                closed = true;
                break;
            }
            Ok(_) => {}
        }
        let _ = client.set_nonblocking(false);
    }
    let elapsed = t0.elapsed();
    assert!(
        closed && elapsed < Duration::from_millis(1200),
        "slowloris 12 MiB trickle MUST time out promptly under single per-frame deadline (closed={closed}, elapsed={elapsed:?})"
    );
    server.shutdown();
}

#[test]
fn test_rt4_p1_2_batch_seq_zero_and_i64_overflow_rejected() {
    let dir = TempDirGuard::new("p1_2");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let cp_path = dir.path().join("cp.twnc01");
    let cp = WanCheckpointStore::open(&cp_path, None).unwrap();
    assert!(cp.is_duplicate(&eu, 0), "batch_seq 0 MUST be rejected/duplicate");
    assert!(
        cp.is_duplicate(&eu, (i64::MAX as u64) + 1),
        "batch_seq > i64::MAX MUST be rejected/duplicate"
    );

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("db"))).unwrap());
    let stream = WanReplicationStream::new(
        db,
        reg,
        WanStreamConfig::new(us.clone()).with_checkpoint(&cp_path, None),
    )
    .unwrap();

    for bad_seq in [0u64, (i64::MAX as u64) + 1, u64::MAX] {
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: eu.clone(),
            target_region: us.clone(),
            batch_seq: bad_seq,
            min_lsn: 1,
            max_lsn: 1,
            timestamp_ns: now_unix_nanos(),
        };
        let (wire, _, _) =
            encode_wan_frame(&meta, b"{\"records\":[]}", WanCompression::None, None).unwrap();
        let err = stream.apply_incoming_frame(&wire, true).unwrap_err();
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "bad batch_seq {bad_seq} MUST return InvalidArgument, got {err:?}"
        );
    }
}

#[test]
fn test_rt4_p1_3_audit_cap_eviction_and_persist_before_swap() {
    let dir = TempDirGuard::new("p1_3");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let cat_path = dir.path().join("geo.tgeo01");
    let reg = GeoResidencyRegistry::open(&cat_path, None).unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    // 1. Trigger many violations and verify BLAKE3 audit chain stays valid across reload!
    for _ in 0..25 {
        let _ = reg.authorize_write("eu-bank", &us);
    }
    assert_eq!(reg.violations_blocked(), 25);
    assert_eq!(reg.verify_violation_audit_chain().unwrap(), 25);

    let reloaded = GeoResidencyRegistry::open(&cat_path, None).unwrap();
    assert_eq!(reloaded.violations_blocked(), 25);
    assert_eq!(reloaded.verify_violation_audit_chain().unwrap(), 25);

    // 2. Persist-before-swap: replace catalog path with a directory so atomic rename FAILS,
    //    and prove in-memory policy state is NOT mutated on failed persist!
    fs::remove_file(&cat_path).unwrap();
    fs::create_dir_all(&cat_path).unwrap();
    assert!(reg
        .upsert_policy(
            GeoResidencyPolicy::strict_pinned("phantom", us.clone(), vec![us.clone()]).unwrap()
        )
        .is_err());
    assert!(
        reg.get_policy("phantom").unwrap().is_none(),
        "failed upsert_policy persist MUST NOT swap in-memory state!"
    );
    assert!(reg.remove_policy("eu-bank").is_err());
    assert!(
        reg.get_policy("eu-bank").unwrap().is_some(),
        "failed remove_policy persist MUST NOT swap in-memory state!"
    );
    assert!(reg.set_default_deny_unregistered(false).is_err());
    assert!(
        reg.authorize_write("unregistered-probe", &eu).is_err(),
        "failed set_default_deny_unregistered persist MUST NOT mutate in-memory state!"
    );
}

#[test]
fn test_rt4_p1_4_atomic_batch_staging_and_durable_monotonic_version_across_restart() {
    let dir = TempDirGuard::new("p1_4");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let db_path = dir.path().join("us_db");
    let cp_path = dir.path().join("us.twnc01");
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(&db_path)).unwrap());
    let us_stream = WanReplicationStream::new(
        Arc::clone(&us_db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()).with_checkpoint(&cp_path, None),
    )
    .unwrap();

    let now_ns = now_unix_nanos();
    let t1 = now_ns.saturating_sub(10_000_000_000);
    let t2 = now_ns.saturating_sub(2_000_000_000);

    // 1. Atomic staging: batch with 1 valid table row + 1 invalid HLC-drift record -> ENTIRE batch
    //    fails and leaves table_rows, conflict_table, and checkpoint 100% UNMUTATED!
    let mut row_val = BTreeMap::new();
    row_val.insert("v".into(), JsonValue::String("should-not-commit".into()));
    let good_rec = WanWalRecord {
        lsn: 1,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: t1,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::TableRowUpsert {
            table: "acct".into(),
            pk: "k1".into(),
            row: row_val,
        },
    };
    let bad_rec = WanWalRecord {
        lsn: 2,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns + 500_000_000_000, // illegal +500s future drift
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 2,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::TableRowDelete {
            table: "acct".into(),
            pk: "k2".into(),
        },
    };
    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: eu.clone(),
        target_region: us.clone(),
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 2,
        timestamp_ns: now_ns,
    };
    let (wire_fail, _, _) = encode_wan_frame(
        &meta,
        &encode_batch_records(&[good_rec, bad_rec]),
        WanCompression::None,
        None,
    )
    .unwrap();
    assert!(us_stream.apply_incoming_frame(&wire_fail, true).is_err());
    assert!(
        us_stream.get_table_row("global-saas", "acct", "k1").unwrap().is_none(),
        "failed batch MUST NOT leak staged table_rows!"
    );
    assert!(
        us_stream
            .winning_stamp(&ConflictKey::TableRow {
                tenant_id: "global-saas".into(),
                table: "acct".into(),
                pk: "k1".into(),
            })
            .unwrap()
            .is_none(),
        "failed batch MUST NOT leak staged conflict_table entries!"
    );

    // 2. Durable monotonic `_version` across process restart!
    //    Write same span TWICE before restart so in-memory `_version` would have been `2`,
    //    then restart WanReplicationStream (fresh empty conflict_table) and apply a newer T2 update!
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    us_stream
        .local_write_span(mk_span("global-saas", tid, sid, "s", "V1_INITIAL"), Some(t1))
        .unwrap();
    us_stream
        .local_write_span(
            mk_span("global-saas", tid, sid, "s", "V2_BEFORE_RESTART"),
            Some(t1 + 1_000_000),
        )
        .unwrap();
    drop(us_stream);

    // Simulated restart: fresh WanReplicationStream over the SAME persisted TrajectDb + TWNC01!
    let restarted = WanReplicationStream::new(
        Arc::clone(&us_db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()).with_checkpoint(&cp_path, None),
    )
    .unwrap();
    let newer_rec = WanWalRecord {
        lsn: 10,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: t2,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 10,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(mk_span("global-saas", tid, sid, "s", "V3_AFTER_RESTART")),
        },
    };
    let meta_v3 = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: eu,
        target_region: us,
        batch_seq: 1,
        min_lsn: 10,
        max_lsn: 10,
        timestamp_ns: t2,
    };
    let (wire_v3, _, _) = encode_wan_frame(
        &meta_v3,
        &encode_batch_records(&[newer_rec]),
        WanCompression::None,
        None,
    )
    .unwrap();
    restarted.apply_incoming_frame(&wire_v3, true).unwrap();

    let qr = us_db
        .query(&format!(
            "SELECT output_text FROM spans WHERE span_id = '{}'",
            sid.to_hex()
        ))
        .unwrap();
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(
        qr.rows[0][0].as_str(),
        Some("V3_AFTER_RESTART"),
        "post-restart newer LWW update MUST NOT be dropped by a reset _version=1!"
    );
}

#[test]
fn test_rt4_p1_5_revalidate_queued_batch_after_policy_change_and_byte_cap() {
    let dir = TempDirGuard::new("p1_5");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("revoked-tenant", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("allowed-tenant", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let us_db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("us_db"))).unwrap());
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("eu_db"))).unwrap());
    let us_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&us_db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()),
        WanAuthConfig::default(),
    )
    .unwrap();
    let eu_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&eu_db),
        Arc::clone(&reg),
        WanStreamConfig::new(eu.clone()),
        WanAuthConfig::default(),
    )
    .unwrap();
    us_mesh
        .add_peer(
            eu.clone(),
            eu_mesh.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();

    // 1. Partition link, write BOTH tenants, enqueue while both are allowed!
    us_mesh.set_peer_partitioned(&eu, true).unwrap();
    us_mesh
        .write_span(mk_span(
            "revoked-tenant",
            TraceId::new_random(),
            SpanId::new_random(),
            "revoked",
            "MUST-NOT-LEAVE-US",
        ))
        .unwrap();
    us_mesh
        .write_span(mk_span(
            "allowed-tenant",
            TraceId::new_random(),
            SpanId::new_random(),
            "allowed",
            "OK-TO-REPLICATE",
        ))
        .unwrap();
    assert_eq!(us_mesh.stream().enqueue_batches_for_peer(&eu, false).unwrap(), 1);

    // Policy changes BEFORE partition heals: pin `revoked-tenant` strictly to US!
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("revoked-tenant", us.clone(), vec![us.clone()]).unwrap(),
    )
    .unwrap();

    // Heal partition & sync: queued batch MUST be re-filtered so ZERO revoked-tenant bytes reach EU!
    us_mesh.set_peer_partitioned(&eu, false).unwrap();
    us_mesh.sync_peer(&eu).unwrap();

    assert_eq!(
        eu_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'revoked-tenant'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "newly pinned tenant MUST be stripped from already-queued WAN batch before send!"
    );
    assert_eq!(
        eu_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'allowed-tenant'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1),
        "still-authorized tenant in same queued batch MUST replicate cleanly!"
    );

    // 2. Dynamic payload byte-size cap: enqueue many large spans (> MAX_WAN_FRAME_BYTES total)
    //    and verify they split into multiple valid `< MAX_WAN_FRAME_BYTES` batches!
    let big_stream = WanReplicationStream::new(
        Arc::new(TrajectDb::open(DbConfig::new(dir.path().join("big_db"))).unwrap()),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()).with_compression(WanCompression::None),
    )
    .unwrap();
    big_stream.register_peer(eu.clone()).unwrap();
    let payload_1m: String = (0..1_000_000).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    for i in 0..18 {
        big_stream
            .local_write_span(
                mk_span(
                    "allowed-tenant",
                    TraceId::new_random(),
                    SpanId::new_random(),
                    &format!("big_{i}"),
                    &payload_1m,
                ),
                None,
            )
            .unwrap();
    }
    let batches_enqueued = big_stream.enqueue_batches_for_peer(&eu, true).unwrap();
    assert!(
        batches_enqueued >= 2,
        "18 MiB of records MUST split across >=2 bounded TWAN01 batches (got {batches_enqueued})"
    );
    let head = big_stream.peek_pending_batch(&eu).unwrap().unwrap();
    assert!(head.wire_frame.len() <= MAX_WAN_FRAME_BYTES);

    us_mesh.shutdown();
    eu_mesh.shutdown();
}

#[test]
fn test_rt4_p1_6_merge_regional_results_reordered_columns() {
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let router = FederatedGeoReadRouter::new(reg);
    // EU returns ["model", "cnt", "tok_sum"]
    router
        .register_custom_executor(eu, |_sql, _role, _t| {
            Ok(QueryResult {
                columns: vec!["model".into(), "cnt".into(), "tok_sum".into()],
                rows: vec![vec![
                    JsonValue::String("claude-opus-4".into()),
                    JsonValue::Int(2),
                    JsonValue::Int(400),
                ]],
                elapsed_ms: 1.0,
                segments_scanned: 1,
                segments_pruned: 0,
                text_output: None,
                extra_json: None,
            })
        })
        .unwrap();
    // US returns SAME columns in DIFFERENT order: ["tok_sum", "model", "cnt"]!
    router
        .register_custom_executor(us.clone(), |_sql, _role, _t| {
            Ok(QueryResult {
                columns: vec!["tok_sum".into(), "model".into(), "cnt".into()],
                rows: vec![vec![
                    JsonValue::Int(600),
                    JsonValue::String("claude-opus-4".into()),
                    JsonValue::Int(3),
                ]],
                elapsed_ms: 1.0,
                segments_scanned: 1,
                segments_pruned: 0,
                text_output: None,
                extra_json: None,
            })
        })
        .unwrap();

    // 1. AggregateMerge with reordered columns
    let agg_req = FederatedReadRequest::local_read(
        "global-saas",
        "SELECT model, COUNT(*) AS cnt, SUM(input_tokens) AS tok_sum FROM spans GROUP BY model",
        us.clone(),
    )
    .with_role("role_global_saas")
    .with_global_control_plane(FederatedMergeStrategy::AggregateMerge {
        group_by_columns: vec!["model".into()],
        aggs: vec![
            FederatedAggSpec {
                column: "cnt".into(),
                op: FederatedAggOp::Count,
            },
            FederatedAggSpec {
                column: "tok_sum".into(),
                op: FederatedAggOp::Sum,
            },
        ],
        order_by: None,
        limit: None,
    });
    let agg_resp = router.execute(&agg_req).unwrap();
    assert_eq!(agg_resp.result.columns, vec!["model", "cnt", "tok_sum"]);
    assert_eq!(agg_resp.result.rows.len(), 1);
    assert_eq!(agg_resp.result.rows[0][0].as_str(), Some("claude-opus-4"));
    assert_eq!(agg_resp.result.rows[0][1].as_i64(), Some(5));
    assert_eq!(agg_resp.result.rows[0][2].as_i64(), Some(1000));

    // 2. TopN / UnionDedup with reordered columns
    let union_req = FederatedReadRequest::local_read(
        "global-saas",
        "SELECT model, cnt, tok_sum FROM spans",
        us,
    )
    .with_role("role_global_saas")
    .with_global_control_plane(FederatedMergeStrategy::TopN {
        order_by_column: "tok_sum".into(),
        descending: true,
        limit: 5,
        dedup_column: None,
    });
    let union_resp = router.execute(&union_req).unwrap();
    assert_eq!(union_resp.result.columns, vec!["model", "cnt", "tok_sum"]);
    assert_eq!(union_resp.result.rows.len(), 2);
    assert_eq!(union_resp.result.rows[0][0].as_str(), Some("claude-opus-4"));
    assert_eq!(union_resp.result.rows[0][1].as_i64(), Some(3));
    assert_eq!(union_resp.result.rows[0][2].as_i64(), Some(600));
    assert_eq!(union_resp.result.rows[1][2].as_i64(), Some(400));
}

#[test]
fn test_rt5_p1_2_geo_registry_reencrypt_with_keyring() {
    let dir = TempDirGuard::new("rt5_geo");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let kr_v1 = KeyRing::new(1, [0x11u8; 32]);
    let kr_v2 = KeyRing::new(2, [0x22u8; 32]);
    let cat_path = dir.path().join("geo_rot.tgeo01");

    let reg = GeoResidencyRegistry::open(&cat_path, Some(kr_v1.clone())).unwrap();
    reg.set_default_deny_unregistered(false).unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    let _ = reg.authorize_write("eu-bank", &us);
    let _ = reg.authorize_read("eu-bank", &us, &eu);
    let before_violations = reg.violations_blocked();
    let before_chain_len = reg.verify_violation_audit_chain().unwrap();
    assert_eq!(before_violations, 2);
    assert_eq!(before_chain_len, 2);

    // Rotate KeyRing via `reencrypt_with_keyring`!
    reg.reencrypt_with_keyring(kr_v2.clone()).unwrap();

    // Old KeyRing MUST fail to decrypt rotated TGEO01!
    assert!(
        GeoResidencyRegistry::open(&cat_path, Some(kr_v1)).is_err(),
        "old KeyRing MUST fail after reencrypt_with_keyring!"
    );

    // New KeyRing MUST decrypt cleanly with 100% state preserved!
    let reopened = GeoResidencyRegistry::open(&cat_path, Some(kr_v2)).unwrap();
    assert!(
        reopened.authorize_write("unregistered-allowed-after-rot", &eu).is_ok(),
        "default_deny_unregistered=false MUST be preserved across reencrypt_with_keyring!"
    );
    assert_eq!(reopened.list_policies().unwrap().len(), 2);
    assert!(reopened.get_policy("eu-bank").unwrap().is_some());
    assert!(reopened.get_policy("global-saas").unwrap().is_some());
    assert_eq!(reopened.violations_blocked(), before_violations);
    assert_eq!(reopened.verify_violation_audit_chain().unwrap(), before_chain_len);
}

// ============================================================================
// PART B: External Iceberg v2 & Parquet Lakehouse Adversarial Regression Tests
// ============================================================================

#[test]
fn test_rt4_p0_7_cross_bucket_prefix_isolation_and_iceberg_meta_hijack() {
    let store = Arc::new(InMemoryObjectStore::new());
    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
    let make_pq = |val: i64| {
        let mut b = Int64Builder::new();
        b.append_value(val);
        let batch = RecordBatch::try_new(Arc::clone(&schema), vec![Arc::new(b.finish())]).unwrap();
        write_parquet_bytes(Arc::clone(&schema), &[batch], Compression::SNAPPY, 100)
    };

    // 1. Cross-bucket prefix attack (`lake` vs `lake-secret` in shared IncludeBucket store)
    store.put("lake/good.parquet", &make_pq(1)).unwrap();
    store
        .put("lake-secret/top_secret.parquet", &make_pq(999))
        .unwrap();

    let policy = ExternalAccessPolicy::fail_closed()
        .with_default_object_store(Arc::clone(&store) as Arc<dyn ObjectStore>)
        .with_allowed_buckets(["lake"]);
    let pq_scanner = ExternalParquetScanner::new(policy.clone());
    let res = pq_scanner.scan("s3://lake", &ExternalScanOptions::full()).unwrap();
    assert_eq!(res.stats.files_discovered, 1);
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0].as_i64(), Some(1));

    // 2. Iceberg metadata prefix hijack (`metadata_evil/v999.metadata.json`, `metadata/sub/v999.metadata.json`,
    //    and sibling bucket `lake-secret/iceberg/tbl/metadata/v999.metadata.json`)!
    let cols = vec!["id".to_string()];
    let store_dyn: Arc<dyn ObjectStore> = Arc::clone(&store) as Arc<dyn ObjectStore>;
    export_iceberg_v2_object_store(
        &store_dyn,
        "lake",
        "tbl",
        &cols,
        &[vec![JsonValue::Int(42)]],
    )
    .unwrap();
    let bogus_meta = b"{\"format-version\":999,\"hijacked\":true}";
    store
        .put("lake/iceberg/tbl/metadata_evil/v999.metadata.json", bogus_meta)
        .unwrap();
    store
        .put("lake/iceberg/tbl/metadata/sub/v999.metadata.json", bogus_meta)
        .unwrap();
    store
        .put("lake-secret/iceberg/tbl/metadata/v999.metadata.json", bogus_meta)
        .unwrap();

    let ice_scanner = ExternalIcebergScanner::new(policy);
    let ice_res = ice_scanner
        .scan_latest("s3://lake/iceberg/tbl", &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(ice_res.rows.len(), 1);
    assert_eq!(ice_res.rows[0][0].as_i64(), Some(42));
}

#[cfg(unix)]
#[test]
fn test_rt4_p0_8_intermediate_directory_symlink_openat_rejected() {
    use std::os::unix::fs::symlink;

    let dir = TempDirGuard::new("p0_8");
    let allowed_root = dir.path().join("sandbox");
    let outside = dir.path().join("outside_secret");
    fs::create_dir_all(&allowed_root).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
    let mut b = Int64Builder::new();
    b.append_value(777);
    let batch = RecordBatch::try_new(Arc::clone(&schema), vec![Arc::new(b.finish())]).unwrap();
    write_parquet_file(
        &outside.join("secret.parquet"),
        schema,
        &[batch],
        Compression::SNAPPY,
        100,
    );

    // Intermediate directory symlink inside allowed_root pointing outside!
    symlink(&outside, allowed_root.join("linked_dir")).unwrap();

    let policy = ExternalAccessPolicy::with_local_root(&allowed_root);
    let scanner = ExternalParquetScanner::new(policy.clone());
    let err = scanner
        .scan(
            allowed_root
                .join("linked_dir/secret.parquet")
                .to_str()
                .unwrap(),
            &ExternalScanOptions::full(),
        )
        .unwrap_err();
    assert!(
        matches!(err, DbError::PermissionDenied(_)),
        "intermediate dir symlink MUST fail closed with PermissionDenied, got {err:?}"
    );

    // Also test internal symlink inside allowed_root (pointing to sibling dir inside allowed_root)
    // — step-by-step `openat(O_DIRECTORY | O_NOFOLLOW)` MUST STILL reject intermediate symlinks!
    let real_sub = allowed_root.join("real_sub");
    fs::create_dir_all(&real_sub).unwrap();
    fs::copy(outside.join("secret.parquet"), real_sub.join("ok.parquet")).unwrap();
    symlink(&real_sub, allowed_root.join("internal_link")).unwrap();
    let err_internal = scanner
        .scan(
            allowed_root
                .join("internal_link/ok.parquet")
                .to_str()
                .unwrap(),
            &ExternalScanOptions::full(),
        )
        .unwrap_err();
    assert!(matches!(err_internal, DbError::PermissionDenied(_)));
}

#[test]
fn test_rt4_p0_9_kleene_3vl_not_with_nulls_and_evolved_missing_col() {
    let dir = TempDirGuard::new("p0_9");
    let pq_path = dir.path().join("dt=__HIVE_DEFAULT_PARTITION__/data.parquet");

    // 3 row groups:
    // RG 0: x = [Some(1), Some(2), None]
    // RG 1: x = [None, None] (ALL NULL!)
    // RG 2: x = [Some(10), None] (min=10, max=10, has NULL!)
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("x", DataType::Int64, true),
    ]));
    let mk_batch = |ids: &[i64], xs: &[Option<i64>]| {
        let mut ib = Int64Builder::new();
        let mut xb = Int64Builder::new();
        for &i in ids {
            ib.append_value(i);
        }
        for &x in xs {
            xb.append_option(x);
        }
        RecordBatch::try_new(
            Arc::clone(&schema),
            vec![Arc::new(ib.finish()), Arc::new(xb.finish())],
        )
        .unwrap()
    };
    let b0 = mk_batch(&[1, 2, 3], &[Some(1), Some(2), None]);
    let b1 = mk_batch(&[4, 5], &[None, None]);
    let b2 = mk_batch(&[6, 7], &[Some(10), None]);
    write_parquet_file(&pq_path, schema, &[b0, b1, b2], Compression::SNAPPY, 3);

    let scanner = ExternalParquetScanner::new(ExternalAccessPolicy::with_local_root(dir.path()));

    // 1. NOT (x = 1): MUST emit ONLY id=2 (x=2) and id=6 (x=10) — NEVER NULL rows 3, 4, 5, 7!
    let r1 = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Not(Box::new(
                ExternalPredicate::Eq("x".into(), JsonValue::Int(1)),
            ))),
        )
        .unwrap();
    let ids1: Vec<i64> = r1.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert_eq!(ids1, vec![2, 6], "NOT (x = 1) MUST exclude all NULL rows (3VL)!");

    // 2. NOT (x IN (1, NULL)): SQL 3VL => EVERY row is FALSE or UNKNOWN => ZERO rows emitted!
    let r2 = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Not(Box::new(
                ExternalPredicate::In("x".into(), vec![JsonValue::Int(1), JsonValue::Null]),
            ))),
        )
        .unwrap();
    assert!(
        r2.rows.is_empty(),
        "NOT (x IN (1, NULL)) MUST emit 0 rows under SQL 3VL, got {:?}",
        r2.rows
    );

    // 3. NOT (missing_col = 1): evolved absent NULL column => ZERO rows emitted!
    let r3 = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Not(Box::new(
                ExternalPredicate::Eq("missing_col".into(), JsonValue::Int(1)),
            ))),
        )
        .unwrap();
    assert!(
        r3.rows.is_empty(),
        "NOT (missing_col = 1) MUST emit 0 rows (NOT all rows!)"
    );

    // 4. NOT (dt = '2026-01-01') on NULL Hive partition (`__HIVE_DEFAULT_PARTITION__`) -> PRUNED!
    let r4 = scanner
        .scan(
            dir.path().to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Not(Box::new(
                ExternalPredicate::Eq("dt".into(), JsonValue::String("2026-01-01".into())),
            ))),
        )
        .unwrap();
    assert!(r4.rows.is_empty());
    assert_eq!(r4.stats.files_pruned_by_partition, 1);
}

#[test]
fn test_rt4_p0_10_nested_struct_and_list_not_misclassified_as_null() {
    let dir = TempDirGuard::new("p0_10");
    let pq_path = dir.path().join("nested.parquet");

    let struct_fields = Fields::from(vec![Field::new("k", DataType::Utf8, false)]);
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("meta", DataType::Struct(struct_fields.clone()), true),
        Field::new(
            "tags",
            DataType::List(Arc::new(Field::new("item", DataType::Int64, true))),
            true,
        ),
    ]));

    let mut ib = Int64Builder::new();
    let mut sb = StructBuilder::new(struct_fields, vec![Box::new(StringBuilder::new())]);
    let mut lb = ListBuilder::new(Int64Builder::new());

    for i in 1..=3 {
        ib.append_value(i);
        sb.field_builder::<StringBuilder>(0)
            .unwrap()
            .append_value(format!("v{i}"));
        sb.append(true);
        lb.values().append_value(i * 10);
        lb.append(true);
    }
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(ib.finish()),
            Arc::new(sb.finish()),
            Arc::new(lb.finish()),
        ],
    )
    .unwrap();
    write_parquet_file(&pq_path, schema, &[batch], Compression::SNAPPY, 100);

    let scanner = ExternalParquetScanner::new(ExternalAccessPolicy::with_local_root(dir.path()));

    // Present non-null Struct column with `IsNotNull("meta")` MUST NOT prune!
    let r_meta = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::IsNotNull("meta".into())),
        )
        .unwrap();
    assert_eq!(r_meta.rows.len(), 3, "non-null Struct MUST NOT be pruned as missing NULL!");

    // Present non-null List column with `IsNotNull("tags")` MUST NOT prune!
    let r_tags = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::IsNotNull("tags".into())),
        )
        .unwrap();
    assert_eq!(r_tags.rows.len(), 3, "non-null List MUST NOT be pruned as missing NULL!");

    // `IsNull("meta")` MUST return 0 rows (NOT falsely return AllTrue)!
    let r_null = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::IsNull("meta".into())),
        )
        .unwrap();
    assert_eq!(r_null.rows.len(), 0);
}

#[test]
fn test_rt4_p0_11_iceberg_v2_eq_delete_partition_scope_nan_inf_and_missing_col() {
    let dir = TempDirGuard::new("p0_11");
    let tbl = dir.path().join("ice_eq");
    fs::create_dir_all(tbl.join("data")).unwrap();
    fs::create_dir_all(tbl.join("metadata")).unwrap();

    // Schema: field_id 1 = id (int64), field_id 2 = part (string), field_id 3 = score (float64)
    let mk_field = |id: i32, name: &str, dt: DataType, nullable: bool| {
        let mut meta = HashMap::new();
        meta.insert(PARQUET_FIELD_ID_META_KEY.to_string(), id.to_string());
        Field::new(name, dt, nullable).with_metadata(meta)
    };
    let data_schema = Arc::new(Schema::new(vec![
        mk_field(1, "id", DataType::Int64, false),
        mk_field(2, "part", DataType::Utf8, false),
        mk_field(3, "score", DataType::Float64, true),
    ]));

    // Partition "a": 5 rows testing id=1 (targeted by eq delete on part="a") + NaN/+Inf/-Inf/Null!
    let mk_data_batch = |part: &str| {
        let mut ib = Int64Builder::new();
        let mut pb = StringBuilder::new();
        let mut sb = Float64Builder::new();
        for (id, sc) in [
            (1, Some(1.0)),
            (2, Some(f64::NAN)),
            (3, Some(f64::INFINITY)),
            (4, Some(f64::NEG_INFINITY)),
            (5, None),
        ] {
            ib.append_value(id);
            pb.append_value(part);
            sb.append_option(sc);
        }
        RecordBatch::try_new(
            Arc::clone(&data_schema),
            vec![
                Arc::new(ib.finish()),
                Arc::new(pb.finish()),
                Arc::new(sb.finish()),
            ],
        )
        .unwrap()
    };
    let data_a = tbl.join("data/part_a.parquet");
    let data_b = tbl.join("data/part_b.parquet");
    write_parquet_file(&data_a, Arc::clone(&data_schema), &[mk_data_batch("a")], Compression::SNAPPY, 100);
    write_parquet_file(&data_b, Arc::clone(&data_schema), &[mk_data_batch("b")], Compression::SNAPPY, 100);

    // Eq delete 1 (scoped to partition "a"): delete id = 1 (MUST NOT delete id = 1 in partition "b"!)
    let eq_id_schema = Arc::new(Schema::new(vec![mk_field(1, "id", DataType::Int64, false)]));
    let mut ib = Int64Builder::new();
    ib.append_value(1);
    let eq_id_path = tbl.join("data/eq_del_part_a_id.parquet");
    write_parquet_file(
        &eq_id_path,
        Arc::clone(&eq_id_schema),
        &[RecordBatch::try_new(eq_id_schema, vec![Arc::new(ib.finish())]).unwrap()],
        Compression::SNAPPY,
        100,
    );

    // Eq delete 2 (scoped to partition "a"): delete score = NaN and score = +Inf
    // (MUST NOT delete score = Null or score = -Inf!)
    let eq_score_schema = Arc::new(Schema::new(vec![mk_field(3, "score", DataType::Float64, true)]));
    let mut sb = Float64Builder::new();
    sb.append_value(f64::NAN);
    sb.append_value(f64::INFINITY);
    let eq_score_path = tbl.join("data/eq_del_part_a_nan_inf.parquet");
    write_parquet_file(
        &eq_score_path,
        Arc::clone(&eq_score_schema),
        &[RecordBatch::try_new(eq_score_schema, vec![Arc::new(sb.finish())]).unwrap()],
        Compression::SNAPPY,
        100,
    );

    let mf_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"partition","type":{"type":"record","name":"r102","fields":[{"name":"part","type":["null","string"]}]}},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"},{"name":"equality_ids","type":["null",{"type":"array","items":"int"}]}]}}]}"#;
    let encode_entry = |seq: i64, content: i32, path: &Path, part: &str, eq_ids: Option<&[i32]>| {
        let mut d = Vec::new();
        avro_int(1, &mut d); // status = ADDED
        avro_long(1, &mut d); avro_long(100, &mut d); // snapshot_id union
        avro_long(1, &mut d); avro_long(seq, &mut d); // sequence_number union
        avro_int(content, &mut d);
        avro_str(&format!("file://{}", path.display()), &mut d);
        avro_str("PARQUET", &mut d);
        avro_long(1, &mut d); avro_str(part, &mut d); // partition.part union
        avro_long(5, &mut d);
        avro_long(fs::metadata(path).unwrap().len() as i64, &mut d);
        if let Some(ids) = eq_ids {
            avro_long(1, &mut d);
            avro_long(ids.len() as i64, &mut d);
            for &id in ids {
                avro_int(id, &mut d);
            }
            avro_long(0, &mut d);
        } else {
            avro_long(0, &mut d);
        }
        d
    };

    let data_mf_path = tbl.join("metadata/data-m1.avro");
    fs::write(
        &data_mf_path,
        avro_ocf(
            mf_schema,
            &[
                encode_entry(1, 0, &data_a, "a", None),
                encode_entry(1, 0, &data_b, "b", None),
            ],
        ),
    )
    .unwrap();

    let del_mf_path = tbl.join("metadata/del-m1.avro");
    fs::write(
        &del_mf_path,
        avro_ocf(
            mf_schema,
            &[
                encode_entry(2, 2, &eq_id_path, "a", Some(&[1])),
                encode_entry(2, 2, &eq_score_path, "a", Some(&[3])),
            ],
        ),
    )
    .unwrap();

    let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"partition_spec_id","type":"int"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let encode_ml = |p: &Path, content: i32, seq: i64| {
        let mut d = Vec::new();
        avro_str(&format!("file://{}", p.display()), &mut d);
        avro_long(fs::metadata(p).unwrap().len() as i64, &mut d);
        avro_int(0, &mut d); // partition_spec_id = 0
        avro_int(content, &mut d);
        avro_long(seq, &mut d);
        d
    };
    let ml_path = tbl.join("metadata/snap-100.avro");
    fs::write(
        &ml_path,
        avro_ocf(
            ml_schema,
            &[
                encode_ml(&data_mf_path, 0, 1),
                encode_ml(&del_mf_path, 1, 2),
            ],
        ),
    )
    .unwrap();

    let meta_json = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "rt4-p0-11",
  "location": "file://{}",
  "last-sequence-number": 2,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"id","required":true,"type":"long"}},
    {{"id":2,"name":"part","required":true,"type":"string"}},
    {{"id":3,"name":"score","required":false,"type":"double"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[
    {{"name":"part","transform":"identity","source-id":2,"field-id":1000}}
  ]}}],
  "current-snapshot-id": 100,
  "snapshots": [{{"snapshot-id":100,"sequence-number":2,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        tbl.display(),
        ml_path.display()
    );
    fs::write(tbl.join("metadata/v1.metadata.json"), &meta_json).unwrap();

    let scanner = ExternalIcebergScanner::new(ExternalAccessPolicy::with_local_root(dir.path()));
    let res = scanner
        .scan_latest(tbl.to_str().unwrap(), &ExternalScanOptions::full())
        .unwrap();

    // Partition "a": id=1 deleted, id=2 (NaN) deleted, id=3 (+Inf) deleted; id=4 (-Inf) & id=5 (Null) SURVIVE!
    // Partition "b": ALL 5 rows (id=1,2,3,4,5) SURVIVE because equality deletes were scoped ONLY to partition "a"!
    let mut part_a_ids: Vec<i64> = Vec::new();
    let mut part_b_ids: Vec<i64> = Vec::new();
    for r in &res.rows {
        let id = r[0].as_i64().unwrap();
        match r[1].as_str().unwrap() {
            "a" => part_a_ids.push(id),
            "b" => part_b_ids.push(id),
            other => panic!("unexpected partition {other}"),
        }
    }
    part_a_ids.sort();
    part_b_ids.sort();
    assert_eq!(
        part_a_ids,
        vec![4, 5],
        "partition 'a' MUST delete id=1, NaN, +Inf while keeping -Inf (id=4) and Null (id=5)!"
    );
    assert_eq!(
        part_b_ids,
        vec![1, 2, 3, 4, 5],
        "partition 'b' MUST NOT be affected by partition 'a' equality deletes!"
    );

    // Now test missing column referenced by `equality_ids: [1, 3]` when delete Parquet ONLY has col 1 -> DbError::Corruption!
    fs::write(
        &del_mf_path,
        avro_ocf(
            mf_schema,
            &[encode_entry(2, 2, &eq_id_path, "a", Some(&[1, 3]))],
        ),
    )
    .unwrap();
    let corrupt_err = scanner
        .scan_latest(tbl.to_str().unwrap(), &ExternalScanOptions::full())
        .unwrap_err();
    assert!(
        matches!(corrupt_err, DbError::Corruption(_)),
        "missing equality_ids column in delete Parquet MUST return DbError::Corruption, got {corrupt_err:?}"
    );
}

#[test]
fn test_rt4_p0_12_real_http_s3_and_gcs_small_files_head_size_and_get_bounded() {
    // Prepare small (~1.5 KiB) Parquet and Iceberg v2 objects — WAY smaller than 64 MiB cap!
    let mem: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let cols = vec!["id".to_string(), "label".to_string()];
    export_iceberg_v2_object_store(
        &mem,
        "lake",
        "ice",
        &cols,
        &[
            vec![JsonValue::Int(10), JsonValue::String("alpha".into())],
            vec![JsonValue::Int(20), JsonValue::String("beta".into())],
        ],
    )
    .unwrap();
    let schema = Arc::new(Schema::new(vec![Field::new("n", DataType::Int64, false)]));
    let mut b = Int64Builder::new();
    b.append_value(101);
    b.append_value(202);
    let pq_bytes = write_parquet_bytes(
        Arc::clone(&schema),
        &[RecordBatch::try_new(schema, vec![Arc::new(b.finish())]).unwrap()],
        Compression::SNAPPY,
        100,
    );
    let mut s3_objects: HashMap<String, Vec<u8>> = HashMap::new();
    s3_objects.insert("warehouse/small.parquet".into(), pq_bytes.clone());
    s3_objects.insert("oversized.bin".into(), vec![b'X'; 4096]);
    for k in mem.list("lake/").unwrap() {
        let stripped = k.strip_prefix("lake/").unwrap().to_string();
        s3_objects.insert(stripped, mem.get(&k).unwrap());
    }
    let s3_objects = Arc::new(s3_objects);

    // 1. Real loopback HTTP/1.1 mock S3 server enforcing strict RFC 7233 Range (HTTP 206 exact len)!
    let s3_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let s3_port = s3_listener.local_addr().unwrap().port();
    let s3_stop = Arc::new(AtomicBool::new(false));
    let s3_stop_ref = Arc::clone(&s3_stop);
    let s3_objs_ref = Arc::clone(&s3_objects);
    let s3_get_count = Arc::new(AtomicUsize::new(0));
    let s3_get_ref = Arc::clone(&s3_get_count);
    let s3_thread = thread::spawn(move || {
        let _ = s3_listener.set_nonblocking(true);
        while !s3_stop_ref.load(Ordering::Acquire) {
            match s3_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = vec![0u8; 8192];
                    let n = conn.read(&mut req_buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    let range_hdr = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("range").then(|| v.trim().to_string())
                    });

                    if method == "GET" && query.contains("list-type=2") {
                        let prefix = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("prefix="))
                            .unwrap_or("")
                            .replace("%2F", "/");
                        let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                        for k in s3_objs_ref.keys() {
                            if k.starts_with(&prefix) {
                                xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                            }
                        }
                        xml.push_str("</ListBucketResult>");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            xml.len(),
                            xml
                        );
                        let _ = conn.write_all(resp.as_bytes());
                        continue;
                    }

                    let key = path.trim_start_matches('/').strip_prefix("lake/").unwrap_or("");
                    let Some(obj) = s3_objs_ref.get(key) else {
                        let _ = conn.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        continue;
                    };
                    if method == "HEAD" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            obj.len()
                        );
                        let _ = conn.write_all(resp.as_bytes());
                    } else if let Some(r) = range_hdr {
                        s3_get_ref.fetch_add(1, Ordering::Relaxed);
                        let spec = r.strip_prefix("bytes=").unwrap_or("0-0");
                        let (s, e) = spec.split_once('-').unwrap_or(("0", "0"));
                        let start: usize = s.parse().unwrap_or(0);
                        let end_inc: usize = e.parse().unwrap_or(0).min(obj.len().saturating_sub(1));
                        let slice = &obj[start..=end_inc];
                        let head = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end_inc}/{}\r\nConnection: close\r\n\r\n",
                            slice.len(),
                            obj.len()
                        );
                        let _ = conn.write_all(head.as_bytes());
                        let _ = conn.write_all(slice);
                    } else {
                        s3_get_ref.fetch_add(1, Ordering::Relaxed);
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            obj.len()
                        );
                        let _ = conn.write_all(head.as_bytes());
                        let _ = conn.write_all(obj);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let s3_store = Arc::new(S3HttpObjectStore::new(S3HttpConfig {
        endpoint_host: "127.0.0.1".into(),
        endpoint_port: s3_port,
        bucket: "lake".into(),
        region: "us-east-1".into(),
        access_key: "test".into(),
        secret_key: "secret".into(),
        session_token: None,
        timeout_secs: 5,
        use_tls: false,
        tls_config: None,
    }));

    // Verify S3 `get_bounded` rejects oversized object via HEAD without downloading payload!
    let gets_before = s3_get_count.load(Ordering::Relaxed);
    assert!(matches!(
        s3_store.get_bounded("oversized.bin", 1024),
        Err(DbError::PayloadTooLarge(_))
    ));
    assert_eq!(
        s3_get_count.load(Ordering::Relaxed),
        gets_before,
        "S3 get_bounded MUST reject via HEAD before issuing any GET!"
    );

    let s3_policy = ExternalAccessPolicy::fail_closed()
        .mount_s3_bucket("lake", Arc::clone(&s3_store) as Arc<dyn ObjectStore>);
    let s3_pq = ExternalParquetScanner::new(s3_policy.clone())
        .scan("s3://lake/warehouse/small.parquet", &ExternalScanOptions::full())
        .expect("real S3 small Parquet scan MUST succeed without HTTP 206 length mismatch!");
    assert_eq!(s3_pq.rows.len(), 2);
    assert_eq!(s3_pq.rows[0][0].as_i64(), Some(101));

    let s3_ice = ExternalIcebergScanner::new(s3_policy)
        .scan_latest("s3://lake/iceberg/ice", &ExternalScanOptions::full())
        .expect("real S3 small Iceberg scan MUST succeed without HTTP 206 length mismatch!");
    assert_eq!(s3_ice.rows.len(), 2);

    s3_stop.store(true, Ordering::Release);
    let _ = s3_thread.join();

    // 2. Real loopback HTTP/1.1 mock GCS JSON API server!
    let gcs_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let gcs_port = gcs_listener.local_addr().unwrap().port();
    let gcs_stop = Arc::new(AtomicBool::new(false));
    let gcs_stop_ref = Arc::clone(&gcs_stop);
    let gcs_objs_ref = Arc::clone(&s3_objects);
    let gcs_thread = thread::spawn(move || {
        let _ = gcs_listener.set_nonblocking(true);
        while !gcs_stop_ref.load(Ordering::Acquire) {
            match gcs_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = vec![0u8; 8192];
                    let n = conn.read(&mut req_buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let target = first.split_whitespace().nth(1).unwrap_or("/");
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    let range_hdr = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("range").then(|| v.trim().to_string())
                    });

                    // List: GET /storage/v1/b/lake/o?prefix=...
                    if path == "/storage/v1/b/lake/o" {
                        let prefix = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("prefix="))
                            .unwrap_or("")
                            .replace("%2F", "/");
                        let items: Vec<String> = gcs_objs_ref
                            .keys()
                            .filter(|k| k.starts_with(&prefix))
                            .map(|k| format!("{{\"name\":\"{k}\"}}"))
                            .collect();
                        let body = format!("{{\"items\":[{}]}}", items.join(","));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = conn.write_all(resp.as_bytes());
                        continue;
                    }

                    let enc_key = path.strip_prefix("/storage/v1/b/lake/o/").unwrap_or("");
                    let key = enc_key.replace("%2F", "/").replace("%2f", "/");
                    let Some(obj) = gcs_objs_ref.get(&key) else {
                        let _ = conn.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        continue;
                    };

                    if query.contains("alt=media") {
                        if let Some(r) = range_hdr {
                            let spec = r.strip_prefix("bytes=").unwrap_or("0-0");
                            let (s, e) = spec.split_once('-').unwrap_or(("0", "0"));
                            let start: usize = s.parse().unwrap_or(0);
                            let end_inc: usize = e.parse().unwrap_or(0).min(obj.len().saturating_sub(1));
                            let slice = &obj[start..=end_inc];
                            let head = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end_inc}/{}\r\nConnection: close\r\n\r\n",
                                slice.len(),
                                obj.len()
                            );
                            let _ = conn.write_all(head.as_bytes());
                            let _ = conn.write_all(slice);
                        } else {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                obj.len()
                            );
                            let _ = conn.write_all(head.as_bytes());
                            let _ = conn.write_all(obj);
                        }
                    } else {
                        // GCS object metadata JSON (used by `head` / `head_size`)
                        let meta = format!(
                            "{{\"name\":\"{key}\",\"size\":\"{}\",\"generation\":\"1\"}}",
                            obj.len()
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            meta.len(),
                            meta
                        );
                        let _ = conn.write_all(resp.as_bytes());
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut gcs_cfg = GcsHttpConfig::new("lake");
    gcs_cfg.endpoint = format!("http://127.0.0.1:{gcs_port}");
    gcs_cfg.auth = GcsAuthSource::Anonymous;
    let gcs_store = Arc::new(GcsHttpObjectStore::new(gcs_cfg).unwrap());
    assert!(matches!(
        gcs_store.get_bounded("oversized.bin", 1024),
        Err(DbError::PayloadTooLarge(_))
    ));

    let gcs_policy = ExternalAccessPolicy::fail_closed()
        .mount_gs_bucket("lake", gcs_store as Arc<dyn ObjectStore>);
    let gcs_pq = ExternalParquetScanner::new(gcs_policy.clone())
        .scan("gs://lake/warehouse/small.parquet", &ExternalScanOptions::full())
        .expect("real GCS small Parquet scan MUST succeed!");
    assert_eq!(gcs_pq.rows.len(), 2);

    let gcs_ice = ExternalIcebergScanner::new(gcs_policy)
        .scan_latest("gs://lake/iceberg/ice", &ExternalScanOptions::full())
        .expect("real GCS small Iceberg scan MUST succeed!");
    assert_eq!(gcs_ice.rows.len(), 2);

    gcs_stop.store(true, Ordering::Release);
    let _ = gcs_thread.join();
}

#[test]
fn test_rt4_p0_13_policy_tenant_enforcement_and_empty_hot_rows_acl() {
    let dir = TempDirGuard::new("p0_13");
    let pq_path = dir.path().join("t.parquet");
    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
    let mut b = Int64Builder::new();
    b.append_value(1);
    write_parquet_file(
        &pq_path,
        Arc::clone(&schema),
        &[RecordBatch::try_new(schema, vec![Arc::new(b.finish())]).unwrap()],
        Compression::SNAPPY,
        100,
    );

    let catalog = Arc::new(ExternalTableCatalog::open(dir.path().join("cat"), None).unwrap());
    let admin_policy = ExternalAccessPolicy::with_local_root(dir.path()).with_tenant("admin", true);
    catalog
        .register_table(
            "tenant_b",
            "secret_tbl",
            ExternalTableFormat::Parquet,
            pq_path.to_str().unwrap(),
            &admin_policy,
            BTreeMap::new(),
        )
        .unwrap();

    // Policy strictly bound to non-admin `tenant_a`!
    let tenant_a_policy =
        ExternalAccessPolicy::with_local_root(dir.path()).with_tenant("tenant_a", false);

    // 1. Cannot register table for `tenant_b` using `tenant_a`'s policy!
    assert!(matches!(
        catalog.register_table(
            "tenant_b",
            "forged",
            ExternalTableFormat::Parquet,
            pq_path.to_str().unwrap(),
            &tenant_a_policy,
            BTreeMap::new(),
        ),
        Err(DbError::PermissionDenied(_))
    ));

    let exec_a = FederatedLakeExecutor::new(tenant_a_policy).with_catalog(Arc::clone(&catalog));

    // 2. Cannot scan `tenant_b` table OR escalate `is_admin = true`!
    assert!(matches!(
        exec_a.scan_catalog_table(
            "tenant_b",
            false,
            "secret_tbl",
            &ExternalTimeTravel::Latest,
            &ExternalScanOptions::full(),
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        exec_a.scan_catalog_table(
            "tenant_a",
            true,
            "secret_tbl",
            &ExternalTimeTravel::Latest,
            &ExternalScanOptions::full(),
        ),
        Err(DbError::PermissionDenied(_))
    ));

    // 3. Empty `hot_rows` MUST STILL validate catalog ACL & location policy BEFORE fast return!
    let mut empty_cat_spec = FederatedJoinSpec::inner_parquet("placeholder", "id", "id");
    empty_cat_spec.source = FederatedExternalSource::CatalogTable {
        caller_tenant: "tenant_a".into(),
        is_admin: false,
        table_name: "secret_tbl".into(),
        time_travel: ExternalTimeTravel::Latest,
    };
    assert!(matches!(
        exec_a.federated_join_with_hot_rows(&["id".into()], &[], &empty_cat_spec),
        Err(DbError::PermissionDenied(_))
    ));

    let ssrf_spec =
        FederatedJoinSpec::inner_parquet("http://169.254.169.254/latest/meta-data", "id", "id");
    assert!(
        exec_a
            .federated_join_with_hot_rows(&["id".into()], &[], &ssrf_spec)
            .is_err(),
        "empty hot_rows MUST STILL reject SSRF location before fast return!"
    );
}

#[test]
fn test_rt4_p0_14_numeric_bool_hive_partitions_and_iceberg_non_identity_transforms() {
    let dir = TempDirGuard::new("p0_14");

    // 1. Hive partitions with numeric & boolean directory values (`year=2025/active=false`, `year=2026/active=true`)
    let hive_root = dir.path().join("hive");
    let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
    let write_id = |p: PathBuf, id: i64| {
        let mut b = Int64Builder::new();
        b.append_value(id);
        write_parquet_file(
            &p,
            Arc::clone(&schema),
            &[RecordBatch::try_new(Arc::clone(&schema), vec![Arc::new(b.finish())]).unwrap()],
            Compression::SNAPPY,
            100,
        );
    };
    write_id(hive_root.join("year=2025/active=false/p.parquet"), 1);
    write_id(hive_root.join("year=2026/active=true/p.parquet"), 2);

    let pq_scanner = ExternalParquetScanner::new(ExternalAccessPolicy::with_local_root(&hive_root));
    let r_num = pq_scanner
        .scan(
            hive_root.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Eq("year".into(), JsonValue::Int(2026))),
        )
        .unwrap();
    assert_eq!(r_num.stats.files_pruned_by_partition, 1);
    assert_eq!(r_num.rows.len(), 1);
    assert_eq!(r_num.rows[0][0].as_i64(), Some(2));

    let r_bool = pq_scanner
        .scan(
            hive_root.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Eq("active".into(), JsonValue::Bool(true))),
        )
        .unwrap();
    assert_eq!(r_bool.stats.files_pruned_by_partition, 1);
    assert_eq!(r_bool.rows.len(), 1);
    assert_eq!(r_bool.rows[0][0].as_i64(), Some(2));

    // 2. Iceberg v2 table with NON-identity partition transforms (`bucket[16]` on `user_id`,
    //    `truncate[2]` on `region`): MUST NOT prune raw column predicates using transformed values!
    let ice_root = dir.path().join("ice_non_id");
    fs::create_dir_all(ice_root.join("data")).unwrap();
    fs::create_dir_all(ice_root.join("metadata")).unwrap();

    let mk_field = |id: i32, name: &str, dt: DataType| {
        let mut m = HashMap::new();
        m.insert(PARQUET_FIELD_ID_META_KEY.to_string(), id.to_string());
        Field::new(name, dt, false).with_metadata(m)
    };
    let ice_schema = Arc::new(Schema::new(vec![
        mk_field(1, "user_id", DataType::Int64),
        mk_field(2, "region", DataType::Utf8),
    ]));
    let mut ub = Int64Builder::new();
    let mut rb = StringBuilder::new();
    ub.append_value(100);
    rb.append_value("eu-west-1");
    let data_file = ice_root.join("data/part.parquet");
    write_parquet_file(
        &data_file,
        Arc::clone(&ice_schema),
        &[RecordBatch::try_new(ice_schema, vec![Arc::new(ub.finish()), Arc::new(rb.finish())]).unwrap()],
        Compression::SNAPPY,
        100,
    );

    let mf_schema = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int"},{"name":"snapshot_id","type":["null","long"]},{"name":"sequence_number","type":["null","long"]},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int"},{"name":"file_path","type":"string"},{"name":"file_format","type":"string"},{"name":"partition","type":{"type":"record","name":"r102","fields":[{"name":"user_id","type":["null","int"]},{"name":"region","type":["null","string"]}]}},{"name":"record_count","type":"long"},{"name":"file_size_in_bytes","type":"long"}]}}]}"#;
    let mut d = Vec::new();
    avro_int(1, &mut d);
    avro_long(1, &mut d); avro_long(1, &mut d);
    avro_long(1, &mut d); avro_long(1, &mut d);
    avro_int(0, &mut d);
    avro_str(&format!("file://{}", data_file.display()), &mut d);
    avro_str("PARQUET", &mut d);
    avro_long(1, &mut d); avro_int(3, &mut d); // bucket[16](100) = 3 != 100!
    avro_long(1, &mut d); avro_str("eu", &mut d); // truncate[2]("eu-west-1") = "eu" != "eu-west-1"!
    avro_long(1, &mut d);
    avro_long(fs::metadata(&data_file).unwrap().len() as i64, &mut d);

    let mf_path = ice_root.join("metadata/m1.avro");
    fs::write(&mf_path, avro_ocf(mf_schema, &[d])).unwrap();
    let ml_schema = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string"},{"name":"manifest_length","type":"long"},{"name":"partition_spec_id","type":"int"},{"name":"content","type":"int"},{"name":"sequence_number","type":"long"}]}"#;
    let mut ml_d = Vec::new();
    avro_str(&format!("file://{}", mf_path.display()), &mut ml_d);
    avro_long(fs::metadata(&mf_path).unwrap().len() as i64, &mut ml_d);
    avro_int(0, &mut ml_d);
    avro_int(0, &mut ml_d);
    avro_long(1, &mut ml_d);
    let ml_path = ice_root.join("metadata/ml1.avro");
    fs::write(&ml_path, avro_ocf(ml_schema, &[ml_d])).unwrap();

    let meta_json = format!(
        r#"{{
  "format-version": 2,
  "table-uuid": "rt4-p0-14",
  "location": "file://{}",
  "last-sequence-number": 1,
  "current-schema-id": 0,
  "schemas": [{{"type":"struct","schema-id":0,"fields":[
    {{"id":1,"name":"user_id","required":true,"type":"long"}},
    {{"id":2,"name":"region","required":true,"type":"string"}}
  ]}}],
  "default-spec-id": 0,
  "partition-specs": [{{"spec-id":0,"fields":[
    {{"name":"user_id","transform":"bucket[16]","source-id":1,"field-id":1000}},
    {{"name":"region","transform":"truncate[2]","source-id":2,"field-id":1001}}
  ]}}],
  "current-snapshot-id": 1,
  "snapshots": [{{"snapshot-id":1,"sequence-number":1,"timestamp-ms":1750000000000,"manifest-list":"file://{}","schema-id":0}}]
}}"#,
        ice_root.display(),
        ml_path.display()
    );
    fs::write(ice_root.join("metadata/v1.metadata.json"), meta_json).unwrap();

    let ice_scanner = ExternalIcebergScanner::new(ExternalAccessPolicy::with_local_root(&ice_root));
    let r_bucket = ice_scanner
        .scan_latest(
            ice_root.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Eq("user_id".into(), JsonValue::Int(100))),
        )
        .unwrap();
    assert_eq!(r_bucket.stats.files_pruned_by_partition, 0);
    assert_eq!(r_bucket.rows.len(), 1);
    assert_eq!(r_bucket.rows[0][0].as_i64(), Some(100));

    let r_trunc = ice_scanner
        .scan_latest(
            ice_root.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "region".into(),
                JsonValue::String("eu-west-1".into()),
            )),
        )
        .unwrap();
    assert_eq!(r_trunc.stats.files_pruned_by_partition, 0);
    assert_eq!(r_trunc.rows.len(), 1);
    assert_eq!(r_trunc.rows[0][1].as_str(), Some("eu-west-1"));
}

#[test]
fn test_rt4_p1_7_multibyte_utf8_uri_no_panic() {
    let dir = TempDirGuard::new("p1_7");
    let policy = ExternalAccessPolicy::with_local_root(dir.path());

    // Multi-byte UTF-8 right across byte index 7 and 9 MUST NOT panic!
    for uri in [
        "file://🚀🚀🚀🚀🚀/a.parquet",
        "file://日本語テスト/a.parquet",
        "file://localho🚀/a.parquet",
        "file://localhos🚀/a.parquet",
    ] {
        assert!(policy.resolve_location(uri).is_err());
    }

    // Also exercise `canonical_delete_match_key` with multi-byte UTF-8 position-delete paths!
    let tbl = dir.path().join("ice_utf8");
    export_iceberg_v2_local(&tbl, "t", &["id".into()], &[vec![JsonValue::Int(1)]]).unwrap();
    write_iceberg_v2_position_deletes_local(
        &tbl,
        &[
            IcebergPositionDelete {
                file_path: "🚀🚀🚀🚀🚀".into(),
                pos: 0,
            },
            IcebergPositionDelete {
                file_path: "file://🚀🚀🚀🚀🚀/x.parquet".into(),
                pos: 0,
            },
        ],
    )
    .unwrap();
    let res = ExternalIcebergScanner::new(policy)
        .scan_latest(tbl.to_str().unwrap(), &ExternalScanOptions::full())
        .unwrap();
    assert_eq!(res.rows.len(), 1);
}

#[test]
fn test_rt4_p1_8_exact_i64_f64_eval_and_nan_safe_float_rg_stats() {
    let dir = TempDirGuard::new("p1_8");
    let pq_path = dir.path().join("floats.parquet");

    // No nulls! Values: [2^53 (exact f64), NaN, 10.0].
    // Parquet min/max statistics exclude NaN -> stats report min=10.0, max=2^53, null_count=0!
    let two_pow_53: i64 = 1i64 << 53;
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("val", DataType::Float64, false),
    ]));
    let mut ib = Int64Builder::new();
    let mut fb = Float64Builder::new();
    for (id, v) in [(1, two_pow_53 as f64), (2, f64::NAN), (3, 10.0)] {
        ib.append_value(id);
        fb.append_value(v);
    }
    write_parquet_file(
        &pq_path,
        Arc::clone(&schema),
        &[RecordBatch::try_new(schema, vec![Arc::new(ib.finish()), Arc::new(fb.finish())]).unwrap()],
        Compression::SNAPPY,
        100,
    );

    let scanner = ExternalParquetScanner::new(ExternalAccessPolicy::with_local_root(dir.path()));

    // 1. Exact i64 vs f64 comparison: `val == (2^53 + 1)` MUST NOT match `2^53` via float cast truncation!
    let r_eq = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "val".into(),
                JsonValue::Int(two_pow_53 + 1),
            )),
        )
        .unwrap();
    assert!(
        r_eq.rows.is_empty(),
        "val = 2^53 MUST NOT match Int(2^53 + 1)!"
    );

    // 2. `val > 0.0`: RG min=10.0 > 0.0 with null_count=0, YET RG MUST NOT short-circuit to AllTrue
    //    because Parquet float stats exclude NaN — id=2 (NaN) MUST be filtered out!
    let r_gt = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Gt("val".into(), JsonValue::Float(0.0))),
        )
        .unwrap();
    let gt_ids: Vec<i64> = r_gt.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert_eq!(
        gt_ids,
        vec![1, 3],
        "NaN row MUST be excluded even when float RG min > 0 and null_count == 0!"
    );

    // 3. `NOT (val < 5.0)`: RG min=10.0 >= 5.0, YET NaN row (id=2) MUST NOT be emitted!
    let r_not_lt = scanner
        .scan(
            pq_path.to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Not(Box::new(
                ExternalPredicate::Lt("val".into(), JsonValue::Float(5.0)),
            ))),
        )
        .unwrap();
    let not_lt_ids: Vec<i64> = r_not_lt.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert_eq!(
        not_lt_ids,
        vec![1, 3],
        "NOT (val < 5.0) MUST NOT leak NaN row via float RG statistics!"
    );
}

#[test]
fn test_rt4_p1_9_uncompressed_chunk_cap_batch_mem_hint_cap_and_listing_cap() {
    let dir = TempDirGuard::new("p1_9");

    // 1. Zip-bomb Parquet: 512 KiB of repeated 'A's compresses with Zstd into ~1 KiB on disk!
    //    Use ids [0, 10, 20, ..., 70] and predicate `id = 5` (INSIDE [0, 70] stats so RG is NOT
    //    pruned, yet 0 rows match!) -> MUST fail closed with PayloadTooLarge BEFORE decompression!
    let bomb_path = dir.path().join("bomb.parquet");
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("blob", DataType::Utf8, false),
    ]));
    let mut ib = Int64Builder::new();
    let mut sb = StringBuilder::new();
    let chunk_64k = "A".repeat(64 * 1024);
    for i in 0..8 {
        ib.append_value(i * 10);
        sb.append_value(&chunk_64k);
    }
    write_parquet_file(
        &bomb_path,
        Arc::clone(&schema),
        &[RecordBatch::try_new(schema, vec![Arc::new(ib.finish()), Arc::new(sb.finish())]).unwrap()],
        Compression::ZSTD(ZstdLevel::default()),
        100,
    );
    let tight_policy = ExternalAccessPolicy::with_local_root(dir.path()).with_max_cell_bytes(32 * 1024);
    let bomb_err = ExternalParquetScanner::new(tight_policy)
        .scan(
            bomb_path.to_str().unwrap(),
            &ExternalScanOptions::full()
                .with_predicate(ExternalPredicate::Eq("id".into(), JsonValue::Int(5))),
        )
        .unwrap_err();
    assert!(
        matches!(bomb_err, DbError::PayloadTooLarge(_)),
        "zip-bomb projected chunk MUST fail closed with PayloadTooLarge, got {bomb_err:?}"
    );

    // 2. Oversized remote `metadata/version-hint.text` (> 4 KiB) -> PayloadTooLarge!
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    export_iceberg_v2_object_store(
        &store,
        "lake",
        "tbl",
        &["id".to_string()],
        &[vec![JsonValue::Int(1)]],
    )
    .unwrap();
    store
        .put("lake/iceberg/tbl/metadata/version-hint.text", &vec![b'1'; 8192])
        .unwrap();
    let obj_policy = ExternalAccessPolicy::fail_closed()
        .with_default_object_store(Arc::clone(&store));
    let hint_err = ExternalIcebergScanner::new(obj_policy)
        .scan_latest("s3://lake/iceberg/tbl", &ExternalScanOptions::full())
        .unwrap_err();
    assert!(
        matches!(hint_err, DbError::PayloadTooLarge(_)),
        "remote version-hint.text > 4 KiB MUST fail closed with PayloadTooLarge, got {hint_err:?}"
    );

    // 3. Remote Iceberg metadata listing > MAX_DISCOVERY_ENTRIES (65,536) -> PayloadTooLarge!
    struct FloodListStore;
    impl ObjectStore for FloodListStore {
        fn put(&self, _k: &str, _d: &[u8]) -> trajectdb::Result<()> {
            Ok(())
        }
        fn put_if_none_match(&self, _k: &str, _d: &[u8]) -> trajectdb::Result<bool> {
            Ok(true)
        }
        fn get(&self, k: &str) -> trajectdb::Result<Vec<u8>> {
            Err(DbError::NotFound(k.into()))
        }
        fn get_range(&self, k: &str, _s: u64, _e: u64) -> trajectdb::Result<Vec<u8>> {
            Err(DbError::NotFound(k.into()))
        }
        fn exists(&self, _k: &str) -> trajectdb::Result<bool> {
            Ok(false)
        }
        fn delete(&self, _k: &str) -> trajectdb::Result<()> {
            Ok(())
        }
        fn list(&self, _prefix: &str) -> trajectdb::Result<Vec<String>> {
            Ok((0..65_540)
                .map(|i| format!("lake/flood/metadata/v{i}.metadata.json"))
                .collect())
        }
    }
    let flood_policy = ExternalAccessPolicy::fail_closed()
        .with_default_object_store(Arc::new(FloodListStore) as Arc<dyn ObjectStore>);
    let list_err = ExternalIcebergScanner::new(flood_policy)
        .scan_latest("s3://lake/flood", &ExternalScanOptions::full())
        .unwrap_err();
    assert!(
        matches!(list_err, DbError::PayloadTooLarge(_)),
        "remote metadata listing > MAX_DISCOVERY_ENTRIES (65,536) MUST fail closed with PayloadTooLarge, got {list_err:?}"
    );
}

#[test]
fn test_rt4_p1_10_partition_pruned_parquet_preserves_schema_and_left_join_padding() {
    let dir = TempDirGuard::new("p1_10");
    let pq_path = dir.path().join("dt=2026-12-01/part.parquet");
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("name", DataType::Utf8, false),
        Field::new("score", DataType::Float64, false),
    ]));
    let mut ib = Int64Builder::new();
    let mut nb = StringBuilder::new();
    let mut sb = Float64Builder::new();
    ib.append_value(1);
    nb.append_value("alice");
    sb.append_value(99.5);
    write_parquet_file(
        &pq_path,
        Arc::clone(&schema),
        &[RecordBatch::try_new(
            schema,
            vec![
                Arc::new(ib.finish()),
                Arc::new(nb.finish()),
                Arc::new(sb.finish()),
            ],
        )
        .unwrap()],
        Compression::SNAPPY,
        100,
    );

    let policy = ExternalAccessPolicy::with_local_root(dir.path());
    let scanner = ExternalParquetScanner::new(policy.clone());

    // 1. All files pruned by partition with projection == None: schema STILL preserved!
    let pruned = scanner
        .scan(
            dir.path().to_str().unwrap(),
            &ExternalScanOptions::full().with_predicate(ExternalPredicate::Eq(
                "dt".into(),
                JsonValue::String("2099-01-01".into()),
            )),
        )
        .unwrap();
    assert!(pruned.rows.is_empty());
    assert_eq!(pruned.stats.files_pruned_by_partition, 1);
    assert_eq!(pruned.stats.files_scanned, 0);
    assert_eq!(pruned.stats.bytes_read, 0);
    assert_eq!(pruned.columns, vec!["id", "name", "score", "dt"]);

    // 2. LEFT JOIN with external_projection == None & all external files pruned -> ALL hot rows
    //    preserved with full external columns padded as NULL!
    let exec = FederatedLakeExecutor::new(policy);
    let hot_cols = vec!["id".to_string(), "hot_tag".to_string()];
    let hot_rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("h1".into())],
        vec![JsonValue::Int(2), JsonValue::String("h2".into())],
    ];
    let join_res = exec
        .federated_join_with_hot_rows(
            &hot_cols,
            &hot_rows,
            &FederatedJoinSpec::left_parquet(dir.path().to_str().unwrap(), "id", "id")
                .with_predicate(ExternalPredicate::Eq(
                    "dt".into(),
                    JsonValue::String("2099-01-01".into()),
                )),
        )
        .unwrap();
    assert_eq!(
        join_res.columns,
        vec!["id", "hot_tag", "ext.id", "name", "score", "dt"]
    );
    assert_eq!(join_res.rows.len(), 2);
    for (i, row) in join_res.rows.iter().enumerate() {
        assert_eq!(row.len(), 6);
        assert_eq!(row[0], hot_rows[i][0]);
        assert_eq!(row[1], hot_rows[i][1]);
        assert_eq!(row[2], JsonValue::Null);
        assert_eq!(row[3], JsonValue::Null);
        assert_eq!(row[4], JsonValue::Null);
        assert_eq!(row[5], JsonValue::Null);
    }
}

#[test]
fn test_rt5_p1_2_external_catalog_reencrypt_with_keyring() {
    let dir = TempDirGuard::new("rt5_ext_cat");
    let lake_dir = dir.path().join("lake");
    fs::create_dir_all(&lake_dir).unwrap();

    let kr_v1 = KeyRing::new(1, [0x33u8; 32]);
    let kr_v2 = KeyRing::new(2, [0x44u8; 32]);

    let cat_dir = dir.path().join("cat");
    let cat = ExternalTableCatalog::open(&cat_dir, Some(kr_v1.clone())).unwrap();
    let policy = ExternalAccessPolicy::with_local_root(&lake_dir);

    let mut props_a = BTreeMap::new();
    props_a.insert("owner".into(), "ml-infra".into());
    let e1 = cat
        .register_table(
            "tenant_a",
            "events_pq",
            ExternalTableFormat::Parquet,
            lake_dir.to_str().unwrap(),
            &policy,
            props_a.clone(),
        )
        .unwrap();
    let e2 = cat
        .register_table(
            "tenant_b",
            "evals_ice",
            ExternalTableFormat::Iceberg,
            lake_dir.to_str().unwrap(),
            &policy,
            BTreeMap::new(),
        )
        .unwrap();

    // Rotate KeyRing via `reencrypt_with_keyring`!
    cat.reencrypt_with_keyring(kr_v2.clone()).unwrap();

    // Old KeyRing MUST fail to decrypt rotated TEXT01!
    assert!(
        ExternalTableCatalog::open(&cat_dir, Some(kr_v1)).is_err(),
        "old KeyRing MUST fail after reencrypt_with_keyring!"
    );

    // New KeyRing MUST decrypt cleanly with every entry preserved verbatim (including created_at_ns)!
    let reopened = ExternalTableCatalog::open(&cat_dir, Some(kr_v2)).unwrap();
    let r1 = reopened.get_table("tenant_a", false, "tenant_a", "events_pq").unwrap();
    let r2 = reopened.get_table("tenant_b", false, "tenant_b", "evals_ice").unwrap();
    assert_eq!(r1, e1);
    assert_eq!(r2, e2);
    assert_eq!(r1.properties, props_a);
    assert_eq!(r1.created_at_ns, e1.created_at_ns);
    assert_eq!(r2.created_at_ns, e2.created_at_ns);
}
