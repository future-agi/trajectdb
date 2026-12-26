//! End-to-End Test Suite for TrajectDB v1.11.0:
//! Cross-Region Active-Active Async WAN Replication & Tenant Geo-Residency.
//!
//! Verifies:
//! 1. Strict EU/US sovereign data residency fencing (`GeoResidencyRegistry` / `GeoResidencyPolicy`),
//!    zero-leak outbound WAN filtering (`WanReplicationStream`), tamper-evident BLAKE3 violation
//!    audit chains, `0600` perms, and zero-plaintext KMS TDE on `TGEO01` & `TWNC01` files.
//! 2. Live 2-region active-active bidirectional TCP WAN replication across two real `TrajectDb`
//!    instances (`us-east-1` <-> `eu-west-1`) with concurrent conflicting `(trace_id, span_id)` and
//!    `(table, pk)` updates, deterministic HLC LWW convergence, duplicate batch replay deduplication
//!    (including across checkpoint restart!), simulated network partition & reconnect, compression
//!    ratio > 1.5x, and accurate RPO lag telemetry.
//! 3. Live Post-Quantum Hybrid `X25519MLKEM768` mTLS WAN TCP replication with LZ4 compression and
//!    strict `require_tls` enforcement.
//! 4. Security hardening: `TWAN01` BLAKE3 tamper detection, oversized frame-bomb rejection before
//!    allocation, HMAC downgrade rejection, inbound defense-in-depth residency enforcement, wrong
//!    target-region rejection, bounded backpressure queue cap, and TDE fail-closed on `TGEO01`/`TWNC01`.
//! 5. `FederatedGeoReadRouter`: zero-egress 1-hop local read for pinned EU tenant, cross-region egress
//!    denial, global control-plane `COUNT`/`SUM`/`MIN`/`MAX` + `TopN` dedup merge across authorized
//!    regions only, strict per-region timeout with partial-failure reporting, and strict RBAC/RLS.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::geo_replication::{
    decode_wan_frame, encode_wan_frame, read_wan_frame_from_stream, ConflictKey, FederatedAggOp,
    FederatedAggSpec, FederatedGeoReadRouter, FederatedMergeStrategy, FederatedReadRequest,
    GeoOperation, GeoResidencyPolicy, GeoResidencyRegistry, LwwStamp, RegionId, RegionVectorClock,
    WanAuthConfig, WanBatchAck, WanCheckpointStore, WanCompression, WanFrameMeta, WanFrameType,
    WanRecordOp, WanReplicationMesh, WanReplicationStream, WanStreamConfig, WanWalRecord,
    MAX_WAN_FRAME_BYTES, TGEO_CATALOG_MAGIC, TWAN_FRAME_MAGIC, TWNC_CHECKPOINT_MAGIC,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::QueryResult;
use trajectdb::{DbConfig, DbError, TrajectDb};

fn fresh_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v111_geo_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[allow(clippy::too_many_arguments)]
fn make_tenant_span(
    tenant: &str,
    trace_id: TraceId,
    span_id: SpanId,
    user_id: &str,
    name: &str,
    output_text: &str,
    input_tokens: u64,
    cost_usd: f64,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(tenant.to_string()));
    attrs.insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
    attrs.insert(
        "prompt_template".into(),
        JsonValue::String(
            "You are a production autonomous AI engineering agent verifying cross-region telemetry \
             consistency, zero-leak sovereign data residency, and deterministic LWW conflict convergence."
                .into(),
        ),
    );
    Span {
        trace_id,
        span_id,
        user_id: user_id.to_string(),
        agent_name: "TrajectGeoAgent".to_string(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        provider: "anthropic".to_string(),
        model: "claude-opus-4".to_string(),
        start_ns: 1_750_000_000_000_000_000,
        end_ns: 1_750_000_000_250_000_000,
        status: SpanStatus::Ok,
        input_tokens,
        output_tokens: input_tokens / 2,
        cost_usd,
        output_text: output_text.to_string(),
        attributes: attrs,
        ..Span::default()
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(unix)]
fn assert_file_mode_0600(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).expect("stat file").permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o600,
        "expected strict 0600 permissions on '{}', got 0o{mode:03o}",
        path.display()
    );
}

// ============================================================================
// TEST 1: Strict EU/US Residency Fencing, Zero-Leak WAN Filter, Audit & KMS TDE
// ============================================================================

#[test]
fn test_strict_eu_us_residency_fencing_and_kms_tde_persistence() {
    let base = fresh_temp_dir("residency_fence");
    let catalog_path = base.join("geo_catalog.tgeo");
    let ckpt_path = base.join("eu_checkpoints.twnc");
    let db_dir = base.join("eu_db");

    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    let ap = RegionId::new("ap-south-1").unwrap();
    let kms_key = KeyRing::new(1, [0xA5u8; 32]);

    // 1. Create KMS-encrypted TGEO01 catalog and pin eu-bank / us-lab / global-saas.
    let reg = Arc::new(
        GeoResidencyRegistry::open(&catalog_path, Some(kms_key.clone()))
            .expect("open KMS TGEO01 registry"),
    );
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()])
            .unwrap()
            .with_compliance_tags(vec!["GDPR".into(), "EU-AI-ACT".into()]),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("us-lab", us.clone(), vec![us.clone()])
            .unwrap()
            .with_compliance_tags(vec!["HIPAA".into()]),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    // 2. Verify fail-closed cross-region write & replication rejections.
    assert!(reg.authorize_write("eu-bank", &eu).is_ok());
    let err_eu_write_us = reg.authorize_write("eu-bank", &us).unwrap_err();
    assert!(
        matches!(err_eu_write_us, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation:")),
        "expected geo_residency_violation PermissionDenied, got {err_eu_write_us:?}"
    );

    assert!(reg.authorize_write("us-lab", &us).is_ok());
    let err_us_write_eu = reg.authorize_write("us-lab", &eu).unwrap_err();
    assert!(
        matches!(err_us_write_eu, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation:")),
        "expected geo_residency_violation PermissionDenied, got {err_us_write_eu:?}"
    );

    // Unregistered tenant must fail closed!
    let err_unreg = reg.authorize_write("mystery-tenant", &eu).unwrap_err();
    assert!(
        matches!(err_unreg, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation:"))
    );

    // Replication fences: eu-bank eu->us DENIED; global-saas eu->us ALLOWED; global-saas eu->ap DENIED.
    let err_rep_eu = reg.authorize_replicate("eu-bank", &eu, &us).unwrap_err();
    assert!(
        matches!(err_rep_eu, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation:"))
    );
    assert!(reg.authorize_replicate("global-saas", &eu, &us).is_ok());
    assert!(reg.authorize_replicate("global-saas", &eu, &ap).is_err());

    // 3. Spin up real EU TrajectDb + WanReplicationStream with KMS-encrypted TWNC01 checkpoints.
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open eu db"));
    let stream_cfg = WanStreamConfig::new(eu.clone())
        .with_compression(WanCompression::Zstd)
        .with_checkpoint(&ckpt_path, Some(kms_key.clone()));
    let eu_stream = WanReplicationStream::new(Arc::clone(&eu_db), Arc::clone(&reg), stream_cfg)
        .expect("create eu wan stream");
    eu_stream.register_peer(us.clone()).unwrap();

    // Cross-region direct write of "us-lab" into EU stream MUST fail closed and write 0 rows!
    let illegal_us_span = make_tenant_span(
        "us-lab",
        TraceId::new_random(),
        SpanId::new_random(),
        "dr_smith",
        "hipaa_diag",
        "CONFIDENTIAL-US-PATIENT-RECORD",
        120,
        0.02,
    );
    let write_err = eu_stream
        .local_write_span(illegal_us_span, None)
        .unwrap_err();
    assert!(write_err.to_string().contains("geo_residency_violation:"));
    assert_eq!(
        eu_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'us-lab'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0)
    );

    // Write 4 sovereign "eu-bank" spans + 3 active-active "global-saas" spans into EU.
    let eu_secret_marker = "EU-IBAN-DE89370400440532013000-SOFIA-PRIVATE";
    for i in 0..4 {
        let sp = make_tenant_span(
            "eu-bank",
            TraceId::new_random(),
            SpanId::new_random(),
            "eu_officer",
            &format!("eu_kyc_{i}"),
            &format!("{eu_secret_marker}-{i}"),
            200,
            0.05,
        );
        eu_stream.local_write_span(sp, None).unwrap();
    }
    let mut expected_global_ids = Vec::new();
    for i in 0..3 {
        let sid = SpanId::new_random();
        expected_global_ids.push(sid);
        let sp = make_tenant_span(
            "global-saas",
            TraceId::new_random(),
            sid,
            "saas_user",
            &format!("global_req_{i}"),
            &format!("global-saas-ok-{i}"),
            300,
            0.03,
        );
        eu_stream.local_write_span(sp, None).unwrap();
    }

    // 4. Outbound residency filtering for peer `us-east-1`: MUST ship 0 "eu-bank" spans and all 3 "global-saas" spans!
    let enqueued = eu_stream.enqueue_batches_for_peer(&us, true).unwrap();
    assert_eq!(enqueued, 1);
    let batch = eu_stream
        .peek_pending_batch(&us)
        .unwrap()
        .expect("queued batch for us-east-1");
    assert_eq!(
        batch.record_count, 3,
        "only the 3 global-saas spans may enter the US-bound batch"
    );

    // Inspect raw wire frame AND decompressed payload: ZERO EU bank markers!
    assert!(!contains_subslice(&batch.wire_frame, b"eu-bank"));
    assert!(!contains_subslice(
        &batch.wire_frame,
        eu_secret_marker.as_bytes()
    ));
    let (_hdr, decompressed) = decode_wan_frame(&batch.wire_frame, None, false).unwrap();
    assert!(!contains_subslice(&decompressed, b"eu-bank"));
    assert!(!contains_subslice(&decompressed, eu_secret_marker.as_bytes()));
    assert!(contains_subslice(&decompressed, b"global-saas"));

    let lag = eu_stream.lag_report(&us).unwrap().unwrap();
    assert_eq!(lag.records_filtered_residency, 4);
    assert!(lag.violations_blocked >= 4);

    // 5. Verify tamper-evident BLAKE3 violation audit chain and restart persistence!
    let verified_count = reg
        .verify_violation_audit_chain()
        .expect("audit chain intact");
    assert!(
        verified_count >= 9,
        "expected >=9 recorded violations (5 explicit + 1 illegal write + 4 filtered), got {verified_count}"
    );
    let events = reg.violation_events().unwrap();
    assert!(events.iter().any(|e| {
        e.tenant_id == "eu-bank"
            && e.operation == GeoOperation::Write
            && e.target_region == us
    }));
    assert!(events.iter().any(|e| {
        e.tenant_id == "eu-bank"
            && e.operation == GeoOperation::Replicate
            && e.source_region.as_ref() == Some(&eu)
            && e.target_region == us
    }));

    // Reopen TGEO01 with same KeyRing -> all policies + audit events survive intact!
    let reopened = GeoResidencyRegistry::open(&catalog_path, Some(kms_key.clone()))
        .expect("reopen encrypted TGEO01");
    assert_eq!(reopened.list_policies().unwrap().len(), 3);
    assert_eq!(
        reopened.verify_violation_audit_chain().unwrap(),
        verified_count
    );

    // 6. Verify 0600 permissions and ZERO plaintext leakage on BOTH TGEO01 and TWNC01 on disk!
    #[cfg(unix)]
    {
        assert_file_mode_0600(&catalog_path);
        assert_file_mode_0600(&ckpt_path);
    }
    let tgeo_raw = fs::read(&catalog_path).expect("read TGEO01");
    assert_eq!(&tgeo_raw[..6], TGEO_CATALOG_MAGIC);
    for secret in [
        b"eu-bank".as_slice(),
        b"us-lab".as_slice(),
        b"global-saas".as_slice(),
        b"eu-west-1".as_slice(),
        b"us-east-1".as_slice(),
        b"strict_pinned".as_slice(),
        b"GDPR".as_slice(),
    ] {
        assert!(
            !contains_subslice(&tgeo_raw, secret),
            "TGEO01 leaked plaintext {:?}",
            String::from_utf8_lossy(secret)
        );
    }

    // Trigger a checkpoint save with peer info and inspect TWNC01 bytes on disk.
    let mut cp_store =
        WanCheckpointStore::open(&ckpt_path, Some(kms_key)).expect("reopen encrypted TWNC01");
    let mut vc = RegionVectorClock::new();
    vc.observe(&us, 42);
    cp_store.record_applied(&us, 1, 42, 3, &vc).unwrap();
    let twnc_raw = fs::read(&ckpt_path).expect("read TWNC01");
    assert_eq!(&twnc_raw[..6], TWNC_CHECKPOINT_MAGIC);
    for secret in [b"us-east-1".as_slice(), b"high_water_seq".as_slice()] {
        assert!(
            !contains_subslice(&twnc_raw, secret),
            "TWNC01 leaked plaintext {:?}",
            String::from_utf8_lossy(secret)
        );
    }

    let _ = fs::remove_dir_all(&base);
}

// ============================================================================
// TEST 2: Live 2-Region Active-Active TCP WAN Replication & 100% Convergence
// ============================================================================

#[test]
fn test_live_two_region_active_active_tcp_wan_replication_and_convergence() {
    let base = fresh_temp_dir("active_active_tcp");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    let kms_key = KeyRing::new(1, [0x77u8; 32]);
    let hmac_secret = [0x99u8; 32];

    let make_registry = |fname: &str| {
        let r = Arc::new(
            GeoResidencyRegistry::open(base.join(fname), Some(kms_key.clone())).unwrap(),
        );
        r.upsert_policy(
            GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
        r.upsert_policy(
            GeoResidencyPolicy::strict_pinned("us-lab", us.clone(), vec![us.clone()]).unwrap(),
        )
        .unwrap();
        r.upsert_policy(
            GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
        r
    };
    let us_reg = make_registry("us_catalog.tgeo");
    let eu_reg = make_registry("eu_catalog.tgeo");

    // Spin up TWO real TrajectDb instances!
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("db_us"))).unwrap());
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("db_eu"))).unwrap());

    let auth_cfg = WanAuthConfig {
        hmac_secret: Some(hmac_secret),
        require_hmac: true,
        tls_server: None,
        tls_client: None,
        tls_server_name: None,
        io_timeout: Duration::from_secs(5),
        verify_peer_region_identity: false,
        allowed_peer_identities: std::collections::BTreeMap::new(),
    };

    let eu_ckpt_path = base.join("eu_ckpt.twnc");
    let us_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&us_db),
        Arc::clone(&us_reg),
        WanStreamConfig::new(us.clone())
            .with_compression(WanCompression::Zstd)
            .with_checkpoint(base.join("us_ckpt.twnc"), Some(kms_key.clone()))
            .with_hmac_secret(hmac_secret, true),
        auth_cfg.clone(),
    )
    .expect("start us-east-1 WAN mesh");

    let eu_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&eu_db),
        Arc::clone(&eu_reg),
        WanStreamConfig::new(eu.clone())
            .with_compression(WanCompression::Zstd)
            .with_checkpoint(&eu_ckpt_path, Some(kms_key.clone()))
            .with_hmac_secret(hmac_secret, true),
        auth_cfg.clone(),
    )
    .expect("start eu-west-1 WAN mesh");

    let us_addr = us_mesh.local_addr().unwrap().to_string();
    let eu_addr = eu_mesh.local_addr().unwrap().to_string();
    us_mesh
        .add_peer(eu.clone(), &eu_addr, auth_cfg.clone())
        .unwrap();
    eu_mesh
        .add_peer(us.clone(), &us_addr, auth_cfg.clone())
        .unwrap();

    // 1. Ingest sovereign + active-active spans on BOTH regions simultaneously.
    for i in 0..5 {
        us_mesh
            .write_span(make_tenant_span(
                "us-lab",
                TraceId::new_random(),
                SpanId::new_random(),
                "us_researcher",
                &format!("us_sovereign_{i}"),
                "US-ONLY-SOVEREIGN-DATA",
                100,
                0.01,
            ))
            .unwrap();
        eu_mesh
            .write_span(make_tenant_span(
                "eu-bank",
                TraceId::new_random(),
                SpanId::new_random(),
                "eu_banker",
                &format!("eu_sovereign_{i}"),
                "EU-ONLY-SOVEREIGN-DATA",
                100,
                0.01,
            ))
            .unwrap();
    }

    // 25 telemetry spans on each side for global-saas (ensures realistic batch payload for >1.5x compression!).
    for i in 0..25 {
        us_mesh
            .write_span(make_tenant_span(
                "global-saas",
                TraceId::new_random(),
                SpanId::new_random(),
                "global_u",
                &format!("us_span_{i}"),
                &format!("US trajectory step {i} completed with deterministic telemetry payload"),
                250 + i,
                0.02,
            ))
            .unwrap();
        eu_mesh
            .write_span(make_tenant_span(
                "global-saas",
                TraceId::new_random(),
                SpanId::new_random(),
                "global_u",
                &format!("eu_span_{i}"),
                &format!("EU trajectory step {i} completed with deterministic telemetry payload"),
                350 + i,
                0.03,
            ))
            .unwrap();
    }

    // 2. Concurrent CONFLICTING writes to the SAME `(trace_id, span_id)` on BOTH regions!
    // Conflict A: Exact same HLC timestamp -> `"us-east-1" > "eu-west-1"` deterministically wins!
    let tie_tid = TraceId::new_random();
    let tie_sid = SpanId::new_random();
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let tie_ts = now_ns.saturating_sub(30_000_000_000);
    eu_mesh
        .write_span_at_hlc(
            make_tenant_span(
                "global-saas",
                tie_tid,
                tie_sid,
                "conflict_user",
                "conflict_tie",
                "EU_LOSER_AT_TIE",
                111,
                0.11,
            ),
            tie_ts,
        )
        .unwrap();
    us_mesh
        .write_span_at_hlc(
            make_tenant_span(
                "global-saas",
                tie_tid,
                tie_sid,
                "conflict_user",
                "conflict_tie",
                "US_WINNER_AT_TIE",
                999,
                0.99,
            ),
            tie_ts,
        )
        .unwrap();

    // Conflict B: Strictly newer HLC on EU -> EU deterministically wins on BOTH regions!
    let newer_tid = TraceId::new_random();
    let newer_sid = SpanId::new_random();
    us_mesh
        .write_span_at_hlc(
            make_tenant_span(
                "global-saas",
                newer_tid,
                newer_sid,
                "conflict_user",
                "conflict_hlc",
                "US_STALE_OLDER",
                200,
                0.20,
            ),
            tie_ts + 1_000_000_000,
        )
        .unwrap();
    eu_mesh
        .write_span_at_hlc(
            make_tenant_span(
                "global-saas",
                newer_tid,
                newer_sid,
                "conflict_user",
                "conflict_hlc",
                "EU_NEWER_WINNER",
                777,
                0.77,
            ),
            tie_ts + 5_000_000_000,
        )
        .unwrap();

    // Conflict C: Concurrent `(table, pk)` row updates at exact HLC tie -> `"us-east-1"` wins!
    let mut eu_row = BTreeMap::new();
    eu_row.insert("plan".into(), JsonValue::String("starter-eu".into()));
    let mut us_row = BTreeMap::new();
    us_row.insert("plan".into(), JsonValue::String("enterprise-us".into()));
    eu_mesh
        .write_table_row_at_hlc("global-saas", "billing_accounts", "acct-42", eu_row, tie_ts)
        .unwrap();
    us_mesh
        .write_table_row_at_hlc("global-saas", "billing_accounts", "acct-42", us_row, tie_ts)
        .unwrap();

    // Capture the first outbound US->EU frame BEFORE syncing so we can explicitly replay it later!
    us_mesh.stream().enqueue_batches_for_peer(&eu, false).unwrap();
    let captured_us_batch = us_mesh
        .stream()
        .peek_pending_batch(&eu)
        .unwrap()
        .expect("pending US->EU batch");

    // 3. Run live bidirectional TCP WAN replication!
    let us_to_eu = us_mesh.sync_peer(&eu).expect("sync US -> EU");
    let eu_to_us = eu_mesh.sync_peer(&us).expect("sync EU -> US");
    assert!(us_to_eu.batches_sent >= 1);
    assert!(eu_to_us.batches_sent >= 1);

    // 4. Duplicate batch replay over real TCP -> deduplicated cleanly via durable TWNC01 checkpoint!
    let dup_ack = us_mesh
        .send_raw_frame_to_peer(&eu, &captured_us_batch.wire_frame)
        .expect("replay duplicate frame");
    assert!(dup_ack.accepted);
    assert!(dup_ack.duplicate, "replayed batch MUST be flagged duplicate");
    assert_eq!(dup_ack.applied_records, 0);
    let eu_cp_for_us = eu_mesh.stream().peer_checkpoint(&us).unwrap().unwrap();
    assert_eq!(eu_cp_for_us.duplicate_batches_skipped, 1);
    assert_eq!(eu_cp_for_us.high_water_seq, captured_us_batch.batch_seq);

    // 5. Simulate WAN network partition -> concurrent writes during partition -> heal & converge!
    us_mesh.set_peer_partitioned(&eu, true).unwrap();
    eu_mesh.set_peer_partitioned(&us, true).unwrap();

    let part_tid = TraceId::new_random();
    let part_sid = SpanId::new_random();
    us_mesh
        .write_span_at_hlc(
            make_tenant_span(
                "global-saas",
                part_tid,
                part_sid,
                "part_user",
                "post_partition",
                "US_DURING_PARTITION_OLDER",
                400,
                0.40,
            ),
            tie_ts + 10_000_000_000,
        )
        .unwrap();
    eu_mesh
        .write_span_at_hlc(
            make_tenant_span(
                "global-saas",
                part_tid,
                part_sid,
                "part_user",
                "post_partition",
                "EU_DURING_PARTITION_NEWER",
                888,
                0.88,
            ),
            tie_ts + 20_000_000_000,
        )
        .unwrap();

    // Sync attempts during partition fail gracefully and keep batches queued!
    assert!(us_mesh.sync_peer(&eu).is_err());
    assert!(eu_mesh.sync_peer(&us).is_err());
    let us_lag_part = us_mesh.lag_report_for(&eu).unwrap().unwrap();
    assert_eq!(us_lag_part.pending_batches, 1);
    assert!(us_lag_part.last_error.is_some());

    // Heal partition and re-sync bidirectionally!
    us_mesh.set_peer_partitioned(&eu, false).unwrap();
    eu_mesh.set_peer_partitioned(&us, false).unwrap();
    us_mesh.sync_peer(&eu).expect("post-partition sync US -> EU");
    eu_mesh.sync_peer(&us).expect("post-partition sync EU -> US");

    // 6. Assert 100% EXACT CONVERGENCE on BOTH real TrajectDb instances!
    let q_all_global =
        "SELECT span_id, output_text, input_tokens FROM spans WHERE project_id = 'global-saas' ORDER BY span_id";
    let us_rows = us_db.query(q_all_global).unwrap().rows;
    let eu_rows = eu_db.query(q_all_global).unwrap().rows;
    assert_eq!(
        us_rows.len(),
        53,
        "expected 25 US + 25 EU + 3 converged conflict spans = 53"
    );
    assert_eq!(
        us_rows, eu_rows,
        "BOTH regions MUST converge to the 100% identical winning state for all global-saas spans!"
    );

    // Explicitly verify each individual conflict winner on BOTH regions!
    let check_span_winner = |db: &TrajectDb, sid: SpanId, expected_output: &str| {
        let q = format!(
            "SELECT output_text FROM spans WHERE span_id = '{}'",
            sid.to_hex()
        );
        let res = db.query(&q).unwrap();
        assert_eq!(res.rows.len(), 1, "expected exactly 1 LWW winner for {sid:?}");
        assert_eq!(res.rows[0][0].as_str(), Some(expected_output));
    };
    check_span_winner(&us_db, tie_sid, "US_WINNER_AT_TIE");
    check_span_winner(&eu_db, tie_sid, "US_WINNER_AT_TIE");
    check_span_winner(&us_db, newer_sid, "EU_NEWER_WINNER");
    check_span_winner(&eu_db, newer_sid, "EU_NEWER_WINNER");
    check_span_winner(&us_db, part_sid, "EU_DURING_PARTITION_NEWER");
    check_span_winner(&eu_db, part_sid, "EU_DURING_PARTITION_NEWER");

    // Verify `(table, pk)` row converged identically to `"enterprise-us"` on BOTH regions!
    let us_acct = us_mesh
        .stream()
        .get_table_row("global-saas", "billing_accounts", "acct-42")
        .unwrap()
        .unwrap();
    let eu_acct = eu_mesh
        .stream()
        .get_table_row("global-saas", "billing_accounts", "acct-42")
        .unwrap()
        .unwrap();
    assert_eq!(us_acct, eu_acct);
    assert_eq!(
        us_acct.get("plan").and_then(|v| v.as_str()),
        Some("enterprise-us")
    );
    assert_eq!(
        us_mesh
            .stream()
            .winning_stamp(&ConflictKey::Span {
                tenant_id: "global-saas".into(),
                trace_id: tie_tid,
                span_id: tie_sid,
            })
            .unwrap()
            .unwrap()
            .region_id,
        us
    );

    // 7. Assert ZERO cross-region residency leaks!
    assert_eq!(
        us_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'eu-bank'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "US DB MUST hold 0 eu-bank spans!"
    );
    assert_eq!(
        eu_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'us-lab'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "EU DB MUST hold 0 us-lab spans!"
    );
    assert_eq!(
        us_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'us-lab'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(5)
    );
    assert_eq!(
        eu_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'eu-bank'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(5)
    );

    // 8. Assert real compression ratio > 1.5x, accurate RPO lag telemetry, and converged vector clocks!
    let us_lag = us_mesh.lag_report_for(&eu).unwrap().unwrap();
    let eu_lag = eu_mesh.lag_report_for(&us).unwrap().unwrap();
    assert!(
        us_lag.compression_ratio > 1.5,
        "expected US->EU compression_ratio > 1.5x, got {:.2}x",
        us_lag.compression_ratio
    );
    assert!(
        eu_lag.compression_ratio > 1.5,
        "expected EU->US compression_ratio > 1.5x, got {:.2}x",
        eu_lag.compression_ratio
    );
    assert_eq!(us_lag.pending_batches, 0);
    assert_eq!(eu_lag.pending_batches, 0);
    assert_eq!(us_lag.lag_ms, 0);
    assert_eq!(eu_lag.lag_ms, 0);
    assert!(us_lag.last_ack_ns > 0);
    assert!(eu_lag.last_ack_ns > 0);
    assert_eq!(us_lag.records_filtered_residency, 5);
    assert_eq!(eu_lag.records_filtered_residency, 5);

    let us_vc = us_mesh.stream().vector_clock().unwrap();
    let eu_vc = eu_mesh.stream().vector_clock().unwrap();
    assert!(us_vc.get(&us) > 0 && us_vc.get(&eu) > 0);
    assert!(eu_vc.get(&us) > 0 && eu_vc.get(&eu) > 0);

    // 9. Verify durable TWNC01 checkpoint deduplication survives a restart of EU stream!
    eu_mesh.shutdown();
    let restarted_eu_stream = WanReplicationStream::new(
        Arc::clone(&eu_db),
        Arc::clone(&eu_reg),
        WanStreamConfig::new(eu.clone())
            .with_checkpoint(&eu_ckpt_path, Some(kms_key))
            .with_hmac_secret(hmac_secret, true),
    )
    .expect("restart EU stream from encrypted TWNC01");
    let post_restart_dup = restarted_eu_stream
        .apply_incoming_frame(&captured_us_batch.wire_frame, false)
        .expect("replayed batch after restart must deduplicate cleanly");
    assert!(post_restart_dup.duplicate);
    assert_eq!(post_restart_dup.applied_records, 0);

    us_mesh.shutdown();
    let _ = fs::remove_dir_all(&base);
}

// ============================================================================
// TEST 3: Live Post-Quantum X25519MLKEM768 mTLS WAN Replication + LZ4 Codec
// ============================================================================

#[test]
fn test_pq_mtls_wan_tcp_replication_and_lz4_codec() {
    let base = fresh_temp_dir("pq_mtls_wan");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    // Generate real ephemeral mTLS PKI via rcgen.
    let mut ca_params = rcgen::CertificateParams::new(vec!["trajectdb-wan-ca".into()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let srv_params =
        rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let cli_params = rcgen::CertificateParams::new(vec!["wan-peer-us".into()]).unwrap();
    let cli_key = rcgen::KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let ca_pem = ca_cert.pem().into_bytes();
    let srv_cert_pem = srv_cert.pem().into_bytes();
    let srv_key_pem = srv_key.serialize_pem().into_bytes();
    let cli_cert_pem = cli_cert.pem().into_bytes();
    let cli_key_pem = cli_key.serialize_pem().into_bytes();

    let tls_srv = TlsServerConfig::from_pem_bytes(&srv_cert_pem, &srv_key_pem, Some(&ca_pem))
        .expect("build mTLS server config");
    let tls_cli = TlsClientConfig::from_mtls_pem_bytes(&ca_pem, &cli_cert_pem, &cli_key_pem)
        .expect("build mTLS client config");

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("pq-fintech", us.clone(), vec![eu.clone()])
            .unwrap()
            .with_require_tls(true),
    )
    .unwrap();

    // Verify plaintext replication for require_tls tenant is blocked fail-closed!
    assert!(
        reg.authorize_replicate_with_transport("pq-fintech", &us, &eu, false)
            .is_err()
    );
    assert!(
        reg.authorize_replicate_with_transport("pq-fintech", &us, &eu, true)
            .is_ok()
    );

    let us_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("us_db"))).unwrap());
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("eu_db"))).unwrap());

    let srv_auth = WanAuthConfig {
        hmac_secret: None,
        require_hmac: false,
        tls_server: Some(tls_srv),
        tls_client: None,
        tls_server_name: None,
        io_timeout: Duration::from_secs(5),
        verify_peer_region_identity: false,
        allowed_peer_identities: std::collections::BTreeMap::new(),
    };
    let cli_auth = WanAuthConfig {
        hmac_secret: None,
        require_hmac: false,
        tls_server: None,
        tls_client: Some(tls_cli),
        tls_server_name: Some("localhost".into()),
        io_timeout: Duration::from_secs(5),
        verify_peer_region_identity: false,
        allowed_peer_identities: std::collections::BTreeMap::new(),
    };

    let eu_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&eu_db),
        Arc::clone(&reg),
        WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
        srv_auth.clone(),
    )
    .unwrap();
    let us_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&us_db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
        srv_auth,
    )
    .unwrap();

    us_mesh
        .add_peer(
            eu.clone(),
            eu_mesh.local_addr().unwrap().to_string(),
            cli_auth,
        )
        .unwrap();

    for i in 0..10 {
        us_mesh
            .write_span(make_tenant_span(
                "pq-fintech",
                TraceId::new_random(),
                SpanId::new_random(),
                "pq_user",
                &format!("pq_span_{i}"),
                "post-quantum-mTLS-replicated-telemetry-payload-repeated-repeated",
                512,
                0.04,
            ))
            .unwrap();
    }

    let rep = us_mesh.sync_peer(&eu).expect("PQ mTLS WAN sync");
    assert!(
        rep.used_post_quantum_tls,
        "client MUST negotiate PQ hybrid X25519MLKEM768"
    );
    assert!(
        eu_mesh.last_server_negotiated_pq_kx(),
        "server MUST negotiate PQ hybrid X25519MLKEM768"
    );
    assert_eq!(rep.records_applied_remote, 10);

    let lag = us_mesh.lag_report_for(&eu).unwrap().unwrap();
    assert!(
        lag.compression_ratio > 1.5,
        "LZ4 compression ratio should exceed 1.5x, got {:.2}x",
        lag.compression_ratio
    );
    assert_eq!(
        eu_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'pq-fintech'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(10)
    );

    us_mesh.shutdown();
    eu_mesh.shutdown();
    let _ = fs::remove_dir_all(&base);
}

// ============================================================================
// TEST 4: Tamper / Frame-Bomb / HMAC Downgrade / Inbound Fence / TDE Fail-Closed
// ============================================================================

#[test]
fn test_security_tamper_frame_bomb_downgrade_and_tde_fail_closed() {
    let base = fresh_temp_dir("security_hardening");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    let hmac_key = [0x33u8; 32];
    let wrong_hmac_key = [0x44u8; 32];

    // 1. Flip byte in TWAN01 payload AND header -> BLAKE3 mismatch rejected!
    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: eu.clone(),
        target_region: us.clone(),
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 5,
        timestamp_ns: 1_750_000_000_000_000_000,
    };
    let payload = br#"{"records":[]}"#;
    let (wire, _, _) =
        encode_wan_frame(&meta, payload, WanCompression::Zstd, Some(&hmac_key)).unwrap();

    let mut tampered_payload = wire.clone();
    let last = tampered_payload.len() - 1;
    tampered_payload[last] ^= 0x80;
    let err_p = decode_wan_frame(&tampered_payload, Some(&hmac_key), true).unwrap_err();
    assert!(
        err_p.to_string().contains("BLAKE3"),
        "expected BLAKE3 mismatch on payload tamper, got: {err_p}"
    );

    let mut tampered_hdr = wire.clone();
    tampered_hdr[12] ^= 0x01; // flip compression byte in header
    let err_h = decode_wan_frame(&tampered_hdr, Some(&hmac_key), true).unwrap_err();
    assert!(
        err_h.to_string().contains("BLAKE3") || matches!(err_h, DbError::Corruption(_)),
        "expected corruption on header tamper, got: {err_h}"
    );

    // 2. HMAC downgrade & wrong HMAC secret -> rejected fail-closed!
    let (unauth_wire, _, _) = encode_wan_frame(&meta, payload, WanCompression::Lz4, None).unwrap();
    let err_downgrade = decode_wan_frame(&unauth_wire, Some(&hmac_key), true).unwrap_err();
    assert!(matches!(err_downgrade, DbError::PermissionDenied(_)));
    let err_wrong_key = decode_wan_frame(&wire, Some(&wrong_hmac_key), true).unwrap_err();
    assert!(matches!(err_wrong_key, DbError::PermissionDenied(_)));

    // 3. Oversized frame-bomb header (> 16 MiB) -> rejected BEFORE allocating!
    let mut bomb_header = Vec::new();
    bomb_header.extend_from_slice(TWAN_FRAME_MAGIC);
    bomb_header
        .extend_from_slice(&((MAX_WAN_FRAME_BYTES as u32) + 64 * 1024 * 1024).to_le_bytes());
    let mut cursor = Cursor::new(bomb_header.clone());
    let err_bomb = read_wan_frame_from_stream(&mut cursor, None, false).unwrap_err();
    assert!(
        matches!(err_bomb, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge before allocation, got: {err_bomb:?}"
    );

    // Also test oversized frame-bomb against a LIVE WanTcpServer!
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("us_sec_db"))).unwrap());
    let us_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&us_db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()).with_max_pending_batches(2),
        WanAuthConfig::default(),
    )
    .unwrap();
    {
        let mut sock = TcpStream::connect(us_mesh.local_addr().unwrap()).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        sock.write_all(&bomb_header).unwrap();
        sock.flush().unwrap();
        let (_hdr, ack_bytes) = read_wan_frame_from_stream(&mut sock, None, false)
            .expect("server must return NACK for frame bomb");
        let ack = WanBatchAck::from_json(
            &trajectdb::codec::json::parse(std::str::from_utf8(&ack_bytes).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(!ack.accepted);
        assert!(ack.error.unwrap_or_default().contains("Payload too large"));
    }

    // 4. Inbound defense-in-depth residency malformed input: rogue peer ships "eu-bank" directly into US!
    let rogue_span = make_tenant_span(
        "eu-bank",
        TraceId::new_random(),
        SpanId::new_random(),
        "rogue",
        "exfil_attempt",
        "STOLEN-EU-BANK-DATA",
        100,
        0.01,
    );
    let rogue_rec = WanWalRecord {
        lsn: 1,
        tenant_id: "eu-bank".into(),
        stamp: LwwStamp {
            hlc_ts_ns: 1_900_000_000_000_000_000,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(rogue_span),
        },
    };
    let mut batch_obj = BTreeMap::new();
    batch_obj.insert("records".into(), JsonValue::Array(vec![rogue_rec.to_json()]));
    let rogue_raw = JsonValue::Object(batch_obj)
        .to_canonical_string()
        .into_bytes();
    let (rogue_wire, _, _) =
        encode_wan_frame(&meta, &rogue_raw, WanCompression::Zstd, None).unwrap();
    let ack = us_mesh
        .stream()
        .apply_incoming_frame(&rogue_wire, true)
        .expect("receiver processes frame and blocks unauthorized record");
    assert_eq!(ack.applied_records, 0);
    assert_eq!(ack.violations_blocked, 1);
    assert_eq!(
        us_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'eu-bank'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "inbound residency fence MUST prevent rogue EU row from entering US DB!"
    );

    // Wrong target_region replay -> rejected fail-closed!
    let wrong_target_meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: us.clone(),
        target_region: eu.clone(),
        batch_seq: 99,
        min_lsn: 1,
        max_lsn: 1,
        timestamp_ns: 1_900_000_000_000_000_000,
    };
    let (wrong_target_wire, _, _) =
        encode_wan_frame(&wrong_target_meta, payload, WanCompression::None, None).unwrap();
    let err_wt = us_mesh
        .stream()
        .apply_incoming_frame(&wrong_target_wire, true)
        .unwrap_err();
    assert!(matches!(err_wt, DbError::PermissionDenied(_)));

    // 5. Bounded backpressure queue cap (`max_pending_batches = 2`)!
    us_mesh.stream().register_peer(eu.clone()).unwrap();
    for i in 0..3 {
        us_mesh
            .write_span(make_tenant_span(
                "global-saas",
                TraceId::new_random(),
                SpanId::new_random(),
                "bp",
                &format!("bp_{i}"),
                "backpressure",
                10,
                0.001,
            ))
            .unwrap();
        let res = us_mesh.stream().enqueue_batches_for_peer(&eu, true);
        if i < 2 {
            assert!(res.is_ok());
        } else {
            assert!(
                matches!(res, Err(DbError::ResourceExhausted(_))),
                "3rd batch must trigger bounded backpressure ResourceExhausted, got: {res:?}"
            );
        }
    }

    // 6. TGEO01 & TWNC01 TDE fail-closed & corruption tests!
    let kr1 = KeyRing::new(1, [0x11u8; 32]);
    let kr2 = KeyRing::new(1, [0x22u8; 32]);
    let tgeo_path = base.join("sealed.tgeo");
    let enc_reg = GeoResidencyRegistry::open(&tgeo_path, Some(kr1.clone())).unwrap();
    enc_reg
        .upsert_policy(
            GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();

    // Open KMS-encrypted TGEO01 WITHOUT KeyRing -> FAIL CLOSED!
    assert!(matches!(
        GeoResidencyRegistry::open(&tgeo_path, None),
        Err(DbError::PermissionDenied(_))
    ));
    // Open KMS-encrypted TGEO01 with WRONG KeyRing -> FAIL CLOSED!
    assert!(GeoResidencyRegistry::open(&tgeo_path, Some(kr2)).is_err());

    // Corrupt 1 byte in TGEO01 -> CRC32C mismatch FAILS CLOSED!
    let mut corrupt_tgeo = fs::read(&tgeo_path).unwrap();
    let idx = corrupt_tgeo.len() - 1;
    corrupt_tgeo[idx] ^= 0xFF;
    let corrupt_path = base.join("corrupt.tgeo");
    fs::write(&corrupt_path, &corrupt_tgeo).unwrap();
    assert!(matches!(
        GeoResidencyRegistry::open(&corrupt_path, Some(kr1.clone())),
        Err(DbError::Corruption(_))
    ));
    assert!(matches!(
        GeoResidencyRegistry::open(&corrupt_path, None),
        Err(DbError::Corruption(_))
    ));

    // Plaintext downgrade malformed input: plaintext TGEO01 opened by TDE-configured node -> FAILS CLOSED!
    let plain_path = base.join("plain.tgeo");
    let plain_reg = GeoResidencyRegistry::open(&plain_path, None).unwrap();
    plain_reg
        .upsert_policy(
            GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu]).unwrap(),
        )
        .unwrap();
    assert!(matches!(
        GeoResidencyRegistry::open(&plain_path, Some(kr1.clone())),
        Err(DbError::PermissionDenied(_))
    ));

    // Encrypted TWNC01 opened WITHOUT KeyRing -> FAILS CLOSED!
    let twnc_path = base.join("sealed.twnc");
    let _cp = WanCheckpointStore::open(&twnc_path, Some(kr1)).unwrap();
    assert!(matches!(
        WanCheckpointStore::open(&twnc_path, None),
        Err(DbError::PermissionDenied(_))
    ));

    us_mesh.shutdown();
    let _ = fs::remove_dir_all(&base);
}

// ============================================================================
// TEST 5: Federated Global Read Router, 1-Hop Pinned EU, Timeout & Strict RLS
// ============================================================================

#[test]
fn test_federated_geo_read_router_local_pinned_global_merge_timeout_and_rls() {
    let base = fresh_temp_dir("federated_router");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();
    let ap = RegionId::new("ap-south-1").unwrap();

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("tri-region", us.clone(), vec![eu.clone(), ap.clone()])
            .unwrap(),
    )
    .unwrap();

    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("eu_db"))).unwrap());
    let us_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("us_db"))).unwrap());
    let ap_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("ap_db"))).unwrap());

    // Configure real RBAC roles & RLS policies on every regional TrajectDb!
    for db in [&eu_db, &us_db, &ap_db] {
        db.query("CREATE ROLE role_eu_bank API_KEY 'eu_secret'")
            .unwrap();
        db.query("GRANT SELECT ON spans TO role_eu_bank").unwrap();
        db.query("CREATE POLICY p_eu_bank ON spans FOR role_eu_bank USING (project_id = 'eu-bank')")
            .unwrap();

        db.query("CREATE ROLE role_global_saas API_KEY 'global_secret'")
            .unwrap();
        db.query("GRANT SELECT ON spans TO role_global_saas")
            .unwrap();
        db.query(
            "CREATE POLICY p_global_saas ON spans FOR role_global_saas USING (project_id = 'global-saas')",
        )
        .unwrap();

        db.query("CREATE ROLE role_tri_region API_KEY 'tri_secret'")
            .unwrap();
        db.query("GRANT SELECT ON spans TO role_tri_region")
            .unwrap();
        db.query(
            "CREATE POLICY p_tri_region ON spans FOR role_tri_region USING (project_id = 'tri-region')",
        )
        .unwrap();
    }

    // Seed EU DB: 2 eu-bank spans + 2 global-saas spans (400, 500) + 1 shared replicated span (300).
    let shared_sid = SpanId::new_random();
    let shared_tid = TraceId::new_random();
    eu_db
        .ingest_spans(vec![
            make_tenant_span(
                "eu-bank",
                TraceId::new_random(),
                SpanId::new_random(),
                "eu_alice",
                "eu_tx_1",
                "eu-bank-data-1",
                1000,
                1.0,
            ),
            make_tenant_span(
                "eu-bank",
                TraceId::new_random(),
                SpanId::new_random(),
                "eu_bob",
                "eu_tx_2",
                "eu-bank-data-2",
                2000,
                2.0,
            ),
            make_tenant_span(
                "global-saas",
                TraceId::new_random(),
                SpanId::new_random(),
                "saas_eu_1",
                "g_eu_1",
                "g-eu-1",
                400,
                0.40,
            ),
            make_tenant_span(
                "global-saas",
                TraceId::new_random(),
                SpanId::new_random(),
                "saas_eu_2",
                "g_eu_2",
                "g-eu-2",
                500,
                0.50,
            ),
            make_tenant_span(
                "global-saas",
                shared_tid,
                shared_sid,
                "saas_shared",
                "g_shared",
                "g-shared",
                300,
                0.30,
            ),
        ])
        .unwrap();

    // Seed US DB: 1 us-lab span + 2 global-saas spans (100, 200) + same shared replicated span (300).
    us_db
        .ingest_spans(vec![
            make_tenant_span(
                "us-lab",
                TraceId::new_random(),
                SpanId::new_random(),
                "us_doc",
                "us_only",
                "us-lab-data",
                9999,
                9.99,
            ),
            make_tenant_span(
                "global-saas",
                TraceId::new_random(),
                SpanId::new_random(),
                "saas_us_1",
                "g_us_1",
                "g-us-1",
                100,
                0.10,
            ),
            make_tenant_span(
                "global-saas",
                TraceId::new_random(),
                SpanId::new_random(),
                "saas_us_2",
                "g_us_2",
                "g-us-2",
                200,
                0.20,
            ),
            make_tenant_span(
                "global-saas",
                shared_tid,
                shared_sid,
                "saas_shared",
                "g_shared",
                "g-shared",
                300,
                0.30,
            ),
        ])
        .unwrap();

    // Seed AP DB with decoy global-saas data — global-saas is NOT authorized in ap-south-1!
    ap_db
        .ingest_spans(vec![make_tenant_span(
            "global-saas",
            TraceId::new_random(),
            SpanId::new_random(),
            "decoy",
            "ap_decoy",
            "MUST-NEVER-BE-SCANNED",
            999_999,
            999.0,
        )])
        .unwrap();

    let router = FederatedGeoReadRouter::new(Arc::clone(&reg));
    router
        .register_local_db(eu.clone(), Arc::clone(&eu_db))
        .unwrap();
    router
        .register_local_db(us.clone(), Arc::clone(&us_db))
        .unwrap();
    router
        .register_local_db(ap.clone(), Arc::clone(&ap_db))
        .unwrap();

    // 1. 1-hop local read for StrictPinned "eu-bank" with strict RLS!
    let eu_req = FederatedReadRequest::local_read(
        "eu-bank",
        "SELECT name, project_id FROM spans ORDER BY name",
        eu.clone(),
    )
    .with_role("role_eu_bank");
    let eu_resp = router.execute(&eu_req).expect("local EU read");
    assert_eq!(eu_resp.routed_regions, vec![eu.clone()]);
    assert!(eu_resp.local_one_hop);
    assert!(!eu_resp.cross_region_egress);
    assert_eq!(eu_resp.result.rows.len(), 2);
    for row in &eu_resp.result.rows {
        assert_eq!(row[1].as_str(), Some("eu-bank"));
    }

    // 2. Cross-region egress from US caller to StrictPinned EU tenant -> FAILS CLOSED!
    let illegal_egress_req =
        FederatedReadRequest::local_read("eu-bank", "SELECT * FROM spans", us.clone())
            .with_role("role_eu_bank");
    let egress_err = router.execute(&illegal_egress_req).unwrap_err();
    assert!(
        matches!(egress_err, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation:"))
    );

    // 3. Global federated COUNT/SUM/MIN/MAX merge across [eu-west-1, us-east-1] with strict RLS!
    let mut unauth_global = FederatedReadRequest::local_read(
        "global-saas",
        "SELECT COUNT(*) AS cnt FROM spans",
        us.clone(),
    );
    unauth_global.merge_strategy = FederatedMergeStrategy::AggregateMerge {
        group_by_columns: vec![],
        aggs: vec![FederatedAggSpec {
            column: "cnt".into(),
            op: FederatedAggOp::Count,
        }],
        order_by: None,
        limit: None,
    };
    assert!(matches!(
        router.execute(&unauth_global),
        Err(DbError::PermissionDenied(_))
    ));

    let global_agg_req = FederatedReadRequest::local_read(
        "global-saas",
        "SELECT COUNT(*) AS cnt, SUM(input_tokens) AS total_tokens, MIN(input_tokens) AS min_tok, MAX(input_tokens) AS max_tok FROM spans",
        us.clone(),
    )
    .with_role("role_global_saas")
    .with_global_control_plane(FederatedMergeStrategy::AggregateMerge {
        group_by_columns: vec![],
        aggs: vec![
            FederatedAggSpec {
                column: "cnt".into(),
                op: FederatedAggOp::Count,
            },
            FederatedAggSpec {
                column: "total_tokens".into(),
                op: FederatedAggOp::Sum,
            },
            FederatedAggSpec {
                column: "min_tok".into(),
                op: FederatedAggOp::Min,
            },
            FederatedAggSpec {
                column: "max_tok".into(),
                op: FederatedAggOp::Max,
            },
        ],
        order_by: None,
        limit: None,
    });
    let agg_resp = router.execute(&global_agg_req).expect("global federated agg");
    assert_eq!(agg_resp.routed_regions, vec![eu.clone(), us.clone()]);
    assert!(!agg_resp.routed_regions.contains(&ap));
    assert!(!agg_resp.partial);
    assert_eq!(agg_resp.result.rows.len(), 1);
    assert_eq!(agg_resp.result.rows[0][0].as_i64(), Some(6)); // 3 + 3
    assert_eq!(agg_resp.result.rows[0][1].as_i64(), Some(1800)); // 600 + 1200
    assert_eq!(agg_resp.result.rows[0][2].as_i64(), Some(100)); // min(100, 300)
    assert_eq!(agg_resp.result.rows[0][3].as_i64(), Some(500)); // max(300, 500)

    // 4. Global TopN merge with span_id deduplication!
    let topn_req = FederatedReadRequest::local_read(
        "global-saas",
        "SELECT span_id, input_tokens FROM spans",
        us.clone(),
    )
    .with_role("role_global_saas")
    .with_global_control_plane(FederatedMergeStrategy::TopN {
        order_by_column: "input_tokens".into(),
        descending: true,
        limit: 4,
        dedup_column: Some("span_id".into()),
    });
    let topn_resp = router.execute(&topn_req).expect("global topN dedup");
    let top_tokens: Vec<i64> = topn_resp
        .result
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap())
        .collect();
    assert_eq!(
        top_tokens,
        vec![500, 400, 300, 200],
        "TopN MUST deduplicate shared span_id (300 appears once!)"
    );

    // 5. Strict RBAC enforcement: ungranted table MUST fail closed even with allow_partial_results=true!
    let ungranted_req =
        FederatedReadRequest::local_read("global-saas", "SELECT * FROM traces", us.clone())
            .with_role("role_global_saas")
            .with_allow_partial(true)
            .with_global_control_plane(FederatedMergeStrategy::UnionDedup {
                dedup_column: None,
                order_by: None,
                limit: None,
            });
    assert!(matches!(
        router.execute(&ungranted_req),
        Err(DbError::PermissionDenied(_))
    ));

    // 6. Strict per-region timeout & partial-failure reporting across 3 regions!
    let timeout_router = FederatedGeoReadRouter::new(Arc::clone(&reg));
    timeout_router
        .register_local_db(eu.clone(), Arc::clone(&eu_db))
        .unwrap();
    timeout_router
        .register_local_db(us.clone(), Arc::clone(&us_db))
        .unwrap();
    timeout_router
        .register_custom_executor(ap.clone(), |_sql, _role, _timeout| {
            thread::sleep(Duration::from_secs(2));
            Ok(QueryResult {
                columns: vec!["cnt".into()],
                rows: vec![vec![JsonValue::Int(999)]],
                elapsed_ms: 2000.0,
                segments_scanned: 0,
                segments_pruned: 0,
                text_output: None,
                extra_json: None,
            })
        })
        .unwrap();

    // Seed tenant-scoped `tri-region` spans (2 in EU + 3 in US = 5) so tri-region queries stay
    // strictly isolated from sovereign `eu-bank` and `us-lab` tenants!
    eu_db
        .ingest_spans(vec![
            make_tenant_span(
                "tri-region",
                TraceId::new_random(),
                SpanId::new_random(),
                "tri_eu_1",
                "tri_eu_1",
                "tri-eu-1",
                50,
                0.05,
            ),
            make_tenant_span(
                "tri-region",
                TraceId::new_random(),
                SpanId::new_random(),
                "tri_eu_2",
                "tri_eu_2",
                "tri-eu-2",
                60,
                0.06,
            ),
        ])
        .unwrap();
    us_db
        .ingest_spans(vec![
            make_tenant_span(
                "tri-region",
                TraceId::new_random(),
                SpanId::new_random(),
                "tri_us_1",
                "tri_us_1",
                "tri-us-1",
                70,
                0.07,
            ),
            make_tenant_span(
                "tri-region",
                TraceId::new_random(),
                SpanId::new_random(),
                "tri_us_2",
                "tri_us_2",
                "tri-us-2",
                80,
                0.08,
            ),
            make_tenant_span(
                "tri-region",
                TraceId::new_random(),
                SpanId::new_random(),
                "tri_us_3",
                "tri_us_3",
                "tri-us-3",
                90,
                0.09,
            ),
        ])
        .unwrap();

    // Strict mode (`allow_partial_results = false`): fails with DbError::Timeout promptly!
    let t0 = Instant::now();
    let strict_timeout_req = FederatedReadRequest::local_read(
        "tri-region",
        "SELECT COUNT(*) AS cnt FROM spans",
        us.clone(),
    )
    .with_role("role_tri_region")
    .with_timeout(Duration::from_millis(120))
    .with_allow_partial(false)
    .with_global_control_plane(FederatedMergeStrategy::AggregateMerge {
        group_by_columns: vec![],
        aggs: vec![FederatedAggSpec {
            column: "cnt".into(),
            op: FederatedAggOp::Count,
        }],
        order_by: None,
        limit: None,
    });
    let err_to = timeout_router.execute(&strict_timeout_req).unwrap_err();
    assert!(matches!(err_to, DbError::Timeout(_)));
    assert!(
        t0.elapsed() < Duration::from_millis(700),
        "per-region timeout must fire promptly without waiting 2s"
    );

    // Partial-failure mode (`allow_partial_results = true`): returns merged US+EU + failed AP!
    let t1 = Instant::now();
    let partial_req = strict_timeout_req.with_allow_partial(true);
    let partial_resp = timeout_router
        .execute(&partial_req)
        .expect("partial federated merge");
    assert!(t1.elapsed() < Duration::from_millis(700));
    assert!(partial_resp.partial);
    assert_eq!(partial_resp.succeeded_regions, vec![eu.clone(), us.clone()]);
    assert_eq!(partial_resp.failed_regions.len(), 1);
    assert_eq!(partial_resp.failed_regions[0].region, ap);
    assert!(partial_resp.failed_regions[0].timed_out);
    assert_eq!(
        partial_resp.result.rows[0][0].as_i64(),
        Some(5), // 2 EU tri-region spans + 3 US tri-region spans (strictly tenant-isolated!)
        "healthy regions MUST merge cleanly while reporting timed-out AP peer"
    );

    let _ = fs::remove_dir_all(&base);
}

// ============================================================================
// TEST 6: Background Async Replicator, Active-Active Tombstones & GROUP BY Merge
// ============================================================================

#[test]
fn test_background_async_replicator_tombstones_and_grouped_federated_merge() {
    let base = fresh_temp_dir("bg_repl_tombstone");
    let eu = RegionId::new("eu-west-1").unwrap();
    let us = RegionId::new("us-east-1").unwrap();

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let us_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("us_db"))).unwrap());
    let eu_db = Arc::new(TrajectDb::open(DbConfig::new(base.join("eu_db"))).unwrap());

    let us_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&us_db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
        WanAuthConfig::default(),
    )
    .unwrap();
    let eu_mesh = WanReplicationMesh::start(
        "127.0.0.1:0",
        Arc::clone(&eu_db),
        Arc::clone(&reg),
        WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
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
    eu_mesh
        .add_peer(
            us.clone(),
            us_mesh.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();

    // Spawn live asynchronous background replicator loops on BOTH regions!
    let mut us_bg = us_mesh
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();
    let mut eu_bg = eu_mesh
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    let victim_tid = TraceId::new_random();
    let victim_sid = SpanId::new_random();
    let mut sp_a = make_tenant_span(
        "global-saas",
        victim_tid,
        victim_sid,
        "u1",
        "will_be_deleted",
        "ephemeral",
        150,
        0.15,
    );
    sp_a.model = "claude-opus-4".into();
    us_mesh.write_span(sp_a).unwrap();

    let mut sp_b = make_tenant_span(
        "global-saas",
        TraceId::new_random(),
        SpanId::new_random(),
        "u2",
        "keep_us",
        "kept-us",
        200,
        0.20,
    );
    sp_b.model = "claude-opus-4".into();
    us_mesh.write_span(sp_b).unwrap();

    let mut sp_c = make_tenant_span(
        "global-saas",
        TraceId::new_random(),
        SpanId::new_random(),
        "u3",
        "keep_eu",
        "kept-eu",
        300,
        0.30,
    );
    sp_c.model = "gpt-5".into();
    eu_mesh.write_span(sp_c).unwrap();

    // Wait for background async replicators to deliver `victim_sid` to EU.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let cnt = eu_db
            .query(&format!(
                "SELECT COUNT(*) FROM spans WHERE span_id = '{}'",
                victim_sid.to_hex()
            ))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap_or(0);
        if cnt == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "background async replicator did not deliver span within 5s"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Delete `victim_sid` on EU -> tombstone MUST replicate asynchronously back to US and delete on BOTH!
    eu_mesh
        .delete_span("global-saas", victim_tid, victim_sid)
        .unwrap();

    let del_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let us_cnt = us_db
            .query(&format!(
                "SELECT COUNT(*) FROM spans WHERE span_id = '{}'",
                victim_sid.to_hex()
            ))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap_or(1);
        let eu_cnt = eu_db
            .query(&format!(
                "SELECT COUNT(*) FROM spans WHERE span_id = '{}'",
                victim_sid.to_hex()
            ))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap_or(1);
        if us_cnt == 0 && eu_cnt == 0 {
            break;
        }
        assert!(
            Instant::now() < del_deadline,
            "active-active tombstone did not converge to 0 on both regions within 5s (us={us_cnt}, eu={eu_cnt})"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Verify stale older live write NEVER resurrects the deleted span!
    us_mesh
        .write_span_at_hlc(
            make_tenant_span(
                "global-saas",
                victim_tid,
                victim_sid,
                "u1",
                "stale_resurrect",
                "ZOMBIE",
                999,
                0.99,
            ),
            1_000_000, // far older than tombstone HLC
        )
        .unwrap();
    assert_eq!(
        us_db
            .query(&format!(
                "SELECT COUNT(*) FROM spans WHERE span_id = '{}'",
                victim_sid.to_hex()
            ))
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "stale older live write MUST NEVER resurrect a tombstoned span!"
    );

    us_bg.stop();
    eu_bg.stop();

    // Verify GROUP BY federated merge across two regions with FederatedGeoReadRouter!
    for db in [&us_db, &eu_db] {
        db.query("CREATE ROLE role_global_saas API_KEY 'global_secret'")
            .unwrap();
        db.query("GRANT SELECT ON spans TO role_global_saas")
            .unwrap();
        db.query(
            "CREATE POLICY p_global_saas ON spans FOR role_global_saas USING (project_id = 'global-saas')",
        )
        .unwrap();
    }
    let router = FederatedGeoReadRouter::new(Arc::clone(&reg));
    router
        .register_local_db(us.clone(), Arc::clone(&us_db))
        .unwrap();
    router
        .register_local_db(eu.clone(), Arc::clone(&eu_db))
        .unwrap();

    let grouped_req = FederatedReadRequest::local_read(
        "global-saas",
        "SELECT model, COUNT(*) AS cnt, SUM(input_tokens) AS tok_sum FROM spans GROUP BY model",
        us,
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
        order_by: Some(("model".into(), false)),
        limit: None,
    });
    let grouped_resp = router.execute(&grouped_req).expect("grouped federated agg");
    assert_eq!(grouped_resp.result.rows.len(), 2);
    assert_eq!(grouped_resp.result.rows[0][0].as_str(), Some("claude-opus-4"));
    assert_eq!(grouped_resp.result.rows[0][1].as_i64(), Some(2)); // 1 in US + 1 replicated in EU
    assert_eq!(grouped_resp.result.rows[0][2].as_i64(), Some(400)); // 200 + 200
    assert_eq!(grouped_resp.result.rows[1][0].as_str(), Some("gpt-5"));
    assert_eq!(grouped_resp.result.rows[1][1].as_i64(), Some(2)); // 1 in EU + 1 replicated in US
    assert_eq!(grouped_resp.result.rows[1][2].as_i64(), Some(600)); // 300 + 300

    us_mesh.shutdown();
    eu_mesh.shutdown();
    let _ = fs::remove_dir_all(&base);
}
