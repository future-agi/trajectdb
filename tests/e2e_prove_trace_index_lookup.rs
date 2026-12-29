//! Regression tests for index-backed `PROVE TRACE` tenant resolution and tenant-pruned proofs.
//!
//! Verifies:
//! 1. Multi-tenant isolation across RLS scopes, ambiguous shared trace IDs, explicit `TENANT`,
//!    and lossless non-canonical trace IDs (dashed UUIDs).
//! 2. Correctness across memtable, flushed segments, split traces, LWW updates, LWW tombstones
//!    lacking `tenant_id`, and CoW-pinned segment tombstones.
//! 3. Sub-second latency for missing, wrong-tenant, flushed, and memtable proofs with 120,000+
//!    stored background spans in other tenants.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::proofs::{TraceInclusionProof, verify_inclusion_proof_offline};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{ATTR_RAW_TRACE_ID, SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::columnar_seg::thread_decoded_span_rows;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempDir {
    let path = std::env::temp_dir().join(format!(
        "trajectdb_prove_idx_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

fn make_span(trace_id: TraceId, tenant: &str, name: &str, start_ns: u64) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert("tenant_id".into(), JsonValue::String(tenant.into()));
    attributes.insert("project_id".into(), JsonValue::String(tenant.into()));
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: name.into(),
        start_ns,
        end_ns: start_ns + 1_000_000,
        status: SpanStatus::Ok,
        attributes,
        ..Span::default()
    }
}

fn make_role(name: &str) -> RoleDef {
    RoleDef {
        role_name: name.to_string(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    }
}

fn make_policy(name: &str, role: &str, column: &str, value: &str) -> RlsPolicy {
    RlsPolicy {
        policy_name: name.to_string(),
        table_name: "spans".to_string(),
        role_name: role.to_string(),
        filter_column: column.to_string(),
        filter_value: value.to_string(),
        created_ns: now_unix_nanos(),
    }
}

#[test]
fn prove_trace_index_lookup_multi_tenant_isolation() {
    let dir = temp_dir("mt_isolation");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let now = now_unix_nanos();

    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    let tid_shared = TraceId::new_random();
    let raw_uuid = "550e8400-e29b-41d4-a716-446655440000";
    let (tid_uuid, raw_opt) = TraceId::parse_lossless(raw_uuid);
    let mut sp_uuid = make_span(tid_uuid, "tenant_a", "uuid_span", now + 3_000);
    if let Some(raw) = raw_opt {
        sp_uuid
            .attributes
            .insert(ATTR_RAW_TRACE_ID.into(), JsonValue::String(raw));
    }

    db.ingest_spans(vec![
        make_span(tid_a, "tenant_a", "a_span", now),
        make_span(tid_b, "tenant_b", "b_span", now + 1_000),
        make_span(tid_shared, "tenant_a", "shared_a", now + 2_000),
        make_span(tid_shared, "tenant_b", "shared_b", now + 2_500),
        sp_uuid,
    ])
    .unwrap();
    db.flush().unwrap();

    db.create_role(make_role("reader_a")).unwrap();
    db.create_role(make_role("reader_ab")).unwrap();
    db.create_policy(make_policy("p_a", "reader_a", "tenant_id", "tenant_a"))
        .unwrap();
    db.create_policy(make_policy("p_ab_a", "reader_ab", "tenant_id", "tenant_a"))
        .unwrap();
    db.create_policy(make_policy("p_ab_b", "reader_ab", "tenant_id", "tenant_b"))
        .unwrap();

    let vk = db.attestation_verifying_key().unwrap();

    // Unscoped caller resolves tenant_a and verifies offline (canonical hex + dashed UUID).
    for query_tid in [tid_a.to_hex(), raw_uuid.to_string()] {
        let res = db.query(&format!("PROVE TRACE '{query_tid}'")).unwrap();
        assert_eq!(res.rows[0][2].as_str(), Some("tenant_a"));
        let proof = TraceInclusionProof::from_json(res.rows[0][7].as_str().unwrap()).unwrap();
        assert_eq!(proof.tenant_id, "tenant_a");
        assert!(verify_inclusion_proof_offline(&proof, &proof.merkle_root, &vk).unwrap());
    }

    // Tenant A cannot resolve or prove Tenant B's trace.
    assert!(matches!(
        db.query_as_role(&format!("PROVE TRACE '{}'", tid_b.to_hex()), Some("reader_a")),
        Err(DbError::NotFound(_))
    ));
    assert!(matches!(
        db.query_as_role(
            &format!("PROVE TRACE '{}' TENANT 'tenant_b'", tid_b.to_hex()),
            Some("reader_a")
        ),
        Err(DbError::PermissionDenied(_))
    ));

    // Shared trace fails closed for unscoped and multi-tenant callers without explicit TENANT.
    assert!(matches!(
        db.query(&format!("PROVE TRACE '{}'", tid_shared.to_hex())),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        db.query_as_role(
            &format!("PROVE TRACE '{}'", tid_shared.to_hex()),
            Some("reader_ab")
        ),
        Err(DbError::InvalidArgument(_))
    ));

    // Single-tenant RLS role proves only its own copy of the shared trace.
    let shared_a = db
        .query_as_role(
            &format!("PROVE TRACE '{}'", tid_shared.to_hex()),
            Some("reader_a"),
        )
        .unwrap();
    assert_eq!(shared_a.rows[0][2].as_str(), Some("tenant_a"));

    // Multi-tenant RLS role resolves single-owner trace through the index cleanly.
    let multi_b = db
        .query_as_role(
            &format!("PROVE TRACE '{}'", tid_b.to_hex()),
            Some("reader_ab"),
        )
        .unwrap();
    assert_eq!(multi_b.rows[0][2].as_str(), Some("tenant_b"));

    // Missing trace fails closed with NotFound.
    let missing = TraceId::new_random().to_hex();
    assert!(matches!(
        db.query(&format!("PROVE TRACE '{missing}'")),
        Err(DbError::NotFound(_))
    ));
}

#[test]
fn prove_trace_index_lookup_memtable_flushed_and_lww() {
    let dir = temp_dir("mem_flush_lww");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let now = now_unix_nanos();
    let tenant = "tenant_lww_idx";

    let tid_split = TraceId::new_random();
    let tid_updated = TraceId::new_random();
    let sid_updated = SpanId::new_random();
    let tid_del_no_tenant = TraceId::new_random();
    let sid_del_no_tenant = SpanId::new_random();
    let tid_del_pinned = TraceId::new_random();
    let sid_del_pinned = SpanId::new_random();
    let tid_mem_only = TraceId::new_random();

    let mut sp_upd_v1 = make_span(tid_updated, tenant, "upd_v1", now + 1_000);
    sp_upd_v1.span_id = sid_updated;
    sp_upd_v1
        .attributes
        .insert("_version".into(), JsonValue::Int(1));

    let mut sp_del_v1 = make_span(tid_del_no_tenant, tenant, "del_v1", now + 2_000);
    sp_del_v1.span_id = sid_del_no_tenant;
    sp_del_v1
        .attributes
        .insert("project_id".into(), JsonValue::String("shared_proj".into()));
    sp_del_v1
        .attributes
        .insert("_version".into(), JsonValue::Int(1));

    let mut sp_pin_v1 = make_span(tid_del_pinned, tenant, "pin_v1", now + 3_000);
    sp_pin_v1.span_id = sid_del_pinned;
    sp_pin_v1
        .attributes
        .insert("_version".into(), JsonValue::Int(1));

    db.ingest_spans(vec![
        make_span(tid_split, tenant, "split_flushed", now),
        sp_upd_v1,
        sp_del_v1,
        sp_pin_v1,
    ])
    .unwrap();
    db.flush().unwrap();

    // Capture proof hash before memtable update.
    let before = db.prove_trace(&tid_updated.to_hex(), tenant).unwrap();

    // Pin flushed segment so ingest_spans_lww records tombstone in lww_tombstones.
    db.create_branch("pin_idx_lww", None, tenant, "hold segment")
        .unwrap();

    // Memtable-only trace + second span for split trace + LWW update + tombstones.
    let mut sp_upd_v2 = make_span(tid_updated, tenant, "upd_v2", now + 1_000);
    sp_upd_v2.span_id = sid_updated;
    sp_upd_v2
        .attributes
        .insert("_version".into(), JsonValue::Int(2));
    sp_upd_v2.output_text = "updated output".into();

    let mut tomb_attrs = BTreeMap::new();
    tomb_attrs.insert("project_id".into(), JsonValue::String("shared_proj".into()));
    tomb_attrs.insert("_version".into(), JsonValue::Int(2));
    tomb_attrs.insert("is_deleted".into(), JsonValue::Bool(true));
    let tomb_no_tenant = Span {
        trace_id: tid_del_no_tenant,
        span_id: sid_del_no_tenant,
        kind: SpanKind::Llm,
        name: "tomb".into(),
        start_ns: now + 4_000,
        end_ns: now + 4_000,
        status: SpanStatus::Ok,
        attributes: tomb_attrs,
        ..Span::default()
    };

    db.ingest_spans(vec![
        make_span(tid_split, tenant, "split_memtable", now + 500),
        make_span(tid_mem_only, tenant, "mem_only", now + 5_000),
        sp_upd_v2,
        tomb_no_tenant,
    ])
    .unwrap();

    let mut pin_tomb = make_span(tid_del_pinned, tenant, "pin_tomb", now + 6_000);
    pin_tomb.span_id = sid_del_pinned;
    pin_tomb
        .attributes
        .insert("_version".into(), JsonValue::Int(2));
    pin_tomb
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    db.ingest_spans_lww(vec![pin_tomb]).unwrap();

    let vk = db.attestation_verifying_key().unwrap();

    // Tombstoned traces must not resolve or prove via either bare or explicit TENANT SQL.
    for deleted_tid in [tid_del_no_tenant, tid_del_pinned] {
        assert!(matches!(
            db.query(&format!("PROVE TRACE '{}'", deleted_tid.to_hex())),
            Err(DbError::NotFound(_))
        ));
        assert!(matches!(
            db.query(&format!(
                "PROVE TRACE '{}' TENANT '{tenant}'",
                deleted_tid.to_hex()
            )),
            Err(DbError::NotFound(_))
        ));
    }

    // Split trace across flushed segment + memtable merges both spans into one proof leaf.
    let split_res = db
        .query(&format!("PROVE TRACE '{}'", tid_split.to_hex()))
        .unwrap();
    let split_proof =
        TraceInclusionProof::from_json(split_res.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(split_proof.tenant_id, tenant);
    assert_eq!(split_proof.span_count, 2);
    assert_eq!(split_proof.tree_size, 3);
    assert!(verify_inclusion_proof_offline(&split_proof, &split_proof.merkle_root, &vk).unwrap());

    // Memtable-only trace resolves and verifies offline.
    let mem_res = db
        .query(&format!("PROVE TRACE '{}'", tid_mem_only.to_hex()))
        .unwrap();
    let mem_proof = TraceInclusionProof::from_json(mem_res.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(mem_proof.tenant_id, tenant);
    assert_eq!(mem_proof.span_count, 1);
    assert_eq!(mem_proof.merkle_root, split_proof.merkle_root);
    assert!(verify_inclusion_proof_offline(&mem_proof, &mem_proof.merkle_root, &vk).unwrap());

    // Updated trace reflects the winning LWW version in its content hash.
    let after = db.prove_trace(&tid_updated.to_hex(), tenant).unwrap();
    assert_ne!(after.content_hash, before.content_hash);
    assert_eq!(after.span_count, 1);
    assert!(verify_inclusion_proof_offline(&after, &after.merkle_root, &vk).unwrap());
}

#[test]
fn prove_trace_index_lookup_120k_rows_fast() {
    let dir = temp_dir("scale_120k");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let now = now_unix_nanos();

    // Populate 120,000 background spans across 10 flushed tenant segments.
    const SEGMENTS: usize = 10;
    const ROWS_PER_SEG: usize = 12_000;
    for seg_idx in 0..SEGMENTS {
        let tenant = format!("noise_{seg_idx}");
        let mut batch = Vec::with_capacity(ROWS_PER_SEG);
        for i in 0..ROWS_PER_SEG {
            let ts = now + ((seg_idx * ROWS_PER_SEG + i) as u64) * 100;
            batch.push(make_span(TraceId::new_random(), &tenant, "bg_span", ts));
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // Target 1-span trace in a flushed segment and target 1-span trace in the memtable.
    let target_flushed = TraceId::new_random();
    db.ingest_spans(vec![make_span(
        target_flushed,
        "target_flushed_tenant",
        "target_flushed",
        now + 20_000_000,
    )])
    .unwrap();
    db.flush().unwrap();

    let target_mem = TraceId::new_random();
    db.ingest_spans(vec![make_span(
        target_mem,
        "target_mem_tenant",
        "target_mem",
        now + 21_000_000,
    )])
    .unwrap();

    let vk = db.attestation_verifying_key().unwrap();

    let t0 = Instant::now();
    let missing_tid = TraceId::new_random().to_hex();
    assert!(matches!(
        db.query(&format!("PROVE TRACE '{missing_tid}'")),
        Err(DbError::NotFound(_))
    ));
    let missing_elapsed = t0.elapsed();

    let t1 = Instant::now();
    let res_flushed = db
        .query(&format!("PROVE TRACE '{}'", target_flushed.to_hex()))
        .unwrap();
    let flushed_elapsed = t1.elapsed();
    let proof_flushed =
        TraceInclusionProof::from_json(res_flushed.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(proof_flushed.tenant_id, "target_flushed_tenant");
    assert_eq!(proof_flushed.tree_size, 1);
    assert_eq!(proof_flushed.span_count, 1);
    assert!(
        verify_inclusion_proof_offline(&proof_flushed, &proof_flushed.merkle_root, &vk).unwrap()
    );

    let t2 = Instant::now();
    let res_mem = db
        .query(&format!("PROVE TRACE '{}'", target_mem.to_hex()))
        .unwrap();
    let mem_elapsed = t2.elapsed();
    let proof_mem = TraceInclusionProof::from_json(res_mem.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(proof_mem.tenant_id, "target_mem_tenant");
    assert_eq!(proof_mem.tree_size, 1);
    assert_eq!(proof_mem.span_count, 1);
    assert!(verify_inclusion_proof_offline(&proof_mem, &proof_mem.merkle_root, &vk).unwrap());

    let t3 = Instant::now();
    assert!(matches!(
        db.query(&format!(
            "PROVE TRACE '{}' TENANT 'noise_0'",
            target_flushed.to_hex()
        )),
        Err(DbError::NotFound(_))
    ));
    let wrong_tenant_elapsed = t3.elapsed();

    eprintln!(
        "prove_trace 120k timings: missing={missing_elapsed:?} flushed={flushed_elapsed:?} mem={mem_elapsed:?} wrong_tenant={wrong_tenant_elapsed:?}"
    );

    assert!(
        missing_elapsed < Duration::from_secs(1),
        "missing PROVE TRACE took {missing_elapsed:?} at 120k rows"
    );
    assert!(
        flushed_elapsed < Duration::from_secs(1),
        "flushed PROVE TRACE took {flushed_elapsed:?} at 120k rows"
    );
    assert!(
        mem_elapsed < Duration::from_secs(1),
        "memtable PROVE TRACE took {mem_elapsed:?} at 120k rows"
    );
    assert!(
        wrong_tenant_elapsed < Duration::from_secs(1),
        "wrong-tenant PROVE TRACE took {wrong_tenant_elapsed:?} at 120k rows"
    );
}

#[test]
fn prove_trace_pruning_honors_cross_tenant_overwrites_and_tombstones() {
    let dir = temp_dir("cross_tenant_lww");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let now = now_unix_nanos();

    let tid_anchor = TraceId::new_random();
    let sid_anchor = SpanId::new_random();

    // Case 1: Earlier higher-version span in another tenant's segment beats a later lower-version
    // span in tenant_a that shares the same LWW key (project_id: "proj_p").
    let tid_early_ver = TraceId::new_random();
    let sid_early_ver = SpanId::new_random();
    let mut sp_early_high = Span {
        trace_id: tid_early_ver,
        span_id: sid_early_ver,
        kind: SpanKind::Llm,
        name: "early_high".into(),
        start_ns: now,
        end_ns: now + 1_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("project_id".into(), JsonValue::String("proj_p".into())),
            ("_version".into(), JsonValue::Int(10)),
        ]),
        ..Span::default()
    };
    sp_early_high.output_text = "high_ver_owner_p".into();
    db.ingest_spans(vec![sp_early_high]).unwrap();
    db.flush().unwrap();

    // Flush tenant_a's anchor trace + candidate spans that will be superseded across segments/memtable.
    let mut sp_anchor = make_span(tid_anchor, "tenant_a", "anchor", now + 10_000);
    sp_anchor.span_id = sid_anchor;

    let tid_mem_over = TraceId::new_random();
    let sid_mem_over = SpanId::new_random();
    let mut sp_mem_over_v0 = Span {
        trace_id: tid_mem_over,
        span_id: sid_mem_over,
        kind: SpanKind::Llm,
        name: "mem_over_v0".into(),
        start_ns: now + 11_000,
        end_ns: now + 12_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("tenant_id".into(), JsonValue::String("tenant_a".into())),
            ("project_id".into(), JsonValue::String("proj_p".into())),
        ]),
        ..Span::default()
    };
    sp_mem_over_v0.output_text = "initial_a".into();

    let tid_seg_over = TraceId::new_random();
    let sid_seg_over = SpanId::new_random();
    let sp_seg_over_v0 = Span {
        trace_id: tid_seg_over,
        span_id: sid_seg_over,
        kind: SpanKind::Llm,
        name: "seg_over_v0".into(),
        start_ns: now + 13_000,
        end_ns: now + 14_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("tenant_id".into(), JsonValue::String("tenant_a".into())),
            ("project_id".into(), JsonValue::String("proj_p".into())),
        ]),
        ..Span::default()
    };

    let sp_late_low = Span {
        trace_id: tid_early_ver,
        span_id: sid_early_ver,
        kind: SpanKind::Llm,
        name: "late_low".into(),
        start_ns: now + 15_000,
        end_ns: now + 16_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("tenant_id".into(), JsonValue::String("tenant_a".into())),
            ("project_id".into(), JsonValue::String("proj_p".into())),
            ("_version".into(), JsonValue::Int(5)),
        ]),
        ..Span::default()
    };

    let tid_seg_tomb = TraceId::new_random();
    let sid_seg_tomb = SpanId::new_random();
    let sp_seg_tomb_v1 = Span {
        trace_id: tid_seg_tomb,
        span_id: sid_seg_tomb,
        kind: SpanKind::Llm,
        name: "seg_tomb_v1".into(),
        start_ns: now + 17_000,
        end_ns: now + 18_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("tenant_id".into(), JsonValue::String("tenant_a".into())),
            ("project_id".into(), JsonValue::String("proj_p".into())),
            ("_version".into(), JsonValue::Int(1)),
        ]),
        ..Span::default()
    };

    let tid_rls_over = TraceId::new_random();
    let sid_rls_over = SpanId::new_random();
    let mut sp_rls_v0 = Span {
        trace_id: tid_rls_over,
        span_id: sid_rls_over,
        kind: SpanKind::Llm,
        name: "rls_v0".into(),
        start_ns: now + 19_000,
        end_ns: now + 20_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([("tenant_id".into(), JsonValue::String("tenant_a".into()))]),
        ..Span::default()
    };
    sp_rls_v0.stamp_rls_tenant_scope("user_id=u1");

    db.ingest_spans(vec![
        sp_anchor.clone(),
        sp_mem_over_v0,
        sp_seg_over_v0,
        sp_late_low,
        sp_seg_tomb_v1,
        sp_rls_v0,
    ])
    .unwrap();
    db.flush().unwrap();

    // Separate flushed segment with NO "tenant_a" and NO LWW attributes: unversioned overwrites!
    let sp_seg_over_v1 = Span {
        trace_id: tid_seg_over,
        span_id: sid_seg_over,
        kind: SpanKind::Llm,
        name: "seg_over_v1".into(),
        start_ns: now + 21_000,
        end_ns: now + 22_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([("project_id".into(), JsonValue::String("proj_p".into()))]),
        ..Span::default()
    };
    let mut sp_rls_v1 = Span {
        trace_id: tid_rls_over,
        span_id: sid_rls_over,
        kind: SpanKind::Llm,
        name: "rls_v1".into(),
        start_ns: now + 23_000,
        end_ns: now + 24_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([("tenant_id".into(), JsonValue::String("tenant_b".into()))]),
        ..Span::default()
    };
    sp_rls_v1.stamp_rls_tenant_scope("user_id=u1");
    db.ingest_spans(vec![sp_seg_over_v1, sp_rls_v1]).unwrap();
    db.flush().unwrap();

    // Separate flushed segment carrying a tombstone without tenant_id.
    let sp_seg_tomb_v2 = Span {
        trace_id: tid_seg_tomb,
        span_id: sid_seg_tomb,
        kind: SpanKind::Llm,
        name: "seg_tomb_v2".into(),
        start_ns: now + 25_000,
        end_ns: now + 26_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("project_id".into(), JsonValue::String("proj_p".into())),
            ("_version".into(), JsonValue::Int(2)),
            ("is_deleted".into(), JsonValue::Bool(true)),
        ]),
        ..Span::default()
    };
    db.ingest_spans(vec![sp_seg_tomb_v2]).unwrap();
    db.flush().unwrap();

    // Unversioned memtable overwrite lacking tenant_id (same LWW key via project_id: "proj_p").
    let sp_mem_over_v1 = Span {
        trace_id: tid_mem_over,
        span_id: sid_mem_over,
        kind: SpanKind::Llm,
        name: "mem_over_v1".into(),
        start_ns: now + 27_000,
        end_ns: now + 28_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([("project_id".into(), JsonValue::String("proj_p".into()))]),
        ..Span::default()
    };
    db.ingest_spans(vec![sp_mem_over_v1]).unwrap();

    let vk = db.attestation_verifying_key().unwrap();
    let res = db
        .query(&format!(
            "PROVE TRACE '{}' TENANT 'tenant_a'",
            tid_anchor.to_hex()
        ))
        .unwrap();
    let proof_a = TraceInclusionProof::from_json(res.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(proof_a.tenant_id, "tenant_a");
    assert_eq!(
        proof_a.tree_size, 1,
        "all superseded and tombstoned traces must be excluded from tenant_a's Merkle root"
    );
    assert!(verify_inclusion_proof_offline(&proof_a, &proof_a.merkle_root, &vk).unwrap());

    // Reference clean DB with ONLY sp_anchor must produce the exact same Merkle root.
    let ref_dir = temp_dir("cross_tenant_lww_ref");
    let ref_db = TrajectDb::open(DbConfig::new(&ref_dir.0)).unwrap();
    ref_db.ingest_spans(vec![sp_anchor]).unwrap();
    let ref_proof = ref_db.prove_trace(&tid_anchor.to_hex(), "tenant_a").unwrap();
    assert_eq!(proof_a.merkle_root, ref_proof.merkle_root);
    assert_eq!(proof_a.content_hash, ref_proof.content_hash);

    // Every superseded or tombstoned trace must fail closed for tenant_a.
    for gone_tid in [tid_mem_over, tid_seg_over, tid_early_ver, tid_seg_tomb, tid_rls_over] {
        assert!(matches!(
            db.query(&format!(
                "PROVE TRACE '{}' TENANT 'tenant_a'",
                gone_tid.to_hex()
            )),
            Err(DbError::NotFound(_))
        ));
    }

    // Overwritten traces now belong to their new winning tenants; tombstoned trace is gone.
    for (tid, expected_tenant) in [
        (tid_mem_over, "proj_p"),
        (tid_seg_over, "proj_p"),
        (tid_early_ver, "proj_p"),
        (tid_rls_over, "tenant_b"),
    ] {
        let r = db.query(&format!("PROVE TRACE '{}'", tid.to_hex())).unwrap();
        assert_eq!(r.rows[0][2].as_str(), Some(expected_tenant));
    }
    assert!(matches!(
        db.query(&format!("PROVE TRACE '{}'", tid_seg_tomb.to_hex())),
        Err(DbError::NotFound(_))
    ));
}

#[test]
fn prove_trace_pruning_matches_trimmed_short_and_integer_tenants() {
    let dir = temp_dir("trimmed_short_int_tenants");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let now = now_unix_nanos();

    // Unrelated noise segment so pruning actively skips non-matching segments.
    db.ingest_spans(vec![make_span(
        TraceId::new_random(),
        "unrelated_noise",
        "noise",
        now,
    )])
    .unwrap();
    db.flush().unwrap();

    // Segment 1: padded tenant_id " acme " (bare PROVE TRACE resolves "acme").
    let tid_padded = TraceId::new_random();
    let sp_padded = Span {
        trace_id: tid_padded,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "padded_acme".into(),
        start_ns: now + 1_000,
        end_ns: now + 2_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([("tenant_id".into(), JsonValue::String(" acme ".into()))]),
        ..Span::default()
    };
    db.ingest_spans(vec![sp_padded]).unwrap();
    db.flush().unwrap();

    // Verify bare + explicit PROVE TRACE work when ONLY the padded spelling exists.
    let vk = db.attestation_verifying_key().unwrap();
    let bare_only = db
        .query(&format!("PROVE TRACE '{}'", tid_padded.to_hex()))
        .unwrap();
    assert_eq!(bare_only.rows[0][2].as_str(), Some("acme"));
    let proof_only =
        TraceInclusionProof::from_json(bare_only.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(proof_only.tree_size, 1);
    assert!(verify_inclusion_proof_offline(&proof_only, &proof_only.merkle_root, &vk).unwrap());

    // Segment 2: clean "acme".
    let tid_clean = TraceId::new_random();
    db.ingest_spans(vec![make_span(tid_clean, "acme", "clean_acme", now + 3_000)])
        .unwrap();
    db.flush().unwrap();

    // Segment 3: tab-padded tenant_id AND whitespace-only tenant_id falling back to padded project_id.
    let tid_tab = TraceId::new_random();
    let sp_tab = Span {
        trace_id: tid_tab,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "tab_acme".into(),
        start_ns: now + 4_000,
        end_ns: now + 5_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([("tenant_id".into(), JsonValue::String("  acme\t".into()))]),
        ..Span::default()
    };
    let tid_proj_padded = TraceId::new_random();
    let sp_proj_padded = Span {
        trace_id: tid_proj_padded,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "proj_padded_acme".into(),
        start_ns: now + 6_000,
        end_ns: now + 7_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("tenant_id".into(), JsonValue::String("   ".into())),
            ("project_id".into(), JsonValue::String(" acme ".into())),
        ]),
        ..Span::default()
    };
    db.ingest_spans(vec![sp_tab, sp_proj_padded]).unwrap();
    db.flush().unwrap();

    // Segment 4: 1-character padded tenant " A " and integer tenant 42.
    let tid_short = TraceId::new_random();
    let sp_short = Span {
        trace_id: tid_short,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "short_tenant".into(),
        start_ns: now + 8_000,
        end_ns: now + 9_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([("tenant_id".into(), JsonValue::String(" A ".into()))]),
        ..Span::default()
    };
    db.ingest_spans(vec![sp_short]).unwrap();
    db.flush().unwrap();

    let tid_int = TraceId::new_random();
    let sp_int = Span {
        trace_id: tid_int,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "int_tenant".into(),
        start_ns: now + 10_000,
        end_ns: now + 11_000,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([("tenant_id".into(), JsonValue::Int(42))]),
        ..Span::default()
    };
    db.ingest_spans(vec![sp_int]).unwrap();
    db.flush().unwrap();

    // All four "acme" traces (clean + padded variants across 3 segments) must share one root of size 4.
    let mut acme_roots = HashSet::new();
    for tid in [tid_padded, tid_clean, tid_tab, tid_proj_padded] {
        let res = db
            .query(&format!("PROVE TRACE '{}' TENANT 'acme'", tid.to_hex()))
            .unwrap();
        let proof = TraceInclusionProof::from_json(res.rows[0][7].as_str().unwrap()).unwrap();
        assert_eq!(proof.tenant_id, "acme");
        assert_eq!(proof.tree_size, 4);
        assert!(verify_inclusion_proof_offline(&proof, &proof.merkle_root, &vk).unwrap());
        acme_roots.insert(proof.merkle_root);
    }
    assert_eq!(acme_roots.len(), 1);

    // 1-char padded tenant "A" and integer tenant "42" both resolve and prove cleanly.
    let res_short = db
        .query(&format!("PROVE TRACE '{}'", tid_short.to_hex()))
        .unwrap();
    let proof_short =
        TraceInclusionProof::from_json(res_short.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(proof_short.tenant_id, "A");
    assert_eq!(proof_short.tree_size, 1);
    assert!(verify_inclusion_proof_offline(&proof_short, &proof_short.merkle_root, &vk).unwrap());

    let res_int = db
        .query(&format!("PROVE TRACE '{}'", tid_int.to_hex()))
        .unwrap();
    let proof_int = TraceInclusionProof::from_json(res_int.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(proof_int.tenant_id, "42");
    assert_eq!(proof_int.tree_size, 1);
    assert!(verify_inclusion_proof_offline(&proof_int, &proof_int.merkle_root, &vk).unwrap());
}

#[test]
fn prove_trace_preserves_step_index_tiebreak_determinism() {
    let tid = TraceId::new_random();
    let shared_sid = SpanId::new_random();
    let ts = now_unix_nanos();

    // 8 distinct spans sharing (trace_id, span_id, start_ns) with distinct step_index values
    // (1..=8) and distinct project_id LWW scopes so random map order has < 1/40,320 chance of
    // coinciding between forward and reversed ingestion orders.
    let fwd_spans: Vec<Span> = (1..=8u32)
        .map(|step| {
            let mut sp = Span {
                trace_id: tid,
                span_id: shared_sid,
                kind: SpanKind::Llm,
                name: format!("step_{step}"),
                start_ns: ts,
                end_ns: ts + 1_000,
                step_index: step,
                status: SpanStatus::Ok,
                attributes: BTreeMap::from([
                    ("tenant_id".into(), JsonValue::String("tenant_tie".into())),
                    (
                        "project_id".into(),
                        JsonValue::String(format!("proj_{step}")),
                    ),
                ]),
                ..Span::default()
            };
            sp.output_text = format!("payload_{step}");
            sp
        })
        .collect();
    let mut rev_spans = fwd_spans.clone();
    rev_spans.reverse();

    let dir_fwd = temp_dir("tiebreak_fwd");
    let db_fwd = TrajectDb::open(DbConfig::new(&dir_fwd.0)).unwrap();
    db_fwd.ingest_spans(fwd_spans).unwrap();
    db_fwd.flush().unwrap();

    let dir_rev = temp_dir("tiebreak_rev");
    let db_rev = TrajectDb::open(DbConfig::new(&dir_rev.0)).unwrap();
    db_rev.ingest_spans(rev_spans).unwrap();
    db_rev.flush().unwrap();

    let p_fwd = db_fwd.prove_trace(&tid.to_hex(), "tenant_tie").unwrap();
    let p_rev = db_rev.prove_trace(&tid.to_hex(), "tenant_tie").unwrap();
    assert_eq!(p_fwd.span_count, 8);
    assert_eq!(p_rev.span_count, 8);
    assert_eq!(p_fwd.content_hash, p_rev.content_hash);
    assert_eq!(p_fwd.merkle_root, p_rev.merkle_root);
}

#[test]
fn prove_trace_interleaved_tenants_120k_cold_warm_and_post_write_no_full_decode() {
    let dir = temp_dir("interleaved_120k");
    let now = now_unix_nanos();

    const TENANTS: usize = 5;
    const SPANS_PER_TRACE: usize = 4;
    const SEGMENTS: usize = 10;
    const TRACES_PER_TENANT_PER_SEG: usize = 600; // 5 * 600 * 4 = 12,000 rows/seg -> 120,000 rows total
    const EXPECTED_TRACES_PER_TENANT: u64 = (SEGMENTS * TRACES_PER_TENANT_PER_SEG) as u64;

    let mut sample_tids_t0: Vec<TraceId> = Vec::new();
    let mut sample_tid_t3 = TraceId::ZERO;

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        let mut ts_cursor = now;
        for seg_idx in 0..SEGMENTS {
            let mut batch =
                Vec::with_capacity(TENANTS * TRACES_PER_TENANT_PER_SEG * SPANS_PER_TRACE);
            for tr_i in 0..TRACES_PER_TENANT_PER_SEG {
                for t_idx in 0..TENANTS {
                    let tid = TraceId::new_random();
                    let tenant = format!("interleaved_t{t_idx}");
                    if t_idx == 0 && tr_i == 0 && (seg_idx == 0 || seg_idx == SEGMENTS - 1) {
                        sample_tids_t0.push(tid);
                    }
                    if t_idx == 3 && seg_idx == 5 && tr_i == 123 {
                        sample_tid_t3 = tid;
                    }
                    for s_i in 0..SPANS_PER_TRACE {
                        let mut sp = make_span(tid, &tenant, "interleaved_span", ts_cursor);
                        sp.step_index = s_i as u32;
                        ts_cursor += 10;
                        batch.push(sp);
                    }
                }
            }
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
    }

    // Reopen fresh from disk so all in-memory proof caches are completely cold.
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let vk = db.attestation_verifying_key().unwrap();

    // 1. Cold bare PROVE TRACE across 120,000 interleaved rows must stay well under 1 s and
    //    must NOT decode unrelated rows across the 10 interleaved segments.
    let d0 = thread_decoded_span_rows();
    let t0 = Instant::now();
    let cold_res = db
        .query(&format!("PROVE TRACE '{}'", sample_tids_t0[0].to_hex()))
        .unwrap();
    let cold_elapsed = t0.elapsed();
    let cold_decoded = thread_decoded_span_rows() - d0;
    let cold_proof =
        TraceInclusionProof::from_json(cold_res.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(cold_proof.tenant_id, "interleaved_t0");
    assert_eq!(cold_proof.tree_size, EXPECTED_TRACES_PER_TENANT);
    assert_eq!(cold_proof.span_count, SPANS_PER_TRACE as u64);
    assert!(verify_inclusion_proof_offline(&cold_proof, &cold_proof.merkle_root, &vk).unwrap());
    assert!(
        cold_decoded <= 32,
        "cold interleaved PROVE TRACE decoded {cold_decoded} rows (expected targeted lookup, not 120k full scan)"
    );
    assert!(
        cold_elapsed < Duration::from_secs(1),
        "cold interleaved PROVE TRACE at 120k rows took {cold_elapsed:?}"
    );

    // 2. Warm explicit TENANT proof on another trace in the same tenant decodes 0 segment rows.
    let d1 = thread_decoded_span_rows();
    let t1 = Instant::now();
    let warm_res = db
        .query(&format!(
            "PROVE TRACE '{}' TENANT 'interleaved_t0'",
            sample_tids_t0[1].to_hex()
        ))
        .unwrap();
    let warm_elapsed = t1.elapsed();
    let warm_decoded = thread_decoded_span_rows() - d1;
    let warm_proof =
        TraceInclusionProof::from_json(warm_res.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(warm_proof.merkle_root, cold_proof.merkle_root);
    assert_eq!(warm_proof.tree_size, EXPECTED_TRACES_PER_TENANT);
    assert_eq!(warm_proof.span_count, SPANS_PER_TRACE as u64);
    assert!(verify_inclusion_proof_offline(&warm_proof, &warm_proof.merkle_root, &vk).unwrap());
    assert_eq!(
        warm_decoded, 0,
        "warm explicit-tenant PROVE TRACE should decode 0 segment rows, decoded {warm_decoded}"
    );
    assert!(
        warm_elapsed < Duration::from_secs(1),
        "warm interleaved PROVE TRACE took {warm_elapsed:?}"
    );

    // 3. Cold proof on a different interleaved tenant (tenant 3) is also targeted and fast.
    let d_t3 = thread_decoded_span_rows();
    let t_t3 = Instant::now();
    let t3_res = db
        .query(&format!("PROVE TRACE '{}'", sample_tid_t3.to_hex()))
        .unwrap();
    let t3_elapsed = t_t3.elapsed();
    let t3_decoded = thread_decoded_span_rows() - d_t3;
    let t3_proof = TraceInclusionProof::from_json(t3_res.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(t3_proof.tenant_id, "interleaved_t3");
    assert_eq!(t3_proof.tree_size, EXPECTED_TRACES_PER_TENANT);
    assert_eq!(t3_proof.span_count, SPANS_PER_TRACE as u64);
    assert!(verify_inclusion_proof_offline(&t3_proof, &t3_proof.merkle_root, &vk).unwrap());
    assert!(
        t3_decoded <= 32,
        "cold tenant_3 PROVE TRACE decoded {t3_decoded} rows"
    );
    assert!(
        t3_elapsed < Duration::from_secs(1),
        "cold tenant_3 PROVE TRACE took {t3_elapsed:?}"
    );

    // 4. Proof after an unflushed write: write a new 4-span trace for tenant_0, then prove both
    //    the new trace and an existing flushed trace without re-decoding the 120k stored rows.
    let new_tid = TraceId::new_random();
    let new_spans: Vec<Span> = (0..SPANS_PER_TRACE)
        .map(|s_i| {
            let mut sp = make_span(
                new_tid,
                "interleaved_t0",
                "post_write_span",
                now + 50_000_000 + (s_i as u64) * 10,
            );
            sp.step_index = s_i as u32;
            sp
        })
        .collect();
    db.ingest_spans(new_spans).unwrap();

    let d2 = thread_decoded_span_rows();
    let t2 = Instant::now();
    let post_write_res = db
        .query(&format!("PROVE TRACE '{}'", new_tid.to_hex()))
        .unwrap();
    let post_write_elapsed = t2.elapsed();
    let post_write_decoded = thread_decoded_span_rows() - d2;
    let post_write_proof =
        TraceInclusionProof::from_json(post_write_res.rows[0][7].as_str().unwrap()).unwrap();
    assert_eq!(post_write_proof.tenant_id, "interleaved_t0");
    assert_eq!(post_write_proof.tree_size, EXPECTED_TRACES_PER_TENANT + 1);
    assert_eq!(post_write_proof.span_count, SPANS_PER_TRACE as u64);
    assert_ne!(post_write_proof.merkle_root, cold_proof.merkle_root);
    assert!(
        verify_inclusion_proof_offline(&post_write_proof, &post_write_proof.merkle_root, &vk)
            .unwrap()
    );
    assert!(
        post_write_decoded <= 32,
        "post-write PROVE TRACE decoded {post_write_decoded} rows"
    );
    assert!(
        post_write_elapsed < Duration::from_secs(1),
        "post-write PROVE TRACE took {post_write_elapsed:?}"
    );

    // Existing flushed trace now commits to the updated root as well.
    let existing_after = db
        .prove_trace(&sample_tids_t0[0].to_hex(), "interleaved_t0")
        .unwrap();
    assert_eq!(existing_after.merkle_root, post_write_proof.merkle_root);
    assert_eq!(existing_after.tree_size, EXPECTED_TRACES_PER_TENANT + 1);

    // 5. Flush the new write, verify proof stays fast/targeted, and verify bit-for-bit parity
    //    with a freshly reopened database.
    db.flush().unwrap();
    let d3 = thread_decoded_span_rows();
    let t3 = Instant::now();
    let flushed_after = db
        .prove_trace(&new_tid.to_hex(), "interleaved_t0")
        .unwrap();
    let flushed_after_elapsed = t3.elapsed();
    let flushed_after_decoded = thread_decoded_span_rows() - d3;
    assert_eq!(flushed_after.merkle_root, post_write_proof.merkle_root);
    assert_eq!(flushed_after.tree_size, EXPECTED_TRACES_PER_TENANT + 1);
    assert!(
        flushed_after_decoded <= 32,
        "post-flush PROVE TRACE decoded {flushed_after_decoded} rows"
    );
    assert!(
        flushed_after_elapsed < Duration::from_secs(1),
        "post-flush PROVE TRACE took {flushed_after_elapsed:?}"
    );

    drop(db);
    let reopened = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let reopened_proof = reopened
        .prove_trace(&new_tid.to_hex(), "interleaved_t0")
        .unwrap();
    assert_eq!(reopened_proof.merkle_root, post_write_proof.merkle_root);
    assert_eq!(reopened_proof.tree_size, EXPECTED_TRACES_PER_TENANT + 1);

    eprintln!(
        "interleaved 120k (5 tenants) timings: cold={cold_elapsed:?} ({cold_decoded} rows) \
         warm={warm_elapsed:?} ({warm_decoded} rows) t3={t3_elapsed:?} ({t3_decoded} rows) \
         post_write={post_write_elapsed:?} ({post_write_decoded} rows) \
         post_flush={flushed_after_elapsed:?} ({flushed_after_decoded} rows)"
    );
}

#[test]
fn prove_trace_legacy_segment_without_proof_leaves_avoids_full_interleaved_decode() {
    use trajectdb::codec::varint;
    use trajectdb::crypto::crc32c::crc32c;

    let dir_modern = temp_dir("legacy_no_plv1_modern");
    let now = now_unix_nanos();
    let mut target_tid = TraceId::ZERO;
    let mut spans = Vec::with_capacity(500);
    for tr_i in 0..25u64 {
        for t_idx in 0..5u64 {
            let tid = TraceId::new_random();
            if t_idx == 0 && tr_i == 7 {
                target_tid = tid;
            }
            let tenant = format!("legacy_t{t_idx}");
            for s_i in 0..4u64 {
                let mut sp = make_span(
                    tid,
                    &tenant,
                    "legacy_span",
                    now + (tr_i * 20 + t_idx * 4 + s_i) * 10,
                );
                sp.step_index = s_i as u32;
                spans.push(sp);
            }
        }
    }

    let modern_root = {
        let db = TrajectDb::open(DbConfig::new(&dir_modern.0)).unwrap();
        db.ingest_spans(spans.clone()).unwrap();
        db.flush().unwrap();
        let proof = db.prove_trace(&target_tid.to_hex(), "legacy_t0").unwrap();
        assert_eq!(proof.tree_size, 25);
        proof.merkle_root
    };

    // Strip the "proof_leaves" section from the flushed .tseg file to simulate an upgraded
    // pre-PLV1 segment while keeping all other sections and CRCs valid.
    let seg_dir = dir_modern.0.join("segments");
    let seg_path = std::fs::read_dir(&seg_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("tseg"))
        .expect("expected flushed .tseg segment");
    let bytes = std::fs::read(&seg_path).unwrap();
    let magic = &bytes[bytes.len() - 4..];
    assert_eq!(magic, b"TSEG");
    let footer_offset =
        u64::from_le_bytes(bytes[bytes.len() - 20..bytes.len() - 12].try_into().unwrap()) as usize;
    let footer_len =
        u32::from_le_bytes(bytes[bytes.len() - 12..bytes.len() - 8].try_into().unwrap()) as usize;
    let fbuf = &bytes[footer_offset..footer_offset + footer_len];
    let mut pos = 0usize;
    let count = varint::decode_u64(fbuf, &mut pos).unwrap() as usize;
    let mut sections: Vec<(String, Vec<u8>)> = Vec::with_capacity(count);
    let mut min_section_off = footer_offset;
    for _ in 0..count {
        let nlen = varint::decode_u64(fbuf, &mut pos).unwrap() as usize;
        let name = std::str::from_utf8(&fbuf[pos..pos + nlen])
            .unwrap()
            .to_string();
        pos += nlen;
        let off = u64::from_le_bytes(fbuf[pos..pos + 8].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(fbuf[pos + 8..pos + 12].try_into().unwrap()) as usize;
        pos += 12;
        min_section_off = min_section_off.min(off);
        if name != "proof_leaves" && name != "section_crcs" {
            sections.push((name, bytes[off..off + len].to_vec()));
        }
    }

    let mut rebuilt = Vec::with_capacity(bytes.len());
    rebuilt.extend_from_slice(&bytes[..min_section_off]);
    let mut offsets: BTreeMap<String, (u64, u32)> = BTreeMap::new();
    let mut crc_pairs: Vec<(String, u32)> = Vec::with_capacity(sections.len());
    for (name, data) in &sections {
        let off = rebuilt.len() as u64;
        let len = data.len() as u32;
        rebuilt.extend_from_slice(data);
        offsets.insert(name.clone(), (off, len));
        crc_pairs.push((name.clone(), crc32c(data)));
    }
    let mut scrc_raw = Vec::new();
    scrc_raw.extend_from_slice(b"SCRC");
    scrc_raw.extend_from_slice(&(crc_pairs.len() as u32).to_le_bytes());
    for (name, c) in &crc_pairs {
        scrc_raw.extend_from_slice(&(name.len() as u16).to_le_bytes());
        scrc_raw.extend_from_slice(name.as_bytes());
        scrc_raw.extend_from_slice(&c.to_le_bytes());
    }
    let scrc_self = crc32c(&scrc_raw);
    scrc_raw.extend_from_slice(&scrc_self.to_le_bytes());
    let scrc_off = rebuilt.len() as u64;
    let scrc_len = scrc_raw.len() as u32;
    rebuilt.extend_from_slice(&scrc_raw);
    offsets.insert("section_crcs".into(), (scrc_off, scrc_len));

    let new_footer_off = rebuilt.len() as u64;
    varint::encode_u64(offsets.len() as u64, &mut rebuilt);
    for (name, (off, len)) in &offsets {
        varint::encode_u64(name.len() as u64, &mut rebuilt);
        rebuilt.extend_from_slice(name.as_bytes());
        rebuilt.extend_from_slice(&off.to_le_bytes());
        rebuilt.extend_from_slice(&len.to_le_bytes());
    }
    let new_footer_len = (rebuilt.len() as u64 - new_footer_off) as u32;
    rebuilt.extend_from_slice(&new_footer_off.to_le_bytes());
    rebuilt.extend_from_slice(&new_footer_len.to_le_bytes());
    let whole_crc = crc32c(&rebuilt);
    rebuilt.extend_from_slice(&whole_crc.to_le_bytes());
    rebuilt.extend_from_slice(b"TSEG");
    std::fs::write(&seg_path, &rebuilt).unwrap();

    // Reopen DB on the stripped pre-PLV1 segment and prove a legacy_t0 trace.
    let db = TrajectDb::open(DbConfig::new(&dir_modern.0)).unwrap();
    let d0 = thread_decoded_span_rows();
    let legacy_proof = db.prove_trace(&target_tid.to_hex(), "legacy_t0").unwrap();
    let decoded = thread_decoded_span_rows() - d0;

    assert_eq!(legacy_proof.tree_size, 25);
    assert_eq!(legacy_proof.merkle_root, modern_root);
    // Must decode ONLY legacy_t0's rows (~100 for candidate scan + ~100 for trace merge = ~204),
    // strictly avoiding decoding all 500 interleaved rows from unrelated tenants.
    assert!(
        decoded < 300,
        "legacy pre-PLV1 segment decoded {decoded} rows out of 500 (expected targeted tenant row decode)"
    );
}

/// Eight spans of one trace that share start time, span ID and step index.
fn tied_spans(tid: TraceId) -> Vec<Span> {
    let span_id = SpanId::new_random();
    let ts = now_unix_nanos();
    (1..=8u32)
        .map(|n| Span {
            trace_id: tid,
            span_id,
            kind: SpanKind::Llm,
            name: format!("copy_{n}"),
            start_ns: ts,
            end_ns: ts + 1_000,
            status: SpanStatus::Ok,
            output_text: format!("payload_{n}"),
            attributes: BTreeMap::from([
                ("tenant_id".into(), JsonValue::String("tenant_tie".into())),
                ("project_id".into(), JsonValue::String(format!("proj_{n}"))),
            ]),
            ..Span::default()
        })
        .collect()
}

#[test]
fn prove_trace_tied_spans_hash_the_same_in_any_order() {
    let tid = TraceId::new_random();
    let forward = tied_spans(tid);
    let mut reversed = forward.clone();
    reversed.reverse();
    let proofs: Vec<_> = [("tied_fwd", forward), ("tied_rev", reversed)]
        .into_iter()
        .map(|(tag, spans)| {
            let dir = temp_dir(tag);
            let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
            db.ingest_spans(spans).unwrap();
            db.flush().unwrap();
            db.prove_trace(&tid.to_hex(), "tenant_tie").unwrap()
        })
        .collect();
    assert_eq!((proofs[0].span_count, proofs[1].span_count), (8, 8));
    assert_eq!(proofs[0].content_hash, proofs[1].content_hash);
    assert_eq!(proofs[0].merkle_root, proofs[1].merkle_root);
}

#[test]
fn prove_trace_tied_spans_stable_across_rebuild_and_flush() {
    let dir = temp_dir("tied_rebuild");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(tied_spans(tid)).unwrap();
    let prove = || db.prove_trace(&tid.to_hex(), "tenant_tie").unwrap().content_hash;
    let live = prove();
    db.ingest_spans(tied_spans(TraceId::new_random()).split_off(7)).unwrap();
    assert_eq!(prove(), live);
    db.flush().unwrap();
    assert_eq!(prove(), live);
}
