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

    let mut sp_step1 = Span {
        trace_id: tid,
        span_id: shared_sid,
        kind: SpanKind::Llm,
        name: "step_one".into(),
        start_ns: ts,
        end_ns: ts + 1_000,
        step_index: 1,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("tenant_id".into(), JsonValue::String("tenant_tie".into())),
            ("project_id".into(), JsonValue::String("proj_1".into())),
        ]),
        ..Span::default()
    };
    sp_step1.output_text = "first".into();

    let mut sp_step2 = Span {
        trace_id: tid,
        span_id: shared_sid,
        kind: SpanKind::Llm,
        name: "step_two".into(),
        start_ns: ts,
        end_ns: ts + 1_000,
        step_index: 2,
        status: SpanStatus::Ok,
        attributes: BTreeMap::from([
            ("tenant_id".into(), JsonValue::String("tenant_tie".into())),
            ("project_id".into(), JsonValue::String("proj_2".into())),
        ]),
        ..Span::default()
    };
    sp_step2.output_text = "second".into();

    let dir_fwd = temp_dir("tiebreak_fwd");
    let db_fwd = TrajectDb::open(DbConfig::new(&dir_fwd.0)).unwrap();
    db_fwd
        .ingest_spans(vec![sp_step1.clone(), sp_step2.clone()])
        .unwrap();
    db_fwd.flush().unwrap();

    let dir_rev = temp_dir("tiebreak_rev");
    let db_rev = TrajectDb::open(DbConfig::new(&dir_rev.0)).unwrap();
    db_rev.ingest_spans(vec![sp_step2, sp_step1]).unwrap();
    db_rev.flush().unwrap();

    let p_fwd = db_fwd.prove_trace(&tid.to_hex(), "tenant_tie").unwrap();
    let p_rev = db_rev.prove_trace(&tid.to_hex(), "tenant_tie").unwrap();
    assert_eq!(p_fwd.span_count, 2);
    assert_eq!(p_rev.span_count, 2);
    assert_eq!(p_fwd.content_hash, p_rev.content_hash);
    assert_eq!(p_fwd.merkle_root, p_rev.merkle_root);
}
