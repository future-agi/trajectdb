//! End-to-End Verification Suite for v0.9:
//! 1. Lossless arbitrary-string `span_id`, exact-format `trace_id` & `parent_span_id` preservation
//!    (dashed UUIDs, ULIDs, uppercase hex, arbitrary FutureAGI `ObservationSpan.id`, zero overhead
//!    for canonical OTel hex IDs, JSON emission stripping internal `__trajectdb_raw_*` keys, and
//!    64-bit `SpanId` hash-collision immunity).
//! 2. `EvalScore::from_json` deterministic idempotency `score_id` derivation (`idempotency_key`
//!    and `(trace_id, span_id, name, version)`) + lossless raw ID preservation.
//! 3. `StatelessCompactor` cross-tenant LWW isolation (`SpanLwwKey`: `project_id` / `tenant_id` /
//!    `org_id` + `raw_span_id`) AND global O(1)-per-span LWW winner resolution across `start_ns`
//!    shifts and multi-chunk flushes.
//! 4. `.tidx` FST inverted index Unicode case-folding consistency with Rust `char::to_lowercase()`
//!    (Kelvin sign `'\u{212A}'` -> `'k'`, Turkish dotted `'İ'` -> `"i\u{0307}"`) end-to-end with
//!    `SegmentFstIndex` and SQL `SEARCH_TEXT`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::crc32c::{crc32c, crc32c_append};
use trajectdb::ingest::otlp::parse_otlp_json;
use trajectdb::model::eval::{
    derive_deterministic_score_id, derive_deterministic_score_id_scoped,
    derive_idempotent_score_id, derive_idempotent_score_id_scoped, EvalScore,
};
use trajectdb::model::ids::{
    SpanId, TraceId, ATTR_RAW_PARENT_SPAN_ID, ATTR_RAW_SPAN_ID, ATTR_RAW_TRACE_ID,
};
use trajectdb::model::span::{lww_winner_replaces, Span, SpanKind, SpanLwwKey, SpanStatus};
use trajectdb::storage::columnar_seg::{ColumnarSegment, ColumnarStore};
use trajectdb::storage::compactor::{ManifestCatalog, ManifestSegmentEntry, StatelessCompactor};
use trajectdb::storage::fst_index::{
    is_unicode_fold_queryable, FstQueryScope, SegmentFstIndex, TIX1_MAGIC, TIX2_MAGIC,
    TIX_HEADER_BYTES, TIX_TRAILER_BYTES, TIX_VERSION, TIX_VERSION_V1,
};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

fn make_temp_dir(tag: &str) -> PathBuf {
    let nonce = SpanId::new_random().to_hex();
    let dir = std::env::temp_dir().join(format!("trajectdb_v09_{tag}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn publish_segment(
    store: &Arc<dyn ObjectStore>,
    catalog: &ManifestCatalog,
    tmp_dir: &Path,
    seg_id: u64,
    spans: &[Span],
) {
    let built =
        ColumnarSegment::write_with_keyring(tmp_dir, seg_id, seg_id, seg_id, spans, None).unwrap();
    let raw = fs::read(&built.path).unwrap();
    let _ = fs::remove_file(&built.path);
    let tidx = trajectdb::storage::fst_index::tidx_path_for_segment(&built.path);
    let _ = fs::remove_file(&tidx);
    let key = catalog.segment_key(seg_id);
    store.put(&key, &raw).unwrap();
    let entry = ManifestSegmentEntry {
        segment_id: seg_id,
        filename: format!("seg_{seg_id:08}.tseg"),
        object_key: key,
        file_size_bytes: raw.len() as u64,
        row_count: built.zonemap.row_count as u64,
        min_start_ns: built.zonemap.min_start_ns,
        max_start_ns: built.zonemap.max_start_ns,
        min_lsn: built.zonemap.min_lsn,
        max_lsn: built.zonemap.max_lsn,
    };
    catalog
        .append_segments_cas("test-writer", &[entry], seg_id, 4)
        .unwrap();
}

// ── Test 1: Lossless Arbitrary-String SpanId & Exact-Format TraceId Round-Trip ──────────────────

#[test]
fn test_01_lossless_ids_roundtrip_zero_overhead_and_collision_safety() {
    // 1a. Canonical OTel lowercase hex IDs -> ZERO `__trajectdb_raw_*` attribute overhead!
    let canon_tid = "550e8400e29b41d4a716446655440000";
    let canon_sid = "0123456789abcdef";
    let canon_pid = "fedcba9876543210";
    let (tid_c, raw_tid_c) = TraceId::parse_lossless(canon_tid);
    let (sid_c, raw_sid_c) = SpanId::parse_lossless(canon_sid);
    assert_eq!(tid_c.to_hex(), canon_tid);
    assert_eq!(raw_tid_c, None, "canonical 32-hex trace_id must have None raw override");
    assert_eq!(sid_c.to_hex(), canon_sid);
    assert_eq!(raw_sid_c, None, "canonical 16-hex span_id must have None raw override");

    let canon_json = json::parse(&format!(
        r#"{{
            "trace_id": "{canon_tid}",
            "span_id": "{canon_sid}",
            "parent_span_id": "{canon_pid}",
            "name": "otel_standard_span",
            "start_ns": 1750000000000000000,
            "attributes": {{"env": "prod"}}
        }}"#
    ))
    .unwrap();
    let canon_span = Span::from_json(&canon_json).unwrap();
    assert!(
        !canon_span.attributes.contains_key(ATTR_RAW_TRACE_ID),
        "canonical OTel trace_id must not store __trajectdb_raw_trace_id"
    );
    assert!(
        !canon_span.attributes.contains_key(ATTR_RAW_SPAN_ID),
        "canonical OTel span_id must not store __trajectdb_raw_span_id"
    );
    assert!(
        !canon_span.attributes.contains_key(ATTR_RAW_PARENT_SPAN_ID),
        "canonical OTel parent_span_id must not store __trajectdb_raw_parent_span_id"
    );
    assert_eq!(canon_span.display_trace_id().as_ref(), canon_tid);
    assert_eq!(canon_span.display_span_id().as_ref(), canon_sid);
    assert_eq!(canon_span.display_parent_span_id().as_deref(), Some(canon_pid));

    // 1b. Non-canonical FutureAGI / Postgres IDs: dashed UUID trace_id, arbitrary ObservationSpan.id,
    //     ULID parent_span_id, uppercase hex, etc. -> 100% lossless round-trip!
    let dashed_uuid = "550e8400-e29b-41d4-a716-446655440000";
    let arbitrary_obs_id = "obs_span_9981-xyz";
    let ulid_parent = "01J9Z8Y7X6W5V4U3T2S1R0Q9P8";
    let (tid_d, raw_tid_d) = TraceId::parse_lossless(dashed_uuid);
    assert_eq!(tid_d, tid_c, "dashed UUID must map to exact same 16-byte binary TraceId");
    assert_eq!(raw_tid_d.as_deref(), Some(dashed_uuid));

    let (sid_a, raw_sid_a) = SpanId::parse_lossless(arbitrary_obs_id);
    assert!(!sid_a.is_zero());
    assert_eq!(raw_sid_a.as_deref(), Some(arbitrary_obs_id));

    let (_, raw_upper_sid) = SpanId::parse_lossless("0123456789ABCDEF");
    assert_eq!(raw_upper_sid.as_deref(), Some("0123456789ABCDEF"));

    let fg_json = json::parse(&format!(
        r#"{{
            "trace_id": "{dashed_uuid}",
            "id": "{arbitrary_obs_id}",
            "parent_id": "{ulid_parent}",
            "name": "futureagi_llm_call",
            "project_id": "proj_pg_join",
            "start_time": "2026-06-06T12:00:00Z",
            "attributes": {{"custom_tag": "pg_sync"}}
        }}"#
    ))
    .unwrap();
    let fg_span = Span::from_json(&fg_json).unwrap();
    assert_eq!(fg_span.trace_id, tid_c);
    assert_eq!(fg_span.display_trace_id().as_ref(), dashed_uuid);
    assert_eq!(fg_span.display_span_id().as_ref(), arbitrary_obs_id);
    assert_eq!(
        fg_span.display_parent_span_id().as_deref(),
        Some(ulid_parent)
    );

    // `Span::to_json` MUST emit exact lossless IDs AND strip `__trajectdb_raw_*` from `attributes`!
    let emitted = fg_span.to_json();
    assert_eq!(emitted.get("trace_id").and_then(|v| v.as_str()), Some(dashed_uuid));
    assert_eq!(emitted.get("span_id").and_then(|v| v.as_str()), Some(arbitrary_obs_id));
    assert_eq!(emitted.get("parent_span_id").and_then(|v| v.as_str()), Some(ulid_parent));
    let pub_attrs = emitted.get("attributes").and_then(|v| v.as_object()).unwrap();
    assert!(!pub_attrs.contains_key(ATTR_RAW_TRACE_ID));
    assert!(!pub_attrs.contains_key(ATTR_RAW_SPAN_ID));
    assert!(!pub_attrs.contains_key(ATTR_RAW_PARENT_SPAN_ID));
    assert_eq!(
        pub_attrs.get("custom_tag").and_then(|v| v.as_str()),
        Some("pg_sync")
    );

    // Round-trip through JSON -> bin -> `.tseg` columnar segment -> disk read!
    let reparsed = Span::from_json(&emitted).unwrap();
    let bin = reparsed.encode_bin();
    let decoded = Span::decode_bin(&bin).unwrap();
    assert_eq!(decoded.display_trace_id().as_ref(), dashed_uuid);
    assert_eq!(decoded.display_span_id().as_ref(), arbitrary_obs_id);
    assert_eq!(decoded.display_parent_span_id().as_deref(), Some(ulid_parent));

    let dir = make_temp_dir("lossless_seg");
    let seg = ColumnarSegment::write(&dir, 1, 1, 1, &[decoded.clone(), canon_span.clone()]).unwrap();
    let loaded = seg.read_all_spans().unwrap();
    assert_eq!(loaded.len(), 2);
    let fg_loaded = loaded.iter().find(|s| s.name == "futureagi_llm_call").unwrap();
    assert_eq!(fg_loaded.display_trace_id().as_ref(), dashed_uuid);
    assert_eq!(fg_loaded.display_span_id().as_ref(), arbitrary_obs_id);
    assert_eq!(fg_loaded.display_parent_span_id().as_deref(), Some(ulid_parent));
    let otel_loaded = loaded.iter().find(|s| s.name == "otel_standard_span").unwrap();
    assert!(!otel_loaded.attributes.contains_key(ATTR_RAW_SPAN_ID));
    assert!(!otel_loaded.attributes.contains_key(ATTR_RAW_TRACE_ID));

    // `Span::set_raw_ids` sets non-canonical IDs and clears internal attrs when reset to canonical!
    let mut manual = Span::default();
    manual.set_raw_ids(Some(dashed_uuid), Some("uuid-span-001"), Some("uuid-parent-001"));
    assert_eq!(manual.display_trace_id().as_ref(), dashed_uuid);
    assert_eq!(manual.display_span_id().as_ref(), "uuid-span-001");
    assert_eq!(manual.display_parent_span_id().as_deref(), Some("uuid-parent-001"));
    manual.set_raw_ids(Some(canon_tid), Some(canon_sid), Some(canon_pid));
    assert!(!manual.attributes.contains_key(ATTR_RAW_TRACE_ID));
    assert!(!manual.attributes.contains_key(ATTR_RAW_SPAN_ID));
    assert!(!manual.attributes.contains_key(ATTR_RAW_PARENT_SPAN_ID));

    // 1c. Forced 8-byte `SpanId` hash collision between two distinct arbitrary raw span IDs:
    //     `SpanLwwKey` MUST keep them distinct AND `StatelessCompactor` MUST retain BOTH!
    let collided_sid = SpanId([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
    let shared_tid = TraceId::new_random();
    let mut sp_col_a = Span {
        trace_id: shared_tid,
        span_id: collided_sid,
        name: "collision_span_a".into(),
        start_ns: 1_750_000_000_000_000_000,
        end_ns: 1_750_000_000_000_001_000,
        ..Default::default()
    };
    sp_col_a
        .attributes
        .insert("project_id".into(), JsonValue::String("proj_x".into()));
    sp_col_a.attributes.insert(
        ATTR_RAW_SPAN_ID.into(),
        JsonValue::String("obs_arbitrary_collision_A".into()),
    );
    sp_col_a
        .attributes
        .insert("_version".into(), JsonValue::Int(1));

    let mut sp_col_b = sp_col_a.clone();
    sp_col_b.name = "collision_span_b".into();
    sp_col_b.attributes.insert(
        ATTR_RAW_SPAN_ID.into(),
        JsonValue::String("obs_arbitrary_collision_B".into()),
    );

    assert_ne!(
        sp_col_a.lww_key(),
        sp_col_b.lww_key(),
        "distinct raw_span_id values with identical 8-byte SpanId must have distinct SpanLwwKeys"
    );

    let obj_dir = dir.join("obj_col");
    let scratch_dir = dir.join("scratch_col");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let catalog = ManifestCatalog::new(store.clone(), "trajectdb/collision");
    publish_segment(&store, &catalog, &dir, 1, &[sp_col_a]);
    publish_segment(&store, &catalog, &dir, 2, &[sp_col_b]);

    let compactor =
        StatelessCompactor::new("w-col", store.clone(), "trajectdb/collision", &scratch_dir, None)
            .unwrap();
    let rep = compactor.compact_once(4, 10_000).unwrap();
    assert!(rep.committed);
    assert_eq!(
        rep.compacted_rows, 2,
        "both spans with distinct raw_span_ids MUST survive compaction despite identical 8-byte SpanId"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 2: EvalScore Deterministic Idempotency ID + Lossless Raw ID Preservation ───────────────

#[test]
fn test_02_eval_score_deterministic_idempotency_and_lossless_ids() {
    let dashed_trace = "660f9511-f3ac-52e5-b827-557766551111";
    let obs_span_id = "obs_span_eval_7742-ulid";

    // 2a. Explicit `idempotency_key` -> deterministic `score_id` across retries!
    let idem_json = json::parse(&format!(
        r#"{{
            "idempotency_key": "retry-shard-batch-0042-row-7",
            "trace_id": "{dashed_trace}",
            "observation_id": "{obs_span_id}",
            "name": "faithfulness",
            "output_float": 0.96,
            "reason": "Grounded in cited policy."
        }}"#
    ))
    .unwrap();
    let sc1 = EvalScore::from_json(&idem_json).unwrap();
    let sc2 = EvalScore::from_json(&idem_json).unwrap();
    assert_eq!(sc1.score_id, sc2.score_id);
    assert_eq!(
        sc1.score_id,
        derive_idempotent_score_id("retry-shard-batch-0042-row-7")
    );
    assert_eq!(sc1.display_trace_id(), dashed_trace);
    assert_eq!(sc1.display_span_id().as_deref(), Some(obs_span_id));
    assert_eq!(sc1.display_rationale(), "Grounded in cited policy.");

    // `to_json` emits lossless original IDs & clean rationale, and round-trips through bin + JSON!
    let sc_json = sc1.to_json();
    assert_eq!(sc_json.get("trace_id").and_then(|v| v.as_str()), Some(dashed_trace));
    assert_eq!(sc_json.get("span_id").and_then(|v| v.as_str()), Some(obs_span_id));
    assert_eq!(
        sc_json.get("rationale").and_then(|v| v.as_str()),
        Some("Grounded in cited policy.")
    );
    let sc_bin_rt = EvalScore::decode_bin(&sc1.encode_bin()).unwrap();
    assert_eq!(sc_bin_rt.display_trace_id(), dashed_trace);
    assert_eq!(sc_bin_rt.display_span_id().as_deref(), Some(obs_span_id));
    assert_eq!(sc_bin_rt.display_rationale(), "Grounded in cited policy.");

    // 2b. Natural key `(trace_id, span_id, name, version)` without explicit `id` / `idempotency_key`
    //     generates deterministic `score_id` so multi-shard retries never duplicate!
    let natural_json = json::parse(&format!(
        r#"{{
            "trace_id": "{dashed_trace}",
            "span_id": "{obs_span_id}",
            "name": "hallucination_rate",
            "evaluator_version": "judge-v3",
            "_version": 7,
            "score": 0.04
        }}"#
    ))
    .unwrap();
    let nat1 = EvalScore::from_json(&natural_json).unwrap();
    let nat2 = EvalScore::from_json(&natural_json).unwrap();
    assert_eq!(nat1.score_id, nat2.score_id);
    assert_eq!(
        nat1.score_id,
        derive_deterministic_score_id(
            dashed_trace,
            Some(obs_span_id),
            "hallucination_rate",
            "judge-v3:7"
        )
    );
    assert_eq!(nat1.display_trace_id(), dashed_trace);
    assert_eq!(nat1.display_span_id().as_deref(), Some(obs_span_id));
    // Internal `__trajectdb_raw_*` keys are stripped from public rationale (keeping `_version` metadata)!
    assert!(!nat1.display_rationale().contains(ATTR_RAW_TRACE_ID));
    assert!(!nat1.display_rationale().contains(ATTR_RAW_SPAN_ID));
    assert_eq!(nat1.display_rationale(), r#"{"_version":7}"#);

    // Pure internal-ID-only rationale (no other FutureAGI metadata) is omitted cleanly in `to_json()`!
    let raw_only_json = json::parse(&format!(
        r#"{{
            "trace_id": "{dashed_trace}",
            "span_id": "{obs_span_id}",
            "name": "relevance",
            "evaluator_version": "judge-v4",
            "score": 0.91
        }}"#
    ))
    .unwrap();
    let raw_only = EvalScore::from_json(&raw_only_json).unwrap();
    assert_eq!(raw_only.display_trace_id(), dashed_trace);
    assert_eq!(raw_only.display_span_id().as_deref(), Some(obs_span_id));
    assert_eq!(raw_only.display_rationale(), "");
    assert!(raw_only.to_json().get("rationale").is_none());

    // Changing version yields a distinct deterministic `score_id`!
    let natural_v8 = json::parse(&format!(
        r#"{{
            "trace_id": "{dashed_trace}",
            "span_id": "{obs_span_id}",
            "name": "hallucination_rate",
            "evaluator_version": "judge-v3",
            "_version": 8,
            "score": 0.02
        }}"#
    ))
    .unwrap();
    let nat_v8 = EvalScore::from_json(&natural_v8).unwrap();
    assert_ne!(nat1.score_id, nat_v8.score_id);

    // 2c. Canonical hex IDs on `EvalScore` -> ZERO metadata added to `rationale`!
    let canon_score_json = json::parse(
        r#"{
            "score_id": "sc_canon_1",
            "trace_id": "aaaa1111bbbb2222cccc3333dddd4444",
            "span_id": "0123456789abcdef",
            "name": "clarity",
            "score": 0.9,
            "rationale": "Clean answer."
        }"#,
    )
    .unwrap();
    let sc_canon = EvalScore::from_json(&canon_score_json).unwrap();
    assert_eq!(sc_canon.rationale, "Clean answer.");
    assert_eq!(sc_canon.raw_trace_id(), None);
    assert_eq!(sc_canon.raw_span_id(), None);

    // 2d. Database retry proof: ingesting retried idempotent score twice stores EXACTLY 1 row!
    let dir = make_temp_dir("eval_idem_db");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.put_score(sc1).unwrap();
    db.put_score(sc2).unwrap();
    let res = db.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(
        res.rows[0][0].as_i64(),
        Some(1),
        "retried score with deterministic score_id MUST NOT duplicate in EvalLsmStore"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 3: Compactor Cross-Tenant LWW Isolation + `start_ns`-Changed Global LWW Dedup ──────────

#[test]
fn test_03_compactor_cross_tenant_lww_isolation_and_start_ns_shift_global_dedup() {
    let dir = make_temp_dir("compactor_lww_v09");
    let obj_dir = dir.join("obj");
    let seg_dir = dir.join("segs");
    let scratch_dir = dir.join("scratch");
    fs::create_dir_all(&seg_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/lww_isolation_v09";
    let catalog = ManifestCatalog::new(store.clone(), prefix);
    let base_ns = 1_780_000_000_000_000_000u64;

    let mk_lww_span = |tid: TraceId,
                       sid: SpanId,
                       start_ns: u64,
                       name: &str,
                       scope_key: &str,
                       scope_val: &str,
                       ver: u64,
                       deleted: bool| {
        let mut attrs = BTreeMap::new();
        if !scope_key.is_empty() {
            attrs.insert(scope_key.into(), JsonValue::String(scope_val.into()));
        }
        attrs.insert("_version".into(), JsonValue::Int(ver as i64));
        if deleted {
            attrs.insert("is_deleted".into(), JsonValue::Bool(true));
        }
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.into(),
            kind: SpanKind::Llm,
            start_ns,
            end_ns: start_ns + 1_000,
            status: SpanStatus::Ok,
            attributes: attrs,
            ..Default::default()
        }
    };

    // Part A: Cross-Tenant LWW Isolation (`project_id` AND `tenant_id`!)
    // Tenant A and Tenant B share the EXACT SAME `(trace_id, span_id)` pairs!
    let shared_tid_1 = TraceId::new_random();
    let shared_sid_overwrite = SpanId::new_random();
    let shared_sid_delete = SpanId::new_random();
    let shared_tid_2 = TraceId::new_random();
    let shared_sid_tenant_id = SpanId::new_random();

    let b_keep_1 = mk_lww_span(
        shared_tid_1,
        shared_sid_overwrite,
        base_ns + 100,
        "tenant_b_original_v1",
        "project_id",
        "tenant_b",
        1,
        false,
    );
    let b_keep_2 = mk_lww_span(
        shared_tid_1,
        shared_sid_delete,
        base_ns + 200,
        "tenant_b_survives_a_delete",
        "project_id",
        "tenant_b",
        1,
        false,
    );
    let b_keep_3 = mk_lww_span(
        shared_tid_2,
        shared_sid_tenant_id,
        base_ns + 300,
        "tenant_beta_via_tenant_id",
        "tenant_id",
        "beta",
        1,
        false,
    );

    // Tenant A starts at v1 in seg 1, then overwrites with v99 and deletes with v100 in seg 2!
    let a_orig_1 = mk_lww_span(
        shared_tid_1,
        shared_sid_overwrite,
        base_ns + 100,
        "tenant_a_old_v1",
        "project_id",
        "tenant_a",
        1,
        false,
    );
    let a_upd_1 = mk_lww_span(
        shared_tid_1,
        shared_sid_overwrite,
        base_ns + 100,
        "tenant_a_new_v99",
        "project_id",
        "tenant_a",
        99,
        false,
    );
    let a_del_2 = mk_lww_span(
        shared_tid_1,
        shared_sid_delete,
        base_ns + 200,
        "tenant_a_deleted_v100",
        "project_id",
        "tenant_a",
        100,
        true,
    );
    let a_del_3 = mk_lww_span(
        shared_tid_2,
        shared_sid_tenant_id,
        base_ns + 300,
        "tenant_alpha_deleted_v50",
        "tenant_id",
        "alpha",
        50,
        true,
    );

    // Verify `SpanLwwKey` equality/inequality directly
    assert_ne!(
        a_upd_1.lww_key(),
        b_keep_1.lww_key(),
        "different project_id must yield different SpanLwwKeys"
    );
    assert_ne!(
        a_del_3.lww_key(),
        b_keep_3.lww_key(),
        "different tenant_id must yield different SpanLwwKeys"
    );
    assert_eq!(
        a_orig_1.lww_key(),
        a_upd_1.lww_key(),
        "same tenant + trace_id + span_id must yield identical SpanLwwKey"
    );
    assert_eq!(
        a_orig_1.lww_key(),
        SpanLwwKey {
            tenant_scope: "tenant_a".into(),
            trace_id: shared_tid_1,
            span_id: shared_sid_overwrite,
            raw_span_id: None,
        }
    );

    // Part B: `start_ns`-Changed `_version` Global LWW Dedup across multi-chunk output!
    let shift_tid = TraceId::new_random();
    let shift_live_sid = SpanId::new_random();
    let shift_tomb_sid = SpanId::new_random();
    let shift_stale_del_sid = SpanId::new_random();

    // Segment 1 (27 rows < target_segment_rows=30): early timestamps + first 20 fillers
    let mut seg1_spans = vec![
        b_keep_1,
        b_keep_2,
        b_keep_3,
        a_orig_1,
        // `shift_live_sid` v1 at early start_ns
        mk_lww_span(
            shift_tid,
            shift_live_sid,
            base_ns + 1_000,
            "shifted_stale_v1",
            "project_id",
            "proj_shift",
            1,
            false,
        ),
        // `shift_tomb_sid` v1 live at early start_ns
        mk_lww_span(
            shift_tid,
            shift_tomb_sid,
            base_ns + 2_000,
            "shifted_victim_v1",
            "project_id",
            "proj_shift",
            1,
            false,
        ),
        // `shift_stale_del_sid` v5 live at early start_ns (MUST survive stale v2 delete later!)
        mk_lww_span(
            shift_tid,
            shift_stale_del_sid,
            base_ns + 3_000,
            "shifted_live_v5_wins",
            "project_id",
            "proj_shift",
            5,
            false,
        ),
    ];
    for i in 0..20u64 {
        seg1_spans.push(mk_lww_span(
            shift_tid,
            SpanId::new_random(),
            base_ns + 10_000 + i * 1_000,
            &format!("filler_{i:02}"),
            "project_id",
            "proj_shift",
            1,
            false,
        ));
    }

    // Segment 2 (20 rows < target_segment_rows=30): next 20 mid-timestamp fillers
    let mut seg2_fillers = Vec::with_capacity(20);
    for i in 20..40u64 {
        seg2_fillers.push(mk_lww_span(
            shift_tid,
            SpanId::new_random(),
            base_ns + 10_000 + i * 1_000,
            &format!("filler_{i:02}"),
            "project_id",
            "proj_shift",
            1,
            false,
        ));
    }

    // Segment 3 (6 rows < target_segment_rows=30): drastically shifted timestamps (`base_ns + 500_000_000`)
    // so v1 & v2 are far apart and separated by multiple chunk flushes!
    let seg3_spans = vec![
        a_upd_1,
        a_del_2,
        a_del_3,
        // `shift_live_sid` v2 at much later start_ns!
        mk_lww_span(
            shift_tid,
            shift_live_sid,
            base_ns + 500_000_000,
            "shifted_winner_v2",
            "project_id",
            "proj_shift",
            2,
            false,
        ),
        // `shift_tomb_sid` v2 TOMBSTONE at much later start_ns!
        mk_lww_span(
            shift_tid,
            shift_tomb_sid,
            base_ns + 500_000_100,
            "shifted_tombstone_v2",
            "project_id",
            "proj_shift",
            2,
            true,
        ),
        // `shift_stale_del_sid` STALE v2 tombstone at later start_ns (MUST be ignored vs v5!)
        mk_lww_span(
            shift_tid,
            shift_stale_del_sid,
            base_ns + 500_000_200,
            "shifted_stale_delete_v2",
            "project_id",
            "proj_shift",
            2,
            true,
        ),
    ];

    publish_segment(&store, &catalog, &seg_dir, 1, &seg1_spans);
    publish_segment(&store, &catalog, &seg_dir, 2, &seg2_fillers);
    publish_segment(&store, &catalog, &seg_dir, 3, &seg3_spans);

    let mut compactor =
        StatelessCompactor::new("worker-lww-v09", store.clone(), prefix, &scratch_dir, None)
            .unwrap();
    // Target 30 rows/chunk (> each input segment of 27/20/6 rows, < 46 total surviving spans!)
    // forcing multi-chunk output to prove global LWW winner resolution eliminates stale
    // early-timestamp versions BEFORE chunk 1 flushes!
    compactor.target_segment_rows = 30;

    let rep = compactor.compact_once(4, 100_000).unwrap();
    assert!(rep.committed, "compaction must commit cleanly");
    assert_eq!(rep.input_segments, 3);

    // Read ALL spans across ALL output segments in the committed manifest!
    let latest = catalog.load_latest().unwrap().unwrap();
    let live_segs = latest.all_segments(store.as_ref()).unwrap();
    assert!(
        live_segs.len() >= 2,
        "expected multi-chunk compacted output (>=2 segments), got {}",
        live_segs.len()
    );
    let mut out_spans = Vec::new();
    for entry in &live_segs {
        let remote = ColumnarSegment::open_remote(
            scratch_dir.join(format!("verify_{}", entry.filename)),
            entry.object_key.clone(),
            entry.file_size_bytes,
            store.clone(),
            None,
        )
        .unwrap();
        out_spans.extend(remote.read_all_spans().unwrap());
    }

    // Expected survivors:
    // - 3 Tenant B spans (100% isolated from Tenant A's v99 overwrite & v100/v50 deletes!)
    // - 1 Tenant A updated span (`tenant_a_new_v99`; `tenant_a_old_v1` replaced; deletes dropped!)
    // - 1 `shift_live_sid` winner (`shifted_winner_v2`; `shifted_stale_v1` eliminated!)
    // - 0 `shift_tomb_sid` (both v1 live and v2 shifted tombstone eliminated!)
    // - 1 `shift_stale_del_sid` winner (`shifted_live_v5_wins`; stale shifted v2 delete dropped!)
    // - 40 filler spans
    // Total = 46!
    assert_eq!(out_spans.len(), 46, "exact surviving row count mismatch");
    assert_eq!(rep.compacted_rows, 46);

    let names: Vec<&str> = out_spans.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"tenant_b_original_v1"));
    assert!(names.contains(&"tenant_b_survives_a_delete"));
    assert!(names.contains(&"tenant_beta_via_tenant_id"));
    assert!(names.contains(&"tenant_a_new_v99"));
    assert!(!names.contains(&"tenant_a_old_v1"));
    assert!(!names.contains(&"tenant_a_deleted_v100"));
    assert!(!names.contains(&"tenant_alpha_deleted_v50"));

    let shifted_live_matches: Vec<&Span> = out_spans
        .iter()
        .filter(|s| s.span_id == shift_live_sid)
        .collect();
    assert_eq!(
        shifted_live_matches.len(),
        1,
        "start_ns-shifted span must have EXACTLY 1 surviving version"
    );
    assert_eq!(shifted_live_matches[0].name, "shifted_winner_v2");
    assert_eq!(shifted_live_matches[0].start_ns, base_ns + 500_000_000);

    assert!(
        !out_spans.iter().any(|s| s.span_id == shift_tomb_sid),
        "start_ns-shifted tombstone MUST suppress earlier live version"
    );

    let stale_del_matches: Vec<&Span> = out_spans
        .iter()
        .filter(|s| s.span_id == shift_stale_del_sid)
        .collect();
    assert_eq!(stale_del_matches.len(), 1);
    assert_eq!(stale_del_matches[0].name, "shifted_live_v5_wins");

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 4: `.tidx` FST Unicode Case-Folding Fix (Kelvin Sign `'\u{212A}'` & Turkish `'İ'`) ─────

#[test]
fn test_04_tidx_unicode_case_folding_kelvin_and_turkish_i() {
    let dir = make_temp_dir("tidx_unicode_fold");
    let base_ns = 1_780_100_000_000_000_000u64;

    let mut sp_kelvin_core = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "reactor_telemetry".into(),
        kind: SpanKind::Llm,
        start_ns: base_ns,
        end_ns: base_ns + 500,
        status: SpanStatus::Ok,
        output_text: "Temperature stabilized at 300\u{212A}elvin in core chamber.".into(),
        ..Default::default()
    };
    sp_kelvin_core
        .attributes
        .insert("unit".into(), JsonValue::String("standard".into()));

    let mut sp_kelvin_attr = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "sensor_attr_only".into(),
        kind: SpanKind::Tool,
        start_ns: base_ns + 1_000,
        end_ns: base_ns + 1_500,
        status: SpanStatus::Ok,
        output_text: "normal reading".into(),
        ..Default::default()
    };
    sp_kelvin_attr
        .attributes
        .insert("scale".into(), JsonValue::String("\u{212A}elvin_probe".into()));

    let sp_turkish = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "turkish_node".into(),
        kind: SpanKind::Agent,
        start_ns: base_ns + 2_000,
        end_ns: base_ns + 2_500,
        status: SpanStatus::Ok,
        output_text: "Routed to qz\u{0130}c_node in \u{0130}stanbul.".into(),
        ..Default::default()
    };

    let sp_distractor = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "unrelated_span".into(),
        kind: SpanKind::Llm,
        start_ns: base_ns + 3_000,
        end_ns: base_ns + 3_500,
        status: SpanStatus::Ok,
        output_text: "Completely unrelated celsius message.".into(),
        ..Default::default()
    };

    let spans = vec![sp_kelvin_core, sp_kelvin_attr, sp_turkish, sp_distractor];

    // 4a. Direct `SegmentFstIndex` unit verification!
    let tidx_path = dir.join("seg_00000001.tidx");
    let span_refs: Vec<&Span> = spans.iter().collect();
    let fst = SegmentFstIndex::build_and_save(&tidx_path, 1, &span_refs, None).unwrap();

    // ASCII `'k'` queries MUST match Kelvin sign `'\u{212A}'` in core, attributes, and all-text!
    let core_hits = fst
        .search_substring_rows("kel", FstQueryScope::CoreAndPayload)
        .unwrap()
        .expect("ASCII 3-gram query must use FST index");
    assert_eq!(core_hits, vec![0], "'\u{212A}elvin' in output_text must match 'kel'");

    let core_300k = fst
        .search_substring_rows("0ke", FstQueryScope::CoreAndPayload)
        .unwrap()
        .unwrap();
    assert_eq!(core_300k, vec![0], "'300\u{212A}elvin' must match '0ke'");

    let attr_hits = fst
        .search_substring_rows("kelvin", FstQueryScope::AttributesOnly)
        .unwrap()
        .unwrap();
    assert_eq!(attr_hits, vec![1], "'\u{212A}elvin_probe' in attributes must match 'kelvin'");

    let all_hits = fst
        .search_substring_rows("kelvin", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(all_hits, vec![0, 1], "AllText 'kelvin' must hit both core and attribute Kelvin rows");

    // Non-ASCII needle with Kelvin sign folding to ASCII `"kelvin"` also uses FST cleanly!
    let kelvin_needle_hits = fst
        .search_substring_rows("\u{212A}elvin", FstQueryScope::AllText)
        .unwrap()
        .unwrap();
    assert_eq!(kelvin_needle_hits, vec![0, 1]);

    // Whole-word token query `'300kelvin'` matches `'300\u{212A}elvin'`!
    let word_hits = fst
        .search_word_tokens(&["300kelvin"], FstQueryScope::CoreAndPayload)
        .unwrap();
    assert_eq!(word_hits, vec![0]);

    // Turkish dotted `'İ'` (`"qz\u{0130}c_node".to_lowercase() == "qzi\u{0307}c_node"`) contains `"qzi"`!
    let turkish_hits = fst
        .search_substring_rows("qzi", FstQueryScope::CoreAndPayload)
        .unwrap()
        .unwrap();
    assert_eq!(turkish_hits, vec![2], "Turkish 'qz\u{0130}c_node' must index folded ASCII 3-gram 'qzi'");

    // 4b. Full end-to-end `TrajectDb` + flush (`.tseg` + `.tidx`) + SQL `SEARCH_TEXT` parity!
    let db_dir = dir.join("db");
    let mut cfg = DbConfig::new(&db_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let res_kel = db
        .query("SELECT name FROM spans WHERE SEARCH_TEXT('kelvin') ORDER BY name")
        .unwrap();
    let got_names: Vec<&str> = res_kel
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert_eq!(
        got_names,
        vec!["reactor_telemetry", "sensor_attr_only"],
        "SQL SEARCH_TEXT('kelvin') over flushed .tseg+.tidx must match Kelvin sign '\u{212A}' spans!"
    );

    let res_turk = db
        .query("SELECT name FROM spans WHERE SEARCH_TEXT('qzi') ORDER BY name")
        .unwrap();
    let got_turk: Vec<&str> = res_turk
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert_eq!(
        got_turk,
        vec!["turkish_node"],
        "SQL SEARCH_TEXT('qzi') over flushed .tseg+.tidx must match Turkish 'qz\u{0130}c_node' span!"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 5 (Round 3 P0 #10): `ColumnarStore::compact_all` Cross-Tenant + Strict Versioned LWW ───

#[test]
fn test_05_compact_all_cross_tenant_lww_and_version_resolution() {
    // 5a. Exhaustive `lww_winner_replaces` truth table
    assert!(lww_winner_replaces(1, false, 99, 2, false, 0)); // higher version wins even at lower rank
    assert!(!lww_winner_replaces(2, false, 0, 1, true, 99)); // stale delete loses to newer live
    assert!(lww_winner_replaces(5, false, 99, 5, true, 0)); // equal version: delete beats live
    assert!(!lww_winner_replaces(5, true, 0, 5, false, 99)); // equal version: live cannot beat delete
    assert!(lww_winner_replaces(5, false, 1, 5, false, 2)); // equal version & live: higher rank wins
    assert!(!lww_winner_replaces(5, false, 2, 5, false, 1)); // equal version & live: lower rank loses

    let dir = make_temp_dir("compact_all_lww");
    let mut store = ColumnarStore::open(&dir).unwrap();
    let base_ns = 1_780_200_000_000_000_000u64;

    let mk = |tid: TraceId,
              sid: SpanId,
              name: &str,
              proj: &str,
              ver: u64,
              del: bool,
              raw_sid: Option<&str>| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(proj.into()));
        attrs.insert("_version".into(), JsonValue::Int(ver as i64));
        if del {
            attrs.insert("is_deleted".into(), JsonValue::Bool(true));
        }
        if let Some(rs) = raw_sid {
            attrs.insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String(rs.into()));
        }
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.into(),
            kind: SpanKind::Llm,
            start_ns: base_ns,
            end_ns: base_ns + 500,
            status: SpanStatus::Ok,
            attributes: attrs,
            ..Default::default()
        }
    };

    let shared_tid = TraceId::new_random();
    let sid_cross_upd = SpanId::new_random();
    let sid_cross_del = SpanId::new_random();
    let sid_ver_order = SpanId::new_random();
    let sid_eq_ver_del = SpanId::new_random();
    let sid_hash_col = SpanId([0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44]);

    // Segment 1: Tenant B originals + newer v10 + equal-ver v7 tombstone + hash-collision A
    store
        .flush_spans(
            &[
                mk(shared_tid, sid_cross_upd, "tenant_b_orig", "tenant_b", 1, false, None),
                mk(shared_tid, sid_cross_del, "tenant_b_survives", "tenant_b", 1, false, None),
                mk(shared_tid, sid_cross_upd, "tenant_a_v1", "tenant_a", 1, false, None),
                mk(shared_tid, sid_ver_order, "newer_v10_in_seg1", "tenant_a", 10, false, None),
                mk(shared_tid, sid_eq_ver_del, "eq_ver_v7_delete", "tenant_a", 7, true, None),
                mk(
                    shared_tid,
                    sid_hash_col,
                    "col_raw_a",
                    "tenant_a",
                    1,
                    false,
                    Some("obs_raw_a"),
                ),
            ],
            1,
            1,
        )
        .unwrap();

    // Segment 2: Tenant A v50 update & v60 delete on shared IDs + STALE v3 + equal-ver v7 live + hash-collision B
    store
        .flush_spans(
            &[
                mk(shared_tid, sid_cross_upd, "tenant_a_v50", "tenant_a", 50, false, None),
                mk(shared_tid, sid_cross_del, "tenant_a_v60_del", "tenant_a", 60, true, None),
                mk(shared_tid, sid_ver_order, "stale_v3_in_seg2", "tenant_a", 3, false, None),
                mk(shared_tid, sid_eq_ver_del, "eq_ver_v7_live", "tenant_a", 7, false, None),
                mk(
                    shared_tid,
                    sid_hash_col,
                    "col_raw_b",
                    "tenant_a",
                    1,
                    false,
                    Some("obs_raw_b"),
                ),
            ],
            2,
            2,
        )
        .unwrap();

    let compacted = store.compact_all().unwrap();
    assert_eq!(compacted, 2);
    assert_eq!(store.segments.len(), 1);

    let out = store.segments[0].read_all_spans().unwrap();
    let names: Vec<&str> = out.iter().map(|s| s.name.as_str()).collect();

    assert!(names.contains(&"tenant_b_orig"), "Tenant B span must not be overwritten by Tenant A");
    assert!(names.contains(&"tenant_b_survives"), "Tenant B span must not be deleted by Tenant A");
    assert!(names.contains(&"tenant_a_v50"), "Tenant A v50 must replace Tenant A v1");
    assert!(!names.contains(&"tenant_a_v1"));
    assert!(!names.contains(&"tenant_a_v60_del"), "all-segment compaction must purge winning tombstone");
    assert!(names.contains(&"newer_v10_in_seg1"), "higher _version=10 in seg 1 must beat stale _version=3 in seg 2");
    assert!(!names.contains(&"stale_v3_in_seg2"));
    assert!(!names.contains(&"eq_ver_v7_live"), "equal-version delete in seg 1 must beat live in seg 2");
    assert!(!names.contains(&"eq_ver_v7_delete"));
    assert!(names.contains(&"col_raw_a"), "distinct raw_span_id A must survive hash collision");
    assert!(names.contains(&"col_raw_b"), "distinct raw_span_id B must survive hash collision");
    assert_eq!(out.len(), 6);

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 6 (Round 3 P0 #10): Cross-Bucket Tombstone Retention & No-Resurrection Proof ───────────

#[test]
fn test_06_stateless_compactor_cross_bucket_tombstone_retention_and_ttl() {
    let dir = make_temp_dir("compactor_tombstone_retention");
    let obj_dir = dir.join("obj");
    let seg_dir = dir.join("segs");
    let scratch_dir = dir.join("scratch");
    fs::create_dir_all(&seg_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/tombstone_retention";
    let catalog = ManifestCatalog::new(store.clone(), prefix);
    let hour_ns: u64 = 3_600_000_000_000;
    let base_ns = 1_780_300_000_000_000_000u64;

    let tid = TraceId::new_random();
    let victim_sid = SpanId::new_random();

    let mk = |sid: SpanId, start_ns: u64, name: &str, ver: u64, del: bool, body: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String("proj_ret".into()));
        attrs.insert("_version".into(), JsonValue::Int(ver as i64));
        if del {
            attrs.insert("is_deleted".into(), JsonValue::Bool(true));
        }
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.into(),
            kind: SpanKind::Llm,
            start_ns,
            end_ns: start_ns + 1_000,
            status: SpanStatus::Ok,
            output_text: body.into(),
            attributes: attrs,
            ..Default::default()
        }
    };

    // Bucket 1 (hour 0, 1 segment): older live v1 of `victim_sid` (will remain uncompacted in Round 1!)
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        1,
        &[mk(victim_sid, base_ns, "bucket1_live_v1", 1, false, "old_payload")],
    );

    // Bucket 2 (hour 2, 2 segments): v2 live (heavy payload) + v3 delete tombstone!
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        2,
        &[
            mk(victim_sid, base_ns + 2 * hour_ns, "bucket2_live_v2", 2, false, "heavy_payload_xyz"),
            mk(SpanId::new_random(), base_ns + 2 * hour_ns + 10, "b2_keep_1", 1, false, "ok"),
        ],
    );
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        3,
        &[
            mk(victim_sid, base_ns + 2 * hour_ns + 20, "bucket2_del_v3", 3, true, "tombstone_heavy_payload_should_be_stripped"),
            mk(SpanId::new_random(), base_ns + 2 * hour_ns + 30, "b2_keep_2", 1, false, "ok"),
        ],
    );

    // Round 1: compact ONLY Bucket 2 (default 1h time buckets -> Bucket 2 has 2 segs, Bucket 1 has 1 seg!)
    let mut compactor =
        StatelessCompactor::new("worker-ret", store.clone(), prefix, &scratch_dir, None).unwrap();
    let rep1 = compactor.compact_once(4, 100_000).unwrap();
    assert!(rep1.committed);
    assert_eq!(rep1.input_segments, 2, "Round 1 must compact only Bucket 2's 2 segments");

    // Verify Bucket 2's compacted output RETAINED a compact tombstone row for `victim_sid` (ver=3, is_deleted=true)
    // because Bucket 1 is still uncompacted!
    let m1 = catalog.load_latest().unwrap().unwrap();
    let segs1 = m1.all_segments(store.as_ref()).unwrap();
    assert_eq!(segs1.len(), 2, "Bucket 1 + compacted Bucket 2");
    let compacted_b2 = segs1.iter().find(|s| s.segment_id != 1).unwrap();
    let b2_remote = ColumnarSegment::open_remote(
        scratch_dir.join("verify_b2.tseg"),
        compacted_b2.object_key.clone(),
        compacted_b2.file_size_bytes,
        store.clone(),
        None,
    )
    .unwrap();
    let b2_spans = b2_remote.read_all_spans().unwrap();
    let retained_tomb = b2_spans
        .iter()
        .find(|s| s.span_id == victim_sid)
        .expect("compacted Bucket 2 MUST retain compact tombstone while Bucket 1 is uncompacted!");
    assert!(retained_tomb.is_lww_deleted());
    assert_eq!(retained_tomb.lww_version(), 3);
    assert!(
        retained_tomb.output_text.is_empty(),
        "retained compact tombstone must strip heavy payload"
    );

    // Round 2: compact ALL buckets together (24h bucket window -> Bucket 1 + compacted Bucket 2)!
    // Bucket 1's v1 MUST NOT resurrect, AND once no uncompacted buckets remain, the tombstone is purged!
    compactor.time_bucket_ns = 24 * hour_ns;
    let rep2 = compactor.compact_once(4, 100_000).unwrap();
    assert!(rep2.committed);
    assert_eq!(rep2.input_segments, 2);

    let m2 = catalog.load_latest().unwrap().unwrap();
    let segs2 = m2.all_segments(store.as_ref()).unwrap();
    assert_eq!(segs2.len(), 1);
    let final_remote = ColumnarSegment::open_remote(
        scratch_dir.join("verify_final.tseg"),
        segs2[0].object_key.clone(),
        segs2[0].file_size_bytes,
        store.clone(),
        None,
    )
    .unwrap();
    let final_spans = final_remote.read_all_spans().unwrap();
    assert!(
        !final_spans.iter().any(|s| s.span_id == victim_sid),
        "Bucket 1 live v1 MUST NEVER resurrect, and tombstone must purge once all buckets compact!"
    );
    let final_names: Vec<&str> = final_spans.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(final_names.len(), 2);
    assert!(final_names.contains(&"b2_keep_1"));
    assert!(final_names.contains(&"b2_keep_2"));

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 7 (Round 3 P0 #5): Tenant-Scoped EvalScore IDs & LSM Key Isolation ────────────────────

#[test]
fn test_07_tenant_scoped_eval_score_ids_and_lsm_key_isolation() {
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();

    // 7a. Scoped idempotency & natural deterministic score IDs isolate Tenant A vs Tenant B!
    assert_ne!(
        derive_idempotent_score_id_scoped("tenant_a", "same-idem-key"),
        derive_idempotent_score_id_scoped("tenant_b", "same-idem-key"),
        "same idempotency_key across different tenants MUST derive distinct score_ids"
    );
    assert_eq!(
        derive_idempotent_score_id_scoped("", "same-idem-key"),
        derive_idempotent_score_id("same-idem-key")
    );
    assert_ne!(
        derive_deterministic_score_id_scoped("tenant_a", &tid_hex, Some(&sid_hex), "faithfulness", "v1"),
        derive_deterministic_score_id_scoped("tenant_b", &tid_hex, Some(&sid_hex), "faithfulness", "v1"),
        "same natural key across different tenants MUST derive distinct score_ids"
    );
    assert_eq!(
        derive_deterministic_score_id_scoped("", &tid_hex, Some(&sid_hex), "faithfulness", "v1"),
        derive_deterministic_score_id(&tid_hex, Some(&sid_hex), "faithfulness", "v1")
    );

    // `EvalScore::from_json` automatically hashes `project_id`/`tenant_id` into deterministic IDs!
    let sc_a_json = json::parse(&format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"quality","evaluator_version":"v2","project_id":"tenant_a","idempotency_key":"k1","score":0.9}}"#
    ))
    .unwrap();
    let sc_b_json = json::parse(&format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"quality","evaluator_version":"v2","project_id":"tenant_b","idempotency_key":"k1","score":0.1}}"#
    ))
    .unwrap();
    let mut sc_a = EvalScore::from_json(&sc_a_json).unwrap();
    let mut sc_b = EvalScore::from_json(&sc_b_json).unwrap();
    assert_ne!(sc_a.score_id, sc_b.score_id);

    // 7b. Even if two tenants supply the EXACT SAME explicit `score_id`, `EvalScore::lsm_key()`
    //     includes `tenant_scope` (while preserving `{trace_id_hex}:` prefix for `scores_for_trace`!)
    sc_a.score_id = "shared_explicit_id".into();
    sc_b.score_id = "shared_explicit_id".into();
    sc_a.set_tenant_scope("tenant_a");
    sc_b.set_tenant_scope("tenant_b");
    assert!(sc_a.lsm_key().starts_with(&format!("{tid_hex}:")));
    assert!(sc_b.lsm_key().starts_with(&format!("{tid_hex}:")));
    assert_ne!(sc_a.lsm_key(), sc_b.lsm_key());
    assert_ne!(sc_a.lww_key(), sc_b.lww_key());

    // Both scores survive independently in `TrajectDb` (Tenant B cannot overwrite Tenant A's score)!
    let dir = make_temp_dir("score_tenant_key_db");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.put_score(sc_a).unwrap();
    db.put_score(sc_b).unwrap();
    let res = db.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(
        res.rows[0][0].as_i64(),
        Some(2),
        "cross-tenant scores with colliding score_id MUST remain isolated in EvalLsmStore"
    );

    // 7c. Colliding 8-byte `SpanId` with distinct `raw_span_id` on `EvalScore::lsm_key()`!
    let mut sc_raw_1 = EvalScore::from_json(&json::parse(&format!(
        r#"{{"score_id":"sc_raw","trace_id":"{tid_hex}","span_id":"obs_score_A","name":"safety","score":1.0}}"#
    )).unwrap()).unwrap();
    let mut sc_raw_2 = EvalScore::from_json(&json::parse(&format!(
        r#"{{"score_id":"sc_raw","trace_id":"{tid_hex}","span_id":"obs_score_B","name":"safety","score":0.0}}"#
    )).unwrap()).unwrap();
    // Force identical 8-byte binary `SpanId`
    let col_sid = SpanId([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]);
    sc_raw_1.span_id = Some(col_sid);
    sc_raw_2.span_id = Some(col_sid);
    assert_ne!(
        sc_raw_1.lsm_key(),
        sc_raw_2.lsm_key(),
        "EvalScore::lsm_key must include lossless raw_span_id to prevent 64-bit hash collision"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 8 (Round 3 P1s): OTLP Lossless Raw IDs + `TIX2` vs Legacy `TIX1` Read-Compat ──────────

#[test]
fn test_08_otlp_lossless_raw_ids_and_tix2_vs_legacy_tix1_compat() {
    // 8a. OTLP JSON ingest preserves non-canonical raw trace/span/parent IDs & blocks spoofing!
    let dashed_tid = "550e8400-e29b-41d4-a716-446655440000";
    let custom_sid = "obs_otlp_span_99";
    let ulid_pid = "01J9Z8Y7X6W5V4U3T2S1R0Q9P8";
    let canon_tid = "aaaa1111bbbb2222cccc3333dddd4444";
    let canon_sid = "0123456789abcdef";

    let otlp_payload = format!(
        r#"{{
            "resourceSpans": [{{
                "resource": {{"attributes": [{{"key": "service.name", "value": {{"stringValue": "agent-svc"}}}}]}},
                "scopeSpans": [{{
                    "spans": [
                        {{
                            "traceId": "{dashed_tid}",
                            "spanId": "{custom_sid}",
                            "parentSpanId": "{ulid_pid}",
                            "name": "otlp_non_canon",
                            "startTimeUnixNano": 1780400000000000000,
                            "endTimeUnixNano": 1780400000001000000,
                            "attributes": [
                                {{"key": "{ATTR_RAW_SPAN_ID}", "value": {{"stringValue": "spoofed_id"}}}}
                            ]
                        }},
                        {{
                            "traceId": "{canon_tid}",
                            "spanId": "{canon_sid}",
                            "name": "otlp_canon",
                            "startTimeUnixNano": 1780400000002000000,
                            "endTimeUnixNano": 1780400000003000000,
                            "attributes": [
                                {{"key": "{ATTR_RAW_SPAN_ID}", "value": {{"stringValue": "spoofed_canon"}}}}
                            ]
                        }}
                    ]
                }}]
            }}]
        }}"#
    );

    let parsed = parse_otlp_json(&otlp_payload).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].display_trace_id().as_ref(), dashed_tid);
    assert_eq!(parsed[0].display_span_id().as_ref(), custom_sid);
    assert_eq!(parsed[0].display_parent_span_id().as_deref(), Some(ulid_pid));
    // Canonical OTel span MUST have zero `__trajectdb_raw_*` attributes (spoofed key stripped!)
    assert!(!parsed[1].attributes.contains_key(ATTR_RAW_TRACE_ID));
    assert!(!parsed[1].attributes.contains_key(ATTR_RAW_SPAN_ID));
    assert!(!parsed[1].attributes.contains_key(ATTR_RAW_PARENT_SPAN_ID));
    assert_eq!(parsed[1].display_trace_id().as_ref(), canon_tid);
    assert_eq!(parsed[1].display_span_id().as_ref(), canon_sid);

    // 8b. `TIX2` format magic/version + `is_unicode_fold_queryable` + legacy `TIX1` read-compat!
    assert!(is_unicode_fold_queryable("kelvin"));
    assert!(is_unicode_fold_queryable("\u{212A}elvin"));
    assert!(!is_unicode_fold_queryable("ab"));
    assert!(!is_unicode_fold_queryable("日本語"));

    let sp_kel = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "reactor_core".into(),
        output_text: "Temp 300\u{212A}elvin stable".into(),
        start_ns: 1_780_400_000_000_000_000,
        end_ns: 1_780_400_000_001_000_000,
        ..Default::default()
    };
    let sp_other = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "other_node".into(),
        output_text: "normal stdout".into(),
        start_ns: 1_780_400_000_002_000_000,
        end_ns: 1_780_400_000_003_000_000,
        ..Default::default()
    };
    let refs = [&sp_kel, &sp_other];
    let tix2_bytes = SegmentFstIndex::build_bytes(7, &refs, None).unwrap();
    assert_eq!(&tix2_bytes[0..4], TIX2_MAGIC);
    assert_eq!(
        u32::from_le_bytes(tix2_bytes[4..8].try_into().unwrap()),
        TIX_VERSION
    );
    let fst2 = SegmentFstIndex::from_bytes(tix2_bytes.clone()).unwrap();
    assert_eq!(fst2.format_version(), TIX_VERSION);
    assert_eq!(
        fst2.search_substring_rows("kelvin", FstQueryScope::CoreAndPayload)
            .unwrap(),
        Some(vec![0])
    );
    assert_eq!(
        fst2.search_substring_rows("\u{212A}elvin", FstQueryScope::CoreAndPayload)
            .unwrap(),
        Some(vec![0])
    );

    // Construct a valid legacy `TIX1` (version=1) binary image from `tix2_bytes` (rewriting header
    // magic+version, trailer magic, footer CRC32C, and full-file CRC32C) to verify BOTH:
    // 1. Backward read-compat for v0.8 `TIX1` files
    // 2. Safe `Ok(None)` scan fallback on `TIX1` for non-ASCII / `'k'` / `'i'` case-folding queries!
    let mut tix1_bytes = tix2_bytes;
    let footer_off = u64::from_le_bytes(tix1_bytes[64..72].try_into().unwrap()) as usize;
    let footer_len = u64::from_le_bytes(tix1_bytes[72..80].try_into().unwrap()) as usize;
    tix1_bytes[0..4].copy_from_slice(TIX1_MAGIC);
    tix1_bytes[4..8].copy_from_slice(&TIX_VERSION_V1.to_le_bytes());
    let foot_body = &tix1_bytes[footer_off..footer_off + footer_len - 4];
    let new_foot_crc = crc32c_append(crc32c(&tix1_bytes[..TIX_HEADER_BYTES]), foot_body);
    let foot_crc_off = footer_off + footer_len - 4;
    tix1_bytes[foot_crc_off..foot_crc_off + 4].copy_from_slice(&new_foot_crc.to_le_bytes());
    let len = tix1_bytes.len();
    let new_file_crc = crc32c(&tix1_bytes[..len - TIX_TRAILER_BYTES]);
    tix1_bytes[len - TIX_TRAILER_BYTES..len - 4].copy_from_slice(&new_file_crc.to_le_bytes());
    tix1_bytes[len - 4..len].copy_from_slice(TIX1_MAGIC);

    let fst1 = SegmentFstIndex::from_bytes(tix1_bytes).expect("legacy TIX1 must open cleanly");
    assert_eq!(fst1.format_version(), TIX_VERSION_V1);
    // Safe ASCII query (no 'k'/'i') still accelerates via legacy TIX1!
    assert_eq!(
        fst1.search_substring_rows("reactor", FstQueryScope::CoreAndPayload)
            .unwrap(),
        Some(vec![0])
    );
    // Case-folding-sensitive queries ('k', 'i', non-ASCII) MUST fall back to full scan (`None`) on TIX1!
    assert_eq!(
        fst1.search_substring_rows("kelvin", FstQueryScope::CoreAndPayload)
            .unwrap(),
        None,
        "legacy TIX1 must fall back to scan on 'k' queries to prevent Kelvin sign false negatives"
    );
    assert_eq!(
        fst1.search_substring_rows("\u{212A}elvin", FstQueryScope::CoreAndPayload)
            .unwrap(),
        None,
        "legacy TIX1 must fall back to scan on non-ASCII queries"
    );
    assert_eq!(
        fst1.search_substring_rows("qzi", FstQueryScope::CoreAndPayload)
            .unwrap(),
        None,
        "legacy TIX1 must fall back to scan on 'i' queries to prevent Turkish 'İ' false negatives"
    );
}



#[test]
fn traces_filter_with_versions() {
    let dir = make_temp_dir("traces_versions");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let base_ns = 1_742_000_000_000_000_000u64;

    // Org-scoped RLS role stamps a single `lww_tenant_scope` (`org_id=o1`) so rewriting
    // `project_id` from `'p'` to `'q2'` with higher `_version` shares the exact same `SpanLwwKey`.
    db.query("CREATE ROLE admin_ver SUPERUSER API_KEY 'sk_adm_ver'")
        .unwrap();
    db.query_as_role(
        "CREATE ROLE org_writer WRITE API_KEY 'sk_org_w'",
        Some("admin_ver"),
    )
    .unwrap();
    db.query_as_role("GRANT WRITE ON * TO org_writer", Some("admin_ver"))
        .unwrap();
    db.query_as_role(
        "CREATE POLICY pol_org_w ON spans FOR org_writer USING (org_id = 'o1')",
        Some("admin_ver"),
    )
    .unwrap();

    let make_versioned_trace =
        |proj: Option<&str>, env: Option<&str>, ver: i64, offset: u64| -> (TraceId, SpanId, SpanId, Vec<Span>) {
            let tid = TraceId::new_random();
            let root_id = SpanId::new_random();
            let child_id = SpanId::new_random();
            let mut attrs = BTreeMap::new();
            attrs.insert("_version".into(), JsonValue::Int(ver));
            attrs.insert("org_id".into(), JsonValue::String("o1".into()));
            if let Some(pv) = proj {
                attrs.insert("project_id".into(), JsonValue::String(pv.into()));
            }
            if let Some(ev) = env {
                attrs.insert("environment".into(), JsonValue::String(ev.into()));
            }
            let root = Span {
                trace_id: tid,
                span_id: root_id,
                parent_span_id: None,
                name: "root".into(),
                kind: SpanKind::Llm,
                model: "gpt-4o".into(),
                start_ns: base_ns + offset,
                end_ns: base_ns + offset + 10_000,
                status: SpanStatus::Ok,
                attributes: attrs.clone(),
                ..Default::default()
            };
            let child = Span {
                trace_id: tid,
                span_id: child_id,
                parent_span_id: Some(root_id),
                name: "child".into(),
                kind: SpanKind::Llm,
                model: "gpt-4o".into(),
                start_ns: base_ns + offset + 2_000,
                end_ns: base_ns + offset + 8_000,
                status: SpanStatus::Ok,
                attributes: attrs,
                ..Default::default()
            };
            (tid, root_id, child_id, vec![root, child])
        };

    let (tid_p, root_p, child_p, spans_p) = make_versioned_trace(Some("p"), Some("env_p"), 1, 0);
    let (_tid_q, _, _, spans_q) = make_versioned_trace(Some("q"), Some("env_q"), 1, 100_000);
    let (_tid_none, _, _, spans_none) = make_versioned_trace(None, None, 1, 200_000);
    db.ingest_spans_as_role(spans_p, Some("org_writer"))
        .expect("ingest p v1");
    db.ingest_spans_as_role(spans_q, Some("org_writer"))
        .expect("ingest q v1");
    db.ingest_spans_as_role(spans_none, Some("org_writer"))
        .expect("ingest none v1");
    db.flush().expect("flush v1");

    // Rewrite trace `p` spans to project_id = 'q2' and environment = 'env_q2' with higher `_version = 2`.
    let mut v2_attrs = BTreeMap::new();
    v2_attrs.insert("_version".into(), JsonValue::Int(2));
    v2_attrs.insert("org_id".into(), JsonValue::String("o1".into()));
    v2_attrs.insert("project_id".into(), JsonValue::String("q2".into()));
    v2_attrs.insert("environment".into(), JsonValue::String("env_q2".into()));
    let root_v2 = Span {
        trace_id: tid_p,
        span_id: root_p,
        parent_span_id: None,
        name: "root".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns,
        end_ns: base_ns + 10_000,
        status: SpanStatus::Ok,
        attributes: v2_attrs.clone(),
        ..Default::default()
    };
    let child_v2 = Span {
        trace_id: tid_p,
        span_id: child_p,
        parent_span_id: Some(root_p),
        name: "child".into(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: base_ns + 2_000,
        end_ns: base_ns + 8_000,
        status: SpanStatus::Ok,
        attributes: v2_attrs,
        ..Default::default()
    };
    db.ingest_spans_as_role(vec![root_v2, child_v2], Some("org_writer"))
        .expect("ingest p->q2 v2");

    let check = |db: &TrajectDb, stage: &str| {
        assert_eq!(
            db.query("SELECT * FROM traces WHERE project_id = 'p'")
                .unwrap()
                .rows
                .len(),
            0,
            "{stage}: SELECT * WHERE project_id = 'p' must be 0 after LWW rewrite"
        );
        assert_eq!(
            db.query("SELECT trace_id FROM traces WHERE project_id = 'p'")
                .unwrap()
                .rows
                .len(),
            0,
            "{stage}: SELECT trace_id WHERE project_id = 'p' must be 0 after LWW rewrite"
        );
        assert_eq!(
            db.query("SELECT * FROM traces WHERE environment = 'env_p'")
                .unwrap()
                .rows
                .len(),
            0,
            "{stage}: SELECT * WHERE environment = 'env_p' must be 0 after LWW rewrite"
        );
        let r_star = db
            .query("SELECT * FROM traces WHERE project_id = 'q2'")
            .unwrap();
        assert_eq!(
            r_star.rows.len(),
            1,
            "{stage}: SELECT * WHERE project_id = 'q2' must return rewritten trace"
        );
        assert_eq!(r_star.rows[0][0].as_str(), Some(tid_p.to_hex().as_str()));
        let r_tid = db
            .query("SELECT trace_id FROM traces WHERE project_id = 'q2'")
            .unwrap();
        assert_eq!(
            r_tid.rows.len(),
            1,
            "{stage}: SELECT trace_id WHERE project_id = 'q2' must return rewritten trace"
        );
        let r_depth = db
            .query("SELECT trace_id, max_depth FROM traces WHERE project_id = 'q2'")
            .unwrap();
        assert_eq!(
            r_depth.rows.len(),
            1,
            "{stage}: SELECT trace_id, max_depth WHERE project_id = 'q2' must return rewritten trace"
        );
        let r_env = db
            .query("SELECT * FROM traces WHERE environment = 'env_q2'")
            .unwrap();
        assert_eq!(r_env.rows.len(), 1);
    };

    check(&db, "mem+seg");
    db.flush().expect("flush v2");
    check(&db, "flushed");
    drop(db);
    let reopened = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db");
    check(&reopened, "reopened");

    let _ = fs::remove_dir_all(&dir);
}
