//! End-to-end storage hardening tests:
//! 1. Empty (0-byte) `segments/MANIFEST` and `eval_lsm/LSM_MANIFEST` fail closed as corruption
//!    instead of opening empty and reusing segment ID 1 to destroy persisted data.
//! 2. Corrupt custom-table metadata (`catalog.json`, table `manifest.json`, pending `tables-*.ddl`)
//!    reports the exact file path and actionable recovery guidance.
//! 3. Missing/emptied span chunk packfiles (`chunks/pack_*.pak`) fail `/readyz`, `CHECK TABLE spans`,
//!    and `doctor` immediately instead of only failing later on text reads.
//! 4. Plaintext `segments/catalog.zidx` purges/rebuilds without retaining erased tenant attributes
//!    after GDPR user deletion / trace purge + compaction + restart.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::lz4;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, TrajectDb};

const BASE_NS: u64 = 1_781_000_000_000_000_000;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_storage_hardening_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg
}

fn make_span(
    tid: TraceId,
    sid: SpanId,
    user_id: &str,
    model: &str,
    tool_name: &str,
    output_text: &str,
    attrs: BTreeMap<String, JsonValue>,
) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        name: "llm.call".into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS,
        end_ns: BASE_NS + 10_000,
        status: SpanStatus::Ok,
        user_id: user_id.into(),
        model: model.into(),
        tool_name: tool_name.into(),
        output_text: output_text.into(),
        attributes: attrs,
        ..Span::default()
    }
}

fn http_get(path: &str) -> HttpRequest {
    HttpRequest {
        method: "GET".into(),
        path: path.into(),
        query: String::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    }
}

/// 1. Empty (0-byte) `segments/MANIFEST` and `eval_lsm/LSM_MANIFEST` must fail closed as corruption
///    on open instead of opening healthy/empty and later overwriting `seg_00000001.tseg`.
#[test]
fn test_empty_segments_and_lsm_manifests_fail_closed_without_data_loss() {
    let dir = make_temp_dir("empty_manifests");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    {
        let db = TrajectDb::open(test_cfg(&dir)).unwrap();
        db.ingest_span(make_span(
            tid,
            sid,
            "u_manifest",
            "gpt-4o",
            "tool_a",
            "persisted span output before manifest truncation",
            BTreeMap::new(),
        ))
        .unwrap();
        // Also populate eval_lsm via a relational user table so LSM_MANIFEST is persisted.
        db.query("CREATE TABLE manifest_probe (id INT PRIMARY KEY, note TEXT)")
            .unwrap();
        db.query("INSERT INTO manifest_probe VALUES (1, 'keep_me')")
            .unwrap();
        db.flush().unwrap();
    }

    let seg_manifest = dir.join("segments").join("MANIFEST");
    let seg_one = dir.join("segments").join("seg_00000001.tseg");
    assert!(seg_manifest.is_file(), "segments/MANIFEST must exist after flush");
    assert!(seg_one.is_file(), "seg_00000001.tseg must exist after flush");
    let saved_seg_manifest = fs::read(&seg_manifest).unwrap();
    let saved_seg_one = fs::read(&seg_one).unwrap();

    // Truncate segments/MANIFEST to 0 bytes -> open MUST fail closed as corruption.
    fs::write(&seg_manifest, b"").unwrap();
    let open_err = match TrajectDb::open(test_cfg(&dir)) {
        Ok(_) => panic!("0-byte segments/MANIFEST must fail closed on open"),
        Err(e) => e.to_string(),
    };
    assert!(
        open_err.to_ascii_lowercase().contains("manifest")
            || open_err.to_ascii_lowercase().contains("corrupt"),
        "expected manifest corruption error, got: {open_err}"
    );
    assert_eq!(
        fs::read(&seg_one).unwrap(),
        saved_seg_one,
        "failed open must not modify or overwrite seg_00000001.tseg"
    );

    // Restore segments/MANIFEST and test 0-byte eval_lsm/LSM_MANIFEST.
    fs::write(&seg_manifest, &saved_seg_manifest).unwrap();
    let lsm_manifest = dir.join("eval_lsm").join("LSM_MANIFEST");
    assert!(lsm_manifest.is_file(), "eval_lsm/LSM_MANIFEST must exist after flush");
    let saved_lsm_manifest = fs::read(&lsm_manifest).unwrap();
    fs::write(&lsm_manifest, b"").unwrap();
    let lsm_err = match TrajectDb::open(test_cfg(&dir)) {
        Ok(_) => panic!("0-byte eval_lsm/LSM_MANIFEST must fail closed on open"),
        Err(e) => e.to_string(),
    };
    assert!(
        lsm_err.to_ascii_lowercase().contains("lsm_manifest")
            || lsm_err.to_ascii_lowercase().contains("corrupt"),
        "expected LSM_MANIFEST corruption error, got: {lsm_err}"
    );

    // Restore LSM_MANIFEST and verify all original data is intact.
    fs::write(&lsm_manifest, &saved_lsm_manifest).unwrap();
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    let spans = db.get_trace_spans_hydrated(&tid).unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!(
        spans[0].output_text,
        "persisted span output before manifest truncation"
    );
    let rows = db.query("SELECT note FROM manifest_probe WHERE id = 1").unwrap();
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(rows.rows[0][0], JsonValue::String("keep_me".into()));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// 2. Corrupt custom-table metadata (`catalog.json`, table `manifest.json`, and pending
///    `tables-*.ddl`) must identify the exact file path and include actionable recovery guidance.
#[test]
fn test_corrupt_custom_table_metadata_reports_exact_path_and_recovery_guidance() {
    let dir = make_temp_dir("corrupt_ct_meta");

    {
        let db = TrajectDb::open(test_cfg(&dir)).unwrap();
        db.query("CREATE TABLE ct_alpha (id Int64, body String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO ct_alpha VALUES (1, 'row_one')").unwrap();
        db.custom_tables().flush_table("ct_alpha").unwrap();
        // Second DDL creates a pending `tables-*.ddl` delta file alongside `catalog.json`.
        db.query("CREATE TABLE ct_beta (id Int64, body String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
    }

    let ct_root = dir.join("custom_tables");
    let catalog_path = ct_root.join("catalog.json");
    let manifest_path = ct_root.join("ct_alpha").join("manifest.json");
    let ddl_path = fs::read_dir(&ct_root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("tables-") && n.ends_with(".ddl"))
        })
        .expect("expected a pending tables-*.ddl delta file after second CREATE TABLE");

    assert!(catalog_path.is_file(), "catalog.json must exist");
    assert!(manifest_path.is_file(), "ct_alpha/manifest.json must exist");

    let saved_catalog = fs::read(&catalog_path).unwrap();
    let saved_manifest = fs::read(&manifest_path).unwrap();
    let saved_ddl = fs::read(&ddl_path).unwrap();

    let assert_path_and_guidance = |err: &str, target: &Path, label: &str| {
        let target_str = target.display().to_string();
        assert!(
            err.contains(&target_str),
            "{label}: error must contain exact path '{target_str}', got: {err}"
        );
        let low = err.to_ascii_lowercase();
        assert!(
            low.contains("restore") || low.contains("backup") || low.contains("repair"),
            "{label}: error must include actionable recovery guidance, got: {err}"
        );
    };

    // Case A: 0-byte catalog.json
    fs::write(&catalog_path, b"").unwrap();
    let err_cat_empty = match TrajectDb::open(test_cfg(&dir)) {
        Ok(_) => panic!("0-byte catalog.json must fail on open"),
        Err(e) => e.to_string(),
    };
    assert_path_and_guidance(&err_cat_empty, &catalog_path, "0-byte catalog.json");

    // Case B: half-truncated catalog.json
    fs::write(&catalog_path, &saved_catalog[..saved_catalog.len() / 2]).unwrap();
    let err_cat_half = match TrajectDb::open(test_cfg(&dir)) {
        Ok(_) => panic!("half-length catalog.json must fail on open"),
        Err(e) => e.to_string(),
    };
    assert_path_and_guidance(&err_cat_half, &catalog_path, "half-length catalog.json");
    fs::write(&catalog_path, &saved_catalog).unwrap();

    // Case C: 0-byte table manifest.json
    fs::write(&manifest_path, b"").unwrap();
    let err_man_empty = match TrajectDb::open(test_cfg(&dir)) {
        Ok(_) => panic!("0-byte manifest.json must fail on open"),
        Err(e) => e.to_string(),
    };
    assert_path_and_guidance(&err_man_empty, &manifest_path, "0-byte manifest.json");
    fs::write(&manifest_path, &saved_manifest).unwrap();

    // Case D: half-truncated pending tables-*.ddl
    fs::write(&ddl_path, &saved_ddl[..saved_ddl.len() / 2]).unwrap();
    let err_ddl_half = match TrajectDb::open(test_cfg(&dir)) {
        Ok(_) => panic!("truncated tables-*.ddl must fail on open"),
        Err(e) => e.to_string(),
    };
    assert_path_and_guidance(&err_ddl_half, &ddl_path, "truncated tables-*.ddl");

    // Restore and confirm clean open
    fs::write(&ddl_path, &saved_ddl).unwrap();
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    let qr = db.query("SELECT body FROM ct_alpha WHERE id = 1").unwrap();
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][0], JsonValue::String("row_one".into()));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// 3. Emptying a persisted `chunks/pack_*.pak` while span segments still reference its chunks must
///    fail `/readyz` (503), `CHECK TABLE spans`, and `doctor` immediately.
#[test]
fn test_missing_span_chunks_fail_readyz_check_table_and_doctor() {
    let dir = make_temp_dir("missing_chunks");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    {
        let db = TrajectDb::open(test_cfg(&dir)).unwrap();
        db.ingest_span(make_span(
            tid,
            sid,
            "u_chunk",
            "gpt-4o",
            "search",
            "content-addressed span payload stored in chunks/pack_000001.pak",
            BTreeMap::new(),
        ))
        .unwrap();
        db.flush().unwrap();

        // Healthy baseline: /readyz == 200, CHECK TABLE spans passes, doctor healthy == true.
        let ready = handle_request(&db, &http_get("/readyz"));
        assert_eq!(
            ready.status,
            200,
            "healthy store must return 200 on /readyz: {}",
            String::from_utf8_lossy(&ready.body)
        );
        let check_parts = db.check_spans_integrity().unwrap();
        assert!(
            check_parts.iter().all(|p| p.passed),
            "healthy CHECK TABLE spans must pass: {check_parts:?}"
        );
        let doc = db.doctor_report();
        assert_eq!(doc.get("healthy"), Some(&JsonValue::Bool(true)));
        let scrub = db.verify_integrity().unwrap();
        assert!(
            scrub.is_healthy(),
            "healthy admin scrub must pass: {:?}",
            scrub.corruptions_found
        );
    }

    // Empty every persisted chunks/pack_*.pak file.
    let chunks_dir = dir.join("chunks");
    let mut emptied = 0usize;
    for entry in fs::read_dir(&chunks_dir).unwrap().flatten() {
        let p = entry.path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("pack_") && n.ends_with(".pak"))
        {
            fs::write(&p, b"").unwrap();
            emptied += 1;
        }
    }
    assert!(emptied >= 1, "expected at least one chunks/pack_*.pak file");

    // Reopen and verify /readyz, CHECK TABLE spans, admin scrub, and doctor ALL detect missing span chunks!
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();

    let ready = handle_request(&db, &http_get("/readyz"));
    assert_eq!(
        ready.status,
        503,
        "/readyz must return 503 when referenced span chunks are missing, got {}: {}",
        ready.status,
        String::from_utf8_lossy(&ready.body)
    );

    let check_parts = db.check_spans_integrity().unwrap();
    assert!(
        check_parts.iter().any(|p| !p.passed),
        "CHECK TABLE spans must fail when referenced span chunks are missing: {check_parts:?}"
    );

    let scrub = db.verify_integrity().unwrap();
    assert!(
        !scrub.is_healthy(),
        "admin scrub must fail when referenced span chunks are missing: {:?}",
        scrub
    );
    assert!(
        scrub
            .corruptions_found
            .iter()
            .any(|m| m.contains("pack_") || m.contains("chunk")),
        "admin scrub must name missing chunk/pack, got: {:?}",
        scrub.corruptions_found
    );

    let doc = db.doctor_report();
    assert_eq!(
        doc.get("healthy"),
        Some(&JsonValue::Bool(false)),
        "doctor_report must report healthy=false when span chunks are missing: {}",
        doc.to_canonical_string()
    );
    assert_eq!(
        doc.get("checks").and_then(|c| c.get("all_passed")),
        Some(&JsonValue::Bool(false))
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// 5. Plaintext `segments/catalog.zidx` must not retain erased tenant attributes in historical
///    PUT/REMOVE records after GDPR user deletion + trace purge + vacuum + compact + restart.
#[test]
fn test_catalog_zidx_purges_erased_tenant_attributes_after_erasure_compaction_restart() {
    let dir = make_temp_dir("catalog_zidx_gdpr");
    let erased_tid = TraceId::new_random();
    let erased_sid = SpanId::new_random();
    let survivor_tid = TraceId::new_random();
    let survivor_sid = SpanId::new_random();

    let erased_user = "gdpr_erased_tenant_user_777";
    let erased_model = "erased_secret_model_canary_777";
    let erased_tool = "erased_secret_tool_canary_777";
    let erased_project = "erased_secret_project_canary_777";

    {
        let db = TrajectDb::open(test_cfg(&dir)).unwrap();
        let mut erased_attrs = BTreeMap::new();
        erased_attrs.insert("project_id".into(), JsonValue::String(erased_project.into()));
        erased_attrs.insert("agent".into(), JsonValue::String("erased_agent_777".into()));
        db.ingest_span(make_span(
            erased_tid,
            erased_sid,
            erased_user,
            erased_model,
            erased_tool,
            "erased user payload",
            erased_attrs,
        ))
        .unwrap();

        let mut surv_attrs = BTreeMap::new();
        surv_attrs.insert("project_id".into(), JsonValue::String("proj_survivor".into()));
        db.ingest_span(make_span(
            survivor_tid,
            survivor_sid,
            "user_survivor",
            "gpt-4o-mini",
            "tool_survivor",
            "surviving user payload",
            surv_attrs,
        ))
        .unwrap();
        db.flush().unwrap();

        // Erase the tenant via GDPR user deletion, vacuum, and compact.
        db.delete_user_data(erased_user).unwrap();
        db.vacuum().unwrap();
        db.compact().unwrap();
    }

    // Cold restart and inspect raw + decompressed `segments/catalog.zidx`.
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    assert!(db.get_trace_spans(&erased_tid).unwrap().is_empty());
    assert_eq!(db.get_trace_spans(&survivor_tid).unwrap().len(), 1);
    drop(db);

    let zidx_path = dir.join("segments").join("catalog.zidx");
    assert!(zidx_path.is_file(), "segments/catalog.zidx must exist");
    let raw = fs::read(&zidx_path).unwrap();
    assert!(raw.len() >= 8 && &raw[..4] == b"ZIDX", "invalid catalog.zidx header");

    // Walk every record in `catalog.zidx`: there must be ZERO REMOVE tombstones and ZERO
    // decompressed zonemap payloads containing any erased tenant attribute/model/tool/project.
    let mut pos = 8usize;
    let mut remove_records = 0usize;
    let mut all_decompressed = Vec::new();
    while pos + 37 <= raw.len() {
        let tag = raw[pos];
        let payload_len =
            u32::from_le_bytes(raw[pos + 29..pos + 33].try_into().unwrap()) as usize;
        let rec_end = pos + 33 + payload_len + 4;
        assert!(rec_end <= raw.len(), "corrupt record framing in catalog.zidx");
        if tag == 2 {
            remove_records += 1;
        } else if tag == 1 && payload_len > 0 {
            let comp = &raw[pos + 33..pos + 33 + payload_len];
            let decomp = lz4::decompress(comp).expect("decompress catalog.zidx zonemap");
            all_decompressed.extend_from_slice(&decomp);
        }
        pos = rec_end;
    }

    assert_eq!(
        remove_records, 0,
        "catalog.zidx must not retain historical REMOVE tombstones after erasure+compaction+restart"
    );
    let hay = String::from_utf8_lossy(&all_decompressed);
    for needle in [erased_user, erased_model, erased_tool, erased_project, "erased_agent_777"] {
        assert!(
            !hay.contains(needle),
            "catalog.zidx still retains erased tenant token '{needle}' in decompressed zonemap records"
        );
    }
    let raw_str = String::from_utf8_lossy(&raw);
    for needle in [erased_user, erased_model, erased_tool, erased_project] {
        assert!(
            !raw_str.contains(needle),
            "catalog.zidx still retains raw erased tenant token '{needle}'"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// 6. Truncated `MANIFEST` and `LSM_MANIFEST` files (first line only or mid-number digits)
///    must fail closed naming the file without overwriting any pre-existing `.tseg`/`.tsst`.
#[test]
fn test_truncated_manifests_fail_closed_and_preserve_segments() {
    let dir = make_temp_dir("truncated_manifests");
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    {
        let db = TrajectDb::open(test_cfg(&dir)).unwrap();
        db.ingest_span(make_span(
            tid1,
            SpanId::new_random(),
            "u1",
            "gpt-4o",
            "t1",
            "seg1 span",
            BTreeMap::new(),
        ))
        .unwrap();
        db.flush().unwrap();
        db.ingest_span(make_span(
            tid2,
            SpanId::new_random(),
            "u2",
            "gpt-4o",
            "t2",
            "seg2 span",
            BTreeMap::new(),
        ))
        .unwrap();
        db.query("CREATE TABLE trunc_probe (id INT PRIMARY KEY, note TEXT)")
            .unwrap();
        db.query("INSERT INTO trunc_probe VALUES (1, 'lsm_keep')")
            .unwrap();
        db.flush().unwrap();
    }

    let seg_manifest = dir.join("segments").join("MANIFEST");
    let saved_seg_manifest = fs::read_to_string(&seg_manifest).unwrap();
    let seg_one = dir.join("segments").join("seg_00000001.tseg");
    let saved_seg_one = fs::read(&seg_one).unwrap();
    let first_line = saved_seg_manifest.lines().next().unwrap().to_string() + "\n";

    // Case 1: MANIFEST truncated to first line only (`flushed_lsn=...\n`)
    fs::write(&seg_manifest, &first_line).unwrap();
    let err = TrajectDb::open(test_cfg(&dir))
        .err()
        .expect("truncated MANIFEST (first line only) must fail closed")
        .to_string();
    assert!(err.contains("MANIFEST"), "expected MANIFEST path in error: {err}");
    assert_eq!(fs::read(&seg_one).unwrap(), saved_seg_one);

    // Case 2: MANIFEST truncated mid-`next_seg=` digits (no trailing newline)
    let next_pos = saved_seg_manifest.find("next_seg=").unwrap();
    let mid_cut = &saved_seg_manifest[..next_pos + "next_seg=1".len()];
    fs::write(&seg_manifest, mid_cut).unwrap();
    let err = TrajectDb::open(test_cfg(&dir))
        .err()
        .expect("truncated MANIFEST (mid next_seg) must fail closed")
        .to_string();
    assert!(err.contains("MANIFEST"), "expected MANIFEST path in error: {err}");
    assert_eq!(fs::read(&seg_one).unwrap(), saved_seg_one);

    // Restore MANIFEST, test truncated LSM_MANIFEST
    fs::write(&seg_manifest, &saved_seg_manifest).unwrap();
    let lsm_manifest = dir.join("eval_lsm").join("LSM_MANIFEST");
    let saved_lsm_manifest = fs::read_to_string(&lsm_manifest).unwrap();
    let lsm_first = saved_lsm_manifest.lines().next().unwrap().to_string() + "\n";
    fs::write(&lsm_manifest, &lsm_first).unwrap();
    let err = TrajectDb::open(test_cfg(&dir))
        .err()
        .expect("truncated LSM_MANIFEST (next_id only) must fail closed")
        .to_string();
    assert!(err.contains("LSM_MANIFEST"), "expected LSM_MANIFEST path in error: {err}");

    let mid_lsm = &saved_lsm_manifest[.."next_id=1".len()];
    fs::write(&lsm_manifest, mid_lsm).unwrap();
    let err = TrajectDb::open(test_cfg(&dir))
        .err()
        .expect("truncated LSM_MANIFEST (mid number) must fail closed")
        .to_string();
    assert!(err.contains("LSM_MANIFEST"), "expected LSM_MANIFEST path in error: {err}");

    // Restore and confirm both spans and relational rows are intact.
    fs::write(&lsm_manifest, &saved_lsm_manifest).unwrap();
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    assert_eq!(db.get_trace_spans_hydrated(&tid1).unwrap().len(), 1);
    assert_eq!(db.get_trace_spans_hydrated(&tid2).unwrap().len(), 1);
    let qr = db.query("SELECT note FROM trunc_probe WHERE id = 1").unwrap();
    assert_eq!(qr.rows[0][0], JsonValue::String("lsm_keep".into()));
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// 7. `catalog.zidx` compaction failures must NEVER fail `TrajectDb::open`, hot compaction, or
///    segment rewrites, must NEVER reuse a live merged segment ID, and TDE open must remove any
///    legacy plaintext `catalog.zidx`.
#[test]
fn test_catalog_zidx_compact_failure_and_tde_legacy_cleanup() {
    use std::sync::atomic::Ordering;

    let dir = make_temp_dir("zidx_fault_and_tde");
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    let tid3 = TraceId::new_random();
    let zidx_path = dir.join("segments").join("catalog.zidx");

    let fault_hits = trajectdb::storage::disk_index::set_catalog_compact_fail_for_test_path(
        &zidx_path,
        true,
    )
    .expect("fault hook must return hit counter");

    // Scope guard so the per-path fault hook is always disarmed even on assertion panic.
    struct DisarmGuard(PathBuf);
    impl Drop for DisarmGuard {
        fn drop(&mut self) {
            trajectdb::storage::disk_index::set_catalog_compact_fail_for_test_path(&self.0, false);
        }
    }
    let _disarm = DisarmGuard(zidx_path.clone());

    let merged_seg_path = dir.join("segments").join("seg_00000003.tseg");
    let saved_merged_bytes: Vec<u8>;
    let saved_zidx: Vec<u8>;
    {
        let db = TrajectDb::open(test_cfg(&dir)).unwrap();
        db.ingest_span(make_span(
            tid1,
            SpanId::new_random(),
            "u_z1",
            "gpt-4o",
            "t1",
            "before merge 1",
            BTreeMap::new(),
        ))
        .unwrap();
        db.flush().unwrap();
        db.ingest_span(make_span(
            tid2,
            SpanId::new_random(),
            "u_z2",
            "gpt-4o",
            "t2",
            "before merge 2",
            BTreeMap::new(),
        ))
        .unwrap();
        db.flush().unwrap();

        // Compact WHILE fault is armed: hot compaction commits seg_00000003, advances
        // next_segment_id to 4, appends REMOVE records to catalog.zidx, and hits the fault
        // without failing or leaving next_segment_id stale.
        let hits_before_merge = fault_hits.load(Ordering::Relaxed);
        db.compact().unwrap();
        assert!(
            fault_hits.load(Ordering::Relaxed) > hits_before_merge,
            "hot compaction must have exercised the catalog.zidx compact fault"
        );
        saved_merged_bytes = fs::read(&merged_seg_path).unwrap();

        // Subsequent ingest + flush must allocate seg_00000004 and leave seg_00000003 intact.
        db.ingest_span(make_span(
            tid3,
            SpanId::new_random(),
            "u_z3",
            "gpt-4o",
            "t3",
            "after fault merge",
            BTreeMap::new(),
        ))
        .unwrap();
        db.flush().unwrap();
        assert_eq!(
            fs::read(&merged_seg_path).unwrap(),
            saved_merged_bytes,
            "live merged segment seg_00000003.tseg must not be overwritten after faulted merge"
        );

        // Rewrite path (`DELETE USER` + `vacuum`) while fault is armed must also succeed without
        // Err and leave dead/REMOVE records pending in catalog.zidx for the reopen check below.
        let hits_before_rewrite = fault_hits.load(Ordering::Relaxed);
        db.query("DELETE USER 'u_z1'").unwrap();
        db.vacuum().unwrap();
        assert!(
            fault_hits.load(Ordering::Relaxed) > hits_before_rewrite,
            "segment rewrite path must have exercised the catalog.zidx compact fault"
        );
        saved_zidx = fs::read(&zidx_path).unwrap();
    }

    // Reopen WHILE dead/REMOVE records are present in catalog.zidx AND fault is still armed:
    // TrajectDb::open MUST invoke compact(), hit the fault, log it, and still open cleanly!
    let hits_before_open = fault_hits.load(Ordering::Relaxed);
    let db = TrajectDb::open(test_cfg(&dir))
        .expect("open must succeed even when catalog.zidx compaction fails on dead records");
    assert!(
        fault_hits.load(Ordering::Relaxed) > hits_before_open,
        "TrajectDb::open must have actually attempted catalog.zidx compaction on dead records"
    );
    drop(_disarm);

    assert_eq!(db.get_trace_spans_hydrated(&tid1).unwrap().len(), 0);
    assert_eq!(db.get_trace_spans_hydrated(&tid2).unwrap().len(), 1);
    assert_eq!(db.get_trace_spans_hydrated(&tid3).unwrap().len(), 1);
    db.compact().unwrap();
    drop(db);

    // Simulate a legacy plaintext catalog.zidx left behind on a TDE store: opening with a key
    // ring must remove it.
    let tde_dir = make_temp_dir("tde_legacy_zidx");
    let seg_dir = tde_dir.join("segments");
    fs::create_dir_all(&seg_dir).unwrap();
    let legacy_zidx = seg_dir.join("catalog.zidx");
    fs::write(&legacy_zidx, &saved_zidx).unwrap();
    let mut tde_cfg = test_cfg(&tde_dir);
    tde_cfg.key_ring = Some(trajectdb::crypto::aead::KeyRing::new(1, [0x42; 32]));
    let tde_db = TrajectDb::open(tde_cfg).unwrap();
    tde_db.compact().unwrap();
    drop(tde_db);
    assert!(
        !legacy_zidx.exists(),
        "TDE store must delete legacy plaintext segments/catalog.zidx"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&tde_dir);
}

/// 8. `/readyz` must verify already-flushed immutable segments at most once across normal writes,
///    even under concurrent probes.
#[test]
fn test_readyz_chunk_check_skips_already_verified_segments_on_writes() {
    let dir = make_temp_dir("readyz_o_metadata");
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    for i in 0..3u64 {
        db.ingest_span(make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            &format!("u_{i}"),
            "gpt-4o",
            "search",
            &format!("segment payload {i}"),
            BTreeMap::new(),
        ))
        .unwrap();
        db.flush().unwrap();
    }

    // Warm the cache with the first /readyz call.
    db.reset_readyz_row_groups_decoded();
    let r0 = handle_request(&db, &http_get("/readyz"));
    assert_eq!(r0.status, 200);
    assert!(db.readyz_row_groups_decoded() >= 3);

    // Ingest 1 new span (bumps data_generation and appends to packfile).
    db.ingest_span(make_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "u_new",
        "gpt-4o",
        "search",
        "newly ingested span after warm cache",
        BTreeMap::new(),
    ))
    .unwrap();

    db.reset_readyz_row_groups_decoded();
    for _ in 0..3 {
        let r = handle_request(&db, &http_get("/readyz"));
        assert_eq!(r.status, 200);
    }
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let db_c = db.clone();
            std::thread::spawn(move || handle_request(&db_c, &http_get("/readyz")).status)
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), 200);
    }
    assert_eq!(
        db.readyz_row_groups_decoded(),
        0,
        "/readyz must not re-decode already-verified immutable segments after a write"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
