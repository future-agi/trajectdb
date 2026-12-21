//! End-to-end storage integrity and segment compression regression suite:
//! 1. Mid-pack bit-flip and header-length corruption in active Merkle packs (no truncation of
//!    trailing valid chunks, loud corruption reporting in offline scrub + VERIFY INTEGRITY,
//!    unaffected blobs & spans stay readable, affected chunk fails loudly, genuine torn tail
//!    still repairs cleanly).
//! 2. MANIFEST BLAKE3 checksum verification, strict fail-closed rejection of damaged/unknown
//!    lines (`seg=` -> `weg=` / `sec=`, `sst=` -> `wst=`), backward-compatible read of legacy
//!    pre-checksum manifests, and scrub / VERIFY INTEGRITY detection of orphaned `.tseg` files.
//! 3. End-to-end `--compression-profile` (`fast` / `balanced` / `max_ratio`) control over span
//!    `.tseg` files across flush and bulk-convert, bit-exact readback, and per-segment profile
//!    reporting in `system.parts` even after reopening with a different compression profile.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use trajectdb::codec::compress::CompressionProfile;
use trajectdb::codec::json::JsonValue;
use trajectdb::storage::bulk_convert::{bulk_convert, BulkConvertConfig};
use trajectdb::storage::scrubber::scrub_directory;
use trajectdb::storage::wal::SyncMode;
use trajectdb::{
    ChatMessage, DbConfig, DbError, EvalScore, Hash256, ScoreSource, Span, SpanId, SpanKind,
    SpanStatus, TraceId, TrajectDb,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tdb_{prefix}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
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

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

fn make_deterministic_blob(idx: usize, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = (idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for i in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let b = ((state >> 33) as u8) ^ ((idx as u8).wrapping_mul(31)) ^ ((i & 0xff) as u8);
        out.push(b);
    }
    out
}

fn make_rich_span(i: usize, base_ns: u64) -> Span {
    let mut tid_bytes = [0u8; 16];
    let trace_group = (i / 3) as u64 + 1;
    tid_bytes[0..8].copy_from_slice(&0x51A0_0000_0000_0000u64.to_be_bytes());
    tid_bytes[8..16].copy_from_slice(&trace_group.to_be_bytes());
    let trace_id = TraceId(tid_bytes);

    let mut sid_bytes = [0u8; 8];
    sid_bytes.copy_from_slice(&((i as u64) + 1).to_be_bytes());
    let span_id = SpanId(sid_bytes);

    let start_ns = base_ns + (i as u64) * 1_000_000;
    let end_ns = start_ns + 45_000_000 + ((i % 17) as u64) * 1_000_000;
    let project = match i % 3 {
        0 => "proj_alpha",
        1 => "proj_beta",
        _ => "proj_gamma",
    };
    let model = match i % 4 {
        0 => "claude-sonnet-4-5",
        1 => "gpt-4.1-mini",
        2 => "gemini-2.5-pro",
        _ => "llama-3.3-70b",
    };
    let mut attributes = BTreeMap::new();
    attributes.insert("project_id".into(), JsonValue::String(project.into()));
    attributes.insert(
        "endpoint".into(),
        JsonValue::String(format!("https://api.example.internal/v2/agents/{project}/runs/{i:06}")),
    );
    attributes.insert(
        "region".into(),
        JsonValue::String(if i.is_multiple_of(2) { "us-east-1" } else { "eu-west-1" }.into()),
    );
    attributes.insert("attempt".into(), JsonValue::Int((i % 5) as i64));

    let repeated_context = format!(
        "Structured agent execution report for project={project} model={model} run={i:06}. \
         Summary: verified tool call output, checked invariants across telemetry pipeline, \
         recorded latency breakdown and deterministic payload marker MARKER_{i:06}."
    );
    let output_text = format!("{repeated_context} {repeated_context}");

    Span {
        trace_id,
        span_id,
        parent_span_id: None,
        name: format!("agent.step.{:02}", i % 12),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns,
        end_ns,
        user_id: format!("user_{:03}", i % 25),
        session_id: format!("sess_{:04}", i / 6),
        conversation_id: format!("conv_{:04}", i / 6),
        model: model.into(),
        provider: "synthetic-cloud".into(),
        agent_name: format!("planner_{}", i % 4),
        tool_name: if i.is_multiple_of(2) { "search_docs".into() } else { "run_eval".into() },
        input_tokens: 400 + (i as u64 % 300),
        output_tokens: 120 + (i as u64 % 180),
        cost_usd: 0.00125 * ((i % 20) as f64 + 1.0),
        step_index: (i % 3) as u32,
        input_messages: vec![
            ChatMessage::new(
                "system",
                "You are a deterministic telemetry evaluation agent producing structured reports.",
            ),
            ChatMessage::new("user", format!("Analyze telemetry batch {i:06} for {project}.")),
        ],
        output_text,
        attributes,
        ..Span::default()
    }
}

fn total_tseg_bytes(segs_dir: &Path) -> u64 {
    let mut total = 0u64;
    for entry in fs::read_dir(segs_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("tseg") {
            total += fs::metadata(&p).unwrap().len();
        }
    }
    total
}

fn query_span_parts_codecs(db: &TrajectDb) -> Vec<(String, String)> {
    let res = db
        .query(
            "SELECT name, compression_codec FROM system.parts \
             WHERE table = 'spans' AND name != 'memtable' ORDER BY name",
        )
        .unwrap();
    res.rows
        .iter()
        .map(|row| {
            (
                row[0].as_str().unwrap().to_string(),
                row[1].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn merkle_pack_midpack_bitflip_preserves_trailing_chunks_and_reports_corruption() {
    let tmp = TempDirGuard::new("merkle_midpack_flip");
    let data_dir = tmp.path().join("db");
    let pak_path = data_dir.join("chunks").join("pack_000001.pak");

    let mut blob_payloads: Vec<Vec<u8>> = Vec::new();
    let mut blob_hashes: Vec<Hash256> = Vec::new();
    let mut expected_spans: Vec<Span> = Vec::new();
    let victim_blob_idx = 6usize;
    let victim_range: (u64, u64);

    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();

        // First half: 6 blobs + 60 spans with offloaded text.
        for b in 0..victim_blob_idx {
            let payload = make_deterministic_blob(b, 12 * 1024);
            let info = db.put_blob_fastcdc(&payload).unwrap();
            blob_payloads.push(payload);
            blob_hashes.push(info.blob_hash);
        }
        let first_spans: Vec<Span> = (0..60)
            .map(|i| make_rich_span(i, 1_710_000_000_000_000_000))
            .collect();
        db.ingest_spans(first_spans.clone()).unwrap();
        db.flush().unwrap();
        expected_spans.extend(first_spans);

        // Victim blob placed squarely in the middle of active pack_000001.pak.
        let before_victim = fs::metadata(&pak_path).unwrap().len();
        let victim_payload = make_deterministic_blob(victim_blob_idx, 12 * 1024);
        let victim_info = db.put_blob_fastcdc(&victim_payload).unwrap();
        let after_victim = fs::metadata(&pak_path).unwrap().len();
        assert!(
            after_victim > before_victim + 64,
            "victim blob must write a frame into pack_000001.pak ({before_victim} -> {after_victim})"
        );
        victim_range = (before_victim, after_victim);
        blob_payloads.push(victim_payload);
        blob_hashes.push(victim_info.blob_hash);

        // Second half: 6 more blobs + 60 more spans AFTER the victim frame.
        for b in (victim_blob_idx + 1)..12 {
            let payload = make_deterministic_blob(b, 12 * 1024);
            let info = db.put_blob_fastcdc(&payload).unwrap();
            blob_payloads.push(payload);
            blob_hashes.push(info.blob_hash);
        }
        let second_spans: Vec<Span> = (60..120)
            .map(|i| make_rich_span(i, 1_710_000_100_000_000_000))
            .collect();
        db.ingest_spans(second_spans.clone()).unwrap();
        db.flush().unwrap();
        expected_spans.extend(second_spans);
    }

    let orig_len = fs::metadata(&pak_path).unwrap().len();
    assert!(
        orig_len > victim_range.1 + 1024,
        "pack must contain substantial valid data after victim frame"
    );

    // Flip exactly 1 byte inside the victim blob's first chunk payload mid-pack.
    let mut raw_pack = fs::read(&pak_path).unwrap();
    let v_start = victim_range.0 as usize;
    let v_comp_len =
        u32::from_le_bytes(raw_pack[v_start + 36..v_start + 40].try_into().unwrap()) as usize;
    assert!(
        v_comp_len > 16 && v_start + 44 + v_comp_len <= raw_pack.len(),
        "expected intact victim chunk frame at offset {v_start} (comp_len={v_comp_len})"
    );
    let flip_offset = v_start + 44 + (v_comp_len / 2);
    raw_pack[flip_offset] ^= 0x01;
    fs::write(&pak_path, &raw_pack).unwrap();

    // 1. Offline scrub MUST report corruption with pack name and offset and MUST NOT shorten pack.
    let offline_rep = scrub_directory(&data_dir);
    assert!(
        !offline_rep.is_healthy(),
        "offline scrub must detect mid-pack 1-byte flip"
    );
    assert!(
        offline_rep
            .corruptions_found
            .iter()
            .any(|c| c.contains("pack_000001.pak")),
        "offline scrub must name pack_000001.pak: {:?}",
        offline_rep.corruptions_found
    );
    assert_eq!(
        fs::metadata(&pak_path).unwrap().len(),
        orig_len,
        "offline scrub must never shorten pack_000001.pak"
    );

    // 2. Reopen DB: pack MUST NOT be truncated; VERIFY INTEGRITY MUST report corruption;
    //    all 11 unaffected blobs and all 120 unaffected spans remain readable; victim blob fails loudly!
    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    assert_eq!(
        fs::metadata(&pak_path).unwrap().len(),
        orig_len,
        "open must NEVER truncate active pack on mid-pack CRC mismatch"
    );

    let live_rep = db.verify_integrity().unwrap();
    assert!(
        !live_rep.is_healthy(),
        "db.verify_integrity() must report mid-pack corruption"
    );
    assert!(
        live_rep
            .corruptions_found
            .iter()
            .any(|c| c.contains("pack_000001.pak")),
        "live verify_integrity must report pack location: {:?}",
        live_rep.corruptions_found
    );

    let sql_rep = db.query("VERIFY INTEGRITY").unwrap();
    assert_eq!(sql_rep.rows[0][0], JsonValue::Bool(false));
    assert!(sql_rep.rows[0][4].as_i64().unwrap() > 0);
    let ascii = sql_rep.render_ascii();
    assert!(
        ascii.contains("CORRUPTED") && ascii.contains("pack_000001.pak"),
        "VERIFY INTEGRITY output must loudly report corruption location: {ascii}"
    );

    // Every unaffected blob BEFORE and AFTER the mid-pack bitflip must read back bit-identically.
    for (idx, hash) in blob_hashes.iter().enumerate() {
        if idx == victim_blob_idx {
            let err = db.get_blob_fastcdc(hash, 1024 * 1024).unwrap_err();
            assert!(
                matches!(err, DbError::Corruption(_)),
                "affected blob read must fail loudly with DbError::Corruption, got: {err:?}"
            );
        } else {
            let got = db
                .get_blob_fastcdc(hash, 1024 * 1024)
                .unwrap_or_else(|e| panic!("unaffected blob {idx} failed to read: {e}"))
                .unwrap_or_else(|| panic!("unaffected blob {idx} unexpectedly returned None (404)"));
            assert_eq!(got, blob_payloads[idx], "unaffected blob {idx} bytes diverged");
        }
    }

    // Every unaffected span BEFORE and AFTER the mid-pack bitflip must hydrate bit-identically.
    let mut checked_traces = std::collections::HashSet::new();
    for sp in &expected_spans {
        if !checked_traces.insert(sp.trace_id) {
            continue;
        }
        let hydrated = db
            .get_trace_spans_hydrated(&sp.trace_id)
            .unwrap_or_else(|e| panic!("unaffected trace {:?} hydration failed: {e}", sp.trace_id));
        let matching = hydrated
            .iter()
            .find(|s| s.span_id == sp.span_id)
            .expect("expected span missing after reopen");
        assert_eq!(matching.output_text, sp.output_text);
    }
}

#[test]
fn merkle_pack_corrupt_header_length_resyncs_and_genuine_torn_tail_still_repairs() {
    let tmp = TempDirGuard::new("merkle_hdr_and_torn_tail");
    let clean_dir = tmp.path().join("clean");
    let pak_rel = Path::new("chunks").join("pack_000001.pak");

    let mut payloads = Vec::new();
    let mut hashes = Vec::new();
    let victim_idx = 3usize;
    let victim_offset: u64;

    {
        let mut cfg = DbConfig::new(&clean_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        for b in 0..victim_idx {
            let p = make_deterministic_blob(100 + b, 8 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
        victim_offset = fs::metadata(clean_dir.join(&pak_rel)).unwrap().len();
        let vp = make_deterministic_blob(100 + victim_idx, 8 * 1024);
        let vinfo = db.put_blob_fastcdc(&vp).unwrap();
        payloads.push(vp);
        hashes.push(vinfo.blob_hash);
        for b in (victim_idx + 1)..8 {
            let p = make_deterministic_blob(100 + b, 8 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
    }

    let orig_len = fs::metadata(clean_dir.join(&pak_rel)).unwrap().len();

    // Case A: Mid-pack `comp_len` high byte flipped -> length exceeds EOF, yet valid frames follow.
    // Must NOT truncate, MUST resync to trailing blobs, MUST report corruption, and fail victim loudly.
    let bad_len_dir = tmp.path().join("bad_comp_len");
    copy_dir_recursive(&clean_dir, &bad_len_dir);
    let bad_pak = bad_len_dir.join(&pak_rel);
    {
        let mut bytes = fs::read(&bad_pak).unwrap();
        bytes[(victim_offset + 39) as usize] ^= 0x01;
        fs::write(&bad_pak, &bytes).unwrap();
    }
    let db_bad = TrajectDb::open(DbConfig::new(&bad_len_dir)).unwrap();
    assert_eq!(
        fs::metadata(&bad_pak).unwrap().len(),
        orig_len,
        "mid-pack corrupt comp_len must NOT truncate pack"
    );
    let rep_bad = db_bad.verify_integrity().unwrap();
    assert!(!rep_bad.is_healthy(), "corrupt comp_len must fail verify_integrity");
    for (i, h) in hashes.iter().enumerate() {
        if i == victim_idx {
            assert!(
                matches!(db_bad.get_blob_fastcdc(h, 1024 * 1024), Err(DbError::Corruption(_))),
                "victim blob with corrupt comp_len must fail loudly with Corruption"
            );
        } else {
            let got = db_bad.get_blob_fastcdc(h, 1024 * 1024).unwrap().unwrap();
            assert_eq!(got, payloads[i], "trailing/leading blob {i} must stay intact after resync");
        }
    }
    drop(db_bad);

    // Case B: Genuine torn incomplete trailing frame at EOF (no valid frames after it).
    // Active pack recovery MUST cleanly truncate only the torn tail and keep all 8 blobs readable.
    let torn_dir = tmp.path().join("torn_tail");
    copy_dir_recursive(&clean_dir, &torn_dir);
    let torn_pak = torn_dir.join(&pak_rel);
    {
        let mut f = fs::OpenOptions::new().append(true).open(&torn_pak).unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55])
            .unwrap();
        f.sync_data().unwrap();
    }
    let db_torn = TrajectDb::open(DbConfig::new(&torn_dir)).unwrap();
    assert_eq!(
        fs::metadata(&torn_pak).unwrap().len(),
        orig_len,
        "genuine EOF torn tail must be truncated back to the exact last valid frame"
    );
    let rep_torn = db_torn.verify_integrity().unwrap();
    assert!(
        rep_torn.is_healthy(),
        "after repairing genuine EOF torn tail, verify_integrity must be healthy: {:?}",
        rep_torn.corruptions_found
    );
    for (i, h) in hashes.iter().enumerate() {
        let got = db_torn.get_blob_fastcdc(h, 1024 * 1024).unwrap().unwrap();
        assert_eq!(got, payloads[i]);
    }
}

#[test]
fn manifest_corruption_checksum_tamper_and_orphan_segment_detection() {
    let tmp = TempDirGuard::new("manifest_integrity");
    let clean_dir = tmp.path().join("clean");

    {
        let db = TrajectDb::open(DbConfig::new(&clean_dir)).unwrap();
        let batch1: Vec<Span> = (0..50)
            .map(|i| make_rich_span(i, 1_710_100_000_000_000_000))
            .collect();
        db.ingest_spans(batch1).unwrap();
        db.flush().unwrap();

        let batch2: Vec<Span> = (50..100)
            .map(|i| make_rich_span(i, 1_710_100_100_000_000_000))
            .collect();
        db.ingest_spans(batch2).unwrap();
        db.put_score(EvalScore {
            score_id: "sc-manifest-1".into(),
            trace_id: TraceId::new_random(),
            span_id: None,
            name: "accuracy".into(),
            value_num: Some(0.95),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: "baseline".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 1_710_100_200_000_000_000,
            version_ns: 1_710_100_200_000_000_000,
        })
        .unwrap();
        db.flush().unwrap();
    }

    let manifest_rel = Path::new("segments").join("MANIFEST");
    let clean_manifest = fs::read_to_string(clean_dir.join(&manifest_rel)).unwrap();
    let seg_lines: Vec<&str> = clean_manifest
        .lines()
        .filter(|l| l.starts_with("seg="))
        .collect();
    assert_eq!(seg_lines.len(), 2, "expected 2 flushed segments in MANIFEST: {clean_manifest}");

    // Baseline clean check: count == 100 and scrub is healthy.
    {
        let rep = scrub_directory(&clean_dir);
        assert!(rep.is_healthy(), "clean db must scrub healthy: {:?}", rep.corruptions_found);
        let db = TrajectDb::open(DbConfig::new(&clean_dir)).unwrap();
        let cnt = db.query("SELECT count(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 100);
    }

    // A. Flip 1 byte in MANIFEST key: `seg=` -> `weg=` on second segment.
    let weg_dir = tmp.path().join("manifest_weg");
    copy_dir_recursive(&clean_dir, &weg_dir);
    let weg_content = clean_manifest.replacen(seg_lines[1], &seg_lines[1].replacen("seg=", "weg=", 1), 1);
    fs::write(weg_dir.join(&manifest_rel), &weg_content).unwrap();
    assert!(
        matches!(TrajectDb::open(DbConfig::new(&weg_dir)), Err(DbError::Corruption(_))),
        "MANIFEST `seg=` -> `weg=` MUST fail open with DbError::Corruption (never return half rows)"
    );
    let weg_scrub = scrub_directory(&weg_dir);
    assert!(!weg_scrub.is_healthy(), "scrub MUST report corruption for `weg=` MANIFEST");

    // B. Flip 1 byte in MANIFEST key: `seg=` -> `sec=` on second segment.
    let sec_dir = tmp.path().join("manifest_sec");
    copy_dir_recursive(&clean_dir, &sec_dir);
    let sec_content = clean_manifest.replacen(seg_lines[1], &seg_lines[1].replacen("seg=", "sec=", 1), 1);
    fs::write(sec_dir.join(&manifest_rel), &sec_content).unwrap();
    assert!(
        matches!(TrajectDb::open(DbConfig::new(&sec_dir)), Err(DbError::Corruption(_))),
        "MANIFEST `seg=` -> `sec=` MUST fail open with DbError::Corruption"
    );
    let sec_scrub = scrub_directory(&sec_dir);
    assert!(!sec_scrub.is_healthy(), "scrub MUST report corruption for `sec=` MANIFEST");

    // C. Tamper 1 hex byte of the MANIFEST checksum footer.
    let cksum_dir = tmp.path().join("manifest_cksum");
    copy_dir_recursive(&clean_dir, &cksum_dir);
    assert!(
        clean_manifest.contains("checksum_blake3="),
        "new MANIFEST must carry checksum_blake3 footer: {clean_manifest}"
    );
    let tampered_cksum: String = clean_manifest
        .lines()
        .map(|l| {
            if let Some(hex) = l.strip_prefix("checksum_blake3=") {
                let mut chars: Vec<char> = hex.chars().collect();
                chars[0] = if chars[0] == '0' { '1' } else { '0' };
                format!("checksum_blake3={}", chars.into_iter().collect::<String>())
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(cksum_dir.join(&manifest_rel), &tampered_cksum).unwrap();
    assert!(
        matches!(TrajectDb::open(DbConfig::new(&cksum_dir)), Err(DbError::Corruption(_))),
        "tampered MANIFEST checksum MUST fail open with DbError::Corruption"
    );
    let cksum_scrub = scrub_directory(&cksum_dir);
    assert!(!cksum_scrub.is_healthy(), "scrub MUST detect tampered MANIFEST checksum");

    // D. Backward-compatible legacy pre-checksum MANIFEST: valid lines open cleanly,
    //    damaged key (`seg=` -> `weg=`) STILL fails closed with DbError::Corruption!
    let legacy_dir = tmp.path().join("manifest_legacy");
    copy_dir_recursive(&clean_dir, &legacy_dir);
    let legacy_body: String = clean_manifest
        .lines()
        .filter(|l| !l.starts_with("checksum_blake3="))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(legacy_dir.join(&manifest_rel), &legacy_body).unwrap();
    {
        let db = TrajectDb::open(DbConfig::new(&legacy_dir)).unwrap();
        let cnt = db.query("SELECT count(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 100, "valid legacy pre-checksum MANIFEST must remain readable");
    }
    let legacy_damaged = legacy_body.replacen(seg_lines[1], &seg_lines[1].replacen("seg=", "weg=", 1), 1);
    fs::write(legacy_dir.join(&manifest_rel), &legacy_damaged).unwrap();
    assert!(
        matches!(TrajectDb::open(DbConfig::new(&legacy_dir)), Err(DbError::Corruption(_))),
        "damaged legacy pre-checksum MANIFEST MUST still fail closed with DbError::Corruption"
    );

    // E. Orphaned `.tseg` on disk not listed in MANIFEST:
    //    - Offline scrub detects a pre-open orphan on disk.
    //    - Writer `TrajectDb::open` reclaims pre-open crash leftovers cleanly when MANIFEST is valid.
    //    - Live `VERIFY INTEGRITY` detects any unreferenced `.tseg` appearing on disk while open.
    let orphan_dir = tmp.path().join("manifest_orphan");
    copy_dir_recursive(&clean_dir, &orphan_dir);
    let first_seg = seg_lines[0].strip_prefix("seg=").unwrap();
    let preopen_orphan = "seg_00009999.tseg";
    fs::copy(
        orphan_dir.join("segments").join(first_seg),
        orphan_dir.join("segments").join(preopen_orphan),
    )
    .unwrap();
    let orphan_scrub = scrub_directory(&orphan_dir);
    assert!(
        !orphan_scrub.is_healthy()
            && orphan_scrub
                .corruptions_found
                .iter()
                .any(|c| c.contains(preopen_orphan)),
        "offline scrub MUST report orphaned .tseg {preopen_orphan}: {:?}",
        orphan_scrub.corruptions_found
    );
    let db_orphan = TrajectDb::open(DbConfig::new(&orphan_dir)).unwrap();
    assert!(
        !orphan_dir.join("segments").join(preopen_orphan).exists(),
        "writer open MUST sweep pre-open crash leftover {preopen_orphan}"
    );
    let live_orphan_name = "seg_00009998.tseg";
    fs::copy(
        orphan_dir.join("segments").join(first_seg),
        orphan_dir.join("segments").join(live_orphan_name),
    )
    .unwrap();
    let live_orphan = db_orphan.verify_integrity().unwrap();
    assert!(
        !live_orphan.is_healthy()
            && live_orphan
                .corruptions_found
                .iter()
                .any(|c| c.contains(live_orphan_name)),
        "VERIFY INTEGRITY MUST report live orphaned .tseg {live_orphan_name}: {:?}",
        live_orphan.corruptions_found
    );
    drop(db_orphan);

    // F. Sibling manifest (`eval_lsm/LSM_MANIFEST`): 1-byte key flip (`sst=` -> `wst=`) MUST fail closed!
    let lsm_dir = tmp.path().join("lsm_manifest_corrupt");
    copy_dir_recursive(&clean_dir, &lsm_dir);
    let lsm_manifest_path = lsm_dir.join("eval_lsm").join("LSM_MANIFEST");
    let lsm_text = fs::read_to_string(&lsm_manifest_path).unwrap();
    assert!(lsm_text.contains("sst="), "expected sst= line in LSM_MANIFEST: {lsm_text}");
    let damaged_lsm = lsm_text.replacen("sst=", "wst=", 1);
    fs::write(&lsm_manifest_path, &damaged_lsm).unwrap();
    assert!(
        matches!(TrajectDb::open(DbConfig::new(&lsm_dir)), Err(DbError::Corruption(_))),
        "corrupted eval_lsm/LSM_MANIFEST (`sst=` -> `wst=`) MUST fail open with DbError::Corruption"
    );
    let lsm_scrub = scrub_directory(&lsm_dir);
    assert!(!lsm_scrub.is_healthy(), "scrub MUST report corrupted eval_lsm/LSM_MANIFEST");
}

#[test]
fn span_compression_profile_controls_tseg_size_readback_and_system_parts() {
    let tmp = TempDirGuard::new("compression_profile_tseg");
    let spans: Vec<Span> = (0..600)
        .map(|i| make_rich_span(i, 1_710_200_000_000_000_000))
        .collect();

    // 1. Serve / flush path: write identical spans under Fast, Balanced, and MaxRatio.
    let mut profile_sizes = BTreeMap::new();
    let mut profile_dirs = BTreeMap::new();
    for (name, profile) in [
        ("fast", CompressionProfile::Fast),
        ("balanced", CompressionProfile::Balanced),
        ("max_ratio", CompressionProfile::MaxRatio),
    ] {
        let dir = tmp.path().join(format!("flush_{name}"));
        let mut cfg = DbConfig::new(&dir);
        cfg.compression_profile = profile;
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(spans.clone()).unwrap();
        db.flush().unwrap();

        let sz = total_tseg_bytes(&dir.join("segments"));
        assert!(sz > 0, "expected non-empty .tseg for {name}");
        profile_sizes.insert(name, sz);

        // Verify bit-exact readback.
        let cnt = db.query("SELECT count(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, spans.len() as i64);
        for sample_idx in [0usize, 150, 420, 599] {
            let expected = &spans[sample_idx];
            let hydrated = db.get_trace_spans_hydrated(&expected.trace_id).unwrap();
            let actual = hydrated
                .iter()
                .find(|s| s.span_id == expected.span_id)
                .unwrap();
            assert_eq!(actual.name, expected.name);
            assert_eq!(actual.model, expected.model);
            assert_eq!(actual.user_id, expected.user_id);
            assert_eq!(actual.output_text, expected.output_text);
            assert_eq!(actual.input_tokens, expected.input_tokens);
            assert_eq!(actual.output_tokens, expected.output_tokens);
            assert_eq!(actual.attributes, expected.attributes);
        }

        // Verify `system.parts` reports the real codec used for this segment.
        let parts = query_span_parts_codecs(&db);
        assert_eq!(parts.len(), 1, "expected 1 flushed .tseg part for {name}: {parts:?}");
        assert_eq!(parts[0].1, name, "system.parts must report {name}: {parts:?}");

        drop(db);
        profile_dirs.insert(name, dir);
    }

    let size_fast = profile_sizes["fast"];
    let size_balanced = profile_sizes["balanced"];
    let size_max_ratio = profile_sizes["max_ratio"];
    assert!(
        size_max_ratio <= size_balanced && size_balanced <= size_fast,
        "expected max_ratio ({size_max_ratio}) <= balanced ({size_balanced}) <= fast ({size_fast})"
    );
    assert!(
        size_max_ratio < size_fast,
        "expected max_ratio ({size_max_ratio}) strictly smaller than fast ({size_fast})"
    );

    // 2. Per-segment profile persistence: reopen the `fast` DB under `max_ratio`, flush a second
    //    segment, then reopen under `balanced` — `system.parts` must report each segment's ACTUAL
    //    stored profile (`fast` for seg 1, `max_ratio` for seg 2), NOT the process config flag!
    let mixed_dir = &profile_dirs["fast"];
    {
        let mut cfg = DbConfig::new(mixed_dir);
        cfg.compression_profile = CompressionProfile::MaxRatio;
        let db = TrajectDb::open(cfg).unwrap();
        let extra: Vec<Span> = (600..800)
            .map(|i| make_rich_span(i, 1_710_200_500_000_000_000))
            .collect();
        db.ingest_spans(extra).unwrap();
        db.flush().unwrap();
        let parts = query_span_parts_codecs(&db);
        assert_eq!(parts.len(), 2, "expected 2 segments: {parts:?}");
        assert_eq!(parts[0].1, "fast", "segment 1 must keep fast codec: {parts:?}");
        assert_eq!(parts[1].1, "max_ratio", "segment 2 must record max_ratio codec: {parts:?}");
    }
    {
        let mut cfg = DbConfig::new(mixed_dir);
        cfg.compression_profile = CompressionProfile::Balanced;
        let db = TrajectDb::open(cfg).unwrap();
        let parts = query_span_parts_codecs(&db);
        assert_eq!(parts.len(), 2, "expected 2 segments after balanced reopen: {parts:?}");
        assert_eq!(
            parts[0].1, "fast",
            "reopening with balanced must NOT overwrite segment 1's stored fast codec: {parts:?}"
        );
        assert_eq!(
            parts[1].1, "max_ratio",
            "reopening with balanced must NOT overwrite segment 2's stored max_ratio codec: {parts:?}"
        );
    }

    // 3. Bulk-convert path: convert identical JSONL spans under Fast, Balanced, and MaxRatio.
    let jsonl_path = tmp.path().join("spans_input.jsonl");
    {
        let mut buf = String::new();
        for i in 0..600usize {
            let trace_group = (i / 3) + 1;
            let tid = format!("51a00000-0000-0000-0000-{trace_group:012x}");
            let sid = format!("{:016x}", i + 1);
            let proj = match i % 3 {
                0 => "proj_alpha",
                1 => "proj_beta",
                _ => "proj_gamma",
            };
            let start_ns = 1_710_300_000_000_000_000u64 + (i as u64) * 1_000_000;
            let end_ns = start_ns + 50_000_000;
            buf.push_str(&format!(
                "{{\"trace_id\":\"{tid}\",\"span_id\":\"{sid}\",\"project_id\":\"{proj}\",\
                 \"session_id\":\"sess_{:04}\",\"user_id\":\"user_{:03}\",\"name\":\"bulk_step_{:02}\",\
                 \"kind\":\"LLM\",\"provider\":\"synthetic-cloud\",\"model\":\"claude-sonnet-4-5\",\
                 \"start_ns\":{start_ns},\"end_ns\":{end_ns},\"status\":\"OK\",\
                 \"input_tokens\":{},\"output_tokens\":{},\"cost_usd\":0.0042,\
                 \"output_text\":\"Bulk conversion payload report for {proj} step {i:06} with structured diagnostic telemetry and deterministic verification marker BULK_{i:06}.\",\
                 \"attributes\":{{\"project_id\":\"{proj}\",\"endpoint\":\"https://api.example.internal/v2/bulk/{proj}/{i:06}\",\"region\":\"us-east-1\"}}}}\n",
                i / 6,
                i % 25,
                i % 12,
                300 + (i % 200),
                100 + (i % 150)
            ));
        }
        fs::write(&jsonl_path, buf).unwrap();
    }

    let mut bc_sizes = BTreeMap::new();
    let mut bc_shard_dirs = BTreeMap::new();
    for (name, profile) in [
        ("fast", CompressionProfile::Fast),
        ("balanced", CompressionProfile::Balanced),
        ("max_ratio", CompressionProfile::MaxRatio),
    ] {
        let out_dir = tmp.path().join(format!("bulk_{name}"));
        let cfg = BulkConvertConfig {
            span_files: vec![jsonl_path.clone()],
            num_shards: 1,
            out_dir: Some(out_dir.clone()),
            workers: 2,
            compression_profile: profile,
            auto_sketch_embeddings: false,
            verify_integrity: true,
            ..BulkConvertConfig::default()
        };
        let report = bulk_convert(&cfg).unwrap();
        assert_eq!(report.spans_converted, 600);
        let shard_dir = out_dir.join("shard_0");
        let sz = total_tseg_bytes(&shard_dir.join("segments"));
        assert!(sz > 0, "expected non-empty bulk-converted .tseg for {name}");
        bc_sizes.insert(name, sz);
        bc_shard_dirs.insert(name, shard_dir);
    }

    let bc_fast = bc_sizes["fast"];
    let bc_balanced = bc_sizes["balanced"];
    let bc_max_ratio = bc_sizes["max_ratio"];
    assert!(
        bc_max_ratio <= bc_balanced && bc_balanced <= bc_fast,
        "bulk-convert expected max_ratio ({bc_max_ratio}) <= balanced ({bc_balanced}) <= fast ({bc_fast})"
    );
    assert!(
        bc_max_ratio < bc_fast,
        "bulk-convert expected max_ratio ({bc_max_ratio}) strictly smaller than fast ({bc_fast})"
    );

    // Reopen the `max_ratio` bulk-converted shard with `CompressionProfile::Fast` config:
    // row count must match and `system.parts` must still report `"max_ratio"`!
    let mut reopen_cfg = DbConfig::new(&bc_shard_dirs["max_ratio"]);
    reopen_cfg.compression_profile = CompressionProfile::Fast;
    let db_bc = TrajectDb::open(reopen_cfg).unwrap();
    let cnt = db_bc.query("SELECT count(*) FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 600);
    let bc_parts = query_span_parts_codecs(&db_bc);
    assert!(!bc_parts.is_empty());
    for (seg_name, codec) in &bc_parts {
        assert_eq!(
            codec, "max_ratio",
            "bulk-converted segment {seg_name} must report stored max_ratio codec even when opened under fast: {bc_parts:?}"
        );
    }
}

#[test]
fn balanced_and_fast_tseg_sections_remain_v1_12_lz4_decodable() {
    let tmp = TempDirGuard::new("tseg_rollback_readability");
    let spans: Vec<Span> = (0..300)
        .map(|i| make_rich_span(i, 1_710_400_000_000_000_000))
        .collect();

    let mut profile_sizes: BTreeMap<&str, usize> = BTreeMap::new();
    for (label, profile, expected_ver) in [
        ("fast", CompressionProfile::Fast, 2u32),
        ("balanced", CompressionProfile::Balanced, 2u32),
        ("max_ratio", CompressionProfile::MaxRatio, 3u32),
    ] {
        let dir = tmp.path().join(label);
        let mut cfg = DbConfig::new(&dir);
        cfg.compression_profile = profile;
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(spans.clone()).unwrap();
        db.flush().unwrap();
        drop(db);

        let seg_path = fs::read_dir(dir.join("segments"))
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("tseg"))
            .expect("expected flushed .tseg file");
        let raw = fs::read(&seg_path).unwrap();
        profile_sizes.insert(label, raw.len());
        assert!(raw.len() >= 28 && &raw[0..4] == b"TSEG" && &raw[raw.len() - 4..] == b"TSEG");
        let seg_ver = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        assert_eq!(
            seg_ver, expected_ver,
            "{label} .tseg header version must be {expected_ver}, got {seg_ver}"
        );

        let tail = &raw[raw.len() - 20..];
        let footer_offset = u64::from_le_bytes(tail[0..8].try_into().unwrap()) as usize;
        let footer_len = u32::from_le_bytes(tail[8..12].try_into().unwrap()) as usize;
        let footer = &raw[footer_offset..footer_offset + footer_len];
        let mut pos = 0usize;
        let count = trajectdb::codec::varint::decode_u64(footer, &mut pos).unwrap() as usize;

        let mut checked_sections = 0usize;
        let mut zstd_sections = 0usize;
        for _ in 0..count {
            let name_len = trajectdb::codec::varint::decode_u64(footer, &mut pos).unwrap() as usize;
            let name = std::str::from_utf8(&footer[pos..pos + name_len]).unwrap();
            pos += name_len;
            let sec_off = u64::from_le_bytes(footer[pos..pos + 8].try_into().unwrap()) as usize;
            let sec_len = u32::from_le_bytes(footer[pos + 8..pos + 12].try_into().unwrap()) as usize;
            pos += 12;

            let is_framed_section = name.starts_with("rg_")
                || matches!(
                    name,
                    "rg_dir"
                        | "granule_marks"
                        | "trace_index"
                        | "col_trace_ids"
                        | "col_span_ids"
                        | "col_parent_span_ids"
                );
            if is_framed_section {
                let sec_bytes = &raw[sec_off..sec_off + sec_len];
                if expected_ver == 2 {
                    assert!(
                        matches!(sec_bytes.first().copied(), Some(0 | 1)),
                        "{label} .tseg section '{name}' must use v1.12.0-readable mode 0/1 framing, got mode {:?}",
                        sec_bytes.first()
                    );
                    trajectdb::codec::lz4::decompress(sec_bytes).unwrap_or_else(|e| {
                        panic!("{label} .tseg section '{name}' failed pure LZ4 decode: {e}")
                    });
                } else if sec_bytes.first().copied() == Some(2) {
                    zstd_sections += 1;
                }
                checked_sections += 1;
            }
        }
        assert!(
            checked_sections >= 7,
            "{label} .tseg must verify row groups and ID/index sections (checked {checked_sections})"
        );
        if expected_ver == 3 {
            assert!(
                zstd_sections > 0,
                "max_ratio v3 .tseg must contain at least one Zstd mode-2 section"
            );
            let reopened = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            let cnt = reopened.query("SELECT count(*) FROM spans").unwrap().rows[0][0]
                .as_i64()
                .unwrap();
            assert_eq!(cnt, 300, "reopened v3 max_ratio .tseg must read back all 300 spans");
        }
    }
    assert!(
        profile_sizes["max_ratio"] < profile_sizes["balanced"]
            && profile_sizes["max_ratio"] < profile_sizes["fast"],
        "v3 max_ratio .tseg must be strictly smaller than v2 fast/balanced: {profile_sizes:?}"
    );
}

#[test]
fn live_db_concurrent_optimize_and_verify_integrity_reports_zero_false_corruptions() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let tmp = TempDirGuard::new("live_optimize_verify");
    let data_dir = tmp.path().join("db");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&data_dir)).unwrap());

    // Seed 6 flushed `.tseg` segments so OPTIMIZE / compaction has real merge work to do.
    for batch_idx in 0..6usize {
        let spans: Vec<Span> = (0..40)
            .map(|i| {
                make_rich_span(
                    batch_idx * 40 + i,
                    1_710_500_000_000_000_000 + (batch_idx as u64) * 10_000_000_000,
                )
            })
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let bg_handle = db.spawn_background_scrubber(Duration::from_millis(15), Arc::clone(&stop));

    let writer_db = Arc::clone(&db);
    let writer_stop = Arc::clone(&stop);
    let writer = std::thread::spawn(move || {
        for round in 0..8usize {
            let base = 1000 + round * 30;
            let spans: Vec<Span> = (0..30)
                .map(|i| {
                    make_rich_span(
                        base + i,
                        1_710_500_100_000_000_000 + (round as u64) * 5_000_000_000,
                    )
                })
                .collect();
            writer_db.ingest_spans(spans).unwrap();
            writer_db.flush().unwrap();
            let _ = writer_db.query("OPTIMIZE TABLE spans");
            if writer_stop.load(Ordering::Acquire) {
                break;
            }
        }
    });

    for iter in 0..10 {
        let rep = db.verify_integrity().unwrap();
        assert!(
            rep.is_healthy(),
            "live verify_integrity iteration {iter} reported false corruption during concurrent OPTIMIZE: {:?}",
            rep.corruptions_found
        );
        let sql_rep = db.query("VERIFY INTEGRITY").unwrap();
        assert_eq!(
            sql_rep.rows[0][0],
            JsonValue::Bool(true),
            "live VERIFY INTEGRITY iteration {iter} falsely reported unhealthy: {}",
            sql_rep.render_ascii()
        );
    }

    writer.join().unwrap();
    stop.store(true, Ordering::Release);
    let _ = bg_handle.join();

    let final_rep = db.verify_integrity().unwrap();
    assert!(
        final_rep.is_healthy(),
        "final verify_integrity must be healthy: {:?}",
        final_rep.corruptions_found
    );
}

#[test]
fn merkle_pack_full_header_torn_tail_at_eof_repairs_cleanly() {
    let tmp = TempDirGuard::new("merkle_eof_full_header_torn");
    let data_dir = tmp.path().join("db");
    let pak_path = data_dir.join("chunks").join("pack_000001.pak");

    let mut payloads = Vec::new();
    let mut hashes = Vec::new();
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        for b in 0..6 {
            let p = make_deterministic_blob(200 + b, 6 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
    }

    let orig_len = fs::metadata(&pak_path).unwrap().len();
    // Append a length-complete 44-byte frame header followed by a partly unwritten zeroed payload
    // suffix whose CRC mismatches at the very end of the active pack (no valid frames after it).
    {
        let mut torn_frame = Vec::with_capacity(44 + 256);
        torn_frame.extend_from_slice(&[0xABu8; 32]); // chunk hash
        torn_frame.extend_from_slice(&512u32.to_le_bytes()); // raw_len
        torn_frame.extend_from_slice(&256u32.to_le_bytes()); // comp_len (exact to EOF!)
        torn_frame.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // mismatched CRC
        torn_frame.extend_from_slice(&[0x5Au8; 128]);
        torn_frame.extend_from_slice(&[0x00u8; 128]);
        let mut f = fs::OpenOptions::new().append(true).open(&pak_path).unwrap();
        f.write_all(&torn_frame).unwrap();
        f.sync_data().unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    assert_eq!(
        fs::metadata(&pak_path).unwrap().len(),
        orig_len,
        "full-header zero-suffixed torn tail at EOF with no trailing valid frames must truncate cleanly"
    );
    let rep = db.verify_integrity().unwrap();
    assert!(
        rep.is_healthy(),
        "verify_integrity must be healthy after repairing genuine EOF torn tail: {:?}",
        rep.corruptions_found
    );
    for (i, h) in hashes.iter().enumerate() {
        let got = db.get_blob_fastcdc(h, 1024 * 1024).unwrap().unwrap();
        assert_eq!(got, payloads[i], "blob {i} must stay intact after EOF torn-tail repair");
    }
}

#[test]
fn merkle_pack_large_final_frame_small_zero_suffix_repairs_cleanly() {
    let tmp = TempDirGuard::new("merkle_large_small_zero_tail");
    let data_dir = tmp.path().join("db");
    let pak_path = data_dir.join("chunks").join("pack_000001.pak");

    let mut payloads = Vec::new();
    let mut hashes = Vec::new();
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        for b in 0..4 {
            let p = make_deterministic_blob(250 + b, 6 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
    }

    let orig_len = fs::metadata(&pak_path).unwrap().len();
    // Append a large (2 MiB) length-complete active-pack frame whose final 64 KiB (< 5% of the
    // payload) are unwritten zeros from a crash before fsync. Even though the zero suffix is far
    // smaller than 25% of the payload, recovery MUST truncate it cleanly back to `orig_len`!
    {
        let total_payload: usize = 2 * 1024 * 1024;
        let zero_suffix: usize = 64 * 1024;
        let written_prefix = total_payload - zero_suffix;
        let mut frame = Vec::with_capacity(44 + total_payload);
        frame.extend_from_slice(&[0xBCu8; 32]);
        frame.extend_from_slice(&(total_payload as u32).to_le_bytes());
        frame.extend_from_slice(&(total_payload as u32).to_le_bytes());
        frame.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        frame.resize(44 + written_prefix, 0x5Au8);
        frame.resize(44 + total_payload, 0x00u8);

        let mut f = fs::OpenOptions::new().append(true).open(&pak_path).unwrap();
        f.write_all(&frame).unwrap();
        f.sync_data().unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    assert_eq!(
        fs::metadata(&pak_path).unwrap().len(),
        orig_len,
        "large (2 MiB) final active-pack frame with 64 KiB (<5%) unwritten zero suffix must truncate cleanly"
    );
    let rep = db.verify_integrity().unwrap();
    assert!(
        rep.is_healthy(),
        "verify_integrity must be healthy after large-frame small-zero-suffix EOF repair: {:?}",
        rep.corruptions_found
    );
    for (i, h) in hashes.iter().enumerate() {
        let got = db.get_blob_fastcdc(h, 1024 * 1024).unwrap().unwrap();
        assert_eq!(got, payloads[i], "blob {i} must stay intact after large-frame EOF repair");
    }
}

#[test]
fn merkle_pack_default_zdf2_solid_block_zeroed_trailing_toc_repairs_cleanly() {
    const SOLID_DICT_SENTINEL: [u8; 32] = *b"TDB_SOLID_DICT_V2\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    let tmp = TempDirGuard::new("merkle_zdf2_zeroed_toc_tail");
    let clean_dir = tmp.path().join("clean");
    let gen_dir = tmp.path().join("zdf2_gen");
    let pak_rel = Path::new("chunks").join("pack_000001.pak");

    // 1. Seed a clean baseline DB with 4 blobs and 4 spans.
    let mut payloads = Vec::new();
    let mut hashes = Vec::new();
    {
        let mut cfg = DbConfig::new(&clean_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        let baseline_spans: Vec<Span> = (0..4)
            .map(|i| make_rich_span(i, 1_710_560_000_000_000_000))
            .collect();
        db.ingest_spans(baseline_spans).unwrap();
        db.flush().unwrap();
        for b in 0..4 {
            let p = make_deterministic_blob(260 + b, 6 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
    }
    let orig_pak_len = fs::metadata(clean_dir.join(&pak_rel)).unwrap().len();

    // 2. Generate a REAL default-profile (`Balanced`) ~7.2 MiB `ZDF2` solid block with 720
    //    unique chunks so its unchecksummed trailing TOC is > 16 KiB (~28.8 KiB).
    {
        let mut cfg = DbConfig::new(&gen_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        let mut big_spans = Vec::with_capacity(720);
        for i in 0..720usize {
            let mut sp = make_rich_span(i, 1_710_561_000_000_000_000);
            let mut body = String::with_capacity(10 * 1024);
            for line in 0..105usize {
                body.push_str(&format!(
                    "zdf2-span-{i:04}-line-{line:03}: structured telemetry reasoning trace payload segment {:08x}\n",
                    (i.wrapping_mul(1_000_003) ^ line.wrapping_mul(97)) as u32
                ));
            }
            sp.input_messages = vec![ChatMessage::new("user", body)];
            big_spans.push(sp);
        }
        db.ingest_spans(big_spans).unwrap();
        db.flush().unwrap();
    }

    // Extract the largest real `ZDF2` (`SOLID_DICT_BLOCK_SENTINEL`) frame from `gen_dir`.
    let gen_pak = fs::read(gen_dir.join(&pak_rel)).unwrap();
    let mut best_zdf2_frame: Option<Vec<u8>> = None;
    let mut scan_pos = 0usize;
    while scan_pos + 44 <= gen_pak.len() {
        let comp_len =
            u32::from_le_bytes(gen_pak[scan_pos + 36..scan_pos + 40].try_into().unwrap()) as usize;
        let end = scan_pos + 44 + comp_len;
        assert!(end <= gen_pak.len(), "generated pack must have valid frame boundaries");
        if gen_pak[scan_pos..scan_pos + 32] == SOLID_DICT_SENTINEL {
            let frame = &gen_pak[scan_pos..end];
            if best_zdf2_frame.as_ref().is_none_or(|b| frame.len() > b.len()) {
                best_zdf2_frame = Some(frame.to_vec());
            }
        }
        scan_pos = end;
    }
    let mut zdf2_frame = best_zdf2_frame.expect("default Balanced batch must emit a ZDF2 solid block");
    let zdf2_payload = &zdf2_frame[44..];
    assert_eq!(&zdf2_payload[0..4], b"ZDF2", "expected ZDF2 payload header");
    let toc_rel_off = u32::from_le_bytes(zdf2_payload[4..8].try_into().unwrap()) as usize;
    let toc_bytes = zdf2_payload.len() - toc_rel_off;
    assert!(
        toc_bytes > 16 * 1024,
        "test setup requires ZDF2 trailing TOC ({toc_bytes} bytes) > 16 KiB so zeroing the last 16 KiB hits ONLY the TOC while leaving every interior ZDF2 frame intact"
    );

    // 3. Zero the final 16 KiB (strictly inside the trailing TOC!) and append as an uncommitted
    //    crash tail at EOF on `clean_dir`'s active packfile.
    let zero_start = zdf2_frame.len() - 16 * 1024;
    zdf2_frame[zero_start..].fill(0);
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(clean_dir.join(&pak_rel))
            .unwrap();
        f.write_all(&zdf2_frame).unwrap();
        f.sync_data().unwrap();
    }

    // 4. Reopen: recovery MUST truncate the zero-TOC-tail ZDF2 crash frame back to `orig_pak_len`
    //    and report HEALTHY in both live verify_integrity and offline scrub!
    {
        let db = TrajectDb::open(DbConfig::new(&clean_dir)).unwrap();
        assert_eq!(
            fs::metadata(clean_dir.join(&pak_rel)).unwrap().len(),
            orig_pak_len,
            "default-profile ZDF2 solid block with last 16 KiB zeroed in trailing TOC must truncate cleanly"
        );
        let rep = db.verify_integrity().unwrap();
        assert!(
            rep.is_healthy(),
            "verify_integrity must be healthy after ZDF2 zeroed-TOC crash-tail repair: {:?}",
            rep.corruptions_found
        );
        for (i, h) in hashes.iter().enumerate() {
            let got = db.get_blob_fastcdc(h, 1024 * 1024).unwrap().unwrap();
            assert_eq!(got, payloads[i], "baseline blob {i} must stay intact");
        }
    }
    let offline_rep = scrub_directory(&clean_dir);
    assert!(
        offline_rep.is_healthy(),
        "offline scrub must be healthy after ZDF2 zeroed-TOC crash-tail repair: {:?}",
        offline_rep.corruptions_found
    );
}

#[test]
fn dag_nodes_log_zero_suffixed_complete_final_record_repairs_cleanly() {
    let tmp = TempDirGuard::new("dag_nodes_zero_suffix_final");
    let data_dir = tmp.path().join("db");
    let dag_path = data_dir.join("chunks").join("dag_nodes.log");

    let spans: Vec<Span> = (0..4)
        .map(|i| make_rich_span(i, 1_710_575_000_000_000_000))
        .collect();
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(spans.clone()).unwrap();
        db.flush().unwrap();
    }

    let orig_dag_len = fs::metadata(&dag_path).unwrap().len();
    assert!(
        orig_dag_len >= 109 * 2 && orig_dag_len.is_multiple_of(109),
        "expected >= 2 aligned 109-byte DAG records, got {orig_dag_len}"
    );

    // Append a length-complete 109-byte DAG record whose trailing 49 bytes are unwritten zeros
    // (simulating a crash after inode extension before the tail of the record flushed).
    {
        let mut torn_rec = [0u8; 109];
        for (i, b) in torn_rec[..60].iter_mut().enumerate() {
            *b = 0xA0u8.wrapping_add(i as u8);
        }
        let mut f = fs::OpenOptions::new().append(true).open(&dag_path).unwrap();
        f.write_all(&torn_rec).unwrap();
        f.sync_data().unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    assert_eq!(
        fs::metadata(&dag_path).unwrap().len(),
        orig_dag_len,
        "length-complete 109-byte DAG record with unwritten zero suffix at EOF must truncate cleanly"
    );
    let rep = db.verify_integrity().unwrap();
    assert!(
        rep.is_healthy(),
        "verify_integrity must be healthy after zero-suffixed final DAG record repair: {:?}",
        rep.corruptions_found
    );
    for sp in &spans {
        let hydrated = db.get_trace_spans_hydrated(&sp.trace_id).unwrap();
        let actual = hydrated.iter().find(|s| s.span_id == sp.span_id).unwrap();
        assert_eq!(actual.output_text, sp.output_text);
    }
}

#[test]
fn merkle_pack_multi_frame_torn_tail_repairs_and_corrupt_complete_final_frame_quarantines() {
    let tmp = TempDirGuard::new("merkle_eof_torn_vs_bitrot");
    let clean_dir = tmp.path().join("clean");
    let pak_rel = Path::new("chunks").join("pack_000001.pak");
    let dag_rel = Path::new("chunks").join("dag_nodes.log");

    let mut payloads = Vec::new();
    let mut hashes = Vec::new();
    let final_blob_start: u64;
    {
        let mut cfg = DbConfig::new(&clean_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        let spans: Vec<Span> = (0..4)
            .map(|i| make_rich_span(i, 1_710_550_000_000_000_000))
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        for b in 0..5 {
            let p = make_deterministic_blob(200 + b, 6 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
        final_blob_start = fs::metadata(clean_dir.join(&pak_rel)).unwrap().len();
        let last_p = make_deterministic_blob(205, 6 * 1024);
        let last_info = db.put_blob_fastcdc(&last_p).unwrap();
        payloads.push(last_p);
        hashes.push(last_info.blob_hash);
    }

    let orig_pak_len = fs::metadata(clean_dir.join(&pak_rel)).unwrap().len();
    let orig_dag_len = fs::metadata(clean_dir.join(&dag_rel)).unwrap().len();
    assert!(
        orig_dag_len >= 109 * 2 && orig_dag_len.is_multiple_of(109),
        "expected >= 2 aligned 109-byte DAG records, got {orig_dag_len}"
    );

    // Case A: Multi-frame incomplete batch tail at EOF on active pack (bad-CRC frame followed by a
    // second truncated partial frame past EOF, zero valid frames after `orig_pak_len`) MUST
    // truncate cleanly back to `orig_pak_len`.
    let torn_dir = tmp.path().join("multi_frame_torn_tail");
    copy_dir_recursive(&clean_dir, &torn_dir);
    let torn_pak = torn_dir.join(&pak_rel);
    {
        let mut batch_tail = Vec::with_capacity(44 + 256 + 44 + 32);
        // Frame 1: full-length frame with mismatched CRC
        batch_tail.extend_from_slice(&[0xABu8; 32]);
        batch_tail.extend_from_slice(&512u32.to_le_bytes());
        batch_tail.extend_from_slice(&256u32.to_le_bytes());
        batch_tail.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        batch_tail.extend_from_slice(&[0x5Au8; 256]);
        // Frame 2: truncated frame whose comp_len extends past EOF
        batch_tail.extend_from_slice(&[0xCDu8; 32]);
        batch_tail.extend_from_slice(&1024u32.to_le_bytes());
        batch_tail.extend_from_slice(&512u32.to_le_bytes());
        batch_tail.extend_from_slice(&0x8765_4321u32.to_le_bytes());
        batch_tail.extend_from_slice(&[0x7Bu8; 32]);

        let mut f = fs::OpenOptions::new().append(true).open(&torn_pak).unwrap();
        f.write_all(&batch_tail).unwrap();
        f.sync_data().unwrap();
    }
    {
        let db = TrajectDb::open(DbConfig::new(&torn_dir)).unwrap();
        assert_eq!(
            fs::metadata(&torn_pak).unwrap().len(),
            orig_pak_len,
            "multi-frame torn batch tail at EOF must truncate cleanly back to last complete frame"
        );
        let rep = db.verify_integrity().unwrap();
        assert!(
            rep.is_healthy(),
            "verify_integrity must be healthy after multi-frame EOF torn-tail repair: {:?}",
            rep.corruptions_found
        );
        for (i, h) in hashes.iter().enumerate() {
            let got = db.get_blob_fastcdc(h, 1024 * 1024).unwrap().unwrap();
            assert_eq!(got, payloads[i], "blob {i} must stay intact after multi-frame torn-tail repair");
        }
    }

    // Case B: 1-byte bit-flip inside the COMPLETE final frame of the active pack (`end == EOF`,
    // non-zero payload) MUST NOT be silently truncated — it must stay quarantined and reported!
    let final_rot_dir = tmp.path().join("complete_final_pack_rot");
    copy_dir_recursive(&clean_dir, &final_rot_dir);
    let final_rot_pak = final_rot_dir.join(&pak_rel);
    {
        let mut raw = fs::read(&final_rot_pak).unwrap();
        let f_start = final_blob_start as usize;
        let f_comp_len =
            u32::from_le_bytes(raw[f_start + 36..f_start + 40].try_into().unwrap()) as usize;
        assert_eq!(
            f_start + 44 + f_comp_len,
            raw.len(),
            "test setup requires final blob frame to end at exact EOF"
        );
        raw[f_start + 44 + (f_comp_len / 2)] ^= 0x01;
        fs::write(&final_rot_pak, &raw).unwrap();
    }
    let final_rot_scrub = scrub_directory(&final_rot_dir);
    assert!(
        !final_rot_scrub.is_healthy(),
        "offline scrub MUST report corruption on bit-flipped complete final pack frame"
    );
    {
        let db = TrajectDb::open(DbConfig::new(&final_rot_dir)).unwrap();
        assert_eq!(
            fs::metadata(&final_rot_pak).unwrap().len(),
            orig_pak_len,
            "complete final pack frame with bit-rot MUST NOT be silently truncated on open"
        );
        let rep = db.verify_integrity().unwrap();
        assert!(
            !rep.is_healthy(),
            "VERIFY INTEGRITY MUST report corruption on bit-flipped complete final pack frame"
        );
        for (i, h) in hashes.iter().enumerate() {
            if i == hashes.len() - 1 {
                assert!(
                    matches!(db.get_blob_fastcdc(h, 1024 * 1024), Err(DbError::Corruption(_))),
                    "corrupted final blob must fail loudly with DbError::Corruption"
                );
            } else {
                let got = db.get_blob_fastcdc(h, 1024 * 1024).unwrap().unwrap();
                assert_eq!(got, payloads[i], "earlier blob {i} must stay intact");
            }
        }
    }

    // Case C: 1-byte bit-flip inside the COMPLETE final 109-byte record of `dag_nodes.log`
    // (`pos + 109 == EOF`, non-zero record) MUST NOT be silently truncated!
    let dag_rot_dir = tmp.path().join("complete_final_dag_rot");
    copy_dir_recursive(&clean_dir, &dag_rot_dir);
    let dag_rot_path = dag_rot_dir.join(&dag_rel);
    {
        let mut raw = fs::read(&dag_rot_path).unwrap();
        let last_rec_start = raw.len() - 109;
        raw[last_rec_start + 10] ^= 0x01;
        fs::write(&dag_rot_path, &raw).unwrap();
    }
    let dag_rot_scrub = scrub_directory(&dag_rot_dir);
    assert!(
        !dag_rot_scrub.is_healthy(),
        "offline scrub MUST report corruption on bit-flipped complete final DAG record"
    );
    {
        let db = TrajectDb::open(DbConfig::new(&dag_rot_dir)).unwrap();
        assert_eq!(
            fs::metadata(&dag_rot_path).unwrap().len(),
            orig_dag_len,
            "complete final 109-byte DAG record with bit-rot MUST NOT be silently truncated on open"
        );
        let rep = db.verify_integrity().unwrap();
        assert!(
            !rep.is_healthy(),
            "VERIFY INTEGRITY MUST report corruption on bit-flipped complete final DAG record"
        );
    }
}

#[test]
fn dag_nodes_log_quarantine_partial_tail_and_append_reopen() {
    let tmp = TempDirGuard::new("dag_nodes_quarantine_append");
    let data_dir = tmp.path().join("db");
    let dag_path = data_dir.join("chunks").join("dag_nodes.log");

    let initial_spans: Vec<Span> = (0..4)
        .map(|i| make_rich_span(i, 1_710_600_000_000_000_000))
        .collect();
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(initial_spans.clone()).unwrap();
        db.flush().unwrap();
    }

    let orig_dag_len = fs::metadata(&dag_path).unwrap().len();
    assert!(
        orig_dag_len >= 109 * 2 && orig_dag_len.is_multiple_of(109),
        "expected >= 2 aligned 109-byte DAG records, got len={orig_dag_len}"
    );

    // Flip 1 byte inside the FIRST 109-byte DAG record (mid-log corruption) AND append 27 partial
    // torn bytes at EOF!
    {
        let mut raw = fs::read(&dag_path).unwrap();
        raw[10] ^= 0x01;
        raw.extend_from_slice(&[0xEEu8; 27]);
        fs::write(&dag_path, &raw).unwrap();
    }

    // Reopen: the 27-byte partial final tail MUST be trimmed back to a 109-byte aligned boundary
    // even though record 0 was quarantined, so new appends land aligned!
    let new_spans: Vec<Span> = (10..13)
        .map(|i| make_rich_span(i, 1_710_600_100_000_000_000))
        .collect();
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        assert_eq!(
            fs::metadata(&dag_path).unwrap().len(),
            orig_dag_len,
            "partial trailing bytes at EOF must be trimmed to keep dag_nodes.log 109-byte aligned"
        );
        db.ingest_spans(new_spans.clone()).unwrap();
        db.flush().unwrap();
    }

    // Reopen a second time and verify EVERY newly appended span's input_messages hydrate cleanly!
    let db2 = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    let final_dag_len = fs::metadata(&dag_path).unwrap().len();
    assert!(
        final_dag_len > orig_dag_len && final_dag_len.is_multiple_of(109),
        "new DAG appends must stay 109-byte aligned (len={final_dag_len})"
    );
    for sp in &new_spans {
        let hydrated = db2.get_trace_spans_hydrated(&sp.trace_id).unwrap();
        let actual = hydrated.iter().find(|s| s.span_id == sp.span_id).unwrap();
        assert_eq!(
            actual.input_messages.len(),
            sp.input_messages.len(),
            "newly appended DAG nodes must survive reopen without misalignment"
        );
        assert_eq!(actual.output_text, sp.output_text);
    }
}

#[test]
fn merkle_pack_rewritten_healthy_chunk_clears_quarantine_after_restart() {
    let tmp = TempDirGuard::new("merkle_rewrite_clears_quarantine");
    let data_dir = tmp.path().join("db");
    let pak_path = data_dir.join("chunks").join("pack_000001.pak");

    let mut payloads = Vec::new();
    let mut hashes = Vec::new();
    let victim_idx = 2usize;
    let victim_start: u64;

    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        for b in 0..victim_idx {
            let p = make_deterministic_blob(300 + b, 8 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
        victim_start = fs::metadata(&pak_path).unwrap().len();
        let vp = make_deterministic_blob(300 + victim_idx, 8 * 1024);
        let vinfo = db.put_blob_fastcdc(&vp).unwrap();
        payloads.push(vp);
        hashes.push(vinfo.blob_hash);
        for b in (victim_idx + 1)..5 {
            let p = make_deterministic_blob(300 + b, 8 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
    }

    // Flip 1 byte in victim's mid-pack payload.
    {
        let mut raw = fs::read(&pak_path).unwrap();
        let v_start = victim_start as usize;
        let v_comp_len =
            u32::from_le_bytes(raw[v_start + 36..v_start + 40].try_into().unwrap()) as usize;
        raw[v_start + 44 + (v_comp_len / 2)] ^= 0x01;
        fs::write(&pak_path, &raw).unwrap();
    }

    // Reopen: victim is quarantined and fails with Corruption; re-write a healthy copy of victim.
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        assert!(
            matches!(
                db.get_blob_fastcdc(&hashes[victim_idx], 1024 * 1024),
                Err(DbError::Corruption(_))
            ),
            "corrupted victim must fail loudly before healthy rewrite"
        );
        let rewritten = db.put_blob_fastcdc(&payloads[victim_idx]).unwrap();
        assert_eq!(rewritten.blob_hash, hashes[victim_idx]);
        let got_now = db
            .get_blob_fastcdc(&hashes[victim_idx], 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(got_now, payloads[victim_idx]);
    }

    // Restart: open-time scan sees the earlier corrupt frame followed by the later healthy copy
    // and MUST clear the quarantine entry so victim remains readable across restarts!
    let db_restarted = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    for (i, h) in hashes.iter().enumerate() {
        let got = db_restarted
            .get_blob_fastcdc(h, 1024 * 1024)
            .unwrap_or_else(|e| panic!("blob {i} failed after healthy rewrite + restart: {e}"))
            .unwrap_or_else(|| panic!("blob {i} missing after healthy rewrite + restart"));
        assert_eq!(got, payloads[i]);
    }
}

#[test]
fn crash_leftover_retired_and_staged_files_are_swept_on_open_and_scrub_healthy() {
    let tmp = TempDirGuard::new("crash_leftovers_sweep");
    let data_dir = tmp.path().join("db");

    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        let spans: Vec<Span> = (0..40)
            .map(|i| make_rich_span(i, 1_710_700_000_000_000_000))
            .collect();
        db.ingest_spans(spans).unwrap();
        db.put_score(EvalScore {
            score_id: "sc-crash-sweep-1".into(),
            trace_id: TraceId::new_random(),
            span_id: None,
            name: "faithfulness".into(),
            value_num: Some(0.92),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: "baseline".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 1_710_700_000_000_000_000,
            version_ns: 1_710_700_000_000_000_000,
        })
        .unwrap();
        db.flush().unwrap();
    }

    let seg_dir = data_dir.join("segments");
    let lsm_dir = data_dir.join("eval_lsm");
    let real_seg = fs::read_dir(&seg_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("tseg"))
        .expect("expected flushed .tseg");
    let real_sst = fs::read_dir(&lsm_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("tsst"))
        .expect("expected flushed .tsst");

    // Simulate crash leftovers left between MANIFEST commit and Drop unlink.
    let stale_seg = seg_dir.join("seg_00008888.tseg");
    let stale_tdv = seg_dir.join("seg_00008888.tseg.tdv");
    let stale_tidx = seg_dir.join("seg_00008888.tidx");
    let stale_seg_tmp = seg_dir.join("seg_00008889.tseg.tmp");
    fs::copy(&real_seg, &stale_seg).unwrap();
    fs::write(&stale_tdv, b"stale-tdv").unwrap();
    fs::write(&stale_tidx, b"stale-tidx").unwrap();
    fs::write(&stale_seg_tmp, b"partial-seg-tmp").unwrap();

    let stale_sst = lsm_dir.join("L0_00008888.tsst");
    let stale_sst_tmp = lsm_dir.join("L1_00008889.tsst.tmp");
    let stale_merge_dir = lsm_dir.join(".eval-merge-deadbeef.tmp");
    fs::copy(&real_sst, &stale_sst).unwrap();
    fs::write(&stale_sst_tmp, b"partial-sst-tmp").unwrap();
    fs::create_dir_all(&stale_merge_dir).unwrap();
    fs::write(stale_merge_dir.join("L1_00008890.tsst"), b"staged-sst").unwrap();

    // Writer open MUST cleanly sweep all crash leftovers and leave subsequent scrubs HEALTHY.
    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    for p in [
        &stale_seg,
        &stale_tdv,
        &stale_tidx,
        &stale_seg_tmp,
        &stale_sst,
        &stale_sst_tmp,
        &stale_merge_dir,
    ] {
        assert!(!p.exists(), "expected crash leftover {:?} to be swept on open", p);
    }
    let live_rep = db.verify_integrity().unwrap();
    assert!(
        live_rep.is_healthy(),
        "live verify_integrity must be healthy after sweeping crash leftovers: {:?}",
        live_rep.corruptions_found
    );
    let span_cnt = db.query("SELECT count(*) FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(span_cnt, 40, "real spans must remain intact after crash-leftover sweep");
    let score_cnt = db.query("SELECT count(*) FROM scores").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(score_cnt, 1, "real scores must remain intact after crash-leftover sweep");
    drop(db);

    let offline_rep = scrub_directory(&data_dir);
    assert!(
        offline_rep.is_healthy(),
        "offline scrub must be healthy after crash-leftover sweep: {:?}",
        offline_rep.corruptions_found
    );
}

#[test]
fn live_db_concurrent_eval_lsm_l0_flush_and_verify_integrity_zero_false_corruptions() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let tmp = TempDirGuard::new("live_eval_lsm_verify");
    let data_dir = tmp.path().join("db");
    let mut cfg = DbConfig::new(&data_dir);
    cfg.eval_lsm_flush_bytes = 2 * 1024;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    let stop = Arc::new(AtomicBool::new(false));
    let bg_handle = db.spawn_background_scrubber(Duration::from_millis(10), Arc::clone(&stop));

    let writer_db = Arc::clone(&db);
    let writer_stop = Arc::clone(&stop);
    let writer = std::thread::spawn(move || {
        for round in 0..12usize {
            let mut batch = Vec::with_capacity(24);
            for i in 0..24usize {
                let ts = 1_710_800_000_000_000_000 + ((round * 24 + i) as u64) * 1_000;
                batch.push(EvalScore {
                    score_id: format!("sc-live-{round:02}-{i:02}"),
                    trace_id: TraceId::new_random(),
                    span_id: None,
                    name: "groundedness".into(),
                    value_num: Some(0.5 + (i as f64) * 0.01),
                    value_bool: Some(i.is_multiple_of(2)),
                    value_cat: None,
                    source: ScoreSource::Heuristic,
                    evaluator_version: "v1".into(),
                    rationale: format!("concurrent eval flush round {round} item {i} payload padding"),
                    experiment_id: "exp-live-scrub".into(),
                    dataset_item_id: String::new(),
                    created_ns: ts,
                    version_ns: ts,
                });
            }
            writer_db.put_scores(batch).unwrap();
            writer_db.flush().unwrap();
            if writer_stop.load(Ordering::Acquire) {
                break;
            }
        }
    });

    for iter in 0..16 {
        let rep = db.verify_integrity().unwrap();
        assert!(
            rep.is_healthy(),
            "live verify_integrity iteration {iter} reported false corruption during concurrent eval_lsm flush/compaction: {:?}",
            rep.corruptions_found
        );
        let sql_rep = db.query("VERIFY INTEGRITY").unwrap();
        assert_eq!(
            sql_rep.rows[0][0],
            JsonValue::Bool(true),
            "live VERIFY INTEGRITY iteration {iter} falsely reported unhealthy: {}",
            sql_rep.render_ascii()
        );
    }

    writer.join().unwrap();
    stop.store(true, Ordering::Release);
    let _ = bg_handle.join();

    let final_rep = db.verify_integrity().unwrap();
    assert!(
        final_rep.is_healthy(),
        "final verify_integrity must be healthy after concurrent eval_lsm flush/compaction: {:?}",
        final_rep.corruptions_found
    );
    let total_scores = db.query("SELECT count(*) FROM scores").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(total_scores, 12 * 24, "all concurrently flushed scores must be readable");
}

#[test]
fn merkle_pack_healthy_rewrite_into_sealed_idx_pack_clears_quarantine_after_restart() {
    const SOLID_BLOCK_SENTINEL: [u8; 32] = *b"TDB_SOLID_BLOCK_V1\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    const SOLID_DICT_SENTINEL: [u8; 32] = *b"TDB_SOLID_DICT_V2\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    const IDX_SOLID_OFFSET_BIT: u64 = 1u64 << 63;

    let tmp = TempDirGuard::new("merkle_sealed_idx_quarantine");
    let base_dir = tmp.path().join("base");
    let chunks_rel = Path::new("chunks");
    let pak1_rel = chunks_rel.join("pack_000001.pak");

    let mut payloads = Vec::new();
    let mut hashes = Vec::new();
    let victim_idx = 1usize;
    let victim_start: usize;
    let victim_end: usize;

    {
        let mut cfg = DbConfig::new(&base_dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        for b in 0..victim_idx {
            let p = make_deterministic_blob(400 + b, 8 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
        victim_start = fs::metadata(base_dir.join(&pak1_rel)).unwrap().len() as usize;
        let vp = make_deterministic_blob(400 + victim_idx, 8 * 1024);
        let vinfo = db.put_blob_fastcdc(&vp).unwrap();
        payloads.push(vp);
        hashes.push(vinfo.blob_hash);
        victim_end = fs::metadata(base_dir.join(&pak1_rel)).unwrap().len() as usize;
        for b in (victim_idx + 1)..5 {
            let p = make_deterministic_blob(400 + b, 8 * 1024);
            let info = db.put_blob_fastcdc(&p).unwrap();
            payloads.push(p);
            hashes.push(info.blob_hash);
        }
    }

    let raw_pak1 = fs::read(base_dir.join(&pak1_rel)).unwrap();
    let healthy_frame = raw_pak1[victim_start..victim_end].to_vec();
    assert!(healthy_frame.len() > 44);

    // Build a valid `TID2` sidecar index for `pack_000002.pak` containing `healthy_frame` at offset 0.
    let mut idx_entries: Vec<([u8; 32], u64, u32, u32)> = Vec::new();
    let mut frame_pos = 0usize;
    while frame_pos < healthy_frame.len() {
        let mut h = [0u8; 32];
        h.copy_from_slice(&healthy_frame[frame_pos..frame_pos + 32]);
        let raw_len =
            u32::from_le_bytes(healthy_frame[frame_pos + 32..frame_pos + 36].try_into().unwrap());
        let comp_len =
            u32::from_le_bytes(healthy_frame[frame_pos + 36..frame_pos + 40].try_into().unwrap());
        let payload = &healthy_frame[frame_pos + 44..frame_pos + 44 + comp_len as usize];
        if h == SOLID_BLOCK_SENTINEL {
            let toc_count = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
            for i in 0..toc_count {
                let b = 4 + i * 40;
                let mut ch = [0u8; 32];
                ch.copy_from_slice(&payload[b..b + 32]);
                let inner_off = u32::from_le_bytes(payload[b + 32..b + 36].try_into().unwrap());
                let chunk_raw = u32::from_le_bytes(payload[b + 36..b + 40].try_into().unwrap());
                idx_entries.push((ch, (frame_pos as u64) | IDX_SOLID_OFFSET_BIT, chunk_raw, inner_off));
            }
        } else if h == SOLID_DICT_SENTINEL {
            let toc_rel_off = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
            let toc_count =
                u32::from_le_bytes(payload[toc_rel_off..toc_rel_off + 4].try_into().unwrap()) as usize;
            for i in 0..toc_count {
                let b = toc_rel_off + 4 + i * 40;
                let mut ch = [0u8; 32];
                ch.copy_from_slice(&payload[b..b + 32]);
                let inner_off = u32::from_le_bytes(payload[b + 32..b + 36].try_into().unwrap());
                let chunk_raw = u32::from_le_bytes(payload[b + 36..b + 40].try_into().unwrap());
                idx_entries.push((ch, (frame_pos as u64) | IDX_SOLID_OFFSET_BIT, chunk_raw, inner_off));
            }
        } else {
            idx_entries.push((h, frame_pos as u64, raw_len, comp_len));
        }
        frame_pos += 44 + comp_len as usize;
    }
    assert!(!idx_entries.is_empty(), "expected at least one chunk in healthy_frame");
    idx_entries.sort_by_key(|(h, _, _, _)| *h);
    let mut tid2 = Vec::with_capacity(12 + idx_entries.len() * 48);
    tid2.extend_from_slice(b"TID2");
    tid2.extend_from_slice(&(idx_entries.len() as u32).to_le_bytes());
    for (h, enc_off, raw_len, comp_len) in &idx_entries {
        tid2.extend_from_slice(h);
        tid2.extend_from_slice(&enc_off.to_le_bytes());
        tid2.extend_from_slice(&raw_len.to_le_bytes());
        tid2.extend_from_slice(&comp_len.to_le_bytes());
    }
    let idx_crc = trajectdb::crypto::crc32c::crc32c(&tid2);
    tid2.extend_from_slice(&idx_crc.to_le_bytes());

    // Corrupt victim mid-pack in `pack_000001.pak` (no `.idx` on pack 1), place the healthy copy in
    // sealed `pack_000002.pak` + `pack_000002.idx`, and add active `pack_000003.pak` so pack 2 loads
    // strictly through `try_load_pack_idx`!
    let healthy_dir = tmp.path().join("sealed_idx_healthy");
    copy_dir_recursive(&base_dir, &healthy_dir);
    {
        let mut pak1 = fs::read(healthy_dir.join(&pak1_rel)).unwrap();
        let v_comp_len =
            u32::from_le_bytes(pak1[victim_start + 36..victim_start + 40].try_into().unwrap())
                as usize;
        pak1[victim_start + 44 + (v_comp_len / 2)] ^= 0x01;
        fs::write(healthy_dir.join(&pak1_rel), &pak1).unwrap();
    }
    fs::write(healthy_dir.join(chunks_rel).join("pack_000002.pak"), &healthy_frame).unwrap();
    fs::write(healthy_dir.join(chunks_rel).join("pack_000002.idx"), &tid2).unwrap();
    fs::write(healthy_dir.join(chunks_rel).join("pack_000003.pak"), b"").unwrap();

    // Snapshot `bad_pack2_dir` BEFORE opening `healthy_dir` so both cases start from identical
    // pre-open disk state (no cached checkpoints or newly generated sidecars).
    let bad_pack2_dir = tmp.path().join("sealed_idx_corrupt_pack2");
    copy_dir_recursive(&healthy_dir, &bad_pack2_dir);

    // Case A: Healthy copy in sealed `.idx`-backed `pack_000002.pak` clears quarantine after restart!
    {
        let db = TrajectDb::open(DbConfig::new(&healthy_dir)).unwrap();
        for (i, h) in hashes.iter().enumerate() {
            let got = db
                .get_blob_fastcdc(h, 1024 * 1024)
                .unwrap_or_else(|e| panic!("blob {i} failed with healthy sealed .idx pack: {e}"))
                .unwrap_or_else(|| panic!("blob {i} missing with healthy sealed .idx pack"));
            assert_eq!(got, payloads[i]);
        }
    }

    // Case B: If the sealed `.idx`-backed `pack_000002.pak` frame itself has a CRC mismatch while
    // `pack_000002.idx` stays intact, open MUST refuse to clear quarantine and fail reads loudly!
    {
        let pak2_path = bad_pack2_dir.join(chunks_rel).join("pack_000002.pak");
        let mut pak2 = fs::read(&pak2_path).unwrap();
        let p2_comp_len = u32::from_le_bytes(pak2[36..40].try_into().unwrap()) as usize;
        pak2[44 + (p2_comp_len / 2)] ^= 0x01;
        fs::write(&pak2_path, &pak2).unwrap();
    }
    {
        let db = TrajectDb::open(DbConfig::new(&bad_pack2_dir)).unwrap();
        assert!(
            matches!(
                db.get_blob_fastcdc(&hashes[victim_idx], 1024 * 1024),
                Err(DbError::Corruption(_))
            ),
            "corrupted frame in sealed .idx-backed pack MUST NOT clear quarantine"
        );
    }
}
