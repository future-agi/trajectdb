use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::bulk_convert::{BulkConvertConfig, StorageBreakdown, bulk_convert};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "tdb_short_span_cost_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn collect_breakdown(
    root: &Path,
    cur: &Path,
    bd: &mut StorageBreakdown,
    files: &mut Vec<(String, u64)>,
) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_breakdown(root, &p, bd, files);
        } else if let Ok(meta) = p.metadata() {
            let rel = p.strip_prefix(root).unwrap_or(&p);
            bd.add_file(rel, meta.len());
            files.push((rel.to_string_lossy().into_owned(), meta.len()));
        }
    }
}

fn make_short_span_json(i: usize, spans_per_trace: usize) -> (TraceId, String, JsonValue) {
    let models = ["gpt-4o-mini", "claude-3-5-sonnet", "gemini-2.5-flash", "llama-3.3-70b"];
    let providers = ["openai", "anthropic", "google", "meta"];
    let agents = ["router-agent", "planner-agent", "coder-agent", "verifier-agent"];
    let tools = ["search_docs", "run_sql", "fetch_ticket", "update_status"];
    let projects = ["proj_alpha", "proj_beta", "proj_gamma", "proj_delta"];

    let trace_num = (i / spans_per_trace) as u128 + 1;
    let tid = TraceId(trace_num.to_be_bytes());
    let sid = SpanId(((i as u64) + 1).to_be_bytes());
    let m_idx = i % models.len();
    let a_idx = (i / 3) % agents.len();
    let p_idx = (i / 17) % projects.len();

    let prompt = format!(
        "Step {} for project {} agent {}: summarize ticket #{} and verify SLA.",
        i % spans_per_trace,
        projects[p_idx],
        agents[a_idx],
        1000 + (i % 500)
    );
    let output = format!(
        "Completed step {} via {} for ticket #{}: status=ok latency_bucket={}.",
        i % spans_per_trace,
        tools[i % tools.len()],
        1000 + (i % 500),
        i % 10
    );
    let needle = format!("ticket #{}", 1000 + (i % 500));

    let mut msg = BTreeMap::new();
    msg.insert("role".into(), JsonValue::String("user".into()));
    msg.insert("content".into(), JsonValue::String(prompt));

    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(projects[p_idx].into()));
    attrs.insert("env".into(), JsonValue::String("prod".into()));
    attrs.insert("region".into(), JsonValue::String("us-central1".into()));

    let mut obj = BTreeMap::new();
    obj.insert("trace_id".into(), JsonValue::String(tid.to_hex()));
    obj.insert("span_id".into(), JsonValue::String(sid.to_hex()));
    obj.insert("name".into(), JsonValue::String(format!("step_{}", i % spans_per_trace)));
    obj.insert("kind".into(), JsonValue::String("LLM".into()));
    obj.insert("status".into(), JsonValue::String("OK".into()));
    obj.insert("model".into(), JsonValue::String(models[m_idx].into()));
    obj.insert("provider".into(), JsonValue::String(providers[m_idx].into()));
    obj.insert("agent_name".into(), JsonValue::String(agents[a_idx].into()));
    obj.insert("tool_name".into(), JsonValue::String(tools[i % tools.len()].into()));
    obj.insert("user_id".into(), JsonValue::String(format!("user_{}", i % 200)));
    obj.insert(
        "start_ns".into(),
        JsonValue::Int(1_760_000_000_000_000_000 + (i as i64) * 1_000_000),
    );
    obj.insert(
        "end_ns".into(),
        JsonValue::Int(1_760_000_000_000_000_000 + (i as i64) * 1_000_000 + 45_000_000),
    );
    obj.insert("input_tokens".into(), JsonValue::Int(120 + (i % 50) as i64));
    obj.insert("output_tokens".into(), JsonValue::Int(64 + (i % 32) as i64));
    obj.insert("cost_usd".into(), JsonValue::Float(0.0012));
    obj.insert("output_text".into(), JsonValue::String(output));
    obj.insert("input_messages".into(), JsonValue::Array(vec![JsonValue::Object(msg)]));
    obj.insert("attributes".into(), JsonValue::Object(attrs));
    (tid, needle, JsonValue::Object(obj))
}

#[test]
fn short_agent_spans_achieve_high_compression_with_full_query_parity() {
    let dir = make_temp_dir("20k_live");
    let mut cfg = DbConfig::new(&dir.0).with_merkle_inline_payload_threshold(512);
    cfg.disable_inmem_secondary_indexes = true;
    let db = TrajectDb::open(cfg).unwrap();

    let total_spans = 20_000usize;
    let spans_per_trace = 4usize;
    let mut raw_json_bytes = 0u64;
    let mut sample_trace = TraceId::ZERO;
    let mut sample_needle = String::new();

    let mut batch = Vec::with_capacity(2_000);
    for i in 0..total_spans {
        let (tid, needle, jv) = make_short_span_json(i, spans_per_trace);
        if i == 12_345 {
            sample_trace = tid;
            sample_needle = needle;
        }
        raw_json_bytes += jv.to_canonical_string().len() as u64;
        batch.push(Span::from_json(&jv).unwrap());
        if batch.len() == 2_000 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
    }
    db.flush().unwrap();

    let mut bd = StorageBreakdown::default();
    let mut files = Vec::new();
    collect_breakdown(&dir.0, &dir.0, &mut bd, &mut files);
    files.sort_by_key(|a| std::cmp::Reverse(a.1));
    let active_bytes = bd.total().saturating_sub(bd.wal);
    let active_ratio = raw_json_bytes as f64 / active_bytes.max(1) as f64;
    let active_bps = active_bytes as f64 / total_spans as f64;
    let data_only_bytes = active_bytes.saturating_sub(bd.text_index);
    let data_only_ratio = raw_json_bytes as f64 / data_only_bytes.max(1) as f64;
    eprintln!(
        "[short_span_cost_live] spans={total_spans} raw={raw_json_bytes} active={active_bytes} ratio={active_ratio:.2}x ({active_bps:.1} B/span) data_only={data_only_bytes} ({data_only_ratio:.2}x) breakdown={:?}\ntop_files={:?}",
        bd.components(),
        &files[..files.len().min(10)]
    );

    assert_eq!(
        bd.merkle_dag, 0,
        "short inline spans below 512 B must create zero Merkle-DAG pack/node overhead"
    );

    // Full query parity: count, hydrated trace lookup (output_text + input_messages), LIKE, GROUP BY, reopen.
    let cnt = db.query("SELECT count() FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0].as_i64(), Some(total_spans as i64));

    let trace_q = db
        .query(&format!(
            "SELECT span_id, output_text, input_text FROM spans WHERE trace_id = '{}' ORDER BY span_id",
            sample_trace.to_hex()
        ))
        .unwrap();
    assert_eq!(trace_q.rows.len(), spans_per_trace);
    assert!(
        trace_q
            .rows
            .iter()
            .any(|r| r[1].as_str().is_some_and(|s| s.contains(&sample_needle))),
        "inline output_text must match exact content"
    );
    assert!(
        trace_q
            .rows
            .iter()
            .any(|r| r[2].as_str().is_some_and(|s| s.contains(&sample_needle))),
        "inline input_text must match exact prompt content"
    );

    let like_q = db
        .query(&format!(
            "SELECT count() FROM spans WHERE output_text LIKE '%{sample_needle}%'"
        ))
        .unwrap();
    assert!(like_q.rows[0][0].as_i64().unwrap_or(0) >= 1);

    let grp_q = db
        .query("SELECT model, count() AS c FROM spans GROUP BY model ORDER BY c DESC")
        .unwrap();
    assert_eq!(grp_q.rows.len(), 4);

    // Reopen from disk and verify exact parity.
    drop(db);
    let mut cfg2 = DbConfig::new(&dir.0).with_merkle_inline_payload_threshold(512);
    cfg2.disable_inmem_secondary_indexes = true;
    let db2 = TrajectDb::open(cfg2).unwrap();
    let cnt2 = db2.query("SELECT count() FROM spans").unwrap();
    assert_eq!(cnt2.rows[0][0].as_i64(), Some(total_spans as i64));
    let trace_q2 = db2
        .query(&format!(
            "SELECT span_id, output_text, input_text FROM spans WHERE trace_id = '{}' ORDER BY span_id",
            sample_trace.to_hex()
        ))
        .unwrap();
    assert_eq!(trace_q2.rows.len(), spans_per_trace);
    assert!(
        trace_q2
            .rows
            .iter()
            .any(|r| r[1].as_str().is_some_and(|s| s.contains(&sample_needle)))
    );

    assert!(
        active_ratio >= 5.0 && active_bps <= 140.0,
        "short spans must achieve >= 5.0x active compression and <= 140 B/span; got {active_ratio:.2}x ({active_bps:.1} B/span), breakdown={:?}",
        bd.components()
    );
}

#[test]
fn bulk_convert_short_spans_eliminates_wal_merkle_sketch_bloat_and_passes_integrity() {
    let dir = make_temp_dir("20k_bulk");
    let jsonl = dir.0.join("short_spans.jsonl");
    let out_dir = dir.0.join("converted");

    let total_spans = 20_000usize;
    let spans_per_trace = 4usize;
    let mut raw_bytes = 0u64;
    let mut sample_trace = TraceId::ZERO;
    let mut sample_needle = String::new();
    {
        use std::io::Write;
        let mut f = fs::File::create(&jsonl).unwrap();
        for i in 0..total_spans {
            let (tid, needle, jv) = make_short_span_json(i, spans_per_trace);
            if i == 7_777 {
                sample_trace = tid;
                sample_needle = needle;
            }
            let line = jv.to_canonical_string();
            raw_bytes += line.len() as u64 + 1;
            writeln!(f, "{line}").unwrap();
        }
    }

    let cfg = BulkConvertConfig {
        span_files: vec![jsonl],
        num_shards: 1,
        out_dir: Some(out_dir.clone()),
        workers: 2,
        verify_integrity: true,
        ..BulkConvertConfig::default()
    };
    let report = bulk_convert(&cfg).expect("bulk_convert must succeed");
    assert_eq!(report.spans_converted, total_spans as u64);
    assert!(report.shards[0].integrity_ok);

    let bd = report.storage_breakdown;
    let total_stored = bd.total();
    let ratio = raw_bytes as f64 / total_stored.max(1) as f64;
    let bps = total_stored as f64 / total_spans as f64;
    let excl_text = total_stored.saturating_sub(bd.text_index);
    let ratio_excl_text = raw_bytes as f64 / excl_text.max(1) as f64;
    eprintln!(
        "[short_span_bulk] spans={total_spans} raw={raw_bytes} stored={total_stored} ratio={ratio:.2}x ({bps:.1} B/span) excl_text={excl_text} ({ratio_excl_text:.2}x) breakdown={:?}",
        bd.components()
    );
    assert_eq!(bd.merkle_dag, 0, "short spans in bulk_convert must emit 0 Merkle bytes");
    assert!(
        bd.vector_index <= 64,
        "default bulk_convert must not emit sketch embeddings (only <=64B empty header), got {} B",
        bd.vector_index
    );
    assert!(
        ratio >= 5.0 && bps <= 140.0,
        "bulk_convert total shard must achieve >= 5.0x compression and <= 140 B/span; got {ratio:.2}x ({bps:.1} B/span), breakdown={:?}",
        bd.components()
    );

    // Open converted shard and verify full query parity.
    let shard0 = out_dir.join("shard_0");
    let db = TrajectDb::open(DbConfig::new(&shard0)).unwrap();
    let cnt = db.query("SELECT count() FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0].as_i64(), Some(total_spans as i64));
    let trace_q = db
        .query(&format!(
            "SELECT span_id, output_text, input_text FROM spans WHERE trace_id = '{}' ORDER BY span_id",
            sample_trace.to_hex()
        ))
        .unwrap();
    assert_eq!(trace_q.rows.len(), spans_per_trace);
    assert!(
        trace_q
            .rows
            .iter()
            .any(|r| r[1].as_str().is_some_and(|s| s.contains(&sample_needle)))
    );
}

#[test]
fn legacy_row_major_tseg_v2_remains_100_percent_backward_compatible() {
    use trajectdb::codec::{lz4, varint};
    use trajectdb::crypto::crc32c::crc32c;
    use trajectdb::storage::columnar_seg::ColumnarSegment;

    let dir = make_temp_dir("legacy_tseg_compat");
    let seg_dir = dir.0.join("segments");
    fs::create_dir_all(&seg_dir).unwrap();

    // First write a real modern CRG1 segment via TrajectDb, then rewrite its `rg_0` section
    // into legacy row-major `varint(count) + [varint(len) + Span::encode_bin()]` format and
    // verify ColumnarSegment + TrajectDb read EVERY row identically!
    let mut spans_in = Vec::new();
    for i in 0..16usize {
        let (_, _, jv) = make_short_span_json(i, 4);
        spans_in.push(Span::from_json(&jv).unwrap());
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0).with_merkle_inline_payload_threshold(512)).unwrap();
    db.ingest_spans(spans_in.clone()).unwrap();
    db.flush().unwrap();
    let expected_spans = db.query("SELECT span_id, output_text FROM spans ORDER BY span_id").unwrap();
    drop(db);

    let seg_path = seg_dir.join("seg_00000001.tseg");
    let orig_seg = ColumnarSegment::open(&seg_path).unwrap();
    let decoded_crg = orig_seg.read_all_spans().unwrap();
    assert_eq!(decoded_crg.len(), 16);
    drop(orig_seg);

    // Build legacy row-major `rg_0` bytes using the pre-CRG1 format.
    let mut legacy_rg_raw = Vec::new();
    varint::encode_u64(decoded_crg.len() as u64, &mut legacy_rg_raw);
    for sp in &decoded_crg {
        let bin = sp.encode_bin();
        varint::encode_u64(bin.len() as u64, &mut legacy_rg_raw);
        legacy_rg_raw.extend_from_slice(&bin);
    }
    assert_ne!(legacy_rg_raw[0], 0, "legacy row-major rg_0 never begins with 0x00");
    let legacy_rg_comp = lz4::compress(&legacy_rg_raw);

    // Parse the existing `.tseg` footer and rebuild the file with `rg_0` replaced by legacy bytes.
    let raw = fs::read(&seg_path).unwrap();
    let tail = &raw[raw.len() - 20..];
    let footer_off = u64::from_le_bytes(tail[0..8].try_into().unwrap()) as usize;
    let footer_len = u32::from_le_bytes(tail[8..12].try_into().unwrap()) as usize;
    let footer = &raw[footer_off..footer_off + footer_len];
    let mut pos = 0usize;
    let sec_cnt = varint::decode_u64(footer, &mut pos).unwrap() as usize;
    let mut sections: Vec<(String, Vec<u8>)> = Vec::with_capacity(sec_cnt);
    for _ in 0..sec_cnt {
        let nlen = varint::decode_u64(footer, &mut pos).unwrap() as usize;
        let name = std::str::from_utf8(&footer[pos..pos + nlen]).unwrap().to_string();
        pos += nlen;
        let off = u64::from_le_bytes(footer[pos..pos + 8].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(footer[pos + 8..pos + 12].try_into().unwrap()) as usize;
        pos += 12;
        if name == "section_crcs" {
            continue;
        }
        if name == "rg_0" {
            sections.push((name, legacy_rg_comp.clone()));
        } else {
            sections.push((name, raw[off..off + len].to_vec()));
        }
    }

    let mut rebuilt = Vec::new();
    rebuilt.extend_from_slice(&raw[0..8]); // TSEG + version 2
    let mut offsets: BTreeMap<String, (u64, u32)> = BTreeMap::new();
    for (name, data) in &sections {
        let off = rebuilt.len() as u64;
        let len = data.len() as u32;
        rebuilt.extend_from_slice(data);
        offsets.insert(name.clone(), (off, len));
    }
    let new_footer_off = rebuilt.len() as u64;
    let mut new_footer = Vec::new();
    varint::encode_u64(offsets.len() as u64, &mut new_footer);
    for (name, &(off, len)) in &offsets {
        varint::encode_u64(name.len() as u64, &mut new_footer);
        new_footer.extend_from_slice(name.as_bytes());
        new_footer.extend_from_slice(&off.to_le_bytes());
        new_footer.extend_from_slice(&len.to_le_bytes());
    }
    let new_footer_len = new_footer.len() as u32;
    rebuilt.extend_from_slice(&new_footer);
    rebuilt.extend_from_slice(&new_footer_off.to_le_bytes());
    rebuilt.extend_from_slice(&new_footer_len.to_le_bytes());
    let whole_file_crc = crc32c(&rebuilt);
    rebuilt.extend_from_slice(&whole_file_crc.to_le_bytes());
    rebuilt.extend_from_slice(b"TSEG");
    fs::write(&seg_path, &rebuilt).unwrap();

    // Open and verify EVERY read path (`read_all_spans`, `read_spans_at_rows`, SQL reopen)!
    let legacy_seg = ColumnarSegment::open(&seg_path).expect("open legacy row-major .tseg");
    assert_eq!(legacy_seg.read_all_spans().unwrap().len(), 16);
    assert_eq!(legacy_seg.read_spans_at_rows(&[0, 5, 15]).unwrap().len(), 3);
    drop(legacy_seg);

    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let got = db2.query("SELECT span_id, output_text FROM spans ORDER BY span_id").unwrap();
    assert_eq!(got.rows, expected_spans.rows);
}
