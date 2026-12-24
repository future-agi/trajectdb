//! Regression tests: DLPack export must hydrate interned `__tdb_cdc_json__:`
//! span attributes (such as `token_ids` arrays >= 2048 JSON bytes) before reading them, across
//! both inline (<16 spans) and parallel (>=16 spans) ingest paths and both memtable and flushed
//! segments, and must never silently synthesize `1..=64` or UTF-8 text bytes when `token_ids`
//! was supplied.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::dlpack_feeder::{PopResult, ShmTensorConsumer};
use trajectdb::{DbConfig, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "tdb_tra332_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_tokenized_span(
    tid: TraceId,
    tenant: &str,
    tok_count: usize,
    tok_val: i64,
    output_text: &str,
) -> Span {
    let start_ns = 1_700_000_000_000_000_000;
    let half = (tok_count / 2) as u64;
    let mut sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "completion".to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        rollout_group_id: "p".to_string(),
        input_tokens: half,
        output_tokens: tok_count as u64 - half,
        output_text: output_text.to_string(),
        start_ns,
        end_ns: start_ns + 1_000_000,
        ..Span::default()
    };
    sp.attributes
        .insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
    sp.attributes.insert("reward".into(), JsonValue::Int(1));
    sp.attributes.insert(
        "token_ids".into(),
        JsonValue::Array(vec![JsonValue::Int(tok_val); tok_count]),
    );
    sp
}

fn read_all_rows(ring_path: &Path) -> Vec<(Vec<i64>, Vec<u8>, f32)> {
    let mut consumer = ShmTensorConsumer::open(ring_path).unwrap();
    let mut rows = Vec::new();
    loop {
        match consumer.try_pop_batch().unwrap() {
            PopResult::Ready(batch) => {
                let toks = batch.get("token_ids").unwrap();
                let mask = batch.get("attention_mask").unwrap();
                let rews = batch.get("rewards").unwrap();
                let b = toks.shape()[0] as usize;
                let seq = toks.shape()[1] as usize;
                let tok_slice = toks.as_i64_slice().unwrap();
                let mask_slice = mask.as_bytes();
                let rew_slice = rews.as_f32_slice().unwrap();
                for i in 0..b {
                    rows.push((
                        tok_slice[i * seq..(i + 1) * seq].to_vec(),
                        mask_slice[i * seq..(i + 1) * seq].to_vec(),
                        rew_slice[i],
                    ));
                }
            }
            PopResult::Closed => break,
            PopResult::Empty => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    rows
}

#[test]
fn test_positive_controls_short_array_and_hydrated_trace_read() {
    let dir = temp_dir("pos_ctrl");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Short 16-ID array (97 JSON bytes < 2048) stays inline and exports [1, 16] of 12345.
    let tid_short = TraceId::new_random();
    db.ingest_spans(vec![make_tokenized_span(tid_short, "lab-ctl", 16, 12345, "")])
        .unwrap();
    let ring = dir.join("short.shm");
    db.export_rlvr_dlpack_shm(&ring, "lab-ctl", 0, 1, 1, 7)
        .unwrap();
    let rows = read_all_rows(&ring);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, vec![12345i64; 16]);
    assert_eq!(rows[0].1, vec![1u8; 16]);
    assert!((rows[0].2 - 1.0).abs() < 1e-6);

    // Long 512-ID array is intact on hydrated trace read.
    let tid_long = TraceId::new_random();
    db.ingest_spans(vec![make_tokenized_span(tid_long, "lab", 512, 12345, "")])
        .unwrap();
    let hydrated = db.get_trace_spans_hydrated(&tid_long).unwrap();
    assert_eq!(hydrated.len(), 1);
    let arr = hydrated[0]
        .attributes
        .get("token_ids")
        .and_then(|v| v.as_array())
        .expect("hydrated trace read must contain token_ids array");
    assert_eq!(arr.len(), 512);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_long_512_token_ids_memtable_and_flushed_segment() {
    let dir = temp_dir("long_512");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_tokenized_span(tid, "lab", 512, 12345, "")])
        .unwrap();

    let invented_1_to_64: Vec<i64> = (1..=64).collect();

    // Check 1a: before flush (memtable).
    let ring_mem = dir.join("mem.shm");
    db.export_rlvr_dlpack_shm(&ring_mem, "lab", 0, 1, 1, 7)
        .unwrap();
    let rows = read_all_rows(&ring_mem);
    assert_eq!(rows.len(), 1);
    assert_ne!(rows[0].0, invented_1_to_64, "must never publish fabricated 1..=64");
    assert_eq!(rows[0].0, vec![12345i64; 512]);
    assert_eq!(rows[0].1, vec![1u8; 512]);
    assert!((rows[0].2 - 1.0).abs() < 1e-6);

    // Check 1b: after flush to columnar segment.
    db.flush().unwrap();
    let ring_seg = dir.join("seg.shm");
    db.export_rlvr_dlpack_shm(&ring_seg, "lab", 0, 1, 1, 7)
        .unwrap();
    let seg_rows = read_all_rows(&ring_seg);
    assert_eq!(seg_rows.len(), 1);
    assert_ne!(seg_rows[0].0, invented_1_to_64);
    assert_eq!(seg_rows[0].0, vec![12345i64; 512]);
    assert_eq!(seg_rows[0].1, vec![1u8; 512]);
    assert!((seg_rows[0].2 - 1.0).abs() < 1e-6);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_parallel_batch_20_spans_and_output_text_variant() {
    let dir = temp_dir("parallel_20");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let invented_1_to_64: Vec<i64> = (1..=64).collect();

    // Check 2: 20 spans in one batch (>= 16 triggers parallel Merkle prep path).
    let mut batch = Vec::with_capacity(20);
    for i in 0..20usize {
        batch.push(make_tokenized_span(
            TraceId::new_random(),
            "lab-par",
            512,
            12345 + i as i64,
            "",
        ));
    }
    db.ingest_spans(batch).unwrap();

    let ring_par = dir.join("par20.shm");
    db.export_rlvr_dlpack_shm(&ring_par, "lab-par", 0, 1, 4, 7)
        .unwrap();
    let par_rows = read_all_rows(&ring_par);
    assert_eq!(par_rows.len(), 20);
    for (toks, mask, rew) in &par_rows {
        assert_ne!(toks, &invented_1_to_64);
        assert_eq!(toks.len(), 512);
        assert_eq!(mask, &vec![1u8; 512]);
        assert!(toks.iter().all(|&t| t == toks[0] && (12345..12365).contains(&t)));
        assert!((*rew - 1.0).abs() < 1e-6);
    }

    // Check 3: repro span WITH output_text "hello world" still exports stored 512 IDs, not UTF-8 bytes.
    db.ingest_spans(vec![make_tokenized_span(
        TraceId::new_random(),
        "lab-txt",
        512,
        12345,
        "hello world",
    )])
    .unwrap();
    let ring_txt = dir.join("txt.shm");
    db.export_rlvr_dlpack_shm(&ring_txt, "lab-txt", 0, 1, 1, 7)
        .unwrap();
    let txt_rows = read_all_rows(&ring_txt);
    assert_eq!(txt_rows.len(), 1);
    assert_ne!(txt_rows[0].0, invented_1_to_64);
    assert_eq!(txt_rows[0].0, vec![12345i64; 512]);
    assert_eq!(txt_rows[0].1, vec![1u8; 512]);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
