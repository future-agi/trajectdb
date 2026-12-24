use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::fulltext::FullTextIndex;

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "tdb_par_vec_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn make_multi_msg_span(tid: TraceId, m0: &str, m1: &str, m2: &str) -> Span {
    let mut obj = BTreeMap::new();
    obj.insert("trace_id".into(), JsonValue::String(tid.to_hex()));
    obj.insert(
        "span_id".into(),
        JsonValue::String(SpanId::new_random().to_hex()),
    );
    obj.insert("name".into(), JsonValue::String("agent_step".into()));
    obj.insert("kind".into(), JsonValue::String("LLM".into()));
    obj.insert("status".into(), JsonValue::String("OK".into()));
    let mk_msg = |role: &str, content: &str| {
        let mut m = BTreeMap::new();
        m.insert("role".into(), JsonValue::String(role.into()));
        m.insert("content".into(), JsonValue::String(content.into()));
        JsonValue::Object(m)
    };
    obj.insert(
        "input_messages".into(),
        JsonValue::Array(vec![
            mk_msg("system", m0),
            mk_msg("user", m1),
            mk_msg("assistant", m2),
        ]),
    );
    Span::from_json(&JsonValue::Object(obj)).expect("multi-msg span")
}

fn make_embedded_span(tid: TraceId, dim: usize, seed: usize) -> Span {
    let mut obj = BTreeMap::new();
    obj.insert("trace_id".into(), JsonValue::String(tid.to_hex()));
    obj.insert(
        "span_id".into(),
        JsonValue::String(SpanId::new_random().to_hex()),
    );
    obj.insert("name".into(), JsonValue::String(format!("emb_{seed}")));
    obj.insert("kind".into(), JsonValue::String("LLM".into()));
    obj.insert("status".into(), JsonValue::String("OK".into()));
    let mut vec = Vec::with_capacity(dim);
    let mut x = (seed as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    for _ in 0..dim {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let f = ((x & 0xFFFF) as f64 / 32768.0) - 1.0;
        vec.push(JsonValue::Float(f));
    }
    obj.insert("embedding".into(), JsonValue::Array(vec));
    Span::from_json(&JsonValue::Object(obj)).expect("embedded span")
}

#[test]
fn multi_message_spans_index_all_messages_in_fulltext_index() {
    let dir = make_temp_dir("multimsg");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    db.ingest_spans(vec![
        make_multi_msg_span(
            t1,
            "sysalpha9182 prompt",
            "usrbeta4431 question",
            "asstgamma7719 reply",
        ),
        make_multi_msg_span(t2, "other system prompt", "other user text", "other reply"),
    ])
    .unwrap();
    db.sync_secondary_indexes();
    assert!(
        db.is_fulltext_complete(),
        "multi-message spans within budget must keep fulltext_complete=true"
    );
    db.flush().unwrap();

    // Load the persisted in-memory fulltext index directly so we verify the index itself
    // actually indexed every input message (rather than falling back to a full corpus scan!).
    let ft_idx = FullTextIndex::load(dir.0.join("indexes").join("fulltext.tidx"))
        .expect("load fulltext.tidx");

    // Positive control: token in the last message is in the index.
    let hits_last = ft_idx.search("asstgamma7719", 10);
    assert_eq!(hits_last.len(), 1, "last message token must be in fulltext.tidx");

    // Non-last messages (system & user) must ALSO be indexed directly in fulltext.tidx!
    let hits_sys = ft_idx.search("sysalpha9182", 10);
    assert_eq!(
        hits_sys.len(),
        1,
        "first input message must be indexed in fulltext.tidx, not dropped"
    );
    let hits_usr = ft_idx.search("usrbeta4431", 10);
    assert_eq!(
        hits_usr.len(),
        1,
        "middle input message must be indexed in fulltext.tidx, not dropped"
    );

    // Also verify end-to-end search_fulltext returns identical hits.
    assert_eq!(db.search_fulltext("sysalpha9182", 10).unwrap().len(), 1);
    assert_eq!(db.search_fulltext("usrbeta4431", 10).unwrap().len(), 1);
    assert_eq!(db.search_fulltext("asstgamma7719", 10).unwrap().len(), 1);
}

#[test]
fn embedding_heavy_ingest_does_not_stall_concurrent_non_vector_writes_or_reads() {
    let dir = make_temp_dir("nostall");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.vector_dim = 768;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    // Pre-seed a few spans for non-vector reads.
    let seed_tid = TraceId::new_random();
    db.ingest_spans(vec![make_multi_msg_span(
        seed_tid,
        "seed",
        "seed",
        "seed",
    )])
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let db_w = Arc::clone(&db);
    let stop_w = Arc::clone(&stop);

    // Push 32 batches of 200 x 768-d explicit embeddings (6,400 vectors > 16-batch queue depth!)
    // so a blocking enqueue under the engine write lock will stall concurrent writers & readers.
    let emb_writer = thread::spawn(move || {
        for batch in 0..32usize {
            let mut spans = Vec::with_capacity(200);
            for j in 0..200usize {
                spans.push(make_embedded_span(
                    TraceId::new_random(),
                    768,
                    batch * 256 + j,
                ));
            }
            db_w.ingest_spans(spans).expect("ingest embedded batch");
        }
        stop_w.store(true, Ordering::Release);
    });

    // Concurrently run non-vector writes, fast SQL reads, and live vector searches during the
    // embedding backlog and measure worst-case latency.
    let live_probe = make_embedded_span(TraceId::new_random(), 768, 7);
    let live_qv = live_probe.embedding.clone().unwrap();
    let mut max_write_ms = 0u128;
    let mut max_read_ms = 0u128;
    let mut max_vec_search_ms = 0u128;
    let mut ops = 0usize;
    while !stop.load(Ordering::Acquire) {
        let t0 = Instant::now();
        let sp = make_multi_msg_span(TraceId::new_random(), "fast", "write", "probe");
        db.ingest_spans(vec![sp]).expect("non-vector write");
        max_write_ms = max_write_ms.max(t0.elapsed().as_millis());

        let t1 = Instant::now();
        let res = db.query("SELECT count() FROM spans").expect("fast read");
        assert!(!res.rows.is_empty());
        max_read_ms = max_read_ms.max(t1.elapsed().as_millis());

        let t2 = Instant::now();
        let _ = db.search_vector_raw(&live_qv, 5).expect("non-stalling vector search");
        max_vec_search_ms = max_vec_search_ms.max(t2.elapsed().as_millis());

        ops += 1;
        thread::sleep(Duration::from_millis(5));
    }
    emb_writer.join().unwrap();

    // Immediately (BEFORE sync_secondary_indexes!) search for the VERY LAST written vector to
    // prove pending-tail scanning provides fresh >= 0.99 recall without stalling on the queue.
    let fresh_probe = make_embedded_span(TraceId::new_random(), 768, 31 * 256 + 199);
    let fresh_qv = fresh_probe.embedding.as_ref().unwrap();
    let t_fresh = Instant::now();
    let fresh_hits = db.search_vector_raw(fresh_qv, 5).unwrap();
    let fresh_ms = t_fresh.elapsed().as_millis();
    assert!(!fresh_hits.is_empty(), "freshly ingested vector must be searchable immediately");
    assert!(
        fresh_hits[0].similarity > 0.99,
        "fresh vector must rank first via pending-tail/index merge, got {}",
        fresh_hits[0].similarity
    );

    db.sync_secondary_indexes();

    // Verify vectors are also searchable after async indexing settles.
    let probe = make_embedded_span(TraceId::new_random(), 768, 5 * 256 + 7);
    let qv = probe.embedding.as_ref().unwrap();
    let hits = db.search_vector_raw(qv, 5).unwrap();
    assert!(!hits.is_empty(), "indexed vectors must be searchable");
    assert!(
        hits[0].similarity > 0.99,
        "exact vector match must rank first with cosine similarity > 0.99, got {}",
        hits[0].similarity
    );
    eprintln!(
        "[parallel_vec_repro] ops={ops} max_non_vector_write_ms={max_write_ms} max_read_ms={max_read_ms} max_vec_search_ms={max_vec_search_ms} fresh_ms={fresh_ms}"
    );
    assert!(
        max_write_ms < 250 && max_read_ms < 250 && max_vec_search_ms < 250 && fresh_ms < 250,
        "embedding ingest must not stall non-vector writes ({max_write_ms} ms), reads ({max_read_ms} ms), or vector searches ({max_vec_search_ms} ms / fresh {fresh_ms} ms)"
    );
}
