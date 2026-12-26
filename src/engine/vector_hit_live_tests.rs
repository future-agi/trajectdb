//! Tests for live-row verification during vector and hybrid search that rely on crate-internal
//! test hooks (write-window pause between index update and memtable insert, and legacy rows-only
//! segment verification).
use super::*;
use crate::server::http::HttpRequest;
use crate::server::routes::handle_request;
use std::sync::mpsc;
use std::time::Duration;

type Pause = (mpsc::Sender<()>, mpsc::Receiver<()>);

/// `(engine instance, (signal "reached", wait for "resume"))`.
static PAUSES: Mutex<Vec<(u64, Pause)>> = Mutex::new(Vec::new());

/// Called during local span ingest after secondary indexes are updated and right before spans
/// are inserted into `span_memtable`.
pub(super) fn pause_before_memtable_insert(db: &TrajectDb) {
    let pause = {
        let mut pauses = PAUSES.lock().unwrap_or_else(|p| p.into_inner());
        pauses
            .iter()
            .position(|(id, _)| *id == db.instance_id)
            .map(|i| pauses.swap_remove(i).1)
    };
    if let Some((reached, resume)) = pause {
        let _ = reached.send(());
        let _ = resume.recv_timeout(Duration::from_secs(120));
    }
}

fn arm_pause_before_memtable_insert(db: &TrajectDb) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    PAUSES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((db.instance_id, (reached_tx, resume_rx)));
    (reached_rx, resume_tx)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_vec_live_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn post_http(db: &TrajectDb, path: &str, body: &str) -> (u16, String, JsonValue) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        headers,
        body: body.as_bytes().to_vec(),
    };
    let resp = handle_request(db, &req);
    let txt = String::from_utf8_lossy(&resp.body).into_owned();
    let json = crate::codec::json::parse(&txt).unwrap_or(JsonValue::Null);
    (resp.status, txt, json)
}

/// Searching during a concurrent write, after the span vector has entered the in-memory index
/// and before the span row has entered the memtable, hides the unfinished hit without removing
/// it from the index; once the write finishes, the span is found.
#[test]
fn vector_search_during_write_between_index_and_memtable_keeps_entry_for_later() {
    let dir = TempDir::new("write_window");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sid_hex = sid.to_hex();
    let mut sp = Span::default();
    sp.trace_id = tid;
    sp.span_id = sid;
    sp.user_id = "writer_user".into();
    sp.name = "inflight_span".into();
    sp.start_ns = 1_700_000_000_000_000_000;
    sp.end_ns = sp.start_ns + 1_000;
    sp.embedding = Some(vec![1.0, 0.0, 0.0, 0.0]);

    let (reached_rx, resume_tx) = arm_pause_before_memtable_insert(&db);
    let db_writer = Arc::clone(&db);
    let handle = std::thread::spawn(move || {
        db_writer.ingest_spans(vec![sp]).unwrap();
    });

    reached_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("writer must reach pause before memtable insert");

    // Raw index already contains the span, while HTTP search hides it without removing it.
    let raw_during = db.search_vector_raw(&[1.0, 0.0, 0.0, 0.0], 5).unwrap();
    assert!(
        raw_during.iter().any(|h| h.span_id == sid),
        "raw index must hold the span during write window: {raw_during:?}"
    );
    let (st1, txt1, j1) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st1, 200, "{txt1}");
    let hits1 = j1.get("hits").and_then(|h| h.as_array()).unwrap();
    assert!(
        hits1.is_empty(),
        "search during write window must hide span not yet in memtable: {txt1}"
    );
    let raw_still = db.search_vector_raw(&[1.0, 0.0, 0.0, 0.0], 5).unwrap();
    assert!(
        raw_still.iter().any(|h| h.span_id == sid),
        "search must never remove hidden entries from the vector index: {raw_still:?}"
    );

    resume_tx.send(()).unwrap();
    handle.join().unwrap();

    let (st2, txt2, j2) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st2, 200, "{txt2}");
    let sids2: Vec<String> = j2
        .get("hits")
        .and_then(|h| h.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|h| h.get("span_id").and_then(|s| s.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        sids2.contains(&sid_hex),
        "span must be returned by HTTP vector search once memtable insert completes: {txt2}"
    );
}

/// Hybrid search and vector search still find a span stored in a legacy segment containing only
/// a `rows` section (without `trace_index` or `row_group_dir`), verified via `read_trace_spans_for_proof`.
#[test]
fn hybrid_and_vector_search_find_span_in_rows_only_segment() {
    let dir = TempDir::new("rows_only_seg");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let sid_hex = sid.to_hex();
    let token = "legacyrowsonlyhybridtok881";

    {
        let mut cfg = DbConfig::new(dir.path());
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).unwrap();
        let mut sp = Span::default();
        sp.trace_id = tid;
        sp.span_id = sid;
        sp.user_id = "legacy_user".into();
        sp.name = "legacy_rows_span".into();
        sp.output_text = format!("diagnostics {token} completed");
        sp.start_ns = 1_700_000_000_000_000_000;
        sp.end_ns = sp.start_ns + 1_000;
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();
    }

    // Rewrite the flushed `.tseg` to have only `zonemap`, `rows`, and `section_crcs`.
    let seg_dir = dir.path().join("segments");
    let mut rewritten = 0usize;
    for entry in fs::read_dir(&seg_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            crate::storage::columnar_seg::rewrite_segment_as_rows_only_for_test(&p).unwrap();
            let seg = ColumnarSegment::open(&p).unwrap();
            assert!(
                seg.read_trace_spans(&tid).unwrap().is_empty(),
                "rewritten legacy rows-only segment must return empty from read_trace_spans"
            );
            assert_eq!(
                seg.read_trace_spans_for_proof(&tid).unwrap().len(),
                1,
                "rewritten legacy rows-only segment must return the span from read_trace_spans_for_proof"
            );
            rewritten += 1;
        }
    }
    assert_eq!(rewritten, 1, "expected exactly one flushed segment to rewrite");

    let mut cfg = DbConfig::new(dir.path());
    cfg.auto_sketch_embeddings = true;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let (st_h, txt_h, j_h) = post_http(
        &db,
        "/api/v1/search/hybrid",
        &format!(r#"{{"query":"{token}","limit":5}}"#),
    );
    assert_eq!(st_h, 200, "{txt_h}");
    let hybrid_sids: Vec<String> = j_h
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|h| h.get("span_id").and_then(|s| s.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        hybrid_sids.contains(&sid_hex),
        "hybrid search must find live span in rows-only segment: {txt_h}"
    );
}
