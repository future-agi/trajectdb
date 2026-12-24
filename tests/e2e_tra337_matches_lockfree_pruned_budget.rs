//! Regression tests for TRA-337:
//! Incomplete-index `WHERE MATCHES` must drop `DbInner::read()` before decoding/hydrating
//! segments (so concurrent ingest is never blocked), honor segment pruning from `WHERE`
//! filters, enforce `max_query_memory_bytes` and `max_query_ms`, and preserve exactness
//! with and without LWW dedup.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{Hash256, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind};
use trajectdb::multimodal::{MediaAsset, MediaModality};
use trajectdb::query::executor::{
    exact_matches_spans_decoded, reset_exact_matches_spans_decoded,
    set_exact_linked_text_test_pause_ms, set_exact_matches_test_pause_ms,
    set_exact_matches_test_pause_skips_check,
};

/// The decoded-span counter and both pause hooks are process-global; tests in this file must not
/// interleave when run as threads of one test binary.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra337_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_project_span(proj: &str, idx: u64, output: &str) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(proj.into()));
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("op_{idx}"),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + idx * 1_000,
        end_ns: 1_750_000_000_000_000_500 + idx * 1_000,
        output_text: output.to_string(),
        attributes: attrs,
        ..Span::default()
    }
}

#[test]
fn test_tra337_matches_lockfree_ingest_pruning_memory_budget_and_exactness() {
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("main");

    // Build 20 projects, each flushed into its own segment (200 spans per project = 4,000 spans).
    {
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        for p in 1..=20u32 {
            let proj = format!("p{p}");
            let mut batch = Vec::with_capacity(200);
            for i in 0..200u64 {
                let text = if i % 10 == 0 {
                    format!("commonhit timeout project_{p}")
                } else {
                    format!("commonhit ok project_{p}")
                };
                batch.push(make_project_span(&proj, (p as u64) * 1000 + i, &text));
            }
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
    }

    // Remove the completeness stamp so reopen marks fulltext_complete = false and exercises the exact scan.
    let _ = std::fs::remove_file(tmp.0.join("indexes").join("fulltext_complete.version"));
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    // 1. Concurrent ingest is NOT blocked while exact MATCHES runs!
    set_exact_matches_test_pause_ms(1_500);
    let db_q = Arc::clone(&db);
    let q_handle = std::thread::spawn(move || {
        db_q.query("SELECT trace_id FROM spans WHERE MATCHES 'commonhit' LIMIT 20")
            .unwrap()
    });
    std::thread::sleep(Duration::from_millis(250));
    let t0 = Instant::now();
    db.ingest_spans(vec![make_project_span("p1", 999_999, "concurrent write")])
        .unwrap();
    let ingest_elapsed = t0.elapsed();
    let q_res = q_handle.join().unwrap();
    set_exact_matches_test_pause_ms(0);
    assert_eq!(q_res.rows.len(), 20);
    assert!(
        ingest_elapsed < Duration::from_millis(500),
        "concurrent 1-span ingest took {:?} while MATCHES fallback was running (lock was held!)",
        ingest_elapsed
    );

    // 2. Project filter bounds decoded spans to p1's segment (+ memtable), NOT all 20 projects!
    reset_exact_matches_spans_decoded();
    let p1_res = db
        .query("SELECT trace_id FROM spans WHERE project_id = 'p1' AND MATCHES 'timeout' LIMIT 20")
        .unwrap();
    let decoded = exact_matches_spans_decoded();
    assert_eq!(p1_res.rows.len(), 20);
    assert!(
        decoded <= 250,
        "expected project_id='p1' pruning to decode <= 250 spans (p1 segment + memtable), got {decoded} (all 4000 spans scanned!)"
    );

    // 3. Tight max_query_memory_bytes MUST reject a huge hit set instead of succeeding over budget.
    {
        drop(db);
        let mut tight_cfg = DbConfig::new(&tmp.0);
        tight_cfg.auto_sketch_embeddings = false;
        tight_cfg.max_query_memory_bytes = 16 * 1024;
        let db_mem = TrajectDb::open(tight_cfg).unwrap();
        let mem_err = db_mem
            .query("SELECT trace_id FROM spans WHERE MATCHES 'commonhit' LIMIT 20")
            .expect_err("expected max_query_memory_bytes error for 4000-hit MATCHES under 16 KiB budget");
        let msg = mem_err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("memory") || msg.contains("budget"),
            "unexpected memory-budget error: {mem_err}"
        );
    }

    // 4. Tight max_query_ms MUST fail with deadline error.
    {
        let mut fast_cfg = DbConfig::new(&tmp.0);
        fast_cfg.auto_sketch_embeddings = false;
        fast_cfg.max_query_ms = Some(100);
        let db_time = TrajectDb::open(fast_cfg).unwrap();
        set_exact_matches_test_pause_ms(1_000);
        let time_err = db_time
            .query("SELECT trace_id FROM spans WHERE MATCHES 'commonhit' LIMIT 20")
            .expect_err("expected timeout error when MATCHES runs past max_query_ms");
        set_exact_matches_test_pause_ms(0);
        let tmsg = time_err.to_string().to_ascii_lowercase();
        assert!(
            tmsg.contains("timeout") || tmsg.contains("deadline") || tmsg.contains("cancel"),
            "unexpected timeout error: {time_err}"
        );
    }

    let mut cfg2 = DbConfig::new(&tmp.0);
    cfg2.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg2).unwrap();

    // 5. Exactness: >2KiB output, non-last input message, linked media, and LWW tombstone.
    let mut sp_big = make_project_span("p2", 800_001, &format!("{}tailzebra", "pad ".repeat(700)));
    sp_big.input_messages = vec![
        ChatMessage {
            role: "user".into(),
            content: "firstmsgzebra".into(),
            name: None,
            tool_call_id: None,
            tool_calls: Vec::new(),
            parts: None,
        },
        ChatMessage {
            role: "assistant".into(),
            content: "final reply".into(),
            name: None,
            tool_call_id: None,
            tool_calls: Vec::new(),
            parts: None,
        },
    ];
    let big_tid = sp_big.trace_id;
    let big_sid = sp_big.span_id;
    db.ingest_span(sp_big).unwrap();
    db.put_media_blob(
        b"img",
        MediaAsset {
            asset_id: "m_337".into(),
            trace_id: big_tid,
            span_id: Some(big_sid),
            user_id: "u1".into(),
            step_index: 0,
            timestamp_ns: 1_750_000_000_000_000_999,
            modality: MediaModality::Screenshot,
            mime_type: "image/png".into(),
            blob_hash: Hash256::ZERO,
            byte_len: 0,
            width: Some(10),
            height: Some(10),
            duration_ms: None,
            sample_rate_hz: None,
            fps: None,
            codec: "png".into(),
            transcript: "mediamatchzebra".into(),
            caption: String::new(),
            storage_tier: "HOT".into(),
            attributes: BTreeMap::new(),
        },
    )
    .unwrap();
    db.flush().unwrap();

    for kw in ["tailzebra", "firstmsgzebra", "mediamatchzebra"] {
        let r = db
            .query(&format!(
                "SELECT count() FROM spans WHERE project_id = 'p2' AND MATCHES '{kw}'"
            ))
            .unwrap();
        assert_eq!(r.rows, vec![vec![JsonValue::Int(1)]], "MATCHES '{kw}' missed span");
    }
}

/// Acceptance checks 1 and 2 at the ticket's scale: 300,000 spans in 20 projects, each project
/// flushed into its own segment, then a reopen, so the in-memory BM25 index is incomplete and
/// `WHERE MATCHES` takes the exact fallback.
///
/// 1. The exact hit-set phase is kept busy for 2 s by the test pause; a 1-span ingest started
///    500 ms in must return within 500 ms, while the query is still paused.
/// 2. `project_id = 'p1'` must bound the spans decoded for MATCHES to p1's segment (15,000
///    spans) plus the memtable, not all 20 projects.
#[test]
fn test_tra337_ingest_not_blocked_and_project_pruning_on_a_300k_span_store() {
    const PROJECTS: u64 = 20;
    const PER_PROJECT: u64 = 15_000;
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("scale_300k");
    let open = || {
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.auto_sketch_embeddings = false;
        cfg.enable_query_cache = false;
        // Only the explicit flushes below create segments, so no segment mixes two projects.
        cfg.span_memtable_flush_rows = 10_000_000;
        cfg.span_memtable_flush_bytes = usize::MAX;
        // The unfiltered MATCHES decodes the whole fixture after its pause. The deadline and
        // the memory budget are checked by the other tests in this file, not here.
        cfg.max_query_ms = None;
        cfg.max_query_memory_bytes = 1 << 30;
        TrajectDb::open(cfg).unwrap()
    };
    {
        let db = open();
        for p in 1..=PROJECTS {
            let proj = format!("p{p}");
            let batch: Vec<Span> = (0..PER_PROJECT)
                .map(|i| {
                    let word = if i % 10 == 0 { "timeout" } else { "ok" };
                    let text = format!("commonhit {word} project_{p}");
                    make_project_span(&proj, p * 100_000 + i, &text)
                })
                .collect();
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
        let total = db.query("SELECT count() FROM spans").unwrap();
        assert_eq!(
            total.rows[0][0].as_i64(),
            Some((PROJECTS * PER_PROJECT) as i64),
            "fixture must hold 300,000 spans"
        );
    }
    let segments = fs::read_dir(tmp.0.join("segments"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("tseg"))
        .count();
    assert!(
        segments >= 10,
        "fixture must be flushed into at least 10 segments, found {segments}"
    );

    // Reopen: the saved `fulltext.tidx` has documents, so the index is incomplete.
    let db = Arc::new(open());

    // 1. A concurrent 1-span ingest is not blocked while the exact hit set is built.
    set_exact_matches_test_pause_ms(2_000);
    let db_q = Arc::clone(&db);
    let q_handle = std::thread::spawn(move || {
        db_q.query("SELECT trace_id FROM spans WHERE MATCHES 'commonhit' LIMIT 20")
            .map(|res| res.rows.len())
            .map_err(|e| e.to_string())
    });
    std::thread::sleep(Duration::from_millis(500));
    let t0 = Instant::now();
    let ingest = db.ingest_spans(vec![make_project_span("p1", 999_999, "concurrent write")]);
    let ingest_elapsed = t0.elapsed();
    let still_paused = !q_handle.is_finished();
    let q_rows = q_handle.join().unwrap();
    set_exact_matches_test_pause_ms(0);
    ingest.unwrap();
    assert_eq!(q_rows, Ok(20), "MATCHES 'commonhit' LIMIT 20");
    assert!(
        still_paused,
        "the MATCHES query must still be in its 2 s hit-set pause when the ingest returns"
    );
    assert!(
        ingest_elapsed < Duration::from_millis(500),
        "concurrent 1-span ingest took {ingest_elapsed:?} while the MATCHES hit set was built \
         on a 300,000-span store (DbInner lock held)"
    );

    // 2. The project filter bounds the spans decoded for MATCHES.
    reset_exact_matches_spans_decoded();
    let p1 = db
        .query("SELECT trace_id FROM spans WHERE project_id = 'p1' AND MATCHES 'timeout' LIMIT 20")
        .unwrap();
    let decoded = exact_matches_spans_decoded();
    assert_eq!(p1.rows.len(), 20);
    assert!(
        decoded > 0,
        "the reopened store must take the exact MATCHES fallback (decoded {decoded})"
    );
    // p1's segment holds 15,000 spans and the memtable the one concurrent span; any other
    // project's segment would add 15,000 more. The counter is process-global, so allow for a
    // few spans decoded by unrelated tests in the same binary.
    assert!(
        decoded <= PER_PROJECT + 1_000,
        "project_id = 'p1' must decode only p1's segment plus the memtable, decoded {decoded} \
         of {} spans",
        PROJECTS * PER_PROJECT
    );
}

fn media_asset(asset_id: &str, trace_id: TraceId, span_id: Option<SpanId>, transcript: &str) -> MediaAsset {
    MediaAsset {
        asset_id: asset_id.into(),
        trace_id,
        span_id,
        user_id: "u1".into(),
        step_index: 0,
        timestamp_ns: 1_750_000_000_000_000_999,
        modality: MediaModality::Screenshot,
        mime_type: "image/png".into(),
        blob_hash: Hash256::ZERO,
        byte_len: 0,
        width: Some(10),
        height: Some(10),
        duration_ms: None,
        sample_rate_hz: None,
        fps: None,
        codec: "png".into(),
        transcript: transcript.into(),
        caption: String::new(),
        storage_tier: "HOT".into(),
        attributes: BTreeMap::new(),
    }
}

/// Pause inside the linked-text phase of `run`, then time a concurrent 1-span ingest. The query
/// must still be paused when the ingest returns, and the ingest must return within 500 ms.
fn assert_ingest_not_blocked_by_linked_text_phase<F>(db: &Arc<TrajectDb>, label: &str, run: F)
where
    F: FnOnce(&TrajectDb) + Send + 'static,
{
    set_exact_linked_text_test_pause_ms(1_500);
    let db_q = Arc::clone(db);
    let handle = std::thread::spawn(move || {
        let db_ref: &TrajectDb = &db_q;
        run(db_ref)
    });
    std::thread::sleep(Duration::from_millis(250));
    let t0 = Instant::now();
    let ingest = db.ingest_spans(vec![make_project_span("p2", 777_777, "concurrent write")]);
    let ingest_elapsed = t0.elapsed();
    let still_paused = !handle.is_finished();
    let joined = handle.join();
    set_exact_linked_text_test_pause_ms(0);
    ingest.unwrap();
    joined.unwrap();
    assert!(
        still_paused,
        "[{label}] the query must still be inside the paused linked-text phase when ingest returns"
    );
    assert!(
        ingest_elapsed < Duration::from_millis(500),
        "[{label}] concurrent 1-span ingest took {ingest_elapsed:?} while the linked media / \
         computer-action / voice text was being read (DbInner lock held)"
    );
}

/// The linked media / computer-action / voice text read, and the span-less multimodal read of
/// engine search, run after `DbInner::read()` is released on every exact path: `WHERE MATCHES`,
/// the `ORDER BY BM25_SCORE` exact fallback and `search_fulltext`. Linked and span-less text must
/// still be found.
#[test]
fn test_tra337_linked_text_read_off_lock_on_matches_bm25_and_engine_search() {
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("linked_offlock");
    let (anchor_tid, anchor_sid) = {
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        for p in 1..=4u32 {
            let proj = format!("p{p}");
            let batch: Vec<Span> = (0..200u64)
                .map(|i| {
                    make_project_span(&proj, (p as u64) * 1000 + i, &format!("commonhit row {i}"))
                })
                .collect();
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
        let anchor = make_project_span("p1", 900_001, "anchor span");
        let (tid, sid) = (anchor.trace_id, anchor.span_id);
        db.ingest_span(anchor).unwrap();
        db.put_media_blob(b"linked", media_asset("m_linked_337", tid, Some(sid), "linkedzebra"))
            .unwrap();
        db.put_media_blob(b"orphan", media_asset("m_orphan_337", tid, None, "orphanzebra"))
            .unwrap();
        db.flush().unwrap();
        (tid, sid)
    };

    // Reopen: the saved `fulltext.tidx` has documents, so every query below takes an exact path.
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    let anchor_hex = anchor_sid.to_hex();

    // Linked and span-less text are still found after the move off the lock.
    let m = db
        .query("SELECT span_id FROM spans WHERE MATCHES 'linkedzebra'")
        .unwrap();
    assert_eq!(m.rows.len(), 1, "MATCHES on linked media text: {:?}", m.rows);
    assert_eq!(m.rows[0][0].as_str(), Some(anchor_hex.as_str()));
    let bm = db
        .query("SELECT span_id FROM spans ORDER BY BM25_SCORE('linkedzebra') DESC LIMIT 5")
        .unwrap();
    assert!(
        bm.rows.iter().any(|r| r[0].as_str() == Some(anchor_hex.as_str())),
        "BM25 exact fallback must score linked media text: {:?}",
        bm.rows
    );
    let ft_linked = db.search_fulltext("linkedzebra", 10).unwrap();
    assert!(
        ft_linked.iter().any(|h| h.doc_ref.span_id == anchor_sid),
        "search_fulltext must score linked media text"
    );
    let ft_orphan = db.search_fulltext("orphanzebra", 10).unwrap();
    assert!(
        ft_orphan
            .iter()
            .any(|h| h.doc_ref.trace_id == anchor_tid && h.doc_ref.span_id != anchor_sid),
        "search_fulltext must still return the span-less media asset"
    );

    // Ingest is never blocked while the linked text is read.
    assert_ingest_not_blocked_by_linked_text_phase(&db, "WHERE MATCHES", |db| {
        let res = db
            .query("SELECT trace_id FROM spans WHERE MATCHES 'commonhit' LIMIT 20")
            .unwrap();
        assert_eq!(res.rows.len(), 20);
    });
    assert_ingest_not_blocked_by_linked_text_phase(&db, "ORDER BY BM25_SCORE", |db| {
        let res = db
            .query("SELECT span_id FROM spans ORDER BY BM25_SCORE('commonhit') DESC LIMIT 5")
            .unwrap();
        assert_eq!(res.rows.len(), 5);
    });
    assert_ingest_not_blocked_by_linked_text_phase(&db, "search_fulltext", |db| {
        let hits = db.search_fulltext("commonhit", 5).unwrap();
        assert_eq!(hits.len(), 5);
    });
}

/// Acceptance check 5, second control: a MATCHES query that runs past `max_query_ms` fails with
/// the deadline error, and the error comes from the exact scan's own `qctx.check()`. The test
/// pause sleeps past the deadline WITHOUT checking it, so if the scan did not check, it would
/// decode every segment before a later phase noticed the deadline.
#[test]
fn test_tra337_matches_deadline_is_caught_by_the_exact_scan_itself() {
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("deadline_scan");
    {
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        for p in 1..=4u32 {
            let proj = format!("p{p}");
            let batch: Vec<Span> = (0..200u64)
                .map(|i| make_project_span(&proj, (p as u64) * 1000 + i, "commonhit deadline row"))
                .collect();
            db.ingest_spans(batch).unwrap();
            db.flush().unwrap();
        }
    }

    // Remove the completeness stamp so reopen marks fulltext_complete = false and exercises the exact fallback.
    let _ = std::fs::remove_file(tmp.0.join("indexes").join("fulltext_complete.version"));
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    cfg.max_query_ms = Some(300);
    let db = TrajectDb::open(cfg).unwrap();

    set_exact_matches_test_pause_skips_check(true);
    set_exact_matches_test_pause_ms(900);
    reset_exact_matches_spans_decoded();
    let res = db.query("SELECT trace_id FROM spans WHERE MATCHES 'commonhit' LIMIT 20");
    let decoded = exact_matches_spans_decoded();
    set_exact_matches_test_pause_ms(0);
    set_exact_matches_test_pause_skips_check(false);

    let err = res.expect_err("MATCHES past max_query_ms must fail with the deadline error");
    assert!(
        err.to_string().contains("max_query_ms"),
        "expected the max_query_ms deadline error, got: {err}"
    );
    // Each segment holds 200 spans, so decoding even one of them would add 200. The counter is
    // process-global, so allow for a few spans decoded by unrelated tests in the same binary.
    assert!(
        decoded < 200,
        "the exact scan must stop at its first check after the deadline, before decoding a \
         segment (decoded {decoded})"
    );
}

/// One span as the brute-force oracle sees it: everything `MATCHES` searches that the test put
/// there (input messages, output and linked media text), plus the filter columns.
struct BruteDoc {
    span_hex: String,
    project: String,
    start_ns: u64,
    text: String,
    live: bool,
}

impl BruteDoc {
    fn of(sp: &Span, project: &str, text: String) -> Self {
        Self {
            span_hex: sp.span_id.to_hex(),
            project: project.to_string(),
            start_ns: sp.start_ns,
            text,
            live: true,
        }
    }
}

fn brute_force(
    docs: &[BruteDoc],
    term: &str,
    project: Option<&str>,
    min_start: Option<u64>,
) -> BTreeSet<String> {
    docs.iter()
        .filter(|d| d.live)
        .filter(|d| project.is_none_or(|p| d.project == p))
        .filter(|d| min_start.is_none_or(|t| d.start_ns >= t))
        .filter(|d| {
            d.text
                .split(|c: char| !c.is_alphanumeric())
                .any(|tok| tok.eq_ignore_ascii_case(term))
        })
        .map(|d| d.span_hex.clone())
        .collect()
}

/// `WHERE MATCHES` row sets, alone and with project and project+time filters, must equal the
/// brute-force oracle for every term.
fn assert_matches_equal_brute_force(db: &TrajectDb, docs: &[BruteDoc], terms: &[&str], stage: &str) {
    let window_start = 1_750_000_000_000_000_000 + 2_030 * 1_000;
    let filters: [(&str, Option<&str>, Option<u64>); 3] = [
        ("", None, None),
        ("project_id = 'p2' AND ", Some("p2"), None),
        (
            "project_id = 'p2' AND start_ns >= 1750000000002030000 AND ",
            Some("p2"),
            Some(window_start),
        ),
    ];
    for term in terms {
        for (sql_filter, project, min_start) in &filters {
            let sql = format!("SELECT span_id FROM spans WHERE {sql_filter}MATCHES '{term}'");
            let got: BTreeSet<String> = db
                .query(&sql)
                .unwrap_or_else(|e| panic!("[{stage}] {sql}: {e}"))
                .rows
                .iter()
                .map(|r| {
                    r[0].as_str()
                        .unwrap_or_else(|| panic!("[{stage}] non-string span_id {:?}", r[0]))
                        .to_string()
                })
                .collect();
            let want = brute_force(docs, term, *project, *min_start);
            assert_eq!(got, want, "[{stage}] {sql} differs from the brute-force scan");
        }
    }
}

fn lww_span(tid: TraceId, sid: SpanId, version: i64, output: &str, deleted: bool) -> Span {
    let mut sp = make_project_span("p2", 2_600, output);
    sp.trace_id = tid;
    sp.span_id = sid;
    sp.attributes
        .insert("_version".into(), JsonValue::Int(version));
    if deleted {
        sp.attributes.insert("is_deleted".into(), JsonValue::Int(1));
    }
    sp
}

/// Acceptance checks 4 and 5 (first control): the `WHERE MATCHES` row set equals a brute-force
/// scan on a complete index (fresh store, the index path: no span is decoded by the exact
/// fallback), on an incomplete index (terms only after 2 KiB of output, only in a non-last input
/// message, only in linked media text), after LWW updates and an LWW delete, and after reopen.
#[test]
fn test_tra337_matches_rows_equal_brute_force_on_complete_incomplete_and_lww_stores() {
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("brute_force");
    let open = || {
        let mut cfg = DbConfig::new(&tmp.0);
        cfg.auto_sketch_embeddings = false;
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    };
    let mut docs: Vec<BruteDoc> = Vec::new();
    let db = open();

    // Complete index: short single-message spans in 4 projects, never reopened, no LWW.
    for p in 1..=4u32 {
        let proj = format!("p{p}");
        let mut batch = Vec::with_capacity(60);
        for i in 0..60u64 {
            let mut out = String::from("plainrow");
            if i % 3 == 0 {
                out.push_str(" alphaterm");
            }
            if i % 4 == 0 {
                out.push_str(" betaterm");
            }
            let mut sp = make_project_span(&proj, (p as u64) * 1000 + i, &out);
            let question = format!("question number {i}");
            sp.input_messages = vec![ChatMessage::new("user", &question)];
            docs.push(BruteDoc::of(&sp, &proj, format!("{question} {out}")));
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
    }
    let base_terms = ["alphaterm", "betaterm", "plainrow"];
    reset_exact_matches_spans_decoded();
    assert_matches_equal_brute_force(&db, &docs, &base_terms, "complete index");
    // The exact fallback would decode all 240 memtable spans on its first query. The counter is
    // process-global, so allow for a few spans decoded by unrelated tests in the same binary.
    let index_path_decoded = exact_matches_spans_decoded();
    assert!(
        index_path_decoded < 240,
        "a fresh store of short single-message spans must answer MATCHES from the index \
         (decoded {index_path_decoded})"
    );

    // Incomplete index: a term only after 2 KiB of output, a term only in a non-last input
    // message, and a term only in linked media text.
    let long_out = format!("{}tailzebra", "pad ".repeat(700));
    let tail = make_project_span("p2", 2_500, &long_out);
    docs.push(BruteDoc::of(&tail, "p2", long_out.clone()));
    let mut multi = make_project_span("p2", 2_501, "final answer");
    multi.input_messages = vec![
        ChatMessage::new("user", "firstmsgzebra opening"),
        ChatMessage::new("assistant", "final reply"),
    ];
    docs.push(BruteDoc::of(
        &multi,
        "p2",
        "firstmsgzebra opening final reply final answer".into(),
    ));
    let anchor = make_project_span("p2", 2_502, "media anchor");
    docs.push(BruteDoc::of(&anchor, "p2", "media anchor mediazebra".into()));
    let (anchor_tid, anchor_sid) = (anchor.trace_id, anchor.span_id);
    db.ingest_spans(vec![tail, multi, anchor]).unwrap();
    db.put_media_blob(
        b"brute",
        media_asset("m_brute_337", anchor_tid, Some(anchor_sid), "mediazebra"),
    )
    .unwrap();
    db.flush().unwrap();
    let special_terms = ["alphaterm", "tailzebra", "firstmsgzebra", "mediazebra"];
    reset_exact_matches_spans_decoded();
    assert_matches_equal_brute_force(&db, &docs, &special_terms, "incomplete index");
    assert!(
        exact_matches_spans_decoded() > 0,
        "the truncated and multi-message spans must send MATCHES to the exact fallback"
    );

    // LWW: version 1, then version 2 of the same span; only the newest live version matches.
    let (lww_tid, lww_sid) = (TraceId::new_random(), SpanId::new_random());
    let v1 = lww_span(lww_tid, lww_sid, 1, "lwwoldzebra", false);
    docs.push(BruteDoc::of(&v1, "p2", "lwwoldzebra".into()));
    db.ingest_spans_lww(vec![v1]).unwrap();
    db.flush().unwrap();
    db.ingest_spans_lww(vec![lww_span(lww_tid, lww_sid, 2, "lwwnewzebra", false)])
        .unwrap();
    docs.last_mut().unwrap().text = "lwwnewzebra".into();
    let lww_terms = ["lwwoldzebra", "lwwnewzebra", "alphaterm", "tailzebra"];
    assert_matches_equal_brute_force(&db, &docs, &lww_terms, "LWW update");

    // An LWW delete hides the span, and the tombstone's own text never matches.
    db.ingest_spans_lww(vec![lww_span(lww_tid, lww_sid, 3, "lwwdeadzebra", true)])
        .unwrap();
    docs.last_mut().unwrap().live = false;
    let dead_terms = ["lwwnewzebra", "lwwdeadzebra", "mediazebra"];
    assert_matches_equal_brute_force(&db, &docs, &dead_terms, "LWW delete");
    db.flush().unwrap();
    drop(db);

    // Reopen: the saved index has documents, so every query takes the exact fallback.
    let db = open();
    let all_terms = [
        "alphaterm",
        "betaterm",
        "plainrow",
        "tailzebra",
        "firstmsgzebra",
        "mediazebra",
        "lwwoldzebra",
        "lwwnewzebra",
        "lwwdeadzebra",
    ];
    assert_matches_equal_brute_force(&db, &docs, &all_terms, "after reopen");
}

/// Acceptance check 4, 250k-cap stage: once the in-memory BM25 index holds its 250,000
/// documents, later spans are not indexed and `WHERE MATCHES` takes the exact fallback without a
/// reopen. A term that occurs only in spans ingested past the cap must give the brute-force row
/// set, alone and with project and time filters.
#[test]
fn test_tra337_matches_term_only_past_the_250k_index_cap_equals_brute_force() {
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("past_cap");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    // The unfiltered queries scan the whole fixture; the default deadline and memory budget are
    // not what this stage checks.
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = 1 << 30;
    let db = TrajectDb::open(cfg).unwrap();

    // Fill the in-memory index to its 250,000-document cap with `p1` spans that never hold the
    // term, flushed into segments.
    const INDEX_CAP: u64 = 250_000;
    const BATCH: u64 = 25_000;
    for b in 0..INDEX_CAP / BATCH {
        let spans: Vec<Span> = (0..BATCH)
            .map(|i| make_project_span("p1", b * BATCH + i, "fillerrow"))
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    // Past the cap: `p2` spans on both sides of the time-filter window, and one `p3` span.
    let mut docs: Vec<BruteDoc> = Vec::new();
    let mut late = Vec::new();
    for (proj, idx, text) in [
        ("p2", 100, "pastcapzebra early"),
        ("p2", 2_100, "pastcapzebra late"),
        ("p3", 2_200, "pastcapzebra"),
        ("p2", 2_300, "no term here"),
    ] {
        let sp = make_project_span(proj, idx, text);
        docs.push(BruteDoc::of(&sp, proj, text.to_string()));
        late.push(sp);
    }
    db.ingest_spans(late).unwrap();

    reset_exact_matches_spans_decoded();
    assert_matches_equal_brute_force(&db, &docs, &["pastcapzebra"], "past the 250k index cap");
    assert!(
        exact_matches_spans_decoded() > 0,
        "spans past the in-memory index cap must send MATCHES to the exact fallback"
    );
}

/// Acceptance check 4, read-time LWW dedup stage: a plain `ingest_spans` batch written into a
/// store that holds LWW rows turns read-time dedup on (the durable `lww_unreconciled` marker), so
/// `WHERE MATCHES` runs the exact fallback's dedup branch. Its row sets, alone and with project
/// and time filters, must equal the brute-force scan of the live winners.
#[test]
fn test_tra337_matches_rows_equal_brute_force_with_read_time_lww_dedup_on() {
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("read_dedup");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    let mut docs: Vec<BruteDoc> = Vec::new();

    // Version 2 of a span through the LWW path, flushed into a segment.
    let (tid, sid) = (TraceId::new_random(), SpanId::new_random());
    let winner = lww_span(tid, sid, 2, "dedupwinzebra", false);
    docs.push(BruteDoc::of(&winner, "p2", "dedupwinzebra".into()));
    db.ingest_spans_lww(vec![winner]).unwrap();
    db.flush().unwrap();

    // A stale plain copy of the same span (no `_version`, so version 0) written directly, and
    // plain spans in `p2` before the time window and in `p3`.
    let mut stale = lww_span(tid, sid, 0, "dedupstalezebra", false);
    stale.attributes.remove("_version");
    docs.push(BruteDoc {
        live: false,
        ..BruteDoc::of(&stale, "p2", "dedupstalezebra".into())
    });
    let early = make_project_span("p2", 100, "dedupwinzebra early");
    docs.push(BruteDoc::of(&early, "p2", "dedupwinzebra early".into()));
    let other_project = make_project_span("p3", 2_700, "dedupwinzebra");
    docs.push(BruteDoc::of(&other_project, "p3", "dedupwinzebra".into()));
    db.ingest_spans(vec![stale, early, other_project]).unwrap();
    assert!(
        tmp.0.join("lww_unreconciled").exists(),
        "a plain write into a store with LWW rows must turn read-time LWW dedup on"
    );

    assert_matches_equal_brute_force(
        &db,
        &docs,
        &["dedupwinzebra", "dedupstalezebra"],
        "read-time LWW dedup on",
    );
}

/// An eval-LSM merge that unlinks a `.tsst` file captured by an exact `WHERE MATCHES` snapshot,
/// while the linked media text is being read, must not fail the query: the read retries on a
/// fresh snapshot and returns the same rows.
#[test]
fn test_tra337_matches_linked_text_read_retries_after_a_concurrent_eval_merge() {
    let _serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let tmp = TempDir::new("eval_merge_retry");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    // An output over the 2 KiB in-memory field cap marks the index incomplete, so MATCHES takes
    // the exact fallback, which reads linked media text from the eval LSM.
    let long = make_project_span("p1", 1, &"pad ".repeat(700));
    let anchor = make_project_span("p1", 2, "media anchor");
    let other = make_project_span("p1", 3, "other anchor");
    let (anchor_tid, anchor_sid) = (anchor.trace_id, anchor.span_id);
    let (other_tid, other_sid) = (other.trace_id, other.span_id);
    db.ingest_spans(vec![long, anchor, other]).unwrap();
    // Two assets flushed to one `.tsst`; the asset written during the query falls between their
    // keys, so the merge below rewrites that file and unlinks it.
    db.put_media_blob(
        b"retry1",
        media_asset("m_retry_a1", anchor_tid, Some(anchor_sid), "retryzebra"),
    )
    .unwrap();
    db.put_media_blob(
        b"retry9",
        media_asset("m_retry_a9", other_tid, Some(other_sid), "unrelated words"),
    )
    .unwrap();
    db.flush().unwrap();

    fn span_ids(db: &TrajectDb) -> Result<BTreeSet<String>, String> {
        db.query("SELECT span_id FROM spans WHERE MATCHES 'retryzebra'")
            .map(|res| {
                res.rows
                    .iter()
                    .filter_map(|r| r[0].as_str().map(str::to_string))
                    .collect()
            })
            .map_err(|e| e.to_string())
    }
    let want: BTreeSet<String> = [anchor_sid.to_hex()].into_iter().collect();
    assert_eq!(span_ids(&db), Ok(want.clone()), "control before the merge");

    // Pause the query after its linked-text snapshot is taken, then merge the eval LSM.
    set_exact_linked_text_test_pause_ms(1_500);
    let db_q = Arc::clone(&db);
    let handle = std::thread::spawn(move || span_ids(&db_q));
    std::thread::sleep(Duration::from_millis(300));
    let put = db.put_media_blob(
        b"retry5",
        media_asset("m_retry_a5", other_tid, Some(other_sid), "unrelated words"),
    );
    let merged = db.compact_eval_lsm();
    set_exact_linked_text_test_pause_ms(0);
    let got = handle.join().unwrap();
    put.unwrap();
    assert!(merged.unwrap() > 0, "the eval merge must run while the query is paused");
    assert_eq!(
        got,
        Ok(want),
        "MATCHES must retry its linked-text read after a concurrent eval merge"
    );
}
