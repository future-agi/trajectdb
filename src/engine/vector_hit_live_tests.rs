//! Tests for live-row verification during vector and hybrid search that rely on crate-internal
//! test hooks (write-window pause, post-first-list timeout pause, legacy rows-only segment
//! verification, and per-instance trace-read / track-header-scan counters).
use super::*;
use crate::multimodal::{ComputerAction, ComputerActionType, MediaAsset, MediaModality, MediaTrack, VoiceTurn};
use crate::server::http::HttpRequest;
use crate::server::routes::handle_request;
use std::sync::mpsc;
use std::time::Duration;

type Pause = (mpsc::Sender<()>, mpsc::Receiver<()>);

/// `(engine instance, (signal "reached", wait for "resume"))`.
static PAUSES: Mutex<Vec<(u64, Pause)>> = Mutex::new(Vec::new());

/// `(engine instance, sleep duration after first vector candidate list)`.
static FIRST_LIST_SLEEPS: Mutex<Vec<(u64, Duration)>> = Mutex::new(Vec::new());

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

/// Called in `filter_live_vector_hits` after walking the first list and before asking for a
/// longer list.
pub(super) fn pause_after_first_vector_list(db: &TrajectDb) {
    let dur = {
        let mut sleeps = FIRST_LIST_SLEEPS
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        sleeps
            .iter()
            .position(|(id, _)| *id == db.instance_id)
            .map(|i| sleeps.swap_remove(i).1)
    };
    if let Some(d) = dur {
        std::thread::sleep(d);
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

fn arm_sleep_after_first_vector_list(db: &TrajectDb, dur: Duration) {
    FIRST_LIST_SLEEPS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((db.instance_id, dur));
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

fn sql_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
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

fn hit_sids(j: &JsonValue) -> Vec<String> {
    j.get("hits")
        .and_then(|h| h.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|h| h.get("span_id").and_then(|s| s.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn mk_span(tid: TraceId, sid: SpanId, user: &str, name: &str, emb: Option<Vec<f32>>, ts: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        user_id: user.into(),
        name: name.into(),
        start_ns: ts,
        end_ns: ts + 1_000,
        embedding: emb,
        ..Span::default()
    }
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
    let sp = mk_span(
        tid,
        sid,
        "writer_user",
        "inflight_span",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        1_700_000_000_000_000_000,
    );

    let (reached_rx, resume_tx) = arm_pause_before_memtable_insert(&db);
    let db_writer = Arc::clone(&db);
    let handle = std::thread::spawn(move || {
        db_writer.ingest_spans(vec![sp]).unwrap();
    });

    reached_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("writer must reach pause before memtable insert");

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
    assert!(
        hit_sids(&j1).is_empty(),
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
    assert!(
        hit_sids(&j2).contains(&sid_hex),
        "span must be returned by HTTP vector search once memtable insert completes: {txt2}"
    );
}

/// Hybrid search still finds a span stored in a legacy segment containing only a `rows` section
/// (without `trace_index` or `row_group_dir`), verified via `read_trace_spans_for_proof`.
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
        let mut sp = mk_span(
            tid,
            sid,
            "legacy_user",
            "legacy_rows_span",
            None,
            1_700_000_000_000_000_000,
        );
        sp.output_text = format!("diagnostics {token} completed");
        sp.embedding = Some(embed_text_sketch(&sp.output_text, 128));
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();
    }

    let seg_dir = dir.path().join("segments");
    let mut rewritten = 0usize;
    for entry in fs::read_dir(&seg_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            crate::storage::columnar_seg::rewrite_segment_as_rows_only_for_test(&p).unwrap();
            let seg = ColumnarSegment::open(&p).unwrap();
            assert!(seg.read_trace_spans(&tid).unwrap().is_empty());
            assert_eq!(seg.read_trace_spans_for_proof(&tid).unwrap().len(), 1);
            rewritten += 1;
        }
    }
    assert_eq!(rewritten, 1);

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

    let vec_sketch = embed_text_sketch(&format!("diagnostics {token} completed"), 128);
    let vec_body = format!(
        r#"{{"vector":{},"k":5}}"#,
        JsonValue::Array(vec_sketch.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );
    let (st_v, txt_v, j_v) = post_http(&db, "/api/v1/vectors/search", &vec_body);
    assert_eq!(st_v, 200, "{txt_v}");
    assert!(
        hit_sids(&j_v).contains(&sid_hex),
        "vector search must find live span in rows-only segment: {txt_v}"
    );
}

/// 300 taped spans in 300 traces nearer than one live span, `k=1`: finds the live span with at
/// most 301 trace reads and one track header scan in the first search, and zero track header scans
/// in the second search. Verifies both with no tracks and with the nearest offloaded span in a
/// trace that has three living media tracks.
#[test]
fn vector_search_300_taped_spans_bounded_reads_and_single_track_index_scan() {
    for with_three_tracks in [false, true] {
        let dir = TempDir::new(if with_three_tracks {
            "taped_300_with_tracks"
        } else {
            "taped_300_plain"
        });
        let mut cfg = DbConfig::new(dir.path());
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).unwrap();

        let ts_old = 1_700_000_001_000_000_000u64;
        let ts_mid = 1_700_000_050_000_000_000u64;
        let ts_new = 1_700_000_100_000_000_000u64;

        let mut first_taped_tid = TraceId::new_random();
        let batch: Vec<Span> = (0..300u64)
            .map(|i| {
                let tid = TraceId::new_random();
                let vec = if i == 0 {
                    first_taped_tid = tid;
                    vec![1.0, 0.0, 0.0, 0.0]
                } else {
                    vec![0.99, 0.1, 0.0, 0.0]
                };
                mk_span(
                    tid,
                    SpanId::new_random(),
                    "alice",
                    "taped_300",
                    Some(vec),
                    ts_old + i,
                )
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();

        if with_three_tracks {
            for idx in 0..3u32 {
                let track_id = format!("trk_300_live_{idx}");
                let track = MediaTrack::from_json(
                    &crate::codec::json::parse(&format!(
                        r#"{{"track_id":"{track_id}","user_id":"alice","trace_id":"{}","start_ns":{}}}"#,
                        first_taped_tid.to_hex(),
                        ts_new + idx as u64
                    ))
                    .unwrap(),
                )
                .unwrap();
                db.create_media_track(track).unwrap();
                db.append_media_chunk(&track_id, 0, 500, b"\x01\x02", None, None)
                    .unwrap();
            }
        }

        let s_live = SpanId::new_random();
        db.ingest_spans(vec![mk_span(
            TraceId::new_random(),
            s_live,
            "bob",
            "live_after_300",
            Some(vec![0.8, 0.6, 0.0, 0.0]),
            ts_new + 100,
        )])
        .unwrap();
        db.flush().unwrap();

        fs::create_dir_all(dir.path().join("backups")).unwrap();
        let tape = dir.path().join("backups").join("t300.ttape");
        db.query(&format!(
            "ARCHIVE TO TAPE '{}' BEFORE {} OFFLOAD",
            sql_path(&tape),
            ts_mid
        ))
        .unwrap();

        // First search: must return live span, <= 301 trace reads, and exactly 1 track-header scan.
        let reads_before = db.vector_live_trace_reads();
        let scans_before = db.media_track_index_scans();
        let (st1, txt1, j1) = post_http(
            &db,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1}"#,
        );
        assert_eq!(st1, 200, "with_three_tracks={with_three_tracks}: {txt1}");
        assert_eq!(
            hit_sids(&j1),
            vec![s_live.to_hex()],
            "with_three_tracks={with_three_tracks}: {txt1}"
        );
        let reads_1 = db.vector_live_trace_reads() - reads_before;
        let scans_1 = db.media_track_index_scans() - scans_before;
        assert!(
            reads_1 <= 301,
            "with_three_tracks={with_three_tracks}: expected at most 301 trace reads, got {reads_1}"
        );
        assert_eq!(
            scans_1, 1,
            "with_three_tracks={with_three_tracks}: first search must scan track headers once, got {scans_1}"
        );

        // Second search: 0 additional track-header scans (cached in memory).
        let scans_before_2 = db.media_track_index_scans();
        let (st2, txt2, j2) = post_http(
            &db,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":1}"#,
        );
        assert_eq!(st2, 200, "with_three_tracks={with_three_tracks}: {txt2}");
        assert_eq!(
            hit_sids(&j2),
            vec![s_live.to_hex()],
            "with_three_tracks={with_three_tracks}: {txt2}"
        );
        assert_eq!(
            db.media_track_index_scans() - scans_before_2,
            0,
            "with_three_tracks={with_three_tracks}: second search must reuse cached track index"
        );
    }
}

/// Appending 3,000 chunks and forcing eval_lsm flushes and compaction between two searches must
/// not trigger a second track-header scan, and chunk 3,000 is still found by its exact ID.
#[test]
fn multimodal_track_index_survives_3000_chunk_appends_without_rescan() {
    let dir = TempDir::new("chunks_3000_no_rescan");
    let mut cfg = DbConfig::new(dir.path());
    cfg.auto_sketch_embeddings = true;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let t_chunk = TraceId::new_random();
    let tok_first = "chunkfirsttok3000a";
    let tok_last = "chunklasttok3000z";
    let track = MediaTrack::from_json(
        &crate::codec::json::parse(&format!(
            r#"{{"track_id":"trk_3000","user_id":"u1","trace_id":"{}","start_ns":1700000000000000000}}"#,
            t_chunk.to_hex()
        ))
        .unwrap(),
    )
    .unwrap();
    db.create_media_track(track).unwrap();
    db.append_media_chunk("trk_3000", 0, 100, b"\x01\x02", Some(tok_first), None)
        .unwrap();

    let sketch_first = embed_text_sketch(tok_first, 128);
    let q_first = format!(
        r#"{{"vector":{},"k":5}}"#,
        JsonValue::Array(sketch_first.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );
    let (st1, txt1, j1) = post_http(&db, "/api/v1/vectors/search", &q_first);
    assert_eq!(st1, 200, "{txt1}");
    assert!(
        j1.get("hits")
            .and_then(|h| h.as_array())
            .is_some_and(|a| a.iter().any(|x| x.get("trace_id").and_then(|v| v.as_str()) == Some(t_chunk.to_hex().as_str()))),
        "first chunk must be found: {txt1}"
    );
    assert_eq!(db.media_track_index_scans(), 1);

    // Append 3,000 more chunks (indices 1..=3000), flushing midway and compacting eval_lsm so
    // non-invalidation across both flushes and SST compactions is directly proved.
    for i in 1..=3_000u64 {
        let transcript = if i == 3_000 { Some(tok_last) } else { None };
        db.append_media_chunk(
            "trk_3000",
            i * 100,
            (i + 1) * 100,
            b"\x01",
            transcript,
            None,
        )
        .unwrap();
        if i == 1_500 {
            db.flush().unwrap();
        }
    }
    db.flush().unwrap();
    let compacted = db.compact_eval_lsm().unwrap();
    assert!(
        compacted > 0,
        "expected eval_lsm compaction between searches to merge flushed SSTs"
    );

    let scans_before = db.media_track_index_scans();
    let sketch_last = embed_text_sketch(tok_last, 128);
    let q_last = format!(
        r#"{{"vector":{},"k":5}}"#,
        JsonValue::Array(sketch_last.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );
    let chunk_3000_sid = synthetic_multimodal_span_id("chunk", "trk_3000:3000").to_hex();
    let (st2, txt2, j2) = post_http(&db, "/api/v1/vectors/search", &q_last);
    assert_eq!(st2, 200, "{txt2}");
    assert!(
        hit_sids(&j2).contains(&chunk_3000_sid),
        "chunk 3000 exact ID {chunk_3000_sid} must be found via 1000-step chunk probing: {txt2}"
    );
    assert_eq!(
        db.media_track_index_scans() - scans_before,
        0,
        "appending 3,000 chunks and compacting must not trigger a second track-header scan"
    );

    // Also confirm untagged voice/media/action work alongside chunks and disappear after purge.
    let t_v = TraceId::new_random();
    let t_m = TraceId::new_random();
    let t_a = TraceId::new_random();
    let vt = VoiceTurn {
        turn_id: "vt_3000".into(),
        trace_id: t_v,
        span_id: None,
        user_id: "u1".into(),
        spoken_text: "voicetok3000".into(),
        ..VoiceTurn::default()
    };
    let ma = MediaAsset {
        asset_id: "ma_3000".into(),
        trace_id: t_m,
        span_id: None,
        user_id: "u1".into(),
        step_index: 0,
        timestamp_ns: 1_700_000_000_000_000_000,
        modality: MediaModality::Screenshot,
        mime_type: "image/png".into(),
        blob_hash: Hash256::ZERO,
        byte_len: 0,
        width: Some(8),
        height: Some(8),
        duration_ms: None,
        sample_rate_hz: None,
        fps: None,
        codec: "png".into(),
        transcript: "mediatok3000".into(),
        caption: String::new(),
        storage_tier: "HOT".into(),
        attributes: BTreeMap::new(),
    };
    let ca = ComputerAction {
        action_id: "ca_3000".into(),
        trace_id: t_a,
        span_id: None,
        user_id: "u1".into(),
        step_index: 0,
        timestamp_ns: 1_700_000_000_000_000_100,
        action_type: ComputerActionType::TypeText,
        x: None,
        y: None,
        end_x: None,
        end_y: None,
        button: String::new(),
        text_input: "actiontok3000".into(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: String::new(),
        app_name: "browser".into(),
        window_title: String::new(),
        url: String::new(),
        viewport_w: None,
        viewport_h: None,
        before_media_id: None,
        after_media_id: None,
        audio_media_id: None,
        latency_ms: 1.0,
        succeeded: true,
        attributes: BTreeMap::new(),
    };
    let vt_q_vec = embed_text_sketch(&vt.searchable_text(), 128);
    let ma_q_vec = embed_text_sketch(&ma.searchable_text(), 128);
    let ca_q_vec = embed_text_sketch(&ca.searchable_text(), 128);
    let mk_vec_body = |v: &[f32]| {
        format!(
            r#"{{"vector":{},"k":5}}"#,
            JsonValue::Array(v.iter().map(|&x| JsonValue::Float(x as f64)).collect())
                .to_canonical_string()
        )
    };
    let q_vt = mk_vec_body(&vt_q_vec);
    let q_ma = mk_vec_body(&ma_q_vec);
    let q_ca = mk_vec_body(&ca_q_vec);
    let vt_sid = synthetic_multimodal_span_id("voice", "vt_3000").to_hex();
    let ma_sid = synthetic_multimodal_span_id("media", "ma_3000").to_hex();
    let ca_sid = synthetic_multimodal_span_id("action", "ca_3000").to_hex();

    db.put_voice_turn(vt).unwrap();
    db.put_media_blob(b"png", ma).unwrap();
    db.put_computer_action(ca).unwrap();

    for (label, q, expected_sid) in [
        ("voice", &q_vt, &vt_sid),
        ("media", &q_ma, &ma_sid),
        ("action", &q_ca, &ca_sid),
    ] {
        let (st, txt, j) = post_http(&db, "/api/v1/vectors/search", q);
        assert_eq!(st, 200, "{label} before purge: {txt}");
        assert!(
            hit_sids(&j).contains(expected_sid),
            "{label} record must be found before purge: {txt}"
        );
    }

    db.purge_trace_aux_batch(&[t_chunk, t_v, t_m, t_a]).unwrap();
    for (label, q, purged_sid) in [
        ("chunk", &q_last, &chunk_3000_sid),
        ("voice", &q_vt, &vt_sid),
        ("media", &q_ma, &ma_sid),
        ("action", &q_ca, &ca_sid),
    ] {
        let (st3, txt3, j3) = post_http(&db, "/api/v1/vectors/search", q);
        assert_eq!(st3, 200, "{label} after purge: {txt3}");
        assert!(
            !hit_sids(&j3).contains(purged_sid),
            "purged {label} must be hidden: {txt3}"
        );
    }
}

/// With `max_query_ms = Some(1_000)` and a 1,100 ms pause after the first list, when X on tape is
/// nearest and K is live with `k = 1`, the search does not ask for a longer list and returns no
/// hits with `degraded_reason == "rows_unreadable"`.
#[test]
fn vector_search_time_limit_stops_before_longer_list_and_reports_rows_unreadable() {
    let dir = TempDir::new("time_limit_1s");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg.max_query_ms = Some(1_000);
    let db = TrajectDb::open(cfg).unwrap();

    let ts_x = 1_700_000_001_000_000_000u64;
    let ts_mid = 1_700_000_050_000_000_000u64;
    let ts_k = 1_700_000_100_000_000_000u64;

    db.ingest_spans(vec![mk_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "alice",
        "taped_x",
        Some(vec![1.0, 0.0, 0.0, 0.0]),
        ts_x,
    )])
    .unwrap();
    db.flush().unwrap();

    db.ingest_spans(vec![mk_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "bob",
        "live_k",
        Some(vec![0.9, 0.1, 0.0, 0.0]),
        ts_k,
    )])
    .unwrap();
    db.flush().unwrap();

    fs::create_dir_all(dir.path().join("backups")).unwrap();
    let tape = dir.path().join("backups").join("t_limit.ttape");
    db.query(&format!(
        "ARCHIVE TO TAPE '{}' BEFORE {} OFFLOAD",
        sql_path(&tape),
        ts_mid
    ))
    .unwrap();

    arm_sleep_after_first_vector_list(&db, Duration::from_millis(1_100));
    let (st, txt, j) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":1}"#,
    );
    assert_eq!(st, 200, "{txt}");
    assert!(
        hit_sids(&j).is_empty(),
        "time limit after first list must return no hits rather than fetching longer list: {txt}"
    );
    assert_eq!(
        j.get("degraded_reason").and_then(|v| v.as_str()),
        Some("rows_unreadable"),
        "time limit must report rows_unreadable: {txt}"
    );
}

struct SlowEvalObjectStore {
    inner: crate::storage::object_store::InMemoryObjectStore,
    delay_ms: std::sync::atomic::AtomicU64,
    eval_range_reads: std::sync::atomic::AtomicUsize,
}

impl SlowEvalObjectStore {
    fn new() -> Self {
        Self {
            inner: crate::storage::object_store::InMemoryObjectStore::new(),
            delay_ms: std::sync::atomic::AtomicU64::new(0),
            eval_range_reads: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl crate::storage::object_store::ObjectStore for SlowEvalObjectStore {
    fn uri_root(&self) -> Result<Option<String>> {
        self.inner.uri_root()
    }
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if key.contains("/eval_lsm/") {
            let d = self.delay_ms.load(Ordering::Relaxed);
            if d > 0 {
                self.eval_range_reads.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(d));
            }
        }
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
    fn invalidate_cached(&self, key: &str) {
        self.inner.invalidate_cached(key);
    }
    fn retain_cached_objects(&self, live: &HashSet<String>) {
        self.inner.retain_cached_objects(live);
    }
}

/// Slow object store with `block_cache_bytes = 0`, 100 ms per `/eval_lsm/` range read, and
/// `max_query_ms = 1_000`:
/// - 50 uploaded record files, each with a voice turn of the same trace as the taped nearest span
/// - 1,000 uploaded chunk files (each updating the track) in the same trace as the taped nearest span
///
/// In both cases, search ends soon after one second (~10 reads instead of 50 / 1,000), reports
/// `degraded_reason == "rows_unreadable"`, and a concurrent writer acquires the lock promptly.
#[test]
fn slow_store_record_reads_and_track_index_respect_deadline_and_release_lock() {
    for mode in ["voice_50", "chunks_1000"] {
        let dir = TempDir::new(&format!("slow_store_{mode}"));
        let store = Arc::new(SlowEvalObjectStore::new());
        let t_x = TraceId::new_random();
        let s_x = SpanId::new_random();
        let ts_old = 1_700_000_001_000_000_000u64;
        let ts_mid = 1_700_000_050_000_000_000u64;
        let ts_new = 1_700_000_100_000_000_000u64;

        // Phase 1: write nearest taped span X and fallback live span K, offload X to tape.
        {
            let mut cfg = DbConfig::new(dir.path());
            cfg.vector_dim = 4;
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            cfg.block_cache_bytes = 0;
            cfg.wal_sync_mode = crate::storage::wal::SyncMode::Buffered;
            let db = TrajectDb::open(cfg).unwrap();
            db.ingest_spans(vec![mk_span(
                t_x,
                s_x,
                "alice",
                "taped_nearest",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                ts_old,
            )])
            .unwrap();
            db.flush().unwrap();
            db.ingest_spans(vec![mk_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "bob",
                "live_fallback",
                Some(vec![0.9, 0.1, 0.0, 0.0]),
                ts_new,
            )])
            .unwrap();
            db.flush().unwrap();
            fs::create_dir_all(dir.path().join("backups")).unwrap();
            let tape = dir.path().join("backups").join("slow_offload.ttape");
            db.query(&format!(
                "ARCHIVE TO TAPE '{}' BEFORE {} OFFLOAD",
                sql_path(&tape),
                ts_mid
            ))
            .unwrap();
            db.flush().unwrap();
        }

        // Phase 2: upload 50 voice-turn files or 1,000 chunk files to the object store (delay = 0).
        let open_osp = |max_query_ms: Option<u64>| {
            let mut cfg = DbConfig::new(dir.path());
            cfg.object_store_primary = true;
            cfg.cold_store = Some(store.clone());
            cfg.block_cache_bytes = 0;
            cfg.vector_dim = 4;
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            cfg.wal_sync_mode = crate::storage::wal::SyncMode::Buffered;
            cfg.max_query_ms = max_query_ms;
            TrajectDb::open(cfg).unwrap()
        };
        {
            let db = open_osp(None);
            if mode == "voice_50" {
                for i in 0..50u32 {
                    db.put_voice_turn(VoiceTurn {
                        turn_id: format!("vt_slow_{i}"),
                        trace_id: t_x,
                        span_id: None,
                        user_id: "u_slow".into(),
                        spoken_text: String::new(),
                        ..VoiceTurn::default()
                    })
                    .unwrap();
                    db.flush().unwrap();
                }
            } else {
                let track = MediaTrack::from_json(
                    &crate::codec::json::parse(&format!(
                        r#"{{"track_id":"trk_slow","user_id":"u_slow","trace_id":"{}","start_ns":1700000000000000000}}"#,
                        t_x.to_hex()
                    ))
                    .unwrap(),
                )
                .unwrap();
                db.create_media_track(track).unwrap();
                db.flush().unwrap();
                for i in 0..1_000u64 {
                    db.append_media_chunk("trk_slow", i * 10, (i + 1) * 10, b"\x01", None, None)
                        .unwrap();
                    db.flush().unwrap();
                }
            }
        }

        let uploaded_eval_files = store
            .inner
            .list("")
            .unwrap()
            .into_iter()
            .filter(|k| k.contains("/eval_lsm/"))
            .count();
        let expected_min_files = if mode == "voice_50" { 50 } else { 1_000 };
        assert!(
            uploaded_eval_files >= expected_min_files,
            "{mode}: expected >= {expected_min_files} uploaded eval_lsm files, got {uploaded_eval_files}"
        );

        // Phase 3: reopen cold with max_query_ms = 1_000 and enable 100 ms per /eval_lsm/ get_range.
        let db = Arc::new(open_osp(Some(1_000)));
        store.eval_range_reads.store(0, Ordering::Relaxed);
        store.delay_ms.store(100, Ordering::Relaxed);

        let db_search = Arc::clone(&db);
        let search_handle = std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            let res = post_http(
                &db_search,
                "/api/v1/vectors/search",
                r#"{"vector":[1.0,0.0,0.0,0.0],"k":1}"#,
            );
            (res, t0.elapsed())
        });

        // Wait until the search is inside the slow /eval_lsm/ reads, then contend with a writer.
        let wait_start = std::time::Instant::now();
        while store.eval_range_reads.load(Ordering::Relaxed) < 2
            && wait_start.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let writer_start = std::time::Instant::now();
        db.ingest_spans(vec![mk_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "writer",
            "concurrent_write",
            None,
            ts_new + 10,
        )])
        .unwrap();
        let writer_elapsed = writer_start.elapsed();

        let ((st, txt, j), search_elapsed) = search_handle.join().unwrap();
        let reads = store.eval_range_reads.load(Ordering::Relaxed);
        store.delay_ms.store(0, Ordering::Relaxed);

        assert_eq!(st, 200, "{mode}: {txt}");
        assert_eq!(
            j.get("degraded_reason").and_then(|v| v.as_str()),
            Some("rows_unreadable"),
            "{mode}: expected rows_unreadable on 1s limit, got: {txt}"
        );
        assert!(
            (5..=20).contains(&reads),
            "{mode}: expected ~10 slow /eval_lsm/ range reads instead of {expected_min_files}, got {reads}"
        );
        assert!(
            search_elapsed < Duration::from_secs(3),
            "{mode}: search took {search_elapsed:?}, expected soon after 1s"
        );
        assert!(
            writer_elapsed < Duration::from_secs(3),
            "{mode}: concurrent writer waited {writer_elapsed:?} for lock"
        );
    }
}

/// 100 untagged screenshots, each in its own trace, nearest, then tenant p's span, `k = 1`:
/// asks for exactly one candidate list and returns no hit (matching v1.13.2). With 63 screenshots
/// ahead of p's span, returns p's span in one list.
#[test]
fn tenant_search_untagged_screenshots_stop_after_one_list_at_100_and_find_p_at_63() {
    let tok = "untaggedscreenshotnearesttok41";
    let sample_ma = MediaAsset {
        asset_id: "shot_sample".into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        user_id: "u_shot".into(),
        step_index: 0,
        timestamp_ns: 1_700_000_000_000_000_000,
        modality: MediaModality::Screenshot,
        mime_type: "image/png".into(),
        blob_hash: Hash256::ZERO,
        byte_len: 0,
        width: Some(8),
        height: Some(8),
        duration_ms: None,
        sample_rate_hz: None,
        fps: None,
        codec: "png".into(),
        transcript: tok.into(),
        caption: String::new(),
        storage_tier: "HOT".into(),
        attributes: BTreeMap::new(),
    };
    let q_vec = embed_text_sketch(&sample_ma.searchable_text(), 128);
    // Slightly rotated 128-dim unit vector for p's span so screenshots (cosine 1.0) rank nearer.
    let mut p_vec = q_vec.clone();
    p_vec[0] += 0.5;
    let norm: f32 = p_vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    for x in &mut p_vec {
        *x /= norm;
    }
    let q_body = format!(
        r#"{{"vector":{},"k":1,"tenant_id":"p"}}"#,
        JsonValue::Array(q_vec.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );

    for count in [100usize, 63usize] {
        let dir = TempDir::new(&format!("untagged_shots_{count}"));
        let mut cfg = DbConfig::new(dir.path());
        cfg.vector_dim = 128;
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).unwrap();

        for i in 0..count {
            let ma = MediaAsset {
                asset_id: format!("shot_{i}"),
                trace_id: TraceId::new_random(),
                span_id: None,
                user_id: "u_shot".into(),
                step_index: 0,
                timestamp_ns: 1_700_000_000_000_000_000 + i as u64,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(8),
                height: Some(8),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: tok.into(),
                caption: String::new(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
            };
            db.put_media_blob(b"png", ma).unwrap();
        }

        let p_sid = SpanId::new_random();
        let mut p_span = mk_span(
            TraceId::new_random(),
            p_sid,
            "u_p",
            "p_target",
            Some(p_vec.clone()),
            1_700_000_010_000_000_000,
        );
        p_span
            .attributes
            .insert("project_id".into(), JsonValue::String("p".into()));
        db.ingest_spans(vec![p_span]).unwrap();

        let lists_before = db.vector_live_lists_asked();
        let (st, txt, j) = post_http(&db, "/api/v1/vectors/search", &q_body);
        assert_eq!(st, 200, "count={count}: {txt}");
        assert_eq!(
            db.vector_live_lists_asked() - lists_before,
            1,
            "count={count}: tenant search over untagged screenshots must ask for exactly one list"
        );
        if count == 100 {
            assert!(
                hit_sids(&j).is_empty(),
                "count=100: expected no hit after one list of 64 other-tenant screenshots: {txt}"
            );
        } else {
            assert_eq!(
                hit_sids(&j),
                vec![p_sid.to_hex()],
                "count=63: expected p's span in the first list: {txt}"
            );
        }
    }
}

/// 600 dead (taped/offloaded) spans of tenant p nearer than live span K of tenant p:
/// tenant-scoped search finds K and makes zero calls to `live_record_ids`.
#[test]
fn tenant_search_600_dead_spans_finds_live_span_with_zero_live_record_ids_calls() {
    let dir = TempDir::new("dead_600_no_mm_calls");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let ts_old = 1_700_000_001_000_000_000u64;
    let ts_mid = 1_700_000_050_000_000_000u64;
    let ts_new = 1_700_000_100_000_000_000u64;

    let dead_batch: Vec<Span> = (0..600u64)
        .map(|i| {
            let mut sp = mk_span(
                TraceId::new_random(),
                SpanId::new_random(),
                "u_p",
                "dead_p",
                Some(vec![1.0, 0.0, 0.0, 0.0]),
                ts_old + i,
            );
            sp.attributes
                .insert("project_id".into(), JsonValue::String("p".into()));
            sp
        })
        .collect();
    db.ingest_spans(dead_batch).unwrap();
    db.flush().unwrap();

    let k_sid = SpanId::new_random();
    let mut k_span = mk_span(
        TraceId::new_random(),
        k_sid,
        "u_p",
        "live_k_p",
        Some(vec![0.9, 0.1, 0.0, 0.0]),
        ts_new,
    );
    k_span
        .attributes
        .insert("project_id".into(), JsonValue::String("p".into()));
    db.ingest_spans(vec![k_span]).unwrap();
    db.flush().unwrap();

    fs::create_dir_all(dir.path().join("backups")).unwrap();
    let tape = dir.path().join("backups").join("dead_600.ttape");
    db.query(&format!(
        "ARCHIVE TO TAPE '{}' BEFORE {} OFFLOAD",
        sql_path(&tape),
        ts_mid
    ))
    .unwrap();

    let mm_calls_before = db.live_record_ids_calls();
    let (st, txt, j) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":1,"tenant_id":"p"}"#,
    );
    assert_eq!(st, 200, "{txt}");
    assert_eq!(
        hit_sids(&j),
        vec![k_sid.to_hex()],
        "live span K must be found behind 600 dead spans: {txt}"
    );
    assert_eq!(
        db.live_record_ids_calls() - mm_calls_before,
        0,
        "dead spans without multimodal_vector_tenants entries must not call live_record_ids"
    );
}

/// With `vector_dim = 4` and no sketches: span S of tenant q at `[1,0,0,0]`, a voice turn of
/// tenant p naming `span_id = Some(S)` with its own embedding, then `ARCHIVE TO TAPE ... OFFLOAD`.
/// Tenant p searching `[1,0,0,0]` gets nothing; untenant-scoped search still finds S; the same
/// holds after flush and reopen; a second turn of tenant p without `span_id` is found by tenant p.
#[test]
fn tenant_voice_turn_naming_offloaded_other_tenant_span_is_isolated_before_and_after_reopen() {
    let dir = TempDir::new("turn_span_offload_isolation");
    let open_db = || {
        let mut cfg = DbConfig::new(dir.path());
        cfg.vector_dim = 4;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let t_q = TraceId::new_random();
    let s_q = SpanId::new_random();
    let s_q_hex = s_q.to_hex();
    let ts_old = 1_700_000_001_000_000_000u64;
    let ts_mid = 1_700_000_050_000_000_000u64;

    let mut p_attrs = BTreeMap::new();
    p_attrs.insert("project_id".into(), JsonValue::String("p".into()));

    {
        let db = open_db();
        let mut sp_q = mk_span(
            t_q,
            s_q,
            "u_q",
            "span_q",
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            ts_old,
        );
        sp_q.attributes
            .insert("project_id".into(), JsonValue::String("q".into()));
        db.ingest_spans(vec![sp_q]).unwrap();
        db.flush().unwrap();

        // Voice turn of tenant p naming q's span_id with its own distinct-width embedding so q's
        // 4D `[1,0,0,0]` vector remains in the main HNSW index under `(t_q, s_q)`.
        db.put_voice_turn(VoiceTurn {
            turn_id: "vt_p_linked_to_q".into(),
            trace_id: t_q,
            span_id: Some(s_q),
            user_id: "u_p".into(),
            embedding: Some(vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0]),
            attributes: p_attrs.clone(),
            ..VoiceTurn::default()
        })
        .unwrap();

        fs::create_dir_all(dir.path().join("backups")).unwrap();
        let tape = dir.path().join("backups").join("span_q_offload.ttape");
        db.query(&format!(
            "ARCHIVE TO TAPE '{}' BEFORE {} OFFLOAD",
            sql_path(&tape),
            ts_mid
        ))
        .unwrap();

        let (st_p, txt_p, j_p) = post_http(
            &db,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"tenant_id":"p"}"#,
        );
        assert_eq!(st_p, 200, "{txt_p}");
        assert!(
            hit_sids(&j_p).is_empty(),
            "tenant p must not see offloaded span S of tenant q via linked voice turn: {txt_p}"
        );

        let (st_any, txt_any, j_any) = post_http(
            &db,
            "/api/v1/vectors/search",
            r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
        );
        assert_eq!(st_any, 200, "{txt_any}");
        assert!(
            hit_sids(&j_any).contains(&s_q_hex),
            "unscoped search must still find S via its living linked voice turn: {txt_any}"
        );

        db.flush().unwrap();
    }

    // Reopen and verify the exact same behavior, plus a span-less turn of tenant p is found by p.
    let db = open_db();
    let (st_p2, txt_p2, j_p2) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"tenant_id":"p"}"#,
    );
    assert_eq!(st_p2, 200, "{txt_p2}");
    assert!(
        hit_sids(&j_p2).is_empty(),
        "after reopen, tenant p must still get nothing for q's offloaded span: {txt_p2}"
    );

    let (st_any2, txt_any2, j_any2) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5}"#,
    );
    assert_eq!(st_any2, 200, "{txt_any2}");
    assert!(
        hit_sids(&j_any2).contains(&s_q_hex),
        "after reopen, unscoped search must still find S via linked voice turn: {txt_any2}"
    );

    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_p_own_spanless".into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        user_id: "u_p".into(),
        embedding: Some(vec![0.0, 1.0, 0.0, 0.0]),
        attributes: p_attrs,
        ..VoiceTurn::default()
    })
    .unwrap();
    let own_sid = synthetic_multimodal_span_id("voice", "vt_p_own_spanless").to_hex();
    let (st_own, txt_own, j_own) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[0.0,1.0,0.0,0.0],"k":5,"tenant_id":"p"}"#,
    );
    assert_eq!(st_own, 200, "{txt_own}");
    assert_eq!(
        hit_sids(&j_own),
        vec![own_sid],
        "span-less voice turn of tenant p must be found by tenant p: {txt_own}"
    );
}

/// A voice turn of tenant p whose `span_id` names the synthetic ID of q's screenshot or q's
/// tagged voice turn must not let p match either vector; q still finds its own tagged voice turn
/// and unscoped search still finds the screenshot (both live and after flush + reopen).
#[test]
fn tenant_voice_turn_naming_synthetic_id_of_other_multimodal_record_is_isolated() {
    let dir = TempDir::new("turn_synthetic_id_isolation");
    let open_db = || {
        let mut cfg = DbConfig::new(dir.path());
        cfg.vector_dim = 128;
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).unwrap()
    };

    let t_shot = TraceId::new_random();
    let t_qvt = TraceId::new_random();
    let tok_shot = "qscreenshotsynthidtok801";
    let tok_qvt = "qtaggedvoiceturnsynthidtok802";
    let sid_shot = synthetic_multimodal_span_id("media", "q_shot_801");
    let sid_qvt = synthetic_multimodal_span_id("voice", "q_vt_802");

    let mut q_attrs = BTreeMap::new();
    q_attrs.insert("project_id".into(), JsonValue::String("q".into()));
    let mut p_attrs = BTreeMap::new();
    p_attrs.insert("project_id".into(), JsonValue::String("p".into()));

    let q_shot_vec = embed_text_sketch(tok_shot, 128);
    let q_vt_vec = embed_text_sketch(tok_qvt, 128);
    let vec_req = |v: &[f32], tenant: Option<&str>| {
        let arr = JsonValue::Array(v.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string();
        match tenant {
            Some(t) => format!(r#"{{"vector":{arr},"k":5,"tenant_id":"{t}"}}"#),
            None => format!(r#"{{"vector":{arr},"k":5}}"#),
        }
    };

    let verify = |db: &TrajectDb, stage: &str| {
        let (st_ps, txt_ps, j_ps) =
            post_http(db, "/api/v1/vectors/search", &vec_req(&q_shot_vec, Some("p")));
        assert_eq!(st_ps, 200, "{stage}: {txt_ps}");
        assert!(
            hit_sids(&j_ps).is_empty(),
            "{stage}: tenant p must get nothing for q's screenshot: {txt_ps}"
        );

        let (st_us, txt_us, j_us) =
            post_http(db, "/api/v1/vectors/search", &vec_req(&q_shot_vec, None));
        assert_eq!(st_us, 200, "{stage}: {txt_us}");
        assert!(
            hit_sids(&j_us).contains(&sid_shot.to_hex()),
            "{stage}: unscoped search must still find q's screenshot: {txt_us}"
        );

        let (st_pv, txt_pv, j_pv) =
            post_http(db, "/api/v1/vectors/search", &vec_req(&q_vt_vec, Some("p")));
        assert_eq!(st_pv, 200, "{stage}: {txt_pv}");
        assert!(
            hit_sids(&j_pv).is_empty(),
            "{stage}: tenant p must get nothing for q's tagged voice turn: {txt_pv}"
        );

        let (st_qv, txt_qv, j_qv) =
            post_http(db, "/api/v1/vectors/search", &vec_req(&q_vt_vec, Some("q")));
        assert_eq!(st_qv, 200, "{stage}: {txt_qv}");
        assert!(
            hit_sids(&j_qv).contains(&sid_qvt.to_hex()),
            "{stage}: tenant q must still find its own tagged voice turn: {txt_qv}"
        );
    };

    {
        let db = open_db();
        db.put_media_blob(
            b"png",
            MediaAsset {
                asset_id: "q_shot_801".into(),
                trace_id: t_shot,
                span_id: None,
                user_id: "u_q".into(),
                step_index: 0,
                timestamp_ns: 1_700_000_000_000_000_000,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(8),
                height: Some(8),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: tok_shot.into(),
                caption: String::new(),
                storage_tier: "HOT".into(),
                attributes: q_attrs.clone(),
            },
        )
        .unwrap();
        db.put_voice_turn(VoiceTurn {
            turn_id: "q_vt_802".into(),
            trace_id: t_qvt,
            span_id: None,
            user_id: "u_q".into(),
            spoken_text: tok_qvt.into(),
            attributes: q_attrs,
            ..VoiceTurn::default()
        })
        .unwrap();

        // Tenant p links voice turns directly to both computed synthetic IDs.
        db.put_voice_turn(VoiceTurn {
            turn_id: "p_claims_shot".into(),
            trace_id: t_shot,
            span_id: Some(sid_shot),
            user_id: "u_p".into(),
            embedding: Some(vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0]),
            attributes: p_attrs.clone(),
            ..VoiceTurn::default()
        })
        .unwrap();
        db.put_voice_turn(VoiceTurn {
            turn_id: "p_claims_qvt".into(),
            trace_id: t_qvt,
            span_id: Some(sid_qvt),
            user_id: "u_p".into(),
            embedding: Some(vec![0.0, 0.0, 1.0, 0.0, 0.0, 0.0]),
            attributes: p_attrs,
            ..VoiceTurn::default()
        })
        .unwrap();

        verify(&db, "live");
        db.flush().unwrap();
    }

    let db = open_db();
    verify(&db, "after flush and reopen");
}

/// Hybrid search in a fresh store (no reopen): when a voice turn's record file is removed,
/// `limit = 1` returns HTTP 200 without the turn rather than failing the request.
#[test]
fn hybrid_search_skips_voice_turn_when_record_file_deleted_in_fresh_store() {
    let dir = TempDir::new("hybrid_deleted_record_file");
    let mut cfg = DbConfig::new(dir.path());
    cfg.auto_sketch_embeddings = true;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();

    let tok = "hybriddeletedvoicetok551";
    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_hybrid_del".into(),
        trace_id: TraceId::new_random(),
        span_id: None,
        user_id: "u_hyb".into(),
        spoken_text: tok.into(),
        ..VoiceTurn::default()
    })
    .unwrap();
    db.flush().unwrap();

    let eval_dir = dir.path().join("eval_lsm");
    let mut removed = 0usize;
    for entry in fs::read_dir(&eval_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tsst") {
            fs::remove_file(&p).unwrap();
            removed += 1;
        }
    }
    assert!(removed > 0, "expected at least one eval_lsm .tsst file to delete");

    let (st, txt, j) = post_http(
        &db,
        "/api/v1/search/hybrid",
        &format!(r#"{{"query":"{tok}","limit":1}}"#),
    );
    assert_eq!(st, 200, "hybrid search must return 200 when only a record file is missing: {txt}");
    assert!(
        j.as_array().is_some_and(|a| a.is_empty()),
        "hybrid search must omit the unreadable voice turn: {txt}"
    );
}

/// Startup must not fail when a block other than the first is damaged and the saved indexes load;
/// other searches continue to work.
#[test]
fn startup_survives_damaged_voice_turn_block_and_other_searches_work() {
    let dir = TempDir::new("startup_damaged_vt_block");
    let open_db = || {
        let mut cfg = DbConfig::new(dir.path());
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg).expect("open must succeed despite damaged voice-turn block")
    };

    let t_live = TraceId::new_random();
    let s_live = SpanId::new_random();
    let mut emb_live = vec![0.0f32; DbConfig::new(dir.path()).vector_dim];
    emb_live[0] = 1.0;
    {
        let db = open_db();
        let mut sp = Span {
            trace_id: t_live,
            span_id: s_live,
            name: "healthy_span".into(),
            output_text: "healthy searchable span payload".into(),
            start_ns: 1_760_000_000_000_000_000,
            end_ns: 1_760_000_000_001_000_000,
            embedding: Some(emb_live.clone()),
            ..Span::default()
        };
        sp.attributes
            .insert("tenant_id".into(), JsonValue::String("ok_tenant".into()));
        db.ingest_span(sp).unwrap();

        // Write enough voice turns so the flushed `.tsst` spans multiple data blocks (block 0 is
        // probed at `EvalLsmStore::open` for key-mismatch checks, while block >= 1 surfaces when
        // startup scans voice turns in `collect_multimodal_vector_tenants`).
        for i in 0..160usize {
            let mut attrs = BTreeMap::new();
            attrs.insert("tenant_id".into(), JsonValue::String("vt_tenant".into()));
            db.put_voice_turn(VoiceTurn {
                turn_id: format!("vt_dmg_{i:04}"),
                trace_id: TraceId::new_random(),
                span_id: None,
                user_id: "u_dmg".into(),
                spoken_text: format!("voice turn payload {i} {}", "z".repeat(1200)),
                embedding: Some(vec![0.0, 1.0, 0.0, 0.0]),
                attributes: attrs,
                ..VoiceTurn::default()
            })
            .unwrap();
        }
        db.flush().unwrap();
    }

    // Corrupt a non-zero data block inside the flushed eval_lsm .tsst file while keeping the
    // file header, metadata, block 0, and outer file CRC intact so `EvalLsmStore::open` mounts the
    // SST and the block corruption surfaces when scanning voice turns during startup.
    let eval_dir = dir.path().join("eval_lsm");
    let mut damaged = 0usize;
    for entry in fs::read_dir(&eval_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tsst") {
            let mut bytes = fs::read(&p).unwrap();
            assert!(bytes.len() > 256, "expected multi-block .tsst payload");
            let meta_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
            let data_off = 12 + meta_len;
            let end_off = bytes.len() - 4;
            let corrupt_start = end_off.saturating_sub(48);
            assert!(corrupt_start > data_off + 64, "expected multiple .tsst data blocks");
            for b in &mut bytes[corrupt_start..end_off - 4] {
                *b ^= 0xA5;
            }
            let crc = crate::crypto::crc32c::crc32c(&bytes[..end_off]);
            bytes[end_off..].copy_from_slice(&crc.to_le_bytes());
            fs::write(&p, &bytes).unwrap();
            damaged += 1;
        }
    }
    assert!(damaged > 0, "expected at least one .tsst file to corrupt");

    // Server must start cleanly despite the damaged voice-turn block, the damaged scan still fails
    // on direct full scan, and non-damaged span searches continue working.
    let db = open_db();
    assert!(
        db.inner.read().unwrap().eval_lsm.all_voice_turns().is_err(),
        "expected damaged non-zero block to fail full voice-turn scan"
    );
    let hits = db.search_vector_raw(&emb_live, 5).unwrap();
    assert!(
        hits.iter().any(|h| h.trace_id == t_live && h.span_id == s_live),
        "other vector searches must continue working after damaged voice-turn block: {hits:?}"
    );
}

/// Follower applying `RebalancePruneAux` WAL entries must clear `multimodal_vector_tenants`
/// across two separate batches with two kinds of records (voice turn + media asset).
#[test]
fn follower_rebalance_prune_aux_clears_multimodal_vector_tenants_across_batches() {
    let dir_l = TempDir::new("follower_prune_aux_leader");
    let dir_f = TempDir::new("follower_prune_aux_follower");
    let make_cfg = |p: &std::path::Path| {
        let mut cfg = DbConfig::new(p);
        cfg.auto_sketch_embeddings = true;
        cfg.async_secondary_indexing = false;
        cfg
    };
    let leader = TrajectDb::open(make_cfg(dir_l.path())).unwrap();
    let follower = TrajectDb::open(make_cfg(dir_f.path())).unwrap();

    let t_voice = TraceId::new_random();
    let t_media = TraceId::new_random();
    let t_keep = TraceId::new_random();

    // Batch 1: voice turn (kind 1) + kept voice turn
    let mut attrs_v = BTreeMap::new();
    attrs_v.insert("tenant_id".into(), JsonValue::String("ten_a".into()));
    leader
        .put_voice_turn(VoiceTurn {
            turn_id: "vt_prune_1".into(),
            trace_id: t_voice,
            span_id: None,
            user_id: "u1".into(),
            spoken_text: "pruneable voice turn alpha".into(),
            embedding: Some(vec![1.0, 0.0, 0.0, 0.0]),
            attributes: attrs_v.clone(),
            ..VoiceTurn::default()
        })
        .unwrap();
    leader
        .put_voice_turn(VoiceTurn {
            turn_id: "vt_keep_1".into(),
            trace_id: t_keep,
            span_id: None,
            user_id: "u1".into(),
            spoken_text: "surviving voice turn alpha".into(),
            embedding: Some(vec![1.0, 0.0, 0.0, 0.0]),
            attributes: attrs_v,
            ..VoiceTurn::default()
        })
        .unwrap();
    let batch1 = leader.wal_entries_since(0, 1000).unwrap();
    let lsn1 = batch1.last().map(|e| e.lsn).unwrap_or(0);
    follower.apply_replicated_wal_entries(batch1).unwrap();

    // Batch 2: media track + indexed media chunk (kind 2)
    let mut track = MediaTrack::from_json(
        &crate::codec::json::parse(&format!(
            r#"{{"track_id":"trk_prune_2","trace_id":"{}","user_id":"u1","modality":"audio","codec":"pcm","attributes":{{"tenant_id":"ten_a"}}}}"#,
            t_media.to_hex()
        ))
        .unwrap(),
    )
    .unwrap();
    track.attributes.insert("tenant_id".into(), JsonValue::String("ten_a".into()));
    leader.create_media_track(track).unwrap();
    leader
        .append_media_chunk(
            "trk_prune_2",
            0,
            1_000,
            b"raw-audio-bytes",
            Some("pruneable chunk transcript"),
            Some(&[0.0, 1.0, 0.0, 0.0]),
        )
        .unwrap();
    let batch2 = leader.wal_entries_since(lsn1, 1000).unwrap();
    let lsn2 = batch2.last().map(|e| e.lsn).unwrap_or(lsn1);
    follower.apply_replicated_wal_entries(batch2).unwrap();

    {
        let idx = follower.inner.read().unwrap().indexes.read().unwrap().multimodal_vector_tenants.clone();
        assert!(
            idx.keys().any(|(tid, _)| *tid == t_voice),
            "follower must hold voice turn entry before prune"
        );
        assert!(
            idx.keys().any(|(tid, _)| *tid == t_media),
            "follower must hold media asset entry before prune"
        );
    }

    // Prune both traces on leader and replicate RebalancePruneAux entries to follower.
    leader.purge_trace_aux_batch(&[t_voice, t_media]).unwrap();
    let prune_batch = leader.wal_entries_since(lsn2, 1000).unwrap();
    follower.apply_replicated_wal_entries(prune_batch).unwrap();

    let idx = follower
        .inner
        .read()
        .unwrap()
        .indexes
        .read()
        .unwrap()
        .multimodal_vector_tenants
        .clone();
    assert!(
        !idx.keys().any(|(tid, _)| *tid == t_voice),
        "follower must drop purged voice turn from multimodal_vector_tenants"
    );
    assert!(
        !idx.keys().any(|(tid, _)| *tid == t_media),
        "follower must drop purged media asset from multimodal_vector_tenants"
    );
    assert!(
        idx.keys().any(|(tid, _)| *tid == t_keep),
        "follower must retain unpurged trace in multimodal_vector_tenants"
    );
}

#[test]
fn vector_and_hybrid_search_follow_write_order_after_partial_hot_merge() {
    let dir = TempDir::new("vec_hybrid_write_order_merge");
    let mut cfg = DbConfig::new(dir.path());
    cfg.vector_dim = 4;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg.auto_tenant_compaction.enabled = false;
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let emb = vec![1.0, 0.0, 0.0, 0.0];

    let make_s = |customer: &str, out_text: &str| {
        let mut sp = Span {
            trace_id: tid,
            span_id: sid,
            name: "span_s".into(),
            output_text: out_text.into(),
            start_ns: 1_760_000_001_000_000_000,
            end_ns: 1_760_000_002_000_000_000,
            embedding: Some(emb.clone()),
            ..Span::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String("p".into()));
        sp.attributes
            .insert("customer_id".into(), JsonValue::String(customer.into()));
        sp.attributes
            .insert("_version".into(), JsonValue::Int(1));
        sp
    };

    // File 1: S with project_id="p", customer_id="a", old text.
    db.ingest_span(make_s("a", "oldalpha_wo_text")).unwrap();
    db.flush().unwrap();

    // File 2: another small span.
    let mut other = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "other_small".into(),
        output_text: "filler_small_file".into(),
        start_ns: 1_760_000_003_000_000_000,
        end_ns: 1_760_000_004_000_000_000,
        embedding: Some(vec![0.0, 1.0, 0.0, 0.0]),
        ..Span::default()
    };
    other
        .attributes
        .insert("project_id".into(), JsonValue::String("p".into()));
    other
        .attributes
        .insert("customer_id".into(), JsonValue::String("c".into()));
    db.ingest_span(other).unwrap();
    db.flush().unwrap();

    // File 3: S again with same _version, customer_id="b", new text.
    db.ingest_span(make_s("b", "newbeta_wo_text")).unwrap();
    db.flush().unwrap();

    let (seg1_id, seg2_id, seg3_id) = {
        let guard = db.inner.read().unwrap();
        let ids: Vec<u64> = guard
            .columnar
            .segments
            .iter()
            .map(|s| s.zonemap.segment_id)
            .collect();
        assert_eq!(ids.len(), 3, "expected 3 flushed segments, got {ids:?}");
        (ids[0], ids[1], ids[2])
    };
    assert!(seg1_id < seg2_id && seg2_id < seg3_id);

    // Merge files 1 and 2 while leaving file 3 out; merged file is appended so list is [3, merged].
    let merged_id = {
        let mut guard = db.inner.write().unwrap();
        let plan = guard
            .columnar
            .plan_hot_merge_with_barriers(true, false, true, |id| id == seg3_id, &[])
            .unwrap();
        assert_eq!(plan.report.compacted, 2, "expected merge of files 1 and 2 only");
        let mut output = plan.build().unwrap();
        assert!(
            output
                .prepare_commit(&guard.columnar, |id| id == seg3_id)
                .unwrap()
                .is_some()
        );
        let new_id = output.segments[0].zonemap.segment_id;
        output.commit(&mut guard.columnar).unwrap();
        new_id
    };

    let after_ids: Vec<u64> = db
        .inner
        .read()
        .unwrap()
        .columnar
        .segments
        .iter()
        .map(|s| s.zonemap.segment_id)
        .collect();
    assert_eq!(
        after_ids,
        vec![seg3_id, merged_id],
        "segments list must be [3, merged]"
    );

    // Vector search: tenant "a" must find nothing; tenant "b" must find S.
    let (st_a, txt_a, j_a) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"tenant_id":"a"}"#,
    );
    assert_eq!(st_a, 200, "{txt_a}");
    assert!(
        hit_sids(&j_a).is_empty(),
        "former tenant 'a' must find nothing after partial merge: {txt_a}"
    );

    let (st_b, txt_b, j_b) = post_http(
        &db,
        "/api/v1/vectors/search",
        r#"{"vector":[1.0,0.0,0.0,0.0],"k":5,"tenant_id":"b"}"#,
    );
    assert_eq!(st_b, 200, "{txt_b}");
    assert_eq!(
        hit_sids(&j_b),
        vec![sid.to_hex()],
        "new tenant 'b' must find S after partial merge: {txt_b}"
    );

    // Hybrid search must show the new text (not the older merged copy).
    let (st_h, txt_h, j_h) = post_http(
        &db,
        "/api/v1/search/hybrid",
        r#"{"query":"newbeta_wo_text","limit":5}"#,
    );
    assert_eq!(st_h, 200, "{txt_h}");
    let arr = j_h.as_array().expect("hybrid JSON array");
    let hit = arr
        .iter()
        .find(|h| h.get("span_id").and_then(|v| v.as_str()) == Some(sid.to_hex().as_str()))
        .unwrap_or_else(|| panic!("hybrid search missing S: {txt_h}"));
    let preview = hit
        .get("preview")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        preview.contains("newbeta_wo_text") && !preview.contains("oldalpha_wo_text"),
        "hybrid preview must show the new text, got: {preview:?} (full: {txt_h})"
    );
}
