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
            tape.display(),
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

/// Appending ~3,000 chunks between two searches (triggering eval_lsm flushes/compactions) must
/// not trigger a second track-header scan, and chunk 2,999 is still found.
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

    // Append 3,000 more chunks (indices 1..=3000); last chunk has distinctive transcript.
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
    }

    let scans_before = db.media_track_index_scans();
    let sketch_last = embed_text_sketch(tok_last, 128);
    let q_last = format!(
        r#"{{"vector":{},"k":5}}"#,
        JsonValue::Array(sketch_last.iter().map(|&x| JsonValue::Float(x as f64)).collect())
            .to_canonical_string()
    );
    let (st2, txt2, j2) = post_http(&db, "/api/v1/vectors/search", &q_last);
    assert_eq!(st2, 200, "{txt2}");
    assert!(
        j2.get("hits")
            .and_then(|h| h.as_array())
            .is_some_and(|a| a.iter().any(|x| x.get("trace_id").and_then(|v| v.as_str()) == Some(t_chunk.to_hex().as_str()))),
        "chunk 3000 must be found via 1000-step chunk probing: {txt2}"
    );
    assert_eq!(
        db.media_track_index_scans() - scans_before,
        0,
        "appending 3,000 chunks must not trigger a second track-header scan"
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
    db.put_voice_turn(vt).unwrap();
    db.put_media_blob(b"png", ma).unwrap();
    db.put_computer_action(ca).unwrap();
    db.purge_trace_aux_batch(&[t_chunk, t_v, t_m, t_a]).unwrap();
    let (st3, txt3, j3) = post_http(&db, "/api/v1/vectors/search", &q_last);
    assert_eq!(st3, 200, "{txt3}");
    assert!(
        j3.get("hits")
            .and_then(|h| h.as_array())
            .is_some_and(|a| a.iter().all(|x| x.get("trace_id").and_then(|v| v.as_str()) != Some(t_chunk.to_hex().as_str()))),
        "purged chunk must be hidden: {txt3}"
    );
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
        tape.display(),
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
