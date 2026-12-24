//! TRA-317: `SYNC MULTIMODAL` (SQL and HTTP) must rebase media-track chunks and
//! linked voice turns onto the shared trace clock (`base_ns`) for filtering,
//! reported offsets, and event ordering.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json;
use trajectdb::multimodal::{MediaTrack, VoiceTurn};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const ADMIN_KEY: &str = "admin-master-key";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra317_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn open(dir: &PathBuf) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    TrajectDb::open(cfg).expect("open db")
}

fn http_get(addr: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: {ADMIN_KEY}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

fn make_track(track_id: &str, trace_id: TraceId, start_ns: u64) -> MediaTrack {
    MediaTrack {
        track_id: track_id.into(),
        trace_id,
        session_id: "sess-1".into(),
        user_id: "u1".into(),
        track_name: "audio".into(),
        modality: "AUDIO".into(),
        codec: "pcm16".into(),
        sample_rate_hz: Some(16_000),
        channels: Some(1),
        width: None,
        height: None,
        fps: None,
        start_ns,
        total_duration_ms: 0,
        raw_bytes_total: 0,
        stored_bytes_total: 0,
        dedup_chunks: 0,
        silence_chunks: 0,
        delta_chunks: 0,
        last_keyframe_hash: None,
        last_keyframe_dhash: None,
        chunks: Vec::new(),
        attributes: BTreeMap::new(),
        rls_stamp: None,
    }
}

fn make_span(trace_id: TraceId, name: &str, start_ns: u64, end_ns: u64) -> Span {
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","kind":"agent","start_ns":{start_ns},"end_ns":{end_ns}}}"#,
        trace_id.to_hex(),
        SpanId::new_random().to_hex()
    );
    Span::from_json(&json::parse(&raw).unwrap()).unwrap()
}

fn check_windows(db: &TrajectDb, trace_hex: &str, ctx: &str) {
    // 1. FROM 10000 TO 11000: must contain TRACK:AUDIO call-T#0 at [10000, 11000].
    let r_late = db
        .query(&format!(
            "SYNC MULTIMODAL '{trace_hex}' FROM 10000 TO 11000"
        ))
        .unwrap();
    let late_tracks: Vec<_> = r_late
        .rows
        .iter()
        .filter(|r| r[2].as_str() == Some("TRACK:AUDIO"))
        .collect();
    assert_eq!(late_tracks.len(), 1, "{ctx}: SQL [10000,11000] tracks");
    assert_eq!(late_tracks[0][0].as_i64(), Some(10_000), "{ctx}: offset_ms");
    assert_eq!(late_tracks[0][1].as_i64(), Some(11_000), "{ctx}: end_offset_ms");
    assert_eq!(late_tracks[0][3].as_str(), Some("call-T#0"), "{ctx}: entity_id");

    // Voice turn linked to call-T with audio_start_ms=200..800 must also be rebased to 10200..10800.
    let late_turns: Vec<_> = r_late
        .rows
        .iter()
        .filter(|r| r[2].as_str() == Some("VOICE_TURN"))
        .collect();
    assert_eq!(late_turns.len(), 1, "{ctx}: SQL [10000,11000] voice turn");
    assert_eq!(late_turns[0][0].as_i64(), Some(10_200));
    assert_eq!(late_turns[0][1].as_i64(), Some(10_800));

    // HTTP sync matches SQL.
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let (st, body) = http_get(
        &srv.addr,
        &format!("/api/v1/multimodal/sync/{trace_hex}?start_ms=10000&end_ms=11000"),
    );
    assert_eq!(st, 200, "{ctx}: HTTP sync: {body}");
    let v = json::parse(&body).unwrap();
    let evs = v.get("events").and_then(|e| e.as_array()).unwrap();
    let http_tracks: Vec<_> = evs
        .iter()
        .filter(|e| e.get("modality").and_then(|m| m.as_str()) == Some("TRACK:AUDIO"))
        .collect();
    assert_eq!(http_tracks.len(), 1, "{ctx}: HTTP [10000,11000] tracks");
    assert_eq!(
        http_tracks[0].get("offset_ms").and_then(|x| x.as_i64()),
        Some(10_000)
    );
    assert_eq!(
        http_tracks[0].get("end_offset_ms").and_then(|x| x.as_i64()),
        Some(11_000)
    );
    assert_eq!(
        http_tracks[0].get("entity_id").and_then(|x| x.as_str()),
        Some("call-T#0")
    );
    srv.stop();

    // 2. FROM 0 TO 1000: must contain the root span and call-early#0 (positive control),
    //    but MUST NOT contain call-T#0.
    let r_early = db
        .query(&format!("SYNC MULTIMODAL '{trace_hex}' FROM 0 TO 1000"))
        .unwrap();
    assert!(
        r_early
            .rows
            .iter()
            .any(|r| r[2].as_str() == Some("SPAN") && r[0].as_i64() == Some(0)),
        "{ctx}: root span missing in [0,1000]"
    );
    assert!(
        !r_early
            .rows
            .iter()
            .any(|r| r[3].as_str() == Some("call-T#0")),
        "{ctx}: late track call-T#0 must not appear in [0,1000]"
    );
    assert!(
        r_early.rows.iter().any(|r| r[3].as_str() == Some("call-early#0")
            && r[0].as_i64() == Some(0)
            && r[1].as_i64() == Some(1000)),
        "{ctx}: positive-control early track missing in [0,1000]"
    );
}

#[test]
fn tra317_sync_multimodal_rebases_late_tracks_onto_trace_clock() {
    let dir = temp_dir("clock");
    let tid = TraceId::new_random();
    let trace_hex = tid.to_hex();
    let t0 = 1_740_000_000_000_000_000u64;
    let pcm = vec![0x20u8; 32_000];

    {
        let db = open(&dir);
        // Root span at [T0, T0 + 500ms].
        db.ingest_span(make_span(tid, "root", t0, t0 + 500_000_000))
            .unwrap();
        // Second span at [T0 + 10.5s, T0 + 10.8s].
        db.ingest_span(make_span(
            tid,
            "late-span",
            t0 + 10_500_000_000,
            t0 + 10_800_000_000,
        ))
        .unwrap();

        // Late-starting track at T0 + 10s.
        db.create_media_track(make_track("call-T", tid, t0 + 10_000_000_000))
            .unwrap();
        db.append_media_chunk("call-T", 0, 1000, &pcm, Some("hello"), None)
            .unwrap();

        // Voice turn linked to call-T with track-relative audio_start_ms=200..800.
        let vt_json = format!(
            r#"{{"turn_id":"vt-late","session_id":"sess-1","trace_id":"{trace_hex}","user_id":"u1","speaker":"user","speech_start_ns":{},"speech_end_ns":{},"spoken_text":"hello","audio_track_id":"call-T","audio_start_ms":200,"audio_end_ms":800}}"#,
            t0 + 10_200_000_000,
            t0 + 10_800_000_000
        );
        db.put_voice_turn(VoiceTurn::from_json(&json::parse(&vt_json).unwrap()).unwrap())
            .unwrap();

        // Positive control track starting at T0.
        db.create_media_track(make_track("call-early", tid, t0))
            .unwrap();
        db.append_media_chunk("call-early", 0, 1000, &pcm, Some("early"), None)
            .unwrap();

        check_windows(&db, &trace_hex, "before reopen");

        // 3. Unbounded SYNC MULTIMODAL lists call-T#0 (10000) before late-span (10500).
        let r_all = db
            .query(&format!("SYNC MULTIMODAL '{trace_hex}'"))
            .unwrap();
        let pos_track = r_all
            .rows
            .iter()
            .position(|r| r[3].as_str() == Some("call-T#0"))
            .expect("call-T#0 in unbounded sync");
        let pos_late_span = r_all
            .rows
            .iter()
            .position(|r| {
                r[2].as_str() == Some("SPAN")
                    && r[4]
                        .as_str()
                        .is_some_and(|s| s.contains("late-span"))
            })
            .expect("late-span in unbounded sync");
        assert!(
            pos_track < pos_late_span,
            "call-T#0 (10000ms) must sort before late-span (10500ms)"
        );
    }

    // 4. Close and reopen, repeat checks 1-2.
    let db = open(&dir);
    check_windows(&db, &trace_hex, "after reopen");
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
