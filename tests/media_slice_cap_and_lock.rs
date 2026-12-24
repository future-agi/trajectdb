//! `GET /api/v1/media/tracks/<id>/slice` (JSON & WAV) and engine slice
//! methods must enforce a 64 MiB total response cap before decoding any chunk,
//! map overflow to HTTP 413, and release `DbInner`'s read lock before blob I/O
//! so concurrent writers (`ingest_spans`, `append_media_chunk`) do not stall.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Barrier};
use std::time::Duration;

use trajectdb::codec::base64::base64_decode;
use trajectdb::codec::json;
use trajectdb::engine::set_media_slice_after_first_chunk_hook;
use trajectdb::multimodal::MediaTrack;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const ADMIN_KEY: &str = "admin-master-key";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra359_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn http_get_raw(addr: &str, path: &str) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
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
    (status, raw[split + 4..].to_vec())
}

#[test]
fn slice_enforces_64mib_cap_for_json_and_wav() {
    let dir = temp_dir("cap");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();

    // 1. SCREEN track with 17 frames of 4,096,000 bytes (69,632,000 decoded bytes > 64 MiB).
    let scr = MediaTrack::from_json(
        &json::parse(
            r#"{"track_id":"scr-1","modality":"SCREEN","codec":"rgba32","width":1280,"height":800}"#,
        )
        .unwrap(),
    )
    .unwrap();
    db.create_media_track(scr).unwrap();
    // Static frame deduplicates to 0 extra bytes on disk, yet expands to 4,096,000 bytes per frame.
    let frame = vec![0x42u8; 4_096_000];
    for i in 0u64..17 {
        db.append_media_chunk("scr-1", i * 1000, (i + 1) * 1000, &frame, None, None)
            .unwrap();
    }

    // 2. AUDIO pcm16 48kHz stereo track with 6 one-minute chunks of 11,520,000 bytes (69,120,000 bytes > 64 MiB).
    let call = MediaTrack::from_json(
        &json::parse(
            r#"{"track_id":"call-1","modality":"AUDIO","codec":"pcm16","sample_rate_hz":48000,"channels":2}"#,
        )
        .unwrap(),
    )
    .unwrap();
    db.create_media_track(call).unwrap();
    let mut pcm_1m = vec![0u8; 11_520_000];
    // Non-silent PCM16 pattern so chunks are not collapsed to silence.
    for (idx, b) in pcm_1m.iter_mut().enumerate() {
        *b = ((idx * 13 + 7) & 0x7f) as u8;
    }
    for i in 0u64..6 {
        db.append_media_chunk("call-1", i * 60_000, (i + 1) * 60_000, &pcm_1m, None, None)
            .unwrap();
    }

    // Small track under the cap (positive control for full-track slice).
    let small = MediaTrack::from_json(
        &json::parse(r#"{"track_id":"small-1","modality":"AUDIO","codec":"opus"}"#).unwrap(),
    )
    .unwrap();
    db.create_media_track(small).unwrap();
    db.append_media_chunk("small-1", 0, 1000, b"hello", None, None)
        .unwrap();

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // Check 1: SCREEN track full slice (no params and explicit end_ms=u64::MAX) -> 413.
    let (st1, _) = http_get_raw(&addr, "/api/v1/media/tracks/scr-1/slice");
    assert_eq!(st1, 413, "unbounded JSON slice > 64 MiB must return 413");
    let (st2, _) = http_get_raw(
        &addr,
        "/api/v1/media/tracks/scr-1/slice?end_ms=18446744073709551615",
    );
    assert_eq!(st2, 413, "explicit u64::MAX JSON slice > 64 MiB must return 413");

    // Check 2: AUDIO WAV full slice -> 413.
    let (st3, _) = http_get_raw(&addr, "/api/v1/media/tracks/call-1/slice?format=wav");
    assert_eq!(st3, 413, "unbounded WAV slice > 64 MiB must return 413");

    // Check 4 (Positive controls):
    // - Narrow JSON slice on scr-1 (0..2500 -> 3 chunks) returns 200 bit-exact.
    let (st_ok_json, body_json) = http_get_raw(
        &addr,
        "/api/v1/media/tracks/scr-1/slice?start_ms=0&end_ms=2500",
    );
    assert_eq!(st_ok_json, 200);
    let parsed = json::parse(std::str::from_utf8(&body_json).unwrap()).unwrap();
    let chunks = parsed.get("chunks").and_then(|c| c.as_array()).unwrap();
    assert_eq!(chunks.len(), 3);
    for c in chunks {
        let dec = base64_decode(c.get("data_b64").and_then(|s| s.as_str()).unwrap()).unwrap();
        assert_eq!(dec, frame);
    }

    // - Narrow WAV slice on call-1 (0..1000 -> 192,044 bytes) returns 200 bit-exact.
    let (st_ok_wav, body_wav) = http_get_raw(
        &addr,
        "/api/v1/media/tracks/call-1/slice?format=wav&start_ms=0&end_ms=1000",
    );
    assert_eq!(st_ok_wav, 200);
    assert_eq!(body_wav.len(), 192_044);
    assert_eq!(&body_wav[44..], &pcm_1m[..192_000]);

    // - Full-track slice of a small track under the cap returns 200.
    let (st_small, _) = http_get_raw(&addr, "/api/v1/media/tracks/small-1/slice");
    assert_eq!(st_small, 200);

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn slice_releases_db_lock_before_decoding_chunks() {
    let dir = temp_dir("lock");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    for id in ["trk-read", "trk-write"] {
        let trk = MediaTrack::from_json(
            &json::parse(&format!(
                r#"{{"track_id":"{id}","modality":"AUDIO","codec":"opus"}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        db.create_media_track(trk).unwrap();
    }
    db.append_media_chunk("trk-read", 0, 1000, b"chunk0", None, None)
        .unwrap();
    db.append_media_chunk("trk-read", 1000, 2000, b"chunk1", None, None)
        .unwrap();

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_hook = Arc::clone(&entered);
    let release_hook = Arc::clone(&release);
    set_media_slice_after_first_chunk_hook(Some(Arc::new(move || {
        entered_hook.wait();
        release_hook.wait();
    })));

    let db_reader = db.clone();
    let reader_handle = std::thread::spawn(move || {
        db_reader
            .slice_media_track_raw("trk-read", 0, 2000)
            .expect("slice ok")
    });

    // Wait until reader is paused right after decoding chunk 0.
    entered.wait();

    // While slice is paused, both ingest_spans and append_media_chunk on another track
    // must complete well within 5s (they would deadlock if DbInner's read lock were held).
    let (tx, rx) = mpsc::channel();
    let db_writer = db.clone();
    std::thread::spawn(move || {
        let tid = TraceId::new_random();
        let sp = Span::from_json(
            &json::parse(&format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"concurrent-span","kind":"agent","start_ns":1000,"end_ns":2000}}"#,
                tid.to_hex(),
                SpanId::new_random().to_hex()
            ))
            .unwrap(),
        )
        .unwrap();
        db_writer.ingest_spans(vec![sp]).unwrap();
        db_writer
            .append_media_chunk("trk-write", 0, 1000, b"concurrent", None, None)
            .unwrap();
        let _ = tx.send(());
    });

    rx.recv_timeout(Duration::from_secs(5))
        .expect("writers must not block while slice_media_track_raw is decoding");

    // Resume reader and clean up hook.
    release.wait();
    set_media_slice_after_first_chunk_hook(None);
    let (_, chunks) = reader_handle.join().unwrap();
    assert_eq!(chunks.len(), 2);

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
