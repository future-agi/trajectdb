//! TRA-316: media track chunks appended out of time order must still be selected
//! accurately by millisecond windows and stitched in time order for JSON, WAV, and
//! `SYNC MULTIMODAL` reads (including across reopen).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json;
use trajectdb::multimodal::MediaTrack;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, SpanId, TraceId, TrajectDb};

const ADMIN_KEY: &str = "admin-master-key";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra316_{label}_{}_{}",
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

fn synth_pcm16_tone(sample_rate_hz: u32, duration_ms: u64, freq_hz: f64, amp: f64) -> Vec<u8> {
    let n = ((sample_rate_hz as u64 * duration_ms) / 1000) as usize;
    let mut out = Vec::with_capacity(n * 2);
    for i in 0..n {
        let t = (i as f64) / (sample_rate_hz as f64);
        let s = ((2.0 * std::f64::consts::PI * freq_hz * t).sin() * amp * 32767.0)
            .clamp(-32768.0, 32767.0) as i16;
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

fn http_get_raw(addr: &str, path: &str) -> (u16, Vec<u8>) {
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
    (status, raw[split + 4..].to_vec())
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

fn assert_slices(db: &TrajectDb, track_id: &str, a: &[u8], b: &[u8], c: &[u8], ctx: &str) {
    // 1. [0, 500] returns only A.
    let (_, raw_0_500) = db.slice_media_track_raw(track_id, 0, 500).unwrap();
    assert_eq!(raw_0_500.len(), 1, "{ctx}: [0,500] len");
    assert_eq!(raw_0_500[0].0.start_ms, 0, "{ctx}: [0,500] start_ms");
    assert_eq!(raw_0_500[0].1, a, "{ctx}: [0,500] bytes");

    // 2. [0, 3000] WAV = A ++ B ++ C.
    let wav_all = db.slice_media_track_wav(track_id, 0, 3000).unwrap();
    let mut expected_all = Vec::with_capacity(a.len() + b.len() + c.len());
    expected_all.extend_from_slice(a);
    expected_all.extend_from_slice(b);
    expected_all.extend_from_slice(c);
    assert_eq!(&wav_all[44..], expected_all.as_slice(), "{ctx}: [0,3000] wav");

    // 3. [0, 3000] raw starts = 0, 1000, 2000.
    let (_, raw_all) = db.slice_media_track_raw(track_id, 0, 3000).unwrap();
    let starts: Vec<u64> = raw_all.iter().map(|(m, _)| m.start_ms).collect();
    assert_eq!(starts, vec![0, 1000, 2000], "{ctx}: [0,3000] starts");

    // 4. [1500, 2500] returns B then C; WAV = second half of B ++ first half of C.
    let (_, raw_mid) = db.slice_media_track_raw(track_id, 1500, 2500).unwrap();
    let mid_starts: Vec<u64> = raw_mid.iter().map(|(m, _)| m.start_ms).collect();
    assert_eq!(mid_starts, vec![1000, 2000], "{ctx}: [1500,2500] starts");
    let wav_mid = db.slice_media_track_wav(track_id, 1500, 2500).unwrap();
    let mut expected_mid = Vec::with_capacity(16_000 + 16_000);
    expected_mid.extend_from_slice(&b[16_000..]);
    expected_mid.extend_from_slice(&c[..16_000]);
    assert_eq!(&wav_mid[44..], expected_mid.as_slice(), "{ctx}: [1500,2500] wav");
}

#[test]
fn tra316_out_of_order_chunks_slice_wav_sync_and_http() {
    let dir = temp_dir("ooo");
    let a = synth_pcm16_tone(16_000, 1000, 440.0, 0.5);
    let b = synth_pcm16_tone(16_000, 1000, 660.0, 0.5);
    let c = synth_pcm16_tone(16_000, 1000, 880.0, 0.5);
    let d = synth_pcm16_tone(16_000, 1000, 990.0, 0.5);

    let tid_ooo = TraceId::new_random();
    let tid_ctl = TraceId::new_random();
    let base_ns = 1_740_000_000_000_000_000u64;

    {
        let db = open(&dir);
        db.create_media_track(make_track("t1", tid_ooo, base_ns))
            .unwrap();
        // Append out of order: B (1000-2000), A (0-1000), C (2000-3000).
        db.append_media_chunk("t1", 1000, 2000, &b, None, None)
            .unwrap();
        db.append_media_chunk("t1", 0, 1000, &a, None, None)
            .unwrap();
        db.append_media_chunk("t1", 2000, 3000, &c, None, None)
            .unwrap();

        // Positive control: in-order track.
        db.create_media_track(make_track("t_ctl", tid_ctl, base_ns))
            .unwrap();
        db.append_media_chunk("t_ctl", 0, 1000, &a, None, None)
            .unwrap();
        db.append_media_chunk("t_ctl", 1000, 2000, &b, None, None)
            .unwrap();
        db.append_media_chunk("t_ctl", 2000, 3000, &c, None, None)
            .unwrap();

        assert_slices(&db, "t1", &a, &b, &c, "before reopen (ooo)");
        assert_slices(&db, "t_ctl", &a, &b, &c, "before reopen (ctl)");

        // 6. SYNC MULTIMODAL on trace holding only this track.
        let sync = db.sync_multimodal_window(&tid_ooo, Some(0), Some(500)).unwrap();
        let evs = sync.get("events").and_then(|e| e.as_array()).unwrap();
        let track_evs: Vec<_> = evs
            .iter()
            .filter(|e| e.get("modality").and_then(|m| m.as_str()) == Some("TRACK:AUDIO"))
            .collect();
        assert_eq!(track_evs.len(), 1, "sync [0,500] must include chunk A: {sync:?}");
        assert_eq!(
            track_evs[0].get("offset_ms").and_then(|x| x.as_i64()),
            Some(0)
        );

        // 7. HTTP JSON [0, 500] and WAV [0, 3000].
        let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let (st, body) = http_get_raw(
            &srv.addr,
            "/api/v1/media/tracks/t1/slice?start_ms=0&end_ms=500&format=json",
        );
        assert_eq!(st, 200);
        let parsed = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
        let chunks = parsed.get("chunks").and_then(|x| x.as_array()).unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            chunks[0]
                .get("meta")
                .and_then(|m| m.get("start_ms"))
                .and_then(|x| x.as_i64()),
            Some(0)
        );

        let (st_wav, wav_body) = http_get_raw(
            &srv.addr,
            "/api/v1/media/tracks/t1/slice?start_ms=0&end_ms=3000&format=wav",
        );
        assert_eq!(st_wav, 200);
        let mut expected_all = Vec::with_capacity(a.len() + b.len() + c.len());
        expected_all.extend_from_slice(&a);
        expected_all.extend_from_slice(&b);
        expected_all.extend_from_slice(&c);
        assert_eq!(&wav_body[44..], expected_all.as_slice());
        srv.stop();
    }

    // 5. Close and reopen, re-verify 1-4, then append D (3000-4000).
    let db = open(&dir);
    assert_slices(&db, "t1", &a, &b, &c, "after reopen (ooo)");
    assert_slices(&db, "t_ctl", &a, &b, &c, "after reopen (ctl)");
    db.append_media_chunk("t1", 3000, 4000, &d, None, None)
        .unwrap();
    let (_, raw_all) = db.slice_media_track_raw("t1", 0, 4000).unwrap();
    let starts: Vec<u64> = raw_all.iter().map(|(m, _)| m.start_ms).collect();
    assert_eq!(starts, vec![0, 1000, 2000, 3000]);
    assert_eq!(raw_all[3].1, d);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
