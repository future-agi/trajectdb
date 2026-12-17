//! TRA-56 regression test: PCM16 AUDIO media tracks must preserve bit-exact samples
//! for both quiet chunks (|sample| <= 184 / peak <= -45 dBFS) and quiet 20 ms frames
//! inside active chunks (|sample| <= 160), across both 16 kHz mono and 48 kHz stereo
//! tracks, for both `slice_media_track_raw` and `slice_media_track_wav` (bytes 44..).
//!
//! Uses only public APIs present on the pre-fix baseline.

use std::fs;
use std::path::PathBuf;
use trajectdb::codec::json;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::TraceId;
use trajectdb::multimodal::stream::{ChunkEncoding, MediaTrack};

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra56_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn samples_to_le_bytes(samples: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(samples.len() * 2);
    for &s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

fn make_quiet_input_a(sample_rate_hz: u32, channels: u16) -> Vec<u8> {
    let total_samples = (sample_rate_hz as usize) * (channels as usize); // 1000 ms
    let samples: Vec<i16> = (0..total_samples)
        .map(|i| if i.is_multiple_of(2) { 100 } else { -100 })
        .collect();
    samples_to_le_bytes(&samples)
}

fn make_mixed_input_b(sample_rate_hz: u32, channels: u16) -> Vec<u8> {
    let half_frames = (sample_rate_hz as usize) / 2; // 500 ms
    let ch = channels as usize;
    let mut samples = Vec::with_capacity(half_frames * 2 * ch);
    // First 500 ms: 440 Hz sine at amplitude 0.5
    for f in 0..half_frames {
        let t = (f as f64) / (sample_rate_hz as f64);
        let s = (0.5 * 32767.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()) as i16;
        for _ in 0..ch {
            samples.push(s);
        }
    }
    // Second 500 ms: quiet alternating +150 / -150 (|sample| <= 160)
    for f in 0..half_frames {
        for c in 0..ch {
            let idx = f * ch + c;
            samples.push(if idx.is_multiple_of(2) { 150 } else { -150 });
        }
    }
    samples_to_le_bytes(&samples)
}

fn make_pcm16_track(track_id: &str, tid: TraceId, sample_rate_hz: u32, channels: u16) -> MediaTrack {
    let v = json::parse(&format!(
        r#"{{"track_id":"{track_id}","trace_id":"{}","modality":"AUDIO","codec":"pcm16","sample_rate_hz":{sample_rate_hz},"channels":{channels}}}"#,
        tid.to_hex()
    ))
    .unwrap();
    MediaTrack::from_json(&v).unwrap()
}

fn verify_track_lossless(sample_rate_hz: u32, channels: u16, label: &str) {
    let dir = unique_dir(label);
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let tid = TraceId::new_random();

    // Track 1: Input A (entirely quiet chunk, |sample| == 100 <= 184)
    let t1 = make_pcm16_track(&format!("t1_{label}"), tid, sample_rate_hz, channels);
    db.create_media_track(t1).unwrap();

    let input_a = make_quiet_input_a(sample_rate_hz, channels);
    db.append_media_chunk(&format!("t1_{label}"), 0, 1000, &input_a, None, None)
        .unwrap();

    let (_, raw_a) = db
        .slice_media_track_raw(&format!("t1_{label}"), 0, 1000)
        .unwrap();
    assert_eq!(
        raw_a.len(),
        1,
        "TRA-56 ({label} A): expected 1 chunk from slice_media_track_raw"
    );
    assert_eq!(
        raw_a[0].1, input_a,
        "TRA-56 ({label} A): quiet PCM16 chunk must round-trip bit-exactly via slice_media_track_raw"
    );

    let wav_a = db
        .slice_media_track_wav(&format!("t1_{label}"), 0, 1000)
        .unwrap();
    assert!(wav_a.len() >= 44, "WAV header must be >= 44 bytes");
    assert_eq!(
        &wav_a[44..],
        input_a.as_slice(),
        "TRA-56 ({label} A): quiet PCM16 chunk must round-trip bit-exactly via slice_media_track_wav"
    );

    // Track 2: Input B (500 ms sine + 500 ms quiet +/-150)
    let t2 = make_pcm16_track(&format!("t2_{label}"), tid, sample_rate_hz, channels);
    db.create_media_track(t2).unwrap();

    let input_b = make_mixed_input_b(sample_rate_hz, channels);
    db.append_media_chunk(&format!("t2_{label}"), 0, 1000, &input_b, None, None)
        .unwrap();

    let (_, raw_b) = db
        .slice_media_track_raw(&format!("t2_{label}"), 0, 1000)
        .unwrap();
    assert_eq!(raw_b.len(), 1);
    assert_eq!(
        raw_b[0].1, input_b,
        "TRA-56 ({label} B): quiet 20 ms frames inside active chunk must round-trip bit-exactly via slice_media_track_raw"
    );

    let wav_b = db
        .slice_media_track_wav(&format!("t2_{label}"), 0, 1000)
        .unwrap();
    assert!(wav_b.len() >= 44);
    assert_eq!(
        &wav_b[44..],
        input_b.as_slice(),
        "TRA-56 ({label} B): quiet 20 ms frames inside active chunk must round-trip bit-exactly via slice_media_track_wav"
    );

    // Positive control: all-zero digital silence still uses zero-byte SilenceDtx and decodes bit-exactly!
    let t3 = make_pcm16_track(&format!("t3_{label}"), tid, sample_rate_hz, channels);
    db.create_media_track(t3).unwrap();

    let zeros = vec![0u8; (sample_rate_hz as usize) * (channels as usize) * 2];
    let zero_chunk = db
        .append_media_chunk(&format!("t3_{label}"), 0, 1000, &zeros, None, None)
        .unwrap();
    assert_eq!(zero_chunk.encoding, ChunkEncoding::SilenceDtx);
    assert_eq!(zero_chunk.stored_bytes, 0);
    let wav_z = db
        .slice_media_track_wav(&format!("t3_{label}"), 0, 1000)
        .unwrap();
    assert_eq!(&wav_z[44..], zeros.as_slice());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra56_pcm16_16khz_mono_is_bit_exact() {
    verify_track_lossless(16_000, 1, "16k_mono");
}

#[test]
fn tra56_pcm16_48khz_stereo_is_bit_exact() {
    verify_track_lossless(48_000, 2, "48k_stereo");
}

#[test]
fn tra56_quiet_samples_survive_reopen_and_window_clipping() -> trajectdb::Result<()> {
    let dir = unique_dir("reopen");
    let db = TrajectDb::open(DbConfig::new(&dir))?;
    let mut tracks = Vec::new();
    for (name, sr, ch) in [("mono", 16_000, 1), ("stereo", 48_000, 2)] {
        db.create_media_track(make_pcm16_track(name, TraceId::new_random(), sr, ch))?;
        let quiet = make_quiet_input_a(sr, ch);
        let mixed = make_mixed_input_b(sr, ch);
        let bytes_per_ms = sr as usize / 1000 * ch as usize * 2;
        let mut last_bit = vec![0u8; bytes_per_ms * 40];
        // A one-bit signal in the final channel of the last sample is still audio.
        let end = last_bit.len();
        last_bit[end - 2] = 1;
        let zero = vec![0u8; bytes_per_ms * 20];
        for (start, end, pcm) in [
            (0, 1000, &quiet),
            (1000, 2000, &mixed),
            (2000, 2040, &last_bit),
            (2040, 2060, &zero),
        ] {
            db.append_media_chunk(name, start, end, pcm, None, None)?;
        }
        tracks.push((name, bytes_per_ms, [quiet, mixed, last_bit, zero]));
    }
    db.flush()?;
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&dir))?;
    let mut failures = Vec::new();
    for (name, bytes_per_ms, chunks) in tracks {
        let (track, raw) = db.slice_media_track_raw(name, 0, 2060)?;
        assert_eq!(raw.len(), chunks.len());
        let expected = chunks.concat();
        let wav = db.slice_media_track_wav(name, 0, 2060)?;
        let diff = |a: &[u8], b: &[u8]| {
            a.len().abs_diff(b.len()) + a.iter().zip(b).filter(|(x, y)| x != y).count()
        };
        let mismatches: Vec<_> = raw
            .iter()
            .zip(&chunks)
            .map(|((_, data), wanted)| diff(data, wanted))
            .collect();
        let full = diff(&wav[44..], &expected);
        let mut clips = 0;
        for (start, end) in [(990, 1010), (1490, 1510), (2039, 2041)] {
            let wav = db.slice_media_track_wav(name, start, end)?;
            clips += diff(
                &wav[44..],
                &expected[start as usize * bytes_per_ms..end as usize * bytes_per_ms],
            );
        }
        println!(
            "{name} differing bytes per raw chunk {mismatches:?}, full WAV {full}, clipped WAVs {clips}"
        );
        assert_eq!(raw[3].0.encoding, ChunkEncoding::SilenceDtx);
        assert_eq!(raw[3].0.stored_bytes, 0);
        // Voice activity marks the quiet, last-bit and zero chunks as silence after reopen,
        // while the track counter only counts the payload-free digital-zero chunk.
        let vad: Vec<bool> = raw.iter().map(|(chunk, _)| chunk.is_silence).collect();
        assert_eq!(vad, [true, false, true, true]);
        assert_eq!(track.silence_chunks, 1);
        if mismatches.iter().any(|&n| n > 0) || full > 0 || clips > 0 {
            failures.push(name);
        }
    }
    drop(db);
    fs::remove_dir_all(dir)?;
    assert!(
        failures.is_empty(),
        "PCM16 mismatches after reopen: {failures:?}"
    );
    Ok(())
}

#[test]
fn tra56_partial_sample_remains_visible_to_raw_storage() -> trajectdb::Result<()> {
    let dir = unique_dir("partial");
    let db = TrajectDb::open(DbConfig::new(&dir))?;
    db.create_media_track(make_pcm16_track("partial", TraceId::new_random(), 16_000, 1))?;
    for (start, input, expected) in [
        (0, &[0][..], ChunkEncoding::SilenceDtx),
        (1, &[1], ChunkEncoding::RawLz4),
        (2, &[0, 0, 0], ChunkEncoding::SilenceDtx),
        (3, &[0, 0, 1], ChunkEncoding::RawLz4),
        (4, &[1, 0, 0], ChunkEncoding::RawLz4),
    ] {
        let chunk = db.append_media_chunk("partial", start, start + 1, input, None, None)?;
        assert_eq!(chunk.encoding, expected);
        let (_, raw) = db.slice_media_track_raw("partial", start, start + 1)?;
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].1, input);
    }
    drop(db);
    fs::remove_dir_all(dir)?;
    Ok(())
}
