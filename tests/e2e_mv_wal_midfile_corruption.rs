//! Regression tests for materialized view WAL mid-file corruption detection:
//! 1. Flipping a payload byte in an earlier frame of `mv_states/<view>.wal` (plaintext)
//!    must NOT silently truncate all subsequent frames and return incomplete totals; the
//!    view must be marked incomplete and refuse direct reads until rebuilt.
//! 2. Damaging the length field of an earlier frame with a KMS KeyRing configured must
//!    fail closed on open instead of silently truncating subsequent frames.
//! 3. Positive control: a genuine torn tail at EOF (no later valid frame) still repairs
//!    cleanly and preserves earlier frames.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::model::span::Span;
use trajectdb::{DbConfig, SpanId, TraceId, TrajectDb};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_mv_wal_corrupt_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u64, model: &str) -> Span {
    let start_ns = 1_765_700_000_000_000_000u64 + idx * 1_000;
    let end_ns = start_ns + 500;
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"span_{idx}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{end_ns},"model":"{model}","input_tokens":10,"output_tokens":5}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    Span::from_json(&json::parse(&raw).unwrap()).unwrap()
}

fn ingest_batches_with_mv_wal(dir: &Path, key_ring: Option<KeyRing>) {
    let mut cfg = DbConfig::new(dir);
    // Keep auto-flush threshold small enough that 5 batches cross it while staying below
    // the 64-batch MV auto-checkpoint cadence so frames live in `mv_states/span_mv.wal`.
    cfg.span_memtable_flush_rows = 10;
    cfg.key_ring = key_ring;
    let db = TrajectDb::open(cfg).expect("open db");
    db.query(
        "CREATE MATERIALIZED VIEW span_mv ENGINE = AggregatingMergeTree() ORDER BY model AS \
         SELECT model, count() AS cnt FROM spans GROUP BY model",
    )
    .expect("create span mv");

    for batch in 0..5u64 {
        let spans: Vec<Span> = (0..3u64)
            .map(|j| make_span(batch * 10 + j, "gpt-4o"))
            .collect();
        db.ingest_spans(spans).expect("ingest batch");
    }
    // Wait briefly for background auto-flush to advance mv_watermark.lsn without calling
    // explicit FLUSH (which would write mv.bin and reset mv.wal).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let wm_path = dir.join("mv_watermark.lsn");
    while std::time::Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(&wm_path)
            && s.trim().parse::<u64>().unwrap_or(0) >= 10
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // Drop without calling explicit flush() so frames stay in mv_states/span_mv.wal.
    drop(db);
}

#[test]
fn mv_wal_midfile_payload_corruption_marks_view_incomplete_instead_of_silent_truncation() {
    let tmp = TempDir::new("midfile_crc");
    ingest_batches_with_mv_wal(&tmp.0, None);

    let wal_path = tmp.0.join("mv_states").join("span_mv.wal");
    let mut raw = fs::read(&wal_path).expect("read span_mv.wal");
    // MV WAL header is 8 bytes; frame header is 16 bytes (seq:8, len:4, crc:4).
    assert!(raw.len() > 24, "expected multiple frames in span_mv.wal, got {} bytes", raw.len());
    let f0_len = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
    let f1_off = 8 + 16 + f0_len;
    assert!(
        f1_off + 16 < raw.len(),
        "expected at least 2 frames in span_mv.wal (len={}, f1_off={})",
        raw.len(),
        f1_off
    );
    // Flip one payload byte in frame 1 (leaving frames 2..4 intact behind it).
    let flip_pos = f1_off + 16;
    raw[flip_pos] ^= 0xFF;
    fs::write(&wal_path, &raw).expect("write damaged span_mv.wal");

    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("open plaintext db after MV WAL corruption");
    // Base spans remain intact (15 rows).
    let base = db
        .query("SELECT count() FROM spans")
        .expect("base spans query");
    assert_eq!(base.rows, vec![vec![JsonValue::Int(15)]]);

    // Direct query against the damaged MV MUST refuse rather than silently returning truncated totals!
    let mv_res = db.query("SELECT model, cnt FROM span_mv");
    assert!(
        mv_res.is_err(),
        "corrupted MV WAL with later valid frames must refuse direct MV reads, got: {:?}",
        mv_res
    );
    drop(db);

    // Even after a second restart, the view must remain fenced as incomplete until rebuilt!
    let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).expect("second reopen");
    let mv_res2 = db2.query("SELECT model, cnt FROM span_mv");
    assert!(
        mv_res2.is_err(),
        "second restart must keep corrupted MV fenced, got: {:?}",
        mv_res2
    );
}

#[test]
fn mv_wal_midfile_length_overrun_with_keyring_fails_closed() {
    let tmp = TempDir::new("keyring_overrun");
    let kr = KeyRing::new(1, [0x5Au8; 32]);
    ingest_batches_with_mv_wal(&tmp.0, Some(kr.clone()));

    let wal_path = tmp.0.join("mv_states").join("span_mv.wal");
    let mut raw = fs::read(&wal_path).expect("read encrypted span_mv.wal");
    assert!(raw.len() > 24);
    let f0_len = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
    let f1_off = 8 + 16 + f0_len;
    assert!(f1_off + 16 < raw.len());

    // Corrupt frame 1's length field so valid_offset + 16 + payload_len > file_len.
    raw[f1_off + 8..f1_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    fs::write(&wal_path, &raw).expect("write damaged encrypted span_mv.wal");

    let mut cfg = DbConfig::new(&tmp.0);
    cfg.key_ring = Some(kr);
    let open_res = TrajectDb::open(cfg);
    assert!(
        open_res.is_err(),
        "damaged MV WAL length field under KMS KeyRing must fail closed instead of silently truncating"
    );
}

#[test]
fn mv_wal_genuine_torn_tail_still_recovers_positive_control() {
    let tmp = TempDir::new("torn_tail_ok");
    ingest_batches_with_mv_wal(&tmp.0, None);

    let wal_path = tmp.0.join("mv_states").join("span_mv.wal");
    // Append a genuine incomplete trailing frame at EOF (5 bytes of a partial header).
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&wal_path).unwrap();
        let mut head = [0u8; 8];
        f.read_exact(&mut head).unwrap();
        f.seek(SeekFrom::End(0)).unwrap();
        f.write_all(&[1, 2, 3, 4, 5]).unwrap();
        f.sync_data().unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("open db with genuine torn tail");
    let res = db.query("SELECT cnt FROM span_mv").expect("MV with repaired torn tail must remain readable");
    assert_eq!(res.rows, vec![vec![JsonValue::Int(15)]]);
}
