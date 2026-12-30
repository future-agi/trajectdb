use std::{fs, path::PathBuf};
use trajectdb::edge::{EdgeSpan, EdgeSpanMeta, TrajectEdgeDb};

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("edge-store-test-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn failed_checkpoint_backs_off_and_the_acknowledged_wal_survives() {
    let dir = Dir::new("backoff");
    let p = dir.0.join("robot.tedge");
    let mut db = TrajectEdgeDb::open_persistent_with_options(&p, true, 1).unwrap();
    let saved = dir.0.join("old.tedge");
    fs::rename(&p, &saved).unwrap();
    fs::create_dir(&p).unwrap();
    let hash = db.put_blob(b"acknowledged").unwrap();
    db.set_wal_sync(false);
    assert_eq!(db.wal_stats().checkpoint_attempts, 1);
    assert!(db.wal_stats().last_error.is_some());
    for i in 1..=1000 {
        db.ingest_sensor_frame("imu", i, "imu", vec![i as f32])
            .unwrap();
    }
    let ws = db.wal_stats();
    assert_eq!(ws.checkpoint_attempts, 1);
    assert_eq!(ws.total_checkpoints, 0);
    assert_eq!(ws.frames_since_checkpoint, 1001);
    assert!(ws.last_error.is_some());
    db.sync_wal().unwrap();
    drop(db);
    fs::remove_dir(&p).unwrap();
    fs::rename(&saved, &p).unwrap();
    let mut db = TrajectEdgeDb::open_persistent(&p).unwrap();
    assert_eq!(db.get_blob(&hash).unwrap(), b"acknowledged");
    assert_eq!(db.stats().sensor_frames, 1000);
    db.checkpoint().unwrap();
    assert_eq!(db.wal_stats().total_checkpoints, 1);
    assert!(db.wal_stats().last_error.is_none());
}

#[test]
fn refused_records_change_neither_wal_nor_snapshot() {
    let dir = Dir::new("reject");
    let path = dir.0.join("robot.tedge");
    let mut db = TrajectEdgeDb::open_persistent(&path).unwrap();
    db.put_blob(b"positive control").unwrap();
    db.remember("m", "u", "positive control", None, 1, 0.5)
        .unwrap();
    db.record_compaction_turn("t", "u", None, "user", "hello", Some("tools"))
        .unwrap();
    let initial = db.wal_stats().snapshot_bytes_upper_bound;
    let snap = db.to_bytes().unwrap();
    let raw = u32::from_le_bytes(snap[6..10].try_into().unwrap());
    assert!(initial >= raw as u64);
    db.set_max_store_bytes(initial as usize).unwrap();
    let wal = db.export_wal_bytes().unwrap();
    let source = TrajectEdgeDb::from_bytes(&snap).unwrap();
    let delta = source.build_sync_delta(&Default::default(), 0);
    macro_rules! refused {
        ($op:expr) => {{
            let err = $op.unwrap_err();
            assert!(err.to_string().contains("store full"), "{err}");
            assert_eq!(db.export_wal_bytes().unwrap(), wal);
            assert_eq!(db.to_bytes().unwrap(), snap);
        }};
    }
    refused!(db.put_blob(b"refused"));
    refused!(db.put_frame(&[4; 64], None, 4, 4, "rgba8"));
    refused!(db.ingest_span(EdgeSpan {
        span_id: "s".into(),
        trace_id: "t".into(),
        ..Default::default()
    }));
    refused!(db.ingest_messages(
        "trace",
        &[("role".into(), "text".into())],
        EdgeSpanMeta::default()
    ));
    refused!(db.upsert_vector("vec", "ns", &[1., 2.], Some("text"), Default::default()));
    refused!(db.remember("m", "u", "overwrite", None, 1, 0.7));
    refused!(db.add_memory_edge_checked("m", "link", "m2"));
    refused!(db.ingest_sensor_frame("ep", 12, "imu", vec![1.]));
    refused!(db.record_compaction_turn("t", "u", None, "user", "world", None));
    refused!(db.apply_sync_delta(&delta));
    assert_eq!(
        db.compaction_ledger().encoded_bytes(),
        db.export_compaction_sync_delta().unwrap().len()
    );
    db.checkpoint().unwrap();
    drop(db);
    let db = TrajectEdgeDb::open_persistent(&path).unwrap();
    assert_eq!(db.wal_stats().snapshot_bytes_upper_bound, initial);
    assert_eq!(db.stats().frames, 0);
    assert_eq!(db.stats().memories, 1);
}

#[test]
fn summary_and_edge_share_one_capacity_decision_and_wal_record() {
    use trajectdb::codec::base64::hex_encode;
    let dir = Dir::new("summary");
    let path = dir.0.join("robot.tedge");
    let mut db = TrajectEdgeDb::open_persistent(&path).unwrap();
    let a = db
        .record_compaction_turn("t", "tenant", None, "user", "one", None)
        .unwrap();
    let b = db
        .record_compaction_turn("t", "tenant", Some(a), "assistant", "two", None)
        .unwrap();
    let request = format!(
        r#"{{"kind":"edge","trace_id":"t","tenant_id":"tenant","compaction_seq":1,"compacted_turn_hashes":["{}","{}"],"summary_content":"summary"}}"#,
        hex_encode(&a),
        hex_encode(&b)
    );
    let before = db.wal_stats();
    db.set_max_store_bytes(before.snapshot_bytes_upper_bound as usize + 128)
        .unwrap();
    let err = db.record_compaction_json(&request).unwrap_err();
    assert!(err.to_string().contains("store full"), "{err}");
    assert_eq!(
        db.wal_stats().bytes_since_checkpoint,
        before.bytes_since_checkpoint
    );
    assert_eq!(db.compaction_ledger().turn_count(), 2);
    db.set_max_store_bytes(16384).unwrap();
    db.record_compaction_json(&request).unwrap();
    assert_eq!(
        db.wal_stats().frames_since_checkpoint,
        before.frames_since_checkpoint + 1
    );
    let saved = db.export_compaction_sync_delta().unwrap();
    assert_eq!(db.compaction_ledger().encoded_bytes(), saved.len());
    drop(db);
    let db = TrajectEdgeDb::open_persistent(&path).unwrap();
    assert_eq!(db.export_compaction_sync_delta().unwrap(), saved);
}

#[test]
fn c_sdk_reports_checkpoint_warning_without_rejecting_the_span() {
    use std::ffi::CStr;
    use std::ptr;
    use trajectdb::edge_abi::{
        traject_edge_close, traject_edge_free_bytes, traject_edge_ingest_span_json,
        traject_edge_last_error, traject_edge_open_persistent,
    };
    let dir = Dir::new("abi");
    let path = dir.0.join("robot.tedge");
    let s = path.to_str().unwrap();
    let span = br#"{"span_id":"accepted","trace_id":"t","name":"test","timestamp_ms":1}"#;
    let saved = dir.0.join("saved.tedge");
    // SAFETY: test owns the handle, keeps both byte slices alive through
    // the calls, and releases the Rust-allocated output with its exact length.
    unsafe {
        let h = traject_edge_open_persistent(s.as_ptr().cast(), s.len(), ptr::null(), 0, 1, 1);
        assert!(!h.is_null());
        fs::rename(&path, &saved).unwrap();
        fs::create_dir(&path).unwrap();
        let mut bytes = ptr::null_mut();
        let mut len = 0;
        let rc = traject_edge_ingest_span_json(
            h,
            span.as_ptr().cast(),
            span.len(),
            &mut bytes,
            &mut len,
        );
        assert_eq!(rc, 0);
        assert!(
            std::str::from_utf8(std::slice::from_raw_parts(bytes, len))
                .unwrap()
                .contains(r#""spans":1"#)
        );
        let warning = traject_edge_last_error();
        assert!(!warning.is_null());
        assert!(!CStr::from_ptr(warning).to_bytes().is_empty());
        traject_edge_free_bytes(bytes, len);
        traject_edge_close(h);
    }
    fs::remove_dir(&path).unwrap();
    fs::rename(&saved, &path).unwrap();
    assert_eq!(
        TrajectEdgeDb::open_persistent(&path).unwrap().stats().spans,
        1
    );
}

#[test]
fn compressed_ring_admits_new_samples_across_keyframe_promotions() {
    let mut db = trajectdb::edge::TrajectEdgeDb::new();
    db.set_max_store_bytes(8192).unwrap();
    db.set_max_sensor_frames(32);
    for i in 1..=60 {
        let mut sample = vec![1.; 512];
        sample[0] = i as f32;
        db.ingest_sensor_frame("ep", i, "pad", sample).unwrap();
    }
    let reloaded = trajectdb::edge::TrajectEdgeDb::from_bytes(&db.to_bytes().unwrap()).unwrap();
    let frames = reloaded.get_sensor_frames(None, None).unwrap();
    assert_eq!(frames.len(), 32);
    assert_eq!(frames.first().unwrap().values[0], 29.);
    assert_eq!(frames.last().unwrap().values[0], 60.);
}
