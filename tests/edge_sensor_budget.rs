//!  sensor ring sample budget and snapshot reopen checks.
use std::ffi::{CStr, c_char};
use std::ptr;
use trajectdb::edge::TrajectEdgeDb;
use trajectdb::edge_abi::{
    traject_edge_close, traject_edge_exec_json, traject_edge_free_str, traject_edge_last_error,
    traject_edge_open_persistent,
};

const MAX_SAMPLES: usize = 64 * 1024 * 1024;

fn exercise(count: usize, dim: usize, limit: usize, persistent: bool) {
    let path = std::env::temp_dir().join(format!(
        "sensor-{count}-{dim}-{persistent}-{}.tedge",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("tedge.wal"));
    let mut db = if persistent {
        let mut db = TrajectEdgeDb::open_persistent(&path).unwrap();
        // The workload exceeds the maximum reopenable WAL. Exercise automatic
        // checkpoints as well as the explicit one without serializing every 4 MiB.
        db.set_wal_checkpoint_threshold(64 * 1024 * 1024);
        db
    } else {
        TrajectEdgeDb::new()
    };
    if limit != 100_000 {
        db.set_max_sensor_frames(limit);
    }
    db.remember("dock", "u", "charging station", None, 1, 0.8)
        .unwrap();
    for i in 1..=count {
        let mut frame = vec![1.5; dim];
        frame[0] = i as f32;
        let _ = db.ingest_sensor_frame("ep1", i as u64, "tactile", frame);
    }
    let db = if persistent {
        db.checkpoint().unwrap();
        drop(db);
        let reopened = TrajectEdgeDb::open_persistent(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("tedge.wal"));
        reopened.unwrap()
    } else {
        TrajectEdgeDb::from_bytes(&db.to_bytes().unwrap()).unwrap()
    };
    check(&db, count, dim, limit);
}

fn check(db: &TrajectEdgeDb, count: usize, dim: usize, limit: usize) {
    assert_eq!(
        db.recall_memory("u", "charging station", None, None, 1)[0].id,
        "dock"
    );
    let frames = db.get_sensor_frames(Some("ep1"), Some("tactile")).unwrap();
    assert_eq!(frames.len(), count.min(limit).min(MAX_SAMPLES / dim));
    for (i, frame) in (count - frames.len() + 1..=count).zip(frames) {
        assert_eq!(frame.timestamp_ms, i as u64);
        assert_eq!(frame.values.len(), dim);
        assert_eq!(frame.values[0].to_bits(), (i as f32).to_bits());
        assert!(
            frame.values[1..]
                .iter()
                .all(|v| v.to_bits() == 1.5f32.to_bits())
        );
    }
}

#[test]
fn default_ring() {
    exercise(90_000, 768, 100_000, true);
}

#[test]
fn wide_ring() {
    exercise(750_000, 90, 1_000_000, true);
}

#[test]
fn in_memory() {
    exercise(90_000, 768, 100_000, false);
}

#[test]
fn c_abi_default_ring() {
    let path = std::env::temp_dir().join(format!("sensor-c-abi-{}.tedge", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("tedge.wal"));
    let path_str = path.to_str().unwrap();

    unsafe {
        let h = traject_edge_open_persistent(
            path_str.as_ptr() as *const c_char,
            path_str.len(),
            ptr::null(),
            0,
            0,
            0,
        );
        assert!(!h.is_null(), "initial C ABI open failed");

        let mut tail = String::with_capacity(768 * 4);
        for _ in 1..768 {
            tail.push_str(",1.5");
        }
        for i in 1..=90_000usize {
            let cmd = format!(
                "{{\"op\":\"ingest_sensor_frame\",\"episode_id\":\"ep1\",\"modality\":\"tactile\",\"timestamp_ms\":{i},\"values\":[{}.0{tail}]}}",
                i
            );
            let res = traject_edge_exec_json(h, cmd.as_ptr() as *const c_char, cmd.len());
            assert!(!res.is_null(), "ingest_sensor_frame failed at frame {i}");
            traject_edge_free_str(res);
        }

        let ckpt = r#"{"op":"checkpoint"}"#;
        let ckpt_res = traject_edge_exec_json(h, ckpt.as_ptr() as *const c_char, ckpt.len());
        assert!(!ckpt_res.is_null(), "C ABI checkpoint failed");
        traject_edge_free_str(ckpt_res);
        traject_edge_close(h);

        let reopened = traject_edge_open_persistent(
            path_str.as_ptr() as *const c_char,
            path_str.len(),
            ptr::null(),
            0,
            0,
            0,
        );
        if reopened.is_null() {
            let err_ptr = traject_edge_last_error();
            let msg = if err_ptr.is_null() {
                "null error".to_string()
            } else {
                CStr::from_ptr(err_ptr).to_string_lossy().into_owned()
            };
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(path.with_extension("tedge.wal"));
            panic!("C ABI reopen failed: {msg}");
        }

        let query = r#"{"op":"get_sensor_frames","episode_id":"ep1","modality":"tactile"}"#;
        let q_res = traject_edge_exec_json(reopened, query.as_ptr() as *const c_char, query.len());
        assert!(!q_res.is_null(), "C ABI get_sensor_frames failed");
        let json = CStr::from_ptr(q_res).to_str().unwrap();
        let frame_count = json.matches("\"timestamp_ms\":").count();
        assert_eq!(frame_count, MAX_SAMPLES / 768);
        assert!(json.contains("\"timestamp_ms\":90000"));
        traject_edge_free_str(q_res);
        traject_edge_close(reopened);
    }

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("tedge.wal"));
}

#[test]
fn under_cap() {
    exercise(100_000, 671, 100_000, true);
}

#[test]
fn imu() {
    exercise(150_000, 6, 100_000, true);
}

#[test]
fn legacy_snapshot() {
    let db = TrajectEdgeDb::open_file("tests/fixtures/sensor-3a9e05f8.tedge").unwrap();
    check(&db, 90_000, 768, 100_000);
}
