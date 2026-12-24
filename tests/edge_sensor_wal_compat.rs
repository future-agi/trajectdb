//!  upgrade coverage. These tiny fixtures were produced by the historical
//! open_persistent and open_persistent_encrypted writers, dropped without a
//! checkpoint. Each stream has finite IMU readings on either side of a dropout.
//! The ABI case submitted 1e39 via traject_edge_exec_json, overflowing f32.

use std::fs;
use std::path::PathBuf;
use trajectdb::TrajectEdgeDb;

const PLAIN: &[u8] = include_bytes!("fixtures/edge_sensor_wal/plain-1624593.tedge");

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn replay(label: &str, snapshot: &[u8], wal: &[u8], encrypted: bool, middle: [f32; 3]) {
    let dir = Scratch(std::env::temp_dir().join(format!(
        "tdb-sensor-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    )));
    fs::create_dir(&dir.0).unwrap();
    let path = dir.0.join("rover.tedge");
    let log = TrajectEdgeDb::wal_path_for(&path);
    fs::write(&path, snapshot).unwrap();
    fs::write(&log, wal).unwrap();
    let open = || {
        if encrypted {
            TrajectEdgeDb::open_with_wal_encrypted(&path, &log, [42; 32]).unwrap()
        } else {
            TrajectEdgeDb::open_persistent(&path).unwrap()
        }
    };
    let check = |db: &TrajectEdgeDb, expected: &[[f32; 3]]| {
        let frames = db.get_sensor_frames(Some("rover"), Some("imu")).unwrap();
        assert_eq!(frames.len(), expected.len());
        for (index, (frame, samples)) in frames.iter().zip(expected).enumerate() {
            assert_eq!(frame.timestamp_ms, 1000 + 10 * index as u64);
            let actual: Vec<_> = frame.values.iter().map(|v| v.to_bits()).collect();
            assert_eq!(actual, samples.map(f32::to_bits));
        }
    };
    let readings = [[0.25, -0.0, 9.75], middle, [0.75, 1.25, 9.5], [1., 2., 3.]];
    let mut db = open();
    assert_eq!(db.wal_stats().recovered_frames, 3);
    assert_eq!(db.wal_stats().truncated_tail_bytes, 0);
    check(&db, &readings[..3]);

    // Replay must not relax validation for subsequent live writes.
    for invalid in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let error = db
            .ingest_sensor_frame("rover", 1030, "imu", vec![invalid])
            .unwrap_err();
        assert!(error.to_string().contains("sensor values must be finite"));
    }
    assert_eq!(db.wal_stats().wal_seq, 3);
    assert_eq!(fs::read(&log).unwrap(), wal);
    db.ingest_sensor_frame("rover", 1030, "imu", readings[3].to_vec())
        .unwrap();
    drop(db);

    let mut reopened = open();
    assert_eq!(reopened.wal_stats().recovered_frames, 4);
    check(&reopened, &readings);
    reopened.checkpoint().unwrap();
    drop(reopened);
    let checkpointed = open();
    assert_eq!(checkpointed.wal_stats().recovered_frames, 0);
    check(&checkpointed, &readings);
}

#[test]
fn recover_sensor_nan_payload() {
    replay(
        "nan",
        PLAIN,
        include_bytes!("fixtures/edge_sensor_wal/nan-1624593.tedge.wal"),
        false,
        [0.5, f32::from_bits(0x7fc0_0042), -0.25],
    );
}

#[test]
fn recover_encrypted_sensor_infinities() {
    replay(
        "inf",
        include_bytes!("fixtures/edge_sensor_wal/inf-931f0c9.tedge"),
        include_bytes!("fixtures/edge_sensor_wal/inf-931f0c9.tedge.wal"),
        true,
        [0.5, f32::INFINITY, f32::NEG_INFINITY],
    );
}

#[test]
fn recover_legacy_abi_sensor_overflow() {
    replay(
        "abi",
        PLAIN,
        include_bytes!("fixtures/edge_sensor_wal/abi-1624593.tedge.wal"),
        false,
        [0.5, f32::INFINITY, -0.25],
    );
}
