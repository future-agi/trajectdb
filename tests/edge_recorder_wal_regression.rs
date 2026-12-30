//! WAL growth of the flight recorder after many upload acknowledgements.

use std::fs;

use trajectdb::codec::base64::hex_decode;
use trajectdb::edge::TrajectEdgeDb;

const POLICY: &str = r#"{"policy_id":"fleet-policy","version":1,"fleet_id":"f","vehicle_or_node_id":"r1","max_ring_bytes":131072,"max_ring_duration_ms":30000,"rules":[{"rule_id":"p0_disengage","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":5000,"cooldown_ms":100,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]}"#;
const FRAME: &str = r#"{"timestamp_ms":15000,"modality":"can_bus","payload_text":"sample","metrics":{"steering_torque_nm":7.8}}"#;
const ACKS: u32 = 2_000;

fn wal_does_not_repeat_the_ack_history(encrypted: bool) {
    let dir = std::env::temp_dir()
        .join(format!("edge_recorder_wal_{}_{encrypted}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("robot.tedge");
    let open = || {
        if encrypted {
            TrajectEdgeDb::open_persistent_encrypted(&path, [111; 32])
        } else {
            TrajectEdgeDb::open_persistent(&path)
        }
        .unwrap()
    };
    let mut db = open();
    db.set_wal_checkpoint_threshold(0);
    db.deploy_flight_trigger_policy_json(POLICY).unwrap();
    for i in 0..ACKS {
        db.flight_ack_clip(&format!("{i:064x}")).unwrap();
    }
    db.checkpoint().unwrap();

    db.flight_ingest_frame_json(FRAME).unwrap();
    assert_eq!(db.flight_flush_clips().unwrap(), 1);
    let sealed = db.wal_stats().bytes_since_checkpoint;
    assert!(sealed < 16_384, "a sealed clip added {sealed} bytes");
    db.configure_flight_recorder(131_072, 30_000).unwrap();
    let config = db.wal_stats().bytes_since_checkpoint - sealed;
    assert!(config < 16_384, "a config change added {config} bytes");
    db.sync_wal().unwrap();
    drop(db);

    let db = open();
    let queue = db.flight_recorder().upload_queue();
    for i in 0..ACKS {
        assert!(queue.is_acked(&hex_decode(&format!("{i:064x}")).unwrap().try_into().unwrap()), "{i}");
    }
    assert_eq!(queue.len(), 1);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sealed_clip_and_policy_change_do_not_rewrite_the_ack_history() {
    wal_does_not_repeat_the_ack_history(false);
    wal_does_not_repeat_the_ack_history(true);
}
