//! The plain `camera` modality takes its index from `camera_id`.

use trajectdb::codec::base64::base64_decode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::edge::TrajectEdgeDb;
use trajectdb::edge_flight_recorder::{FrameModality, decode_clip_bundle};

#[test]
fn plain_camera_modality_uses_camera_id() {
    let mut db = TrajectEdgeDb::new();
    db.deploy_flight_trigger_policy_json(
        r#"{"policy_id":"cam","version":1,"fleet_id":"f","vehicle_or_node_id":"r1","rules":[{"rule_id":"r","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":0,"cooldown_ms":100,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]}"#,
    )
    .unwrap();
    db.flight_ingest_frame_json(
        r#"{"timestamp_ms":1000,"modality":"camera","camera_id":2,"payload_text":"x"}"#,
    )
    .unwrap();
    db.flight_ingest_frame_json(
        r#"{"timestamp_ms":1100,"modality":"can_bus","metrics":{"steering_torque_nm":7.2}}"#,
    )
    .unwrap();
    db.flight_flush_clips().unwrap();
    let batch = json::parse(&db.flight_drain_upload_batch_json(1 << 20).unwrap()).unwrap();
    let clips = batch.get("clips").and_then(JsonValue::as_array).unwrap();
    assert_eq!(clips.len(), 1);
    let bytes = base64_decode(clips[0].get("tdfr_b64").and_then(JsonValue::as_str).unwrap()).unwrap();
    let clip = decode_clip_bundle(&bytes, "f", "r1", None).unwrap();
    assert_eq!(clip.frames.len(), 2);
    let frame = clip.frames.iter().find(|f| f.timestamp_ms == 1000).unwrap();
    assert_eq!(frame.modality, FrameModality::Camera(2));
}
