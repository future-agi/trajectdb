//! `GET /api/v1/robotics/episodes/<id>/lerobot` through a coordinator returns the whole episode,
//! merged from every shard, or an error, never one shard's part.

use super::cluster_http_common::*;

use trajectdb::codec::json::{self, JsonValue};

fn int(v: &JsonValue, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap_or_else(|| panic!("no {key} in {v:?}"))
}

#[test]
fn lerobot_export_merges_every_shard_and_never_returns_a_part() {
    let dir = make_temp_dir("lerobot_merge");
    let (g0, s0) = spawn_shard(&dir, "s0");
    let (g1, s1) = spawn_shard(&dir, "s1");
    let (_gc, coord) = spawn_coordinator(&[s0.clone(), s1.clone()], &[]);
    for step in 0..100i64 {
        let frame = format!(
            r#"{{"episode_id":"ep_9","step_index":{step},"timestamp_ns":{},"embodiment_id":"arm","control_hz":10}}"#,
            1_700_000_000_000_000_000 + step * 100_000_000
        );
        let (status, resp) = http_request(&coord, "POST", "/api/v1/robotics/frames", &frame);
        assert!((200..300).contains(&status), "{status} {resp}");
    }
    let path = "/api/v1/robotics/episodes/ep_9/lerobot";
    let shard_lengths: Vec<i64> = [&s0, &s1]
        .iter()
        .map(|addr| {
            let (status, resp) = http_request(addr, "GET", path, "");
            assert_eq!(status, 200, "{resp}");
            int(&json::parse(&resp).unwrap(), "length")
        })
        .collect();
    assert!(shard_lengths.iter().all(|&n| n > 0), "{shard_lengths:?}");
    assert_eq!(shard_lengths.iter().sum::<i64>(), 100);

    let (status, resp) = http_request(&coord, "GET", path, "");
    assert_eq!(status, 200, "{resp}");
    let bundle = json::parse(&resp).unwrap();
    assert_eq!(int(&bundle, "length"), 100);
    assert!(bundle.get("fps").is_some(), "{resp}");
    let steps = bundle.get("steps").and_then(|s| s.as_array()).unwrap();
    assert_eq!(steps.len(), 100);
    for (i, step) in steps.iter().enumerate() {
        assert_eq!(int(step, "step_index"), i as i64);
        let flag = |key: &str| step.get(key).and_then(|x| x.as_bool()).unwrap();
        assert_eq!(flag("is_first"), i == 0, "step {i}");
        assert_eq!(flag("is_last"), i == 99, "step {i}");
    }

    let (status, resp) =
        http_request(&coord, "GET", "/api/v1/robotics/episodes/none/lerobot", "");
    assert_eq!(status, 404, "{resp}");
    assert!(resp.contains("'none'"), "{resp}");

    drop(g1);
    let (status, resp) = http_request(&coord, "GET", path, "");
    assert_eq!(status, 502, "{resp}");
    assert!(!resp.contains("\"steps\""), "{resp}");
    drop(g0);
}
