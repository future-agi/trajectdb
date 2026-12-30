//! Coordinator-side validation for multi-span writes.
//!
//! A malformed row or reserved CDC attribute must be rejected before any shard receives the
//! batch, while the same batch with valid values must commit every row.

use super::cluster_http_common::*;

fn span_batch(reserved: bool, malformed_time: bool) -> String {
    let mut spans = Vec::with_capacity(40);
    for i in 0..40u32 {
        let trace_id = format!("{:032x}", i + 1);
        let span_id = format!("{:016x}", i + 1);
        let mut span = format!(
            r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"batch-span-{i}","start_time":"{}""#,
            if malformed_time && i == 17 {
                "yesterday"
            } else {
                "2026-01-01T00:00:00Z"
            }
        );
        if reserved && i == 17 {
            span.push_str(r#","attributes":{"note":"__tdb_cdc__:x"}"#);
        }
        span.push('}');
        spans.push(span);
    }
    format!(r#"{{"spans":[{}]}}"#, spans.join(","))
}

fn count_rows(addr: &str) -> u64 {
    let (status, body) = http_request(
        addr,
        "POST",
        "/api/v1/query",
        r#"{"sql":"SELECT count() AS c FROM spans"}"#,
    );
    assert_eq!(status, 200, "count query failed: {body}");
    let rows = query_rows(&body);
    assert_eq!(rows.len(), 1, "unexpected count response: {body}");
    rows[0][0].parse().expect("count is numeric")
}

fn run_rejection_case(reserved: bool, malformed_time: bool) {
    let dir = make_temp_dir(if reserved {
        "reserved_span"
    } else {
        "malformed_span"
    });
    let (_shard0, shard0) = spawn_shard(&dir, "shard0");
    let (_shard1, shard1) = spawn_shard(&dir, "shard1");
    let (_coord, coord) = spawn_coordinator(&[shard0, shard1], &[]);

    let body = span_batch(reserved, malformed_time);
    let (status, response) = http_request(&coord, "POST", "/api/v1/spans/batch", &body);
    assert_eq!(status, 400, "invalid batch was accepted: {response}");
    assert_eq!(
        json_field_u64(&response, "ingested").unwrap_or(0),
        0,
        "response reports writes: {response}"
    );
    assert_eq!(count_rows(&coord), 0, "rejected batch reached a shard");
}

#[test]
fn coordinator_refuses_malformed_span_batch_before_any_shard_write() {
    run_rejection_case(false, true);
    run_rejection_case(true, false);

    let dir = make_temp_dir("valid_span");
    let (_shard0, shard0) = spawn_shard(&dir, "shard0");
    let (_shard1, shard1) = spawn_shard(&dir, "shard1");
    let (_coord, coord) = spawn_coordinator(&[shard0, shard1], &[]);

    let body = span_batch(false, false);
    let (status, response) = http_request(&coord, "POST", "/api/v1/spans/batch", &body);
    assert_eq!(status, 201, "valid batch was rejected: {response}");
    assert_eq!(
        json_field_u64(&response, "ingested"),
        Some(40),
        "unexpected accepted count: {response}"
    );
    assert_eq!(count_rows(&coord), 40, "valid batch lost rows");
}
