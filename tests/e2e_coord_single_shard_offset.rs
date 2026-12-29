//! The coordinator must apply `OFFSET` exactly once when a SELECT reaches a single shard
//! (trace_id pinning, one-shard ring, broadcast-dimension single read), on every entry point
//! (JSON /api/v1/query, Parquet export, ClickHouse HTTP).

use super::cluster_http_common::*;

use std::time::Duration;

const TID: &str = "0123456789abcdef0123456789abcdef";

fn ingest_trace(coord: &str, tid: &str, names: &[&str]) {
    let spans: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"{n}"}}"#,
                i + 1
            )
        })
        .collect();
    let body = format!("[{}]", spans.join(","));
    let (st, resp) = http_request(coord, "POST", "/api/v1/spans/batch", &body);
    assert!((200..300).contains(&st), "ingest failed {st}: {resp}");
}

fn json_query(addr: &str, sql: &str) -> (Vec<String>, u64) {
    let body = format!(r#"{{"query":{}}}"#, trajectdb::codec::json::JsonValue::String(sql.into()).to_canonical_string());
    let (st, resp) = http_request(addr, "POST", "/api/v1/query", &body);
    assert_eq!(st, 200, "query failed for `{sql}`: {resp}");
    let rows = query_rows(&resp).into_iter().map(|r| r[0].clone()).collect();
    (rows, json_field_u64(&resp, "shards_queried").unwrap_or(0))
}

fn parquet_names(addr: &str, sql: &str) -> Vec<String> {
    let body = format!(r#"{{"sql":{}}}"#, trajectdb::codec::json::JsonValue::String(sql.into()).to_canonical_string());
    let (st, _, bytes) = http_raw(addr, "POST", "/api/v1/export/parquet", &[], body.as_bytes());
    assert_eq!(st, 200, "parquet export failed for `{sql}`");
    let (_cols, rows) =
        trajectdb::storage::iceberg_catalog::read_parquet_bytes_to_rows(&bytes, None)
            .unwrap_or_else(|e| panic!("parquet decode: {e}"));
    rows.iter()
        .map(|r| {
            let v = r.get("name").expect("name column");
            v.as_str().map(str::to_string).unwrap_or_else(|| v.to_canonical_string())
        })
        .collect()
}

fn clickhouse_names(addr: &str, sql: &str) -> Vec<String> {
    let body = format!("{sql} FORMAT JSONEachRow");
    let (st, _, bytes) = http_raw(
        addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        body.as_bytes(),
    );
    let text = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(st, 200, "clickhouse http failed for `{sql}`: {text}");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v = trajectdb::codec::json::parse(l).unwrap_or_else(|e| panic!("{e}: {l}"));
            let n = v.get("name").unwrap_or_else(|| panic!("no name in {l}"));
            n.as_str().map(str::to_string).unwrap_or_else(|| n.to_canonical_string())
        })
        .collect()
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn pinned(tail: &str) -> String {
    format!("SELECT name FROM spans WHERE trace_id = '{TID}' ORDER BY name {tail}")
}

fn check_pinned_cases(coord: &str, shard: Option<&str>, expect_shards_queried: u64) {
    let cases: [(&str, Vec<String>); 5] = [
        ("LIMIT 1 OFFSET 1", s(&["b"])),
        ("LIMIT 2 OFFSET 1", s(&["b", "c"])),
        ("LIMIT 1, 1", s(&["b"])),
        ("OFFSET 2", s(&["c"])),
        ("LIMIT 3 OFFSET 0", s(&["a", "b", "c"])),
    ];
    for (tail, want) in cases {
        let sql = pinned(tail);
        let (rows, sq) = json_query(coord, &sql);
        assert_eq!(rows, want, "JSON coordinator rows for `{sql}`");
        assert_eq!(sq, expect_shards_queried, "shards_queried for `{sql}`");
        assert_eq!(parquet_names(coord, &sql), want, "parquet rows for `{sql}`");
        assert_eq!(clickhouse_names(coord, &sql), want, "clickhouse rows for `{sql}`");
        if let Some(sh) = shard {
            let (direct, _) = json_query(sh, &sql);
            assert_eq!(direct, want, "direct shard rows for `{sql}`");
        }
    }
}

#[test]
fn one_shard_ring_applies_offset_once() {
    let dir = make_temp_dir("tdb_one");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_c, coord) = spawn_coordinator(std::slice::from_ref(&a0), &[]);
    wait_ready(&coord, Duration::from_secs(30));
    ingest_trace(&coord, TID, &["a", "b", "c"]);
    check_pinned_cases(&coord, Some(&a0), 1);

    // Unpinned query on a one-shard ring.
    let (rows, _) = json_query(&coord, "SELECT name FROM spans ORDER BY name LIMIT 1 OFFSET 1");
    assert_eq!(rows, s(&["b"]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trace_pinned_on_three_shard_ring_and_unpinned_control() {
    let dir = make_temp_dir("tdb_three");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let addrs = vec![a0.clone(), a1.clone(), a2.clone()];
    let (_c, coord) = spawn_coordinator(&addrs, &[]);
    ingest_trace(&coord, TID, &["a", "b", "c"]);
    check_pinned_cases(&coord, None, 1);

    // Positive control: spans spread across shards, unpinned multi-shard pagination.
    for i in 0..8u64 {
        let tid = format!("{:032x}", 0x1000 + i * 7919);
        ingest_trace(&coord, &tid, &[&format!("n{i}")]);
    }
    let (rows, sq) = json_query(
        &coord,
        "SELECT name FROM spans WHERE name LIKE 'n%' ORDER BY name LIMIT 2 OFFSET 2",
    );
    assert!(sq >= 2, "expected multi-shard fan-out, got shards_queried={sq}");
    assert_eq!(rows, s(&["n2", "n3"]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn broadcast_dimension_single_read_applies_offset_once() {
    let dir = make_temp_dir("tdb_dim");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    // The dimension table exists with identical rows on every shard (broadcast-replicated).
    for a in [&a0, &a1] {
        for sql in [
            "CREATE TABLE tdb_dim (id Int64, label String) ENGINE = MergeTree ORDER BY id",
            "INSERT INTO tdb_dim VALUES (1,'x'),(2,'y'),(3,'z')",
        ] {
            let body = format!(
                r#"{{"query":{}}}"#,
                trajectdb::codec::json::JsonValue::String(sql.into()).to_canonical_string()
            );
            let (st, resp) = http_request(a, "POST", "/api/v1/query", &body);
            assert_eq!(st, 200, "{sql}: {resp}");
        }
    }
    let (_c, coord) = spawn_coordinator(
        &[a0.clone(), a1.clone()],
        &["--broadcast-dimension-tables", "tdb_dim"],
    );
    let (rows, _) = json_query(
        &coord,
        "SELECT label FROM tdb_dim ORDER BY id LIMIT 1 OFFSET 1",
    );
    assert_eq!(rows, s(&["y"]));
    let (rows, _) = json_query(&coord, "SELECT label FROM tdb_dim ORDER BY id LIMIT 3 OFFSET 0");
    assert_eq!(rows, s(&["x", "y", "z"]));
    let _ = std::fs::remove_dir_all(&dir);
}

fn ingest_priority_spans(coord: &str, tid: &str, items: &[(u64, i64)]) {
    let spans: Vec<String> = items
        .iter()
        .map(|(id, priority)| {
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"s{id}","attributes":{{"priority":{priority}}}}}"#,
                id
            )
        })
        .collect();
    let body = format!("[{}]", spans.join(","));
    let (st, resp) = http_request(coord, "POST", "/api/v1/spans/batch", &body);
    assert!((200..300).contains(&st), "ingest failed {st}: {resp}");
}

fn json_span_ids(addr: &str, sql: &str) -> (Vec<String>, u64) {
    let body = format!(
        r#"{{"query":{}}}"#,
        trajectdb::codec::json::JsonValue::String(sql.into()).to_canonical_string()
    );
    let (st, resp) = http_request(addr, "POST", "/api/v1/query", &body);
    assert_eq!(st, 200, "query failed for `{sql}`: {resp}");
    let v = trajectdb::codec::json::parse(&resp)
        .unwrap_or_else(|e| panic!("invalid JSON ({e}): {resp}"));
    let span_id_idx = v
        .get("columns")
        .and_then(|c| c.as_array())
        .and_then(|cols| cols.iter().position(|c| c.as_str() == Some("span_id")))
        .unwrap_or_else(|| panic!("missing span_id column for `{sql}`: {resp}"));
    let ids = query_rows(&resp)
        .into_iter()
        .map(|r| r[span_id_idx].clone())
        .collect();
    (ids, json_field_u64(&resp, "shards_queried").unwrap_or(0))
}

fn clickhouse_span_ids(addr: &str, sql: &str) -> Vec<String> {
    let body = format!("{sql} FORMAT JSONEachRow");
    let (st, _, bytes) = http_raw(
        addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        body.as_bytes(),
    );
    let text = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(st, 200, "clickhouse http failed for `{sql}`: {text}");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v = trajectdb::codec::json::parse(l).unwrap_or_else(|e| panic!("{e}: {l}"));
            let sid = v
                .get("span_id")
                .unwrap_or_else(|| panic!("no span_id in {l}"));
            sid.as_str()
                .map(str::to_string)
                .unwrap_or_else(|| sid.to_canonical_string())
        })
        .collect()
}

fn hex_span_ids(ids: &[u64]) -> Vec<String> {
    ids.iter().map(|id| format!("{id:016x}")).collect()
}

#[test]
fn one_shard_ring_preserves_wildcard_order_by_attribute() {
    let dir = make_temp_dir("tdb_one_attr_order");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_c, coord) = spawn_coordinator(std::slice::from_ref(&a0), &[]);
    wait_ready(&coord, Duration::from_secs(30));
    ingest_priority_spans(&coord, TID, &[(1, 30), (2, 10), (3, 20)]);

    let want = hex_span_ids(&[1, 3, 2]);
    let queries = [
        "SELECT *, attributes.priority FROM spans ORDER BY attributes.priority DESC LIMIT 5"
            .to_string(),
        "SELECT s.*, s.attributes.priority FROM spans s ORDER BY s.attributes.priority DESC LIMIT 5"
            .to_string(),
        format!(
            "SELECT *, attributes.priority FROM spans WHERE trace_id = '{TID}' ORDER BY attributes.priority DESC LIMIT 5"
        ),
        format!(
            "SELECT s.*, s.attributes.priority FROM spans s WHERE s.trace_id = '{TID}' ORDER BY s.attributes.priority DESC LIMIT 5"
        ),
    ];
    for sql in &queries {
        let (rows, sq) = json_span_ids(&coord, sql);
        assert_eq!(sq, 1, "expected single shard for `{sql}`");
        assert_eq!(rows, want, "JSON coordinator order for `{sql}`");
        assert_eq!(
            clickhouse_span_ids(&coord, sql),
            want,
            "clickhouse coordinator order for `{sql}`"
        );
        let (direct, _) = json_span_ids(&a0, sql);
        assert_eq!(direct, want, "direct shard order for `{sql}`");
    }

    for sql in [
        "SELECT *, attributes.priority FROM spans ORDER BY attributes.priority DESC LIMIT 1 OFFSET 1",
        "SELECT s.*, s.attributes.priority FROM spans s ORDER BY s.attributes.priority DESC LIMIT 1 OFFSET 1",
    ] {
        let (rows, sq) = json_span_ids(&coord, sql);
        assert_eq!(sq, 1, "expected single shard for `{sql}`");
        assert_eq!(rows, hex_span_ids(&[3]), "LIMIT 1 OFFSET 1 order for `{sql}`");
    }

    let (empty, sq) = json_span_ids(
        &coord,
        "SELECT *, attributes.priority FROM spans ORDER BY attributes.priority DESC LIMIT 0",
    );
    assert_eq!(sq, 1);
    assert!(
        empty.is_empty(),
        "expected empty result for LIMIT 0, got {empty:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trace_pinned_three_shard_ring_preserves_wildcard_order_by_attribute() {
    let dir = make_temp_dir("tdb_three_attr_order");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let addrs = vec![a0.clone(), a1.clone(), a2.clone()];
    let (_c, coord) = spawn_coordinator(&addrs, &[]);
    ingest_priority_spans(&coord, TID, &[(1, 30), (2, 10), (3, 20)]);

    // Populate other traces across shards so non-pinned queries fan out to multiple shards.
    for i in 0..8u64 {
        let tid = format!("{:032x}", 0x2000 + i * 7919);
        ingest_priority_spans(&coord, &tid, &[(100 + i, 99)]);
        ingest_trace(&coord, &tid, &[&format!("other_{i}")]);
    }

    let want = hex_span_ids(&[1, 3, 2]);
    let queries = [
        format!(
            "SELECT *, attributes.priority FROM spans WHERE trace_id = '{TID}' ORDER BY attributes.priority DESC LIMIT 5"
        ),
        format!(
            "SELECT s.*, s.attributes.priority FROM spans s WHERE s.trace_id = '{TID}' ORDER BY s.attributes.priority DESC LIMIT 5"
        ),
    ];
    for sql in &queries {
        let (rows, sq) = json_span_ids(&coord, sql);
        assert_eq!(sq, 1, "expected pinned single shard for `{sql}`");
        assert_eq!(rows, want, "JSON coordinator order for `{sql}`");
        assert_eq!(
            clickhouse_span_ids(&coord, sql),
            want,
            "clickhouse coordinator order for `{sql}`"
        );
    }

    for sql in [
        format!(
            "SELECT *, attributes.priority FROM spans WHERE trace_id = '{TID}' ORDER BY attributes.priority DESC LIMIT 1 OFFSET 1"
        ),
        format!(
            "SELECT s.*, s.attributes.priority FROM spans s WHERE s.trace_id = '{TID}' ORDER BY s.attributes.priority DESC LIMIT 1 OFFSET 1"
        ),
    ] {
        let (rows, sq) = json_span_ids(&coord, &sql);
        assert_eq!(sq, 1, "expected pinned single shard for `{sql}`");
        assert_eq!(rows, hex_span_ids(&[3]), "LIMIT 1 OFFSET 1 order for `{sql}`");
    }

    // Multi-shard control: unpinned ORDER BY DESC + LIMIT/OFFSET still sorts globally across shards.
    let (other_rows, sq) = json_query(
        &coord,
        "SELECT name FROM spans WHERE name LIKE 'other_%' ORDER BY name DESC LIMIT 2 OFFSET 1",
    );
    assert!(
        sq >= 2,
        "expected multi-shard fan-out, got shards_queried={sq}"
    );
    assert_eq!(other_rows, s(&["other_6", "other_5"]));

    let _ = std::fs::remove_dir_all(&dir);
}
