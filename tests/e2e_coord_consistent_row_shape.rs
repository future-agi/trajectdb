//! Coordinator `/api/v1/query` JSON must return a consistent row shape (objects keyed by
//! column name, matching single-node responses) for every plan (including derived-table subqueries,
//! non-aggregate JOIN shuffles, and entity shuffles), on both cache misses and cache hits.

use super::cluster_http_common::*;

use std::collections::BTreeMap;
use trajectdb::codec::json::{self, JsonValue};

fn query_json(addr: &str, sql: &str) -> JsonValue {
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    let (st, resp) = http_request(addr, "POST", "/api/v1/query", &body);
    assert_eq!(st, 200, "query `{sql}` failed: {resp}");
    json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON ({e}): {resp}"))
}

fn assert_all_object_rows(doc: &JsonValue, label: &str) -> Vec<BTreeMap<String, JsonValue>> {
    let cols: Vec<String> = doc
        .get("columns")
        .and_then(|c| c.as_array())
        .expect("columns array")
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    let rows = doc
        .get("rows")
        .and_then(|r| r.as_array())
        .expect("rows array");
    assert!(!rows.is_empty(), "{label}: expected non-empty rows");
    rows.iter()
        .map(|r| match r {
            JsonValue::Object(m) => {
                for c in &cols {
                    assert!(
                        m.contains_key(c),
                        "{label}: row object missing column `{c}`: {m:?}"
                    );
                }
                m.clone()
            }
            other => panic!("{label}: expected object row, got {other:?}"),
        })
        .collect()
}

#[test]
fn coordinator_returns_object_rows_for_all_plans_and_cache_hits() {
    let dir = make_temp_dir("tra333");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let (_c, coord) = spawn_coordinator(
        &[a0.clone(), a1.clone(), a2.clone()],
        &["--coord-query-cache"],
    );

    // Seed spans across multiple traces (hashing to multiple shards) and one score.
    let mut spans = Vec::new();
    for i in 0..9u64 {
        let tid = format!("{:032x}", 0x2000 + i * 7919);
        let sid = format!("{:016x}", i + 1);
        let model = if i % 2 == 0 { "gpt-5" } else { "claude-4" };
        let user = format!("user_{}", i % 3);
        spans.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"s{i}","model":"{model}","user_id":"{user}"}}"#
        ));
    }
    let batch = format!("[{}]", spans.join(","));
    let (st, resp) = http_request(&coord, "POST", "/api/v1/spans/batch", &batch);
    assert!((200..300).contains(&st), "ingest spans: {st} {resp}");

    let score_tid = format!("{:032x}", 0x2000u64);
    let score_body = format!(
        r#"{{"trace_id":"{score_tid}","name":"accuracy","score":0.95}}"#
    );
    let (st, resp) = http_request(&coord, "POST", "/api/v1/scores", &score_body);
    assert!((200..300).contains(&st), "ingest score: {st} {resp}");

    let queries = [
        ("group_by", "SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY model"),
        (
            "derived_table",
            "SELECT model, n FROM (SELECT model, COUNT(*) AS n FROM spans GROUP BY model) WHERE n > 0 ORDER BY model",
        ),
        (
            "join_shuffle",
            "SELECT s.trace_id, sc.score FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id",
        ),
        ("users_shuffle", "SELECT user_id FROM users LIMIT 5"),
    ];

    // Single-node control (shard 0): every query returns object rows.
    for (label, sql) in queries {
        let single_doc = query_json(&a0, sql);
        let _ = single_doc.get("rows").and_then(|r| r.as_array()).unwrap();
        // If shard 0 has rows for this query, verify they are objects.
        if !single_doc
            .get("rows")
            .and_then(|r| r.as_array())
            .unwrap()
            .is_empty()
        {
            assert_all_object_rows(&single_doc, &format!("single_node_{label}"));
        }
    }

    // Coordinator: both first execution (miss) and second execution (cache hit) must return object rows.
    let mut gb_rows = Vec::new();
    let mut derived_rows = Vec::new();
    for pass in ["miss", "cache_hit"] {
        for (label, sql) in queries {
            let doc = query_json(&coord, sql);
            let rows = assert_all_object_rows(&doc, &format!("coord_{pass}_{label}"));
            if label == "group_by" && pass == "miss" {
                gb_rows = rows;
            } else if label == "derived_table" && pass == "miss" {
                derived_rows = rows;
            }
        }
    }
    assert_eq!(gb_rows, derived_rows, "derived-table and GROUP BY must match");

    // Positive control: TDBR negotiation still returns TDBR binary frame.
    let (st, _, bytes) = http_raw(
        &coord,
        "POST",
        "/api/v1/query",
        &[("Accept", "application/x-trajectdb-bin")],
        br#"{"query":"SELECT model, COUNT(*) AS n FROM spans GROUP BY model"}"#,
    );
    assert_eq!(st, 200);
    assert!(bytes.starts_with(b"TDBR"), "expected TDBR frame");

    // Positive control: MCP trajectdb_query_sql returns object rows.
    let mcp_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"SELECT model, COUNT(*) AS n FROM spans GROUP BY model ORDER BY model"}}}"#;
    let (st, mcp_resp) = http_request(&coord, "POST", "/mcp", mcp_req);
    assert_eq!(st, 200, "mcp failed: {mcp_resp}");
    let mcp_doc = json::parse(&mcp_resp).unwrap();
    let text = mcp_doc
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|item| item.get("text"))
        .and_then(|t| t.as_str())
        .expect("mcp text content");
    let inner = json::parse(text).expect("mcp inner json");
    assert_all_object_rows(&inner, "mcp_trajectdb_query_sql");

    let _ = std::fs::remove_dir_all(&dir);
}
