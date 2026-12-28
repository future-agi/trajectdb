//! `prompt_head_hash` in JSON spans links a span to a stored conversation.

use trajectdb::codec::json::JsonValue;
use trajectdb::edge_abi::{TrajectEdgeHandle, traject_edge_close, traject_edge_open};

use crate::edge_exec::exec;

fn quote(s: &str) -> String {
    JsonValue::String(s.into()).to_canonical_string()
}

fn head_of(h: *mut TrajectEdgeHandle, span_id: &str) -> JsonValue {
    let sql = format!("SELECT prompt_head_hash FROM spans WHERE span_id = '{span_id}'");
    let reply = exec(h, &format!(r#"{{"op":"query_sql","sql":{}}}"#, quote(&sql))).unwrap();
    let rows = reply.get("rows").and_then(JsonValue::as_array).unwrap();
    assert_eq!(rows.len(), 1, "{span_id}");
    rows[0].as_array().unwrap()[0].clone()
}

/// A store with one conversation in trace `t`, and the hash of its last turn.
fn store_with_conversation() -> (*mut TrajectEdgeHandle, String) {
    let h = traject_edge_open();
    let reply = exec(
        h,
        r#"{"op":"ingest_messages","trace_id":"t","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .unwrap();
    let head = reply.get("head_hash").and_then(JsonValue::as_str).unwrap().to_string();
    (h, head)
}

fn import(h: *mut TrajectEdgeHandle, ndjson: &str) -> i64 {
    let reply = exec(h, &format!(r#"{{"op":"import_ndjson","ndjson":{}}}"#, quote(ndjson))).unwrap();
    reply.get("imported").and_then(JsonValue::as_i64).unwrap()
}

fn close(h: *mut TrajectEdgeHandle) {
    // SAFETY: each test closes its live handle once.
    unsafe { traject_edge_close(h) };
}

fn add_linked_spans(h: *mut TrajectEdgeHandle, head: &str) {
    let span = |id: &str| {
        format!(r#"{{"span_id":"{id}","trace_id":"t","kind":"llm","prompt_head_hash":"{head}"}}"#)
    };
    exec(h, &format!(r#"{{"op":"ingest_span","span":{}}}"#, span("s2"))).unwrap();
    assert_eq!(import(h, &span("s3")), 1);
}

#[test]
fn edge_json_span_keeps_prompt_head_hash() {
    let (h, head) = store_with_conversation();
    add_linked_spans(h, &head);
    for id in ["s2", "s3"] {
        assert_eq!(head_of(h, id).as_str(), Some(head.as_str()), "{id}");
    }
    // An empty or null value means no link, and messages decide the link themselves.
    for (id, fields) in [("s4", r#""prompt_head_hash":"""#), ("s5", r#""prompt_head_hash":null"#)] {
        exec(h, &format!(r#"{{"op":"ingest_span","span":{{"span_id":"{id}",{fields}}}}}"#)).unwrap();
        assert_eq!(head_of(h, id), JsonValue::Null, "{id}");
    }
    let zeros = "0".repeat(64);
    exec(
        h,
        &format!(
            r#"{{"op":"ingest_span","span":{{"span_id":"s6","prompt_head_hash":"{zeros}","messages":[{{"role":"user","content":"hi"}}]}}}}"#
        ),
    )
    .unwrap();
    assert_eq!(head_of(h, "s6").as_str(), Some(head.as_str()));
    close(h);
}

#[test]
fn edge_json_span_refuses_bad_prompt_head_hash() {
    let (h, _) = store_with_conversation();
    exec(h, r#"{"op":"enable_wal","enabled":true}"#).unwrap();
    let state = || {
        [r#"{"op":"wal_stats"}"#, r#"{"op":"stats"}"#]
            .map(|op| exec(h, op).unwrap().to_canonical_string())
    };
    let before = state();
    let zeros = quote(&"0".repeat(64));
    for (hash, want) in
        [(zeros.as_str(), "Merkle node not found"), ("5", "Invalid argument"), (r#""xyz""#, "")]
    {
        let err = exec(
            h,
            &format!(r#"{{"op":"ingest_span","span":{{"span_id":"x","prompt_head_hash":{hash}}}}}"#),
        )
        .unwrap_err();
        assert!(err.contains(want), "{hash}: {err}");
        assert_eq!(state(), before, "{hash}");
    }
    close(h);
}

#[test]
fn edge_ndjson_import_keeps_working_with_prompt_heads() {
    let (source, head) = store_with_conversation();
    add_linked_spans(source, &head);
    let exported = exec(source, r#"{"op":"export_ndjson"}"#).unwrap();
    let ndjson = exported.get("ndjson").and_then(JsonValue::as_str).unwrap().to_string();
    close(source);

    let target = traject_edge_open();
    assert_eq!(import(target, &ndjson), 3);
    for id in ["s2", "s3"] {
        assert_eq!(head_of(target, id).as_str(), Some(head.as_str()), "{id}");
    }
    close(target);

    // An export can hold a hash without messages. The span is stored without the link.
    let target = traject_edge_open();
    let lines = format!(
        "{{\"span_id\":\"x1\",\"trace_id\":\"t\",\"prompt_head_hash\":\"{}\"}}\n{{\"span_id\":\"x2\",\"trace_id\":\"t\"}}\n",
        "0".repeat(64)
    );
    assert_eq!(import(target, &lines), 2);
    assert_eq!(head_of(target, "x1"), JsonValue::Null);
    close(target);
}
