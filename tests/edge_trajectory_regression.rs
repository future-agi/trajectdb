//! Trajectory patterns: supported steps and refused server operators.

use trajectdb::codec::json::JsonValue;
use trajectdb::edge_abi::{TrajectEdgeHandle, traject_edge_close, traject_edge_open};

use crate::edge_exec::exec;

fn store() -> *mut TrajectEdgeHandle {
    let h = traject_edge_open();
    for (n, trace, fields) in [
        (1, "t", r#""kind":"llm""#),
        (2, "t", r#""kind":"agent""#),
        (3, "t", r#""kind":"tool","tool_name":"bash""#),
        (4, "u", r#""kind":"step","name":"search(v2)""#),
        (5, "u", r#""kind":"step","name":"GET /users/{id}""#),
    ] {
        let span = format!(
            r#"{{"op":"ingest_span","span":{{"span_id":"s{n}","trace_id":"{trace}","timestamp_ms":{n},{fields}}}}}"#
        );
        exec(h, &span).unwrap();
    }
    h
}

fn traces(h: *mut TrajectEdgeHandle, pattern: &str) -> Result<Vec<String>, String> {
    let quoted = JsonValue::String(pattern.into()).to_canonical_string();
    let reply = exec(h, &format!(r#"{{"op":"match_trajectory","pattern":{quoted}}}"#))?;
    let traces = reply.get("traces").and_then(JsonValue::as_array).unwrap();
    Ok(traces.iter().map(|t| t.as_str().unwrap().to_string()).collect())
}

#[test]
fn edge_match_trajectory_refuses_server_operators() {
    let h = store();
    for (pattern, operator) in [
        ("LLM >> TOOL(bash)", ">>"),
        ("TOOL(bash)", "("),
        ("TOOL(bash, ERROR) >> TOOL(bash){>=3}", ">>"),
        ("llm -> tool:bash{>=3}", "{"),
        ("tool:bash { == 3 }", "{"),
        ("tool:bash{3}", "{"),
        ("tool{3}", "{"),
    ] {
        let err = traces(h, pattern).unwrap_err();
        assert!(err.starts_with("Query parse error"), "{pattern}: {err}");
        assert!(err.contains(&format!("'{operator}'")), "{pattern}: {err}");
        assert!(err.contains("llm -> tool:bash"), "{pattern}: {err}");
    }
    // SAFETY: `h` is live and closed once.
    unsafe { traject_edge_close(h) };
}

#[test]
fn edge_match_trajectory_keeps_supported_steps() {
    let h = store();
    for (pattern, want) in [
        ("llm -> tool", &["t"][..]),
        ("llm -> tool:bash", &["t"]),
        ("tool -> llm", &[]),
        ("name:search(v2)", &["u"]),
        ("name:search(v2) -> name:GET /users/{id}", &["u"]),
        ("", &[]),
    ] {
        assert_eq!(traces(h, pattern).unwrap(), want, "{pattern}");
    }
    // SAFETY: `h` is live and closed once.
    unsafe { traject_edge_close(h) };
}
