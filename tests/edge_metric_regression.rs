//! Metric names accepted by the edge vector search operations.

use trajectdb::codec::json::JsonValue;
use trajectdb::edge_abi::{TrajectEdgeHandle, traject_edge_close, traject_edge_open};

use crate::edge_exec::exec;

fn hit_ids(h: *mut TrajectEdgeHandle, op: &str, metric: &str) -> Result<Vec<String>, String> {
    let reply = exec(h, &format!(r#"{{"op":"{op}","vector":[1,0],"top_k":2{metric}}}"#))?;
    let hits = reply.get("hits").and_then(JsonValue::as_array).unwrap();
    Ok(hits.iter().map(|hit| hit.get("id").and_then(JsonValue::as_str).unwrap().into()).collect())
}

#[test]
fn edge_search_rejects_unknown_metric() {
    let h = traject_edge_open();
    for (id, vector) in [("a", "[1,0]"), ("b", "[10,1]")] {
        exec(h, &format!(r#"{{"op":"upsert_vector","id":"{id}","vector":{vector}}}"#)).unwrap();
    }
    for op in ["search_vectors", "search_vectors_rabitq4"] {
        for metric in [r#""dot_product""#, r#""l2_distance""#, r#""""#, "5"] {
            let err = hit_ids(h, op, &format!(r#","metric":{metric}"#)).unwrap_err();
            assert!(err.starts_with("Invalid argument"), "{metric}: {err}");
            assert!(err.contains("cosine, dot, ip, inner_product, l2 or euclidean"), "{err}");
        }
        for (metric, want) in [
            (r#","metric":"dot""#, ["b", "a"]),
            (r#","metric":" Inner_Product ""#, ["b", "a"]),
            (r#","metric":"COSINE""#, ["a", "b"]),
            (r#","metric":"L2""#, ["a", "b"]),
            (r#","metric":null"#, ["a", "b"]),
            ("", ["a", "b"]),
        ] {
            assert_eq!(hit_ids(h, op, metric).unwrap(), want, "{metric}");
        }
    }
    // SAFETY: `h` is live and closed once.
    unsafe { traject_edge_close(h) };
}
