//! Coordinator behaviour that must match a single server or be refused: column alias lists on
//! derived tables and joins, and prioritized replay sampling over several shards.

use super::cluster_http_common::*;

use trajectdb::codec::json::{self, JsonValue};

fn post_sql(addr: &str, sql: &str) -> (u16, String) {
    let body = JsonValue::Object(std::collections::BTreeMap::from([(
        "query".to_string(),
        JsonValue::String(sql.into()),
    )]));
    http_request(addr, "POST", "/api/v1/query", &body.to_canonical_string())
}

fn rows(addr: &str, sql: &str) -> Vec<Vec<String>> {
    let (status, resp) = post_sql(addr, sql);
    assert_eq!(status, 200, "{sql}: {resp}");
    query_rows(&resp)
}

struct Cluster {
    _guards: Vec<ChildGuard>,
    coord: String,
    reference: String,
}

/// Three spans with model `a` and two with model `b`, on two shards and on a single server.
fn cluster(tag: &str) -> Cluster {
    let dir = make_temp_dir(tag);
    let (g0, s0) = spawn_shard(&dir, "s0");
    let (g1, s1) = spawn_shard(&dir, "s1");
    let (gr, reference) = spawn_shard(&dir, "reference");
    let (gc, coord) = spawn_coordinator(&[s0.clone(), s1.clone()], &[]);
    // Trace IDs are tried until both shards hold a span of model `a`.
    let mut spans = Vec::new();
    for (i, model) in ["a", "b", "a", "b", "a"].iter().enumerate() {
        spans.push(format!(
            r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"n","kind":"llm","model":"{model}","start_ns":1700000000000000000,"end_ns":1700000000100000000}}"#,
            i * 7 + 1,
            i + 1
        ));
    }
    let body = format!(r#"{{"spans":[{}]}}"#, spans.join(","));
    for addr in [&coord, &reference] {
        let (status, resp) = http_request(addr, "POST", "/api/v1/spans/batch", &body);
        assert!((200..300).contains(&status), "{status} {resp}");
    }
    for shard in [&s0, &s1] {
        let count = rows(shard, "SELECT count() FROM spans");
        assert_ne!(count, vec![vec!["0".to_string()]], "both shards must hold spans");
    }
    Cluster {
        _guards: vec![gc, g0, g1, gr],
        coord,
        reference,
    }
}

#[test]
fn coordinator_applies_column_alias_lists() {
    let c = cluster("alias_lists");
    let cell = |s: &str| s.to_string();
    let grouped = "(SELECT model, count(*) FROM spans GROUP BY model) AS t(m, n)";
    let cases = [
        (
            format!("SELECT m, sum(n) AS calls FROM {grouped} GROUP BY m ORDER BY m"),
            vec![vec![cell("a"), cell("3")], vec![cell("b"), cell("2")]],
        ),
        (format!("SELECT t.m FROM {grouped} WHERE n = 3"), vec![vec![cell("a")]]),
        (
            format!("SELECT * FROM {grouped} ORDER BY m"),
            vec![vec![cell("a"), cell("3")], vec![cell("b"), cell("2")]],
        ),
    ];
    for (sql, want) in &cases {
        assert_eq!(&rows(&c.reference, sql), want, "single server: {sql}");
        assert_eq!(&rows(&c.coord, sql), want, "coordinator: {sql}");
    }

    let joined = [
        format!("SELECT s.span_id, t.n FROM spans s JOIN {grouped} ON s.model = t.m ORDER BY s.span_id"),
        "SELECT s.span_id, t.n1, t.n2 FROM spans s JOIN (SELECT model, count(*), count(*) FROM spans GROUP BY model) AS t(m, n1, n2) ON s.model = t.m ORDER BY s.span_id".to_string(),
    ];
    for sql in &joined {
        let got = rows(&c.coord, sql);
        assert_eq!(got, rows(&c.reference, sql), "{sql}");
        let counts: Vec<&[String]> = got.iter().map(|r| &r[1..]).collect();
        assert_eq!(counts.len(), 5, "{sql}");
        for (i, count) in counts.iter().enumerate() {
            let want = if i % 2 == 0 { "3" } else { "2" };
            assert!(count.iter().all(|n| n == want), "{sql}: {got:?}");
        }
    }
}

#[test]
fn coordinator_refuses_a_column_alias_list_of_the_wrong_length() {
    let c = cluster("alias_length");
    let (status, resp) = post_sql(
        &c.coord,
        "SELECT x FROM (SELECT model, count(*) FROM spans GROUP BY model) AS t(x, y, z)",
    );
    assert_eq!(status, 400, "{resp}");
    assert!(
        resp.contains("derived table specifies 3 column alias(es) but query returned 2 column(s)"),
        "{resp}"
    );
}

#[test]
fn per_sample_is_refused_on_two_shards_and_served_on_one() {
    let dir = make_temp_dir("per_sample");
    let (_g0, s0) = spawn_shard(&dir, "s0");
    let (_g1, s1) = spawn_shard(&dir, "s1");
    let (_g2, alone) = spawn_shard(&dir, "alone");
    let (_c2, two) = spawn_coordinator(&[s0, s1], &[]);
    let (_c1, one) = spawn_coordinator(&[alone], &[]);
    let request = r#"{"tenant_id":"acme","batch_size":64}"#;
    for coord in [&two, &one] {
        for i in 1..=100u32 {
            let signal = format!(
                r#"{{"signal_id":"sig_{i}","trace_id":"{i:032x}","rollout_group_id":"g","outcome_reward":1.0,"tenant_id":"acme"}}"#
            );
            let (status, resp) = http_request(coord, "POST", "/api/v1/rl/signals", &signal);
            assert!((200..300).contains(&status), "{status} {resp}");
        }
    }
    let (status, resp) = http_request(&two, "POST", "/api/v1/training/per/sample", request);
    assert_eq!(status, 501, "{resp}");
    assert!(resp.contains("refused") && resp.contains("priority tree"), "{resp}");
    let (status, resp) = http_request(&one, "POST", "/api/v1/training/per/sample", request);
    assert_eq!(status, 200, "{resp}");
    let sample = json::parse(&resp).unwrap();
    let ids = sample.get("sample_ids").and_then(|v| v.as_array()).unwrap();
    assert_eq!(ids.len(), 64, "{resp}");
}
